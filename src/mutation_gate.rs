use crate::arena::CausalReflexionEngine;
use crate::ast_graph::{
    ParsedFileSummary, detect_language_for_ext, find_matching_function, is_brace_language_source,
    is_declaration_file, is_noisy_dir, is_test_file_path, mask_brace_line, mask_python_line,
    parse_source_content, read_bounded_source_file, resolve_source_file,
    sanitize_repo_relative_path, scan_python_signature_colon, strip_python_string_prefix,
    update_triple_quote_state,
};
use crate::config::{
    ProvenConfig, RunnersConfig, ensure_proven_gitignore, normalized_ast_sha256, proven_dot_dir,
};
use crate::memory_cls::GraphMemoryManager;
use crate::models::{
    FunctionSpan, MutantEvalDetail, MutantSpec, MutationGateResult, VerifyProofResult,
};
use rayon::prelude::*;
use regex::Regex;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use walkdir::WalkDir;

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Finds an operator in `masked` starting at byte offset `from_pos`, ensuring word-boundary
/// isolation when `orig_op` starts/ends with identifier characters (e.g. `True` must never
/// match inside `assertTrue`).
fn find_operator_match_from(masked: &str, orig_op: &str, from_pos: usize) -> Option<usize> {
    let bytes = masked.as_bytes();
    let op_bytes = orig_op.as_bytes();
    let &last_b = op_bytes.last()?;
    if from_pos + op_bytes.len() > bytes.len() {
        return None;
    }
    let check_left = is_ident_byte(op_bytes[0]);
    let check_right = is_ident_byte(last_b);

    let mut search_from = from_pos;
    while search_from + op_bytes.len() <= bytes.len() {
        let Some(rel_pos) = masked[search_from..].find(orig_op) else {
            break;
        };
        let pos = search_from + rel_pos;
        let end = pos + op_bytes.len();
        let left_ok = !check_left || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = !check_right || end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        let step = masked[pos..].chars().next().map_or(1, char::len_utf8);
        search_from = pos + step;
    }
    None
}

fn is_numeric_literal_token(rhs_trim: &str, digit: char) -> bool {
    rhs_trim.starts_with(digit)
        && !rhs_trim[digit.len_utf8()..]
            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

fn is_valid_binary_lhs(prefix: &str) -> bool {
    let p = prefix.trim_end();
    let Some(last_ch) = p.chars().last() else {
        return false;
    };
    if !(last_ch.is_ascii_alphanumeric() || matches!(last_ch, '_' | ')' | ']' | '"' | '\'')) {
        return false;
    }
    let tail_word: String = p
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    !matches!(
        tail_word.as_str(),
        "move"
            | "async"
            | "return"
            | "else"
            | "do"
            | "case"
            | "throw"
            | "yield"
            | "await"
            | "if"
            | "elif"
            | "while"
    )
}

fn is_value_shift_context(raw_line: &str, masked: &str, pos: usize) -> bool {
    if !is_valid_binary_lhs(&masked[..pos]) {
        return false;
    }
    if raw_line.contains('"') || raw_line.contains('\'') {
        return false;
    }
    for stream_kw in [
        "cout",
        "cerr",
        "clog",
        "cin",
        "endl",
        "flush",
        "ostream",
        "istream",
        "stringstream",
    ] {
        if find_operator_match_from(masked, stream_kw, 0).is_some() {
            return false;
        }
    }
    let before = &masked[..pos];
    before.contains(['=', '(', '[', ',', '?', ':', '|', '&', '^', '+', '-', '*'])
        || find_operator_match_from(before, "return", 0).is_some()
        || find_operator_match_from(before, "if", 0).is_some()
        || find_operator_match_from(before, "elif", 0).is_some()
        || find_operator_match_from(before, "while", 0).is_some()
        || find_operator_match_from(before, "assert", 0).is_some()
}

fn is_valid_operator_candidate(
    is_brace: bool,
    raw_line: &str,
    masked: &str,
    orig_op: &str,
    pos: usize,
) -> bool {
    let lhs = &masked[..pos];
    let rhs_trim = masked[pos + orig_op.len()..].trim_start();

    let is_invalid = match orig_op {
        " = true" => lhs.trim_end().ends_with(']'),
        " in " => {
            !is_brace
                && (find_operator_match_from(masked, "for", 0).is_some()
                    || !is_valid_binary_lhs(lhs))
        }
        " && " | " || " | " and " | " or " => !is_valid_binary_lhs(lhs),
        " + " | " - " | " += " | " -= " | " << " | " >> " | " <<= " | " >>= " => {
            (matches!(orig_op, " << " | " >> ")
                && !is_value_shift_context(raw_line, masked, pos))
                || is_numeric_literal_token(rhs_trim, '0')
                // Filter 64-bit shift modulo-64 equivalent mutants: 1L << (x - 64) == 1L << (x + 64)
                || (lhs.contains("1L <<")
                    && (rhs_trim.starts_with("64") || rhs_trim.starts_with("LONG_BITS")))
        }
        " * " | " / " | " // " | " *= " | " /= " | " //= " => {
            is_numeric_literal_token(rhs_trim, '0') || is_numeric_literal_token(rhs_trim, '1')
        }
        _ => false,
    };

    !is_invalid
}

fn select_evenly<T>(items: Vec<T>, k: usize) -> Vec<T> {
    let n = items.len();
    if k == 0 {
        return Vec::new();
    }
    if n <= k {
        return items;
    }
    if k == 1 {
        return items.into_iter().next().into_iter().collect();
    }
    let mut slots: Vec<Option<T>> = items.into_iter().map(Some).collect();
    let mut out = Vec::with_capacity(k);
    for i in 0..k {
        let idx = i * (n - 1) / (k - 1);
        if let Some(val) = slots[idx].take() {
            out.push(val);
        }
    }
    out
}

/// Checks whether a test file actually invokes or references `short_sym` in executable test code
/// (ignoring `#` / `//` / `/*...*/` comments, multi-line `"""`/`'''` docstrings, multi-line
/// `from ... import (...)`, `import { ... }`, `use ...` blocks, and `def test_...` function headers).
fn is_target_invoked_in_test(test_content: &str, short_sym: &str) -> bool {
    let trimmed_sym = short_sym.trim();
    if trimmed_sym.is_empty() {
        return false;
    }
    let escaped = regex::escape(trimmed_sym);
    let Ok(sym_re) = Regex::new(&format!(r"\b{}\b", escaped)) else {
        return false;
    };
    let is_brace = is_brace_language_source(test_content);
    let mut in_triple: Option<&str> = None;
    let mut in_block_comment = false;
    let mut in_multiline_import = false;
    let mut import_paren_depth: i32 = 0;

    for line in test_content.lines() {
        if !is_brace {
            let was_triple = in_triple.is_some();
            in_triple = update_triple_quote_state(line, in_triple);
            if was_triple || in_triple.is_some() {
                continue;
            }
        }

        let code_only = if is_brace {
            mask_brace_line(line, &mut in_block_comment)
        } else {
            mask_python_line(line)
        };
        let code_trim = code_only.trim();
        let trimmed = line.trim();
        let stripped_prefix = strip_python_string_prefix(trimmed);

        if code_trim.is_empty()
            || (!is_brace && trimmed.starts_with('#'))
            || (is_brace && trimmed.starts_with("//"))
            || trimmed.starts_with("def test_")
            || trimmed.starts_with("async def test_")
            || trimmed.starts_with("fn test_")
            || trimmed.starts_with("pub fn test_")
            || trimmed.starts_with("async fn test_")
            || (!is_brace
                && (stripped_prefix.starts_with("\"\"\"") || stripped_prefix.starts_with("'''")))
        {
            continue;
        }

        if in_multiline_import {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth <= 0 && !code_trim.ends_with('\\') {
                in_multiline_import = false;
            }
            continue;
        }

        if code_trim.starts_with("import ")
            || code_trim.starts_with("from ")
            || (is_brace && code_trim.starts_with("use "))
        {
            for ch in code_trim.chars() {
                if matches!(ch, '(' | '{') {
                    import_paren_depth += 1;
                } else if matches!(ch, ')' | '}') {
                    import_paren_depth -= 1;
                }
            }
            if import_paren_depth > 0 || code_trim.ends_with('\\') {
                in_multiline_import = true;
            }
            continue;
        }

        if code_trim.contains("if False")
            || code_trim.contains("if false")
            || code_trim.contains("if (false)")
            || code_trim.contains("if 0:")
        {
            continue;
        }

        if sym_re.is_match(code_trim) {
            return true;
        }
    }
    false
}

/// Sanitizes extra pytest arguments against flag injection (`-o`, `-c`, `-p`, `--rootdir`, etc.).
pub fn sanitize_pytest_extra_args(extra_args: Option<&str>) -> Vec<String> {
    let Some(raw) = extra_args else {
        return Vec::new();
    };
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut safe = Vec::new();
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if matches!(tok, "-q" | "-v" | "-vv" | "-s" | "-x" | "--no-header") {
            safe.push(tok.to_string());
        } else if matches!(tok, "-k" | "-m") {
            if let Some(&val) = tokens.get(idx + 1)
                && !val.starts_with('-')
                    && val
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '.'))
                {
                    safe.push(tok.to_string());
                    safe.push(val.to_string());
                    idx += 1;
                }
        } else if (tok.starts_with("--tb=") || tok.starts_with("--maxfail="))
            && tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '=' | '_'))
        {
            safe.push(tok.to_string());
        }
        idx += 1;
    }
    safe
}

fn test_content_has_assertions(test_content: &str, rel_test_file: &str) -> bool {
    let extracted = crate::test_graph::extract_verified_test_functions(test_content, rel_test_file);
    if extracted.is_empty() {
        crate::test_graph::body_contains_assertions(test_content)
    } else {
        extracted.iter().any(|f| f.has_assertions)
    }
}

fn find_fn_ast_node<'a>(
    node: tree_sitter::Node<'a>,
    target_start_1based: usize,
    target_end_1based: usize,
    best: &mut Option<(u8, usize, tree_sitter::Node<'a>)>,
) {
    let kind = node.kind();
    let is_fn_kind = matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "constructor_declaration"
            | "local_function_statement"
            | "arrow_function"
            | "function_expression"
    );
    if is_fn_kind && node.child_by_field_name("body").is_some() {
        let s = node.start_position().row + 1;
        let e = node.end_position().row + 1;
        let span_len = e.saturating_sub(s);
        let rank = if s == target_start_1based && e == target_end_1based {
            Some(0u8)
        } else if s == target_start_1based {
            Some(1u8)
        } else if s <= target_start_1based && e >= target_start_1based {
            Some(2u8)
        } else {
            None
        };
        if let Some(r) = rank {
            let replace = match best {
                None => true,
                Some((br, b_len, _)) => r < *br || (r == *br && span_len < *b_len),
            };
            if replace {
                *best = Some((r, span_len, node));
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_fn_ast_node(child, target_start_1based, target_end_1based, best);
    }
}

fn line_indent_at_byte(src: &str, byte_idx: usize) -> &str {
    let clamped = byte_idx.min(src.len());
    let line_start = src[..clamped].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_tail = &src[line_start..];
    let ws_len = line_tail
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    &line_tail[..ws_len]
}

fn is_python_docstring_stmt(node: tree_sitter::Node<'_>, src: &str) -> bool {
    if node.kind() != "expression_statement" {
        return false;
    }
    if let Some(child) = node.named_child(0)
        && child.kind() == "string"
    {
        return true;
    }
    let txt = src
        .get(node.start_byte()..node.end_byte())
        .unwrap_or("")
        .trim_start();
    txt.starts_with("\"\"\"") || txt.starts_with("'''") || txt.starts_with('"') || txt.starts_with('\'')
}

fn build_entry_trap_source(
    src_content: &str,
    rel_path: &str,
    lang: &str,
    fn_span: &FunctionSpan,
) -> Option<(String, &'static str)> {
    let (ts_lang, grammar_tag) = crate::ts_parser::select_ts_language(rel_path, lang)?;
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).ok()?;
    let tree = parser.parse(src_content, None)?;

    let mut best = None;
    find_fn_ast_node(tree.root_node(), fn_span.start, fn_span.end, &mut best);
    let (_, _, fn_node) = best?;
    let body = fn_node.child_by_field_name("body")?;

    let mut out = src_content.to_string();
    if grammar_tag == "python" {
        if body.start_position().row == fn_node.start_position().row {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_s = body.start_byte().min(src_content.len());
            let body_e = body.end_byte().min(src_content.len());
            let orig_body = src_content.get(body_s..body_e)?.trim_start();
            let replacement = format!(
                "\n{}    raise RuntimeError(\"__PROVEN_PROBE__\")\n{}    {}",
                def_indent, def_indent, orig_body
            );
            out.replace_range(body_s..body_e, &replacement);
            return Some((out, grammar_tag));
        }

        let mut cursor = body.walk();
        let named: Vec<tree_sitter::Node<'_>> = body.named_children(&mut cursor).collect();
        let mut first_non_doc = None;
        let mut last_doc = None;
        for child in named {
            if first_non_doc.is_none() && is_python_docstring_stmt(child, src_content) {
                last_doc = Some(child);
                continue;
            }
            if first_non_doc.is_none() {
                first_non_doc = Some(child);
                break;
            }
        }

        if let Some(stmt) = first_non_doc {
            let ins_byte = stmt.start_byte().min(src_content.len());
            let line_start = src_content[..ins_byte]
                .rfind('\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            let prefix_on_line = &src_content[line_start..ins_byte];
            if prefix_on_line.bytes().all(|b| b == b' ' || b == b'\t') {
                let insertion = format!(
                    "raise RuntimeError(\"__PROVEN_PROBE__\")\n{}",
                    prefix_on_line
                );
                out.insert_str(ins_byte, &insertion);
            } else {
                let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
                let body_indent = format!("{}    ", def_indent);
                let insertion = format!(
                    "\n{}raise RuntimeError(\"__PROVEN_PROBE__\")\n{}",
                    body_indent, body_indent
                );
                out.insert_str(ins_byte, &insertion);
            }
            return Some((out, grammar_tag));
        } else if let Some(doc) = last_doc {
            let doc_end = doc.end_byte().min(src_content.len());
            let indent = line_indent_at_byte(src_content, doc.start_byte());
            out.insert_str(
                doc_end,
                &format!("\n{}raise RuntimeError(\"__PROVEN_PROBE__\")", indent),
            );
            return Some((out, grammar_tag));
        } else {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_end = body.end_byte().min(src_content.len());
            out.insert_str(
                body_end,
                &format!("\n{}    raise RuntimeError(\"__PROVEN_PROBE__\")", def_indent),
            );
            return Some((out, grammar_tag));
        }
    }

    if matches!(grammar_tag, "javascript" | "typescript" | "tsx")
        && body.kind() != "statement_block"
    {
        let bs = body.start_byte().min(src_content.len());
        let be = body.end_byte().min(src_content.len());
        out.replace_range(bs..be, "{ throw new Error(\"__PROVEN_PROBE__\"); }");
        return Some((out, grammar_tag));
    }

    let body_text = src_content.get(body.start_byte()..body.end_byte())?;
    if !body_text.starts_with('{') {
        return None;
    }

    let mut ins_byte = (body.start_byte() + 1).min(src_content.len());
    if grammar_tag == "java" && fn_node.kind() == "constructor_declaration" {
        let mut cursor = body.walk();
        if let Some(first_child) = body.named_children(&mut cursor).next()
            && first_child.kind() == "explicit_constructor_invocation"
        {
            ins_byte = first_child.end_byte().min(src_content.len());
        }
    }

    let probe_stmt = match grammar_tag {
        "javascript" | "typescript" | "tsx" => " if (true) { throw new Error(\"__PROVEN_PROBE__\"); }",
        "rust" => " if true { panic!(\"__PROVEN_PROBE__\"); }",
        "go" => " if true { panic(\"__PROVEN_PROBE__\") }",
        "java" => " if (true) { throw new RuntimeException(\"__PROVEN_PROBE__\"); }",
        "csharp" => " if (true) { throw new System.Exception(\"__PROVEN_PROBE__\"); }",
        "c" | "cpp" => " if (1) { abort(); }",
        _ => return None,
    };

    out.insert_str(ins_byte, probe_stmt);

    if grammar_tag == "c"
        && !src_content.contains("<stdlib.h>")
        && !src_content.contains("<cstdlib>")
    {
        out.insert_str(0, "#include <stdlib.h>\n");
    } else if grammar_tag == "cpp"
        && !src_content.contains("<cstdlib>")
        && !src_content.contains("<stdlib.h>")
    {
        out.insert_str(0, "#include <cstdlib>\n");
    }

    Some((out, grammar_tag))
}

fn is_python_stdlib_top_module(name: &str) -> bool {
    const PY_STDLIB_TOP_MODULES: &[&str] = &[
        "_pytest",
        "_thread",
        "abc",
        "argparse",
        "array",
        "ast",
        "asyncio",
        "atexit",
        "base64",
        "bdb",
        "binascii",
        "bisect",
        "builtins",
        "bz2",
        "calendar",
        "cmath",
        "cmd",
        "code",
        "codecs",
        "codeop",
        "collections",
        "colorsys",
        "compileall",
        "concurrent",
        "configparser",
        "contextlib",
        "contextvars",
        "copy",
        "copyreg",
        "cProfile",
        "csv",
        "ctypes",
        "curses",
        "dataclasses",
        "datetime",
        "dbm",
        "decimal",
        "difflib",
        "dis",
        "doctest",
        "email",
        "encodings",
        "enum",
        "errno",
        "faulthandler",
        "fcntl",
        "filecmp",
        "fileinput",
        "fnmatch",
        "fractions",
        "ftplib",
        "functools",
        "gc",
        "getopt",
        "getpass",
        "gettext",
        "glob",
        "graphlib",
        "grp",
        "gzip",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "http",
        "idlelib",
        "imaplib",
        "importlib",
        "inspect",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "keyword",
        "linecache",
        "locale",
        "logging",
        "lzma",
        "mailbox",
        "marshal",
        "math",
        "mimetypes",
        "mmap",
        "modulefinder",
        "msvcrt",
        "multiprocessing",
        "netrc",
        "numbers",
        "opcode",
        "operator",
        "optparse",
        "os",
        "pathlib",
        "pdb",
        "pickle",
        "pickletools",
        "pkgutil",
        "platform",
        "plistlib",
        "pluggy",
        "poplib",
        "posix",
        "posixpath",
        "pprint",
        "profile",
        "pstats",
        "pty",
        "pwd",
        "py",
        "py_compile",
        "pyclbr",
        "pydoc",
        "pytest",
        "queue",
        "quopri",
        "random",
        "re",
        "readline",
        "reprlib",
        "resource",
        "rlcompleter",
        "runpy",
        "sched",
        "secrets",
        "select",
        "selectors",
        "shelve",
        "shlex",
        "shutil",
        "signal",
        "site",
        "smtplib",
        "socket",
        "socketserver",
        "sqlite3",
        "ssl",
        "stat",
        "statistics",
        "string",
        "stringprep",
        "struct",
        "subprocess",
        "symtable",
        "sys",
        "sysconfig",
        "syslog",
        "tabnanny",
        "tarfile",
        "tempfile",
        "termios",
        "test",
        "textwrap",
        "threading",
        "time",
        "timeit",
        "tkinter",
        "token",
        "tokenize",
        "tomllib",
        "trace",
        "traceback",
        "tracemalloc",
        "tty",
        "turtle",
        "types",
        "typing",
        "unicodedata",
        "unittest",
        "urllib",
        "uuid",
        "venv",
        "warnings",
        "wave",
        "weakref",
        "webbrowser",
        "winreg",
        "winsound",
        "wsgiref",
        "xml",
        "xmlrpc",
        "zipapp",
        "zipfile",
        "zipimport",
        "zlib",
        "zoneinfo",
    ];
    PY_STDLIB_TOP_MODULES.contains(&name)
}

fn src_dir_shadows_python_stdlib(src_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_file() {
            let is_py_mod = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| matches!(ext, "py" | "pyc" | "pyo" | "pyd" | "so"));
            if is_py_mod
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                let mod_name = stem.split('.').next().unwrap_or(stem);
                if is_python_stdlib_top_module(mod_name) {
                    return true;
                }
            }
        } else if p.is_dir()
            && let Some(dir_name) = p.file_name().and_then(|s| s.to_str())
            && is_python_stdlib_top_module(dir_name)
        {
            return true;
        }
    }
    false
}

fn build_safe_pythonpath(run_root: &Path, preserve_existing: bool) -> std::ffi::OsString {
    let mut py_paths = vec![run_root.to_path_buf()];
    let src_dir = run_root.join("src");
    if src_dir.is_dir() && !src_dir_shadows_python_stdlib(&src_dir) {
        py_paths.push(src_dir);
    }
    if preserve_existing
        && let Some(existing) = std::env::var_os("PYTHONPATH")
    {
        py_paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(&py_paths).unwrap_or_else(|_| run_root.as_os_str().to_os_string())
}

fn is_probe_syntax_or_compile_error(lang: &str, output: &str) -> bool {
    if output.contains("__PROVEN_PROBE__") {
        return false;
    }
    let lower = output.to_ascii_lowercase();
    match lang {
        "python" => {
            output.contains("SyntaxError:")
                || output.contains("IndentationError:")
                || output.contains("TabError:")
        }
        "javascript" | "typescript" | "tsx" => {
            output.contains("SyntaxError:")
                || output.contains("TSError:")
                || output.contains("error TS")
                || lower.contains("transform failed")
        }
        "rust" => output.contains("error[E") || lower.contains("could not compile"),
        "go" => {
            lower.contains("[build failed]")
                || (lower.contains(".go:") && lower.contains("syntax error:"))
        }
        "java" => {
            lower.contains("compilation error")
                || (output.contains(".java:") && output.contains(": error:"))
        }
        "csharp" => {
            output.contains("error CS") || lower.contains("compilation errors occurred")
        }
        "c" | "cpp" => {
            lower.contains("fatal error:")
                || lower.contains("error: expected")
                || lower.contains("use of undeclared")
                || lower.contains("[build failed]")
        }
        _ => false,
    }
}

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static IN_PROCESS_MUTATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);
static RUNNER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Isolated temporary copy of repository source & config files so mutation testing
/// never writes to the user's live working tree and can execute across parallel workers.
pub struct MutationSandbox {
    sandbox_dir: PathBuf,
    junctions: Vec<PathBuf>,
}

impl MutationSandbox {
    pub fn path(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn create(repo_path: &Path) -> Result<Self, String> {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let sandbox_dir = std::env::temp_dir().join(format!(
            "proven_mut_sandbox_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&sandbox_dir)
            .map_err(|e| format!("Failed to create mutation sandbox: {}", e))?;

        let always_skip_dirs = [
            ".git",
            ".hg",
            ".svn",
            "target",
            ".proven",
            ".softgnn",
            "node_modules",
            "bower_components",
            ".venv",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
            ".nox",
            ".cargo",
            "mut_target",
            ".next",
            ".nuxt",
            ".svelte-kit",
            ".idea",
            ".vscode",
            "site-packages",
            "htmlcov",
        ];
        let root_only_skip_dirs = [
            "env",
            "venv",
            "build",
            "dist",
            "out",
            "vendor",
            "third_party",
            "data_output",
            "coverage",
        ];

        let walker = WalkDir::new(repo_path)
            .max_depth(16)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    let lower = name.to_ascii_lowercase();
                    if always_skip_dirs.iter().any(|s| lower == *s)
                        || lower.ends_with(".egg-info")
                        || lower.starts_with("venv_")
                        || lower.starts_with(".venv")
                        || lower.starts_with("temp_dirty")
                    {
                        return false;
                    }
                    if e.depth() == 1 && root_only_skip_dirs.iter().any(|s| lower == *s) {
                        return false;
                    }
                }
                true
            });

        for entry in walker.flatten() {
            if entry.file_type().is_file() {
                if let Ok(meta) = entry.metadata()
                    && meta.len() > 2_097_152
                {
                    continue;
                }
                if let Ok(rel) = entry.path().strip_prefix(repo_path) {
                    let dest = sandbox_dir.join(rel);
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::copy(entry.path(), &dest);
                }
            }
        }

        let mut junctions = Vec::new();
        for link_name in ["node_modules", ".venv", "venv", "vendor"] {
            let orig_dir = repo_path.join(link_name);
            let link_dest = sandbox_dir.join(link_name);
            if orig_dir.is_dir() && !link_dest.exists() && create_dir_link(&orig_dir, &link_dest) {
                junctions.push(link_dest);
            }
        }

        Ok(Self {
            sandbox_dir,
            junctions,
        })
    }
}

impl Drop for MutationSandbox {
    fn drop(&mut self) {
        for j in &self.junctions {
            #[cfg(windows)]
            {
                let _ = fs::remove_dir(j);
            }
            #[cfg(not(windows))]
            {
                if fs::remove_file(j).is_err() {
                    let _ = fs::remove_dir(j);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.sandbox_dir);
    }
}

fn create_dir_link(orig_target: &Path, link_dest: &Path) -> bool {
    #[cfg(windows)]
    {
        let Ok(out) = Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link_dest)
            .arg(orig_target)
            .output()
        else {
            return false;
        };
        out.status.success() && link_dest.exists()
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(orig_target, link_dest).is_ok()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (orig_target, link_dest);
        false
    }
}

thread_local! {
    static HELD_REPO_LOCKS: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// Reentrant intra-process + inter-process lock guard ensuring concurrent threads or
/// subagent processes never mutate or test the same repository simultaneously.
pub struct RepoMutationLockGuard {
    canon_repo: Option<PathBuf>,
    lock_file: Option<PathBuf>,
    _mutex_guard: Option<MutexGuard<'static, ()>>,
}

impl RepoMutationLockGuard {
    pub fn acquire(repo_path: &Path) -> Self {
        let canon = repo_path
            .canonicalize()
            .unwrap_or_else(|_| repo_path.to_path_buf());
        let already_held = HELD_REPO_LOCKS.with(|set| set.borrow().contains(&canon));
        if already_held {
            return Self {
                canon_repo: None,
                lock_file: None,
                _mutex_guard: None,
            };
        }

        let mutex = IN_PROCESS_MUTATION_LOCK.get_or_init(|| Mutex::new(()));
        let guard = match mutex.lock() {
            Ok(g) => Some(g),
            Err(poisoned) => Some(poisoned.into_inner()),
        };

        let proven_dir = proven_dot_dir(repo_path);
        let _ = fs::create_dir_all(&proven_dir);
        let lock_path = proven_dir.join(".mutation.lock");
        let start = Instant::now();
        let mut acquired_file = false;

        while start.elapsed() < Duration::from_secs(30) {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = write!(f, "{}", std::process::id());
                    acquired_file = true;
                    break;
                }
                Err(_) => {
                    if let Ok(meta) = fs::metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                            && SystemTime::now()
                                .duration_since(modified)
                                .unwrap_or(Duration::ZERO)
                                > Duration::from_secs(60)
                            {
                                let _ = fs::remove_file(&lock_path);
                                continue;
                            }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }

        HELD_REPO_LOCKS.with(|set| {
            set.borrow_mut().insert(canon.clone());
        });

        Self {
            canon_repo: Some(canon),
            lock_file: if acquired_file { Some(lock_path) } else { None },
            _mutex_guard: guard,
        }
    }
}

impl Drop for RepoMutationLockGuard {
    fn drop(&mut self) {
        if let Some(ref lock_path) = self.lock_file {
            let _ = fs::remove_file(lock_path);
        }
        if let Some(ref canon) = self.canon_repo {
            HELD_REPO_LOCKS.with(|set| {
                set.borrow_mut().remove(canon);
            });
        }
    }
}

/// RAII Guard that guarantees atomic restoration of the original source file even on panic.
pub struct FileRestoreGuard {
    path: PathBuf,
    original_content: String,
}

impl FileRestoreGuard {
    pub fn new(path: PathBuf, original_content: String) -> Self {
        Self {
            path,
            original_content,
        }
    }
}

impl Drop for FileRestoreGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.path, &self.original_content);
    }
}

pub struct MicroMutationGate;

impl MicroMutationGate {
    /// Generate 3-Persona Red Team AST Mutants:
    /// - Red 1 (Boundary Hunter): comparison & arithmetic operators
    /// - Red 2 (Side-Effect Nullifier): boolean literals & state assignments
    /// - Red 3 (Chaos Poisoner): guard conditions & exception branches
    pub fn collect_mutants_for_target(
        source_code: &str,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        Self::collect_mutants_for_target_with_context(
            source_code,
            None,
            None,
            start_line,
            end_line,
            max_mutants,
        )
    }

    /// Context-aware variant of `collect_mutants_for_target` that uses Tree-sitter to mask
    /// non-executable syntax (comments, strings, generics `<T>`/`>>`, type annotations, and headers).
    pub fn collect_mutants_for_target_with_context(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        if max_mutants == 0 {
            return Vec::new();
        }
        let lines: Vec<&str> = source_code.lines().collect();
        let s_idx = start_line.saturating_sub(1);
        let e_idx = end_line.min(lines.len());
        let is_brace = if let Some(l) = lang.filter(|s| !s.trim().is_empty()) {
            l != "python"
        } else {
            is_brace_language_source(source_code)
        };
        let ast_flags =
            crate::ts_parser::build_ast_masked_byte_flags(source_code, rel_path, lang);
        let base_ptr = source_code.as_ptr() as usize;

        let python_swaps: &[(&str, &str, &str, &str)] = &[
            (" >= ", " < ", "GtE -> Lt", "Red1_BoundaryHunter"),
            (" <= ", " > ", "LtE -> Gt", "Red1_BoundaryHunter"),
            (" > ", " <= ", "Gt -> LtE", "Red1_BoundaryHunter"),
            (" < ", " >= ", "Lt -> GtE", "Red1_BoundaryHunter"),
            (" == ", " != ", "Eq -> NotEq", "Red1_BoundaryHunter"),
            (" != ", " == ", "NotEq -> Eq", "Red1_BoundaryHunter"),
            (" is None", " is not None", "Is -> IsNot", "Red3_ChaosPoisoner"),
            (" is not None", " is None", "IsNot -> Is", "Red3_ChaosPoisoner"),
            (" not in ", " in ", "NotIn -> In", "Red3_ChaosPoisoner"),
            (" in ", " not in ", "In -> NotIn", "Red3_ChaosPoisoner"),
            ("if not ", "if ", "IfNot -> If", "Red3_ChaosPoisoner"),
            ("elif not ", "elif ", "ElifNot -> Elif", "Red3_ChaosPoisoner"),
            (" and ", " or ", "And -> Or", "Red3_ChaosPoisoner"),
            (" or ", " and ", "Or -> And", "Red3_ChaosPoisoner"),
            ("True", "False", "bool: True -> False", "Red2_SideEffectNullifier"),
            ("False", "True", "bool: False -> True", "Red2_SideEffectNullifier"),
            ("return 0", "return 1", "ReturnZero -> ReturnOne", "Red2_SideEffectNullifier"),
            ("return -1", "return 1", "ReturnNegOne -> ReturnOne", "Red2_SideEffectNullifier"),
            (" += ", " -= ", "AugAdd -> AugSub", "Red2_SideEffectNullifier"),
            (" -= ", " += ", "AugSub -> AugAdd", "Red2_SideEffectNullifier"),
            (" //= ", " *= ", "AugFloorDiv -> AugMult", "Red2_SideEffectNullifier"),
            (" |= ", " &= ", "AugBitOr -> AugBitAnd", "Red2_SideEffectNullifier"),
            (" &= ", " |= ", "AugBitAnd -> AugBitOr", "Red2_SideEffectNullifier"),
            (" <<= ", " >>= ", "AugShl -> AugShr", "Red2_SideEffectNullifier"),
            (" >>= ", " <<= ", "AugShr -> AugShl", "Red2_SideEffectNullifier"),
            (" + ", " - ", "Add -> Sub", "Red1_BoundaryHunter"),
            (" - ", " + ", "Sub -> Add", "Red1_BoundaryHunter"),
            (" * ", " // ", "Mult -> FloorDiv", "Red1_BoundaryHunter"),
            (" // ", " * ", "FloorDiv -> Mult", "Red1_BoundaryHunter"),
            (" << ", " >> ", "Shl -> Shr", "Red1_BoundaryHunter"),
            (" >> ", " << ", "Shr -> Shl", "Red1_BoundaryHunter"),
        ];

        let brace_swaps: &[(&str, &str, &str, &str)] = &[
            (" >= ", " < ", "GtE -> Lt", "Red1_BoundaryHunter"),
            (" <= ", " > ", "LtE -> Gt", "Red1_BoundaryHunter"),
            (" > ", " <= ", "Gt -> LtE", "Red1_BoundaryHunter"),
            (" < ", " >= ", "Lt -> GtE", "Red1_BoundaryHunter"),
            (" === ", " !== ", "StrictEq -> StrictNotEq", "Red1_BoundaryHunter"),
            (" !== ", " === ", "StrictNotEq -> StrictEq", "Red1_BoundaryHunter"),
            (" == ", " != ", "Eq -> NotEq", "Red1_BoundaryHunter"),
            (" != ", " == ", "NotEq -> Eq", "Red1_BoundaryHunter"),
            ("if !", "if ", "IfNot -> If", "Red3_ChaosPoisoner"),
            (" && ", " || ", "And -> Or", "Red3_ChaosPoisoner"),
            (" || ", " && ", "Or -> And", "Red3_ChaosPoisoner"),
            (" = true", " = false", "bool: true -> false", "Red2_SideEffectNullifier"),
            (" = false", " = true", "bool: false -> true", "Red2_SideEffectNullifier"),
            ("True", "False", "bool: True -> False", "Red2_SideEffectNullifier"),
            ("False", "True", "bool: False -> True", "Red2_SideEffectNullifier"),
            (" += ", " -= ", "AugAdd -> AugSub", "Red2_SideEffectNullifier"),
            (" -= ", " += ", "AugSub -> AugAdd", "Red2_SideEffectNullifier"),
            (" *= ", " /= ", "AugMult -> AugDiv", "Red2_SideEffectNullifier"),
            (" /= ", " *= ", "AugDiv -> AugMult", "Red2_SideEffectNullifier"),
            (" |= ", " &= ", "AugBitOr -> AugBitAnd", "Red2_SideEffectNullifier"),
            (" &= ", " |= ", "AugBitAnd -> AugBitOr", "Red2_SideEffectNullifier"),
            (" <<= ", " >>= ", "AugShl -> AugShr", "Red2_SideEffectNullifier"),
            (" >>= ", " <<= ", "AugShr -> AugShl", "Red2_SideEffectNullifier"),
            (" + ", " - ", "Add -> Sub", "Red1_BoundaryHunter"),
            (" - ", " + ", "Sub -> Add", "Red1_BoundaryHunter"),
            (" * ", " / ", "Mult -> Div", "Red1_BoundaryHunter"),
            (" / ", " * ", "Div -> Mult", "Red1_BoundaryHunter"),
            ("if (!", "if (", "IfNot -> If", "Red3_ChaosPoisoner"),
            ("return true", "return false", "ReturnTrue -> ReturnFalse", "Red2_SideEffectNullifier"),
            ("return false", "return true", "ReturnFalse -> ReturnTrue", "Red2_SideEffectNullifier"),
            ("return 0", "return 1", "ReturnZero -> ReturnOne", "Red2_SideEffectNullifier"),
            ("return -1", "return 1", "ReturnNegOne -> ReturnOne", "Red2_SideEffectNullifier"),
            (" >>> 0", " >>> 1", "BitShiftZero -> BitShiftOne", "Red1_BoundaryHunter"),
            (" << ", " >> ", "Shl -> Shr", "Red1_BoundaryHunter"),
            (" >> ", " << ", "Shr -> Shl", "Red1_BoundaryHunter"),
            ("if (handler)", "if (!handler)", "If -> IfNot", "Red3_ChaosPoisoner"),
            ("if (handlers)", "if (!handlers)", "If -> IfNot", "Red3_ChaosPoisoner"),
        ];

        let operator_swaps = if is_brace { brace_swaps } else { python_swaps };

        let mut in_signature = false;
        let mut sig_paren_depth: i32 = 0;
        let mut sig_seen_open = false;
        let mut in_triple: Option<&str> = None;
        let mut in_block_comment = false;

        let mut primary_candidates: Vec<(usize, usize, usize, &str, &str, &str)> = Vec::new();
        let mut secondary_candidates: Vec<(usize, usize, usize, &str, &str, &str)> = Vec::new();

        for (line_idx, &line) in lines.iter().enumerate().take(e_idx).skip(s_idx) {
            if !is_brace {
                let was_triple = in_triple.is_some();
                in_triple = update_triple_quote_state(line, in_triple);
                if was_triple || in_triple.is_some() {
                    continue;
                }
            }

            let mut masked = if is_brace {
                mask_brace_line(line, &mut in_block_comment)
            } else {
                mask_python_line(line)
            };
            let code_trimmed = masked.trim().to_string();
            let trimmed = line.trim();

            if code_trimmed.starts_with("def ")
                || code_trimmed.starts_with("async def ")
                || code_trimmed.starts_with("fn ")
                || code_trimmed.starts_with("pub fn ")
                || code_trimmed.starts_with("pub async fn ")
                || code_trimmed.starts_with("pub(")
                || code_trimmed.starts_with("function ")
                || code_trimmed.starts_with("export function ")
                || code_trimmed.starts_with("export async function ")
                || code_trimmed.starts_with("export const ")
                || code_trimmed.starts_with("func ")
            {
                in_signature = true;
                sig_paren_depth = 0;
                sig_seen_open = false;
            }

            if in_signature {
                if !is_brace {
                    if let Some(colon_idx) = scan_python_signature_colon(
                        &masked,
                        &mut sig_paren_depth,
                        &mut sig_seen_open,
                    ) {
                        in_signature = false;
                        let inline_body = masked[colon_idx + 1..].trim();
                        if inline_body.is_empty() {
                            continue;
                        }
                        // Mask signature header up to ':' so default parameters are never mutated,
                        // while allowing inline one-liner body after ':' to be mutated.
                        masked = format!("{}{}", " ".repeat(colon_idx + 1), &masked[colon_idx + 1..]);
                    } else {
                        continue;
                    }
                } else {
                    for ch in masked.chars() {
                        if ch == '(' {
                            sig_paren_depth += 1;
                            sig_seen_open = true;
                        } else if ch == ')' {
                            sig_paren_depth -= 1;
                        }
                    }
                    if sig_seen_open && sig_paren_depth <= 0 {
                        if let Some(brace_idx) = masked.find('{') {
                            in_signature = false;
                            let inline_body =
                                masked[brace_idx + 1..].trim().trim_end_matches('}').trim();
                            if inline_body.is_empty() {
                                continue;
                            }
                            masked = format!(
                                "{}{}",
                                " ".repeat(brace_idx + 1),
                                &masked[brace_idx + 1..]
                            );
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            }

            let line_start_byte = (line.as_ptr() as usize).saturating_sub(base_ptr);
            if let Some(ref flags) = ast_flags
                && masked.len() == line.len()
            {
                let mut m_bytes = masked.into_bytes();
                for (ch_byte_idx, ch) in line.char_indices() {
                    let abs_start = line_start_byte + ch_byte_idx;
                    let abs_end = abs_start + ch.len_utf8();
                    if abs_end <= flags.len()
                        && ch_byte_idx + ch.len_utf8() <= m_bytes.len()
                        && flags[abs_start..abs_end].iter().any(|&f| f)
                    {
                        m_bytes[ch_byte_idx..ch_byte_idx + ch.len_utf8()].fill(b' ');
                    }
                }
                masked = String::from_utf8(m_bytes).unwrap_or_else(|e| {
                    String::from_utf8_lossy(e.as_bytes()).to_string()
                });
            }

            let stripped_prefix = strip_python_string_prefix(trimmed);
            if masked.trim().is_empty()
                || trimmed.starts_with('#')
                || (is_brace && trimmed.starts_with("//"))
                || trimmed.starts_with('@')
                || trimmed.starts_with("class ")
                || (!is_brace
                    && (stripped_prefix.starts_with("\"\"\"")
                        || stripped_prefix.starts_with("'''")))
            {
                continue;
            }

            let mut used_spans: Vec<(usize, usize)> = Vec::with_capacity(3);

            for &(orig_op, new_op, desc, persona) in operator_swaps {
                let mut search_from = 0usize;
                while let Some(pos) = find_operator_match_from(&masked, orig_op, search_from) {
                    let end = pos + orig_op.len();
                    let step = masked[pos..].chars().next().map_or(1, char::len_utf8);
                    search_from = pos + step;

                    if used_spans.iter().any(|&(s, e)| !(end <= s || pos >= e)) {
                        continue;
                    }
                    if !is_valid_operator_candidate(is_brace, line, &masked, orig_op, pos) {
                        continue;
                    }

                    let candidate = (line_idx, pos, orig_op.len(), new_op, desc, persona);
                    if used_spans.is_empty() {
                        primary_candidates.push(candidate);
                    } else {
                        secondary_candidates.push(candidate);
                    }
                    used_spans.push((pos, end));
                    if used_spans.len() >= 3 {
                        break;
                    }
                }
                if used_spans.len() >= 3 {
                    break;
                }
            }
        }

        let mut chosen = select_evenly(primary_candidates, max_mutants);
        if chosen.len() < max_mutants && !secondary_candidates.is_empty() {
            let rem = max_mutants - chosen.len();
            chosen.extend(select_evenly(secondary_candidates, rem));
        }
        chosen.sort_by_key(|c| (c.0, c.1));

        let mut mutants = Vec::with_capacity(chosen.len());
        for (idx, (line_idx, pos, orig_len, new_op, desc, persona)) in
            chosen.into_iter().enumerate()
        {
            let line = lines[line_idx];
            let mut mutated_line = String::with_capacity(line.len() + new_op.len());
            mutated_line.push_str(&line[..pos]);
            mutated_line.push_str(new_op);
            mutated_line.push_str(&line[pos + orig_len..]);
            let mut new_lines: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
            new_lines[line_idx] = mutated_line.clone();
            mutants.push(MutantSpec {
                mutant_id: idx + 1,
                persona: persona.to_string(),
                line: line_idx + 1,
                mutation: desc.to_string(),
                original_line: line.trim().to_string(),
                mutated_line: mutated_line.trim().to_string(),
                mutated_source: new_lines.join("\n") + "\n",
            });
        }

        mutants
    }

    pub fn evaluate_mutations(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> MutationGateResult {
        Self::evaluate_mutations_internal(
            repo_path,
            target_id,
            source_file,
            test_target,
            max_mutants,
            pytest_args,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_mutations_internal(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
        baseline_ms_opt: Option<u64>,
    ) -> MutationGateResult {
        let Some(safe_source_rel) = sanitize_repo_relative_path(repo_path, source_file) else {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "rejected".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: 0.0,
                proof_grade: "FAILED".to_string(),
                message: format!(
                    "Security boundary violation: rejected unsafe source_file path '{}'",
                    source_file
                ),
                details: Vec::new(),
                causal_reflexion: None,
            };
        };

        let cfg = ProvenConfig::load(repo_path);
        let abs_source = repo_path.join(&safe_source_rel);
        let Some(original_code) = read_bounded_source_file(&abs_source) else {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "error".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: 0.0,
                proof_grade: "FAILED".to_string(),
                message: format!("Source file not found or exceeds 1MB limit: {}", safe_source_rel),
                details: Vec::new(),
                causal_reflexion: None,
            };
        };

        let ext = abs_source.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed = parse_source_content(&original_code, &safe_source_rel, lang);

        let clean_sym = target_id
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| target_id.trim().strip_prefix("CLASS:"))
            .or_else(|| target_id.trim().strip_prefix("FILE:"))
            .unwrap_or(target_id.trim());
        let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym);
        let is_file_target = target_id.trim().starts_with("FILE:")
            || Path::new(after_file)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext)
                .is_some();
        let short_sym = after_file.split('.').next_back().unwrap_or(after_file);
        let has_class = parsed.classes.iter().any(|c| c == short_sym || c == after_file);

        let matched_fn = find_matching_function(&parsed.functions, target_id);
        if (target_id.trim().starts_with("FUNC:") && matched_fn.is_none())
            || (!is_file_target && matched_fn.is_none() && !has_class)
        {
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "error".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: 0.0,
                proof_grade: "FAILED".to_string(),
                message: format!(
                    "Target '{}' not found in source file '{}'",
                    target_id, safe_source_rel
                ),
                details: Vec::new(),
                causal_reflexion: None,
            };
        }

        let (start_line, end_line) = matched_fn
            .map(|f| (f.start, f.end))
            .unwrap_or((1, original_code.lines().count().max(1)));

        let src_lang = Path::new(&safe_source_rel)
            .extension()
            .and_then(|s| s.to_str())
            .and_then(detect_language_for_ext);
        let effective_max = max_mutants.max(1);
        let specs = Self::collect_mutants_for_target_with_context(
            &original_code,
            Some(&safe_source_rel),
            src_lang,
            start_line,
            end_line,
            effective_max,
        );

        let raw_tf = test_target.split("::").next().unwrap_or(test_target);
        let has_assertions = sanitize_repo_relative_path(repo_path, raw_tf)
            .and_then(|safe_tf| {
                read_bounded_source_file(&repo_path.join(&safe_tf))
                    .map(|tc| test_content_has_assertions(&tc, &safe_tf))
            })
            .unwrap_or(false);

        if specs.is_empty() {
            if has_assertions {
                return MutationGateResult {
                    status: "passed".to_string(),
                    mutation_gate_status: "passed".to_string(),
                    mutants_total: 0,
                    mutants_killed: 0,
                    mutants_survived: 0,
                    mutation_score: 1.0,
                    proof_grade: "TITANIUM".to_string(),
                    message: "No mutatable AST operators found in target function; test assertions confirmed.".to_string(),
                    details: Vec::new(),
                    causal_reflexion: None,
                };
            }
            return MutationGateResult {
                status: "error".to_string(),
                mutation_gate_status: "no_assertions".to_string(),
                mutants_total: 0,
                mutants_killed: 0,
                mutants_survived: 0,
                mutation_score: 0.0,
                proof_grade: "BRONZE".to_string(),
                message: "BRONZE: No mutatable AST operators found and test has zero assertions.".to_string(),
                details: Vec::new(),
                causal_reflexion: None,
            };
        }

        let _repo_lock = if cfg.runners.sandbox {
            None
        } else {
            Some(RepoMutationLockGuard::acquire(repo_path))
        };
        let sandbox = if cfg.runners.sandbox {
            MutationSandbox::create(repo_path).ok()
        } else {
            None
        };
        let _restore_guard = if sandbox.is_none() {
            Some(FileRestoreGuard::new(
                abs_source.clone(),
                original_code.clone(),
            ))
        } else {
            None
        };

        let run_root: &Path = sandbox
            .as_ref()
            .map(MutationSandbox::path)
            .unwrap_or(repo_path);
        let mut_source_path = run_root.join(&safe_source_rel);

        let baseline_ms = if let Some(ms) = baseline_ms_opt {
            ms.max(1)
        } else {
            let t0 = Instant::now();
            let _ = Self::run_test_runner_with_config(
                run_root,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
                Some(cfg.runners.max_timeout_ms),
            );
            (t0.elapsed().as_millis() as u64).max(1)
        };
        let mutant_timeout_ms = baseline_ms
            .saturating_mul(cfg.runners.timeout_multiplier)
            .clamp(cfg.runners.min_timeout_ms, cfg.runners.max_timeout_ms);

        let mut details = Vec::new();
        let mut killed = 0usize;
        let mut survived = 0usize;
        let mut infra_timeouts = 0usize;

        for spec in specs {
            if fs::write(&mut_source_path, &spec.mutated_source).is_err() {
                continue;
            }
            let (passed, code, _output) = Self::run_test_runner_with_config(
                run_root,
                repo_path,
                test_target,
                pytest_args,
                &cfg.runners,
                Some(mutant_timeout_ms),
            );
            let _ = fs::write(&mut_source_path, &original_code);

            let (status, verdict) = if passed {
                survived += 1;
                (
                    "survived",
                    "SURVIVED (Weak assertion: Test passed buggy code)",
                )
            } else if code == 124 {
                if baseline_ms > mutant_timeout_ms / 2 {
                    infra_timeouts += 1;
                    (
                        "timeout",
                        "INFRA_TIMEOUT (Baseline near timeout ceiling; increase [runners].max_timeout_ms)",
                    )
                } else {
                    killed += 1;
                    (
                        "killed",
                        "TIMEOUT_KILLED (Mutant introduced hang or infinite loop)",
                    )
                }
            } else {
                killed += 1;
                ("killed", "KILLED (Test caught the bug)")
            };

            details.push(MutantEvalDetail {
                mutant_id: spec.mutant_id,
                persona: spec.persona,
                line: spec.line,
                mutation: spec.mutation,
                original_code: spec.original_line,
                mutated_code: spec.mutated_line,
                status: status.to_string(),
                verdict: verdict.to_string(),
            });
        }

        let total = details.len();
        let score = if total > 0 {
            ((killed as f64 / total as f64) * 100.0).round() / 100.0
        } else {
            1.0
        };

        let mut causal_reflexion = None;
        let (gate_status, proof_grade, message) = if let Some(first_survived) =
            details.iter().find(|d| d.status == "survived")
        {
            let reflexion = CausalReflexionEngine::diagnose(target_id, first_survived);
            let _lesson_lock = RepoMutationLockGuard::acquire(repo_path);
            let _ = GraphMemoryManager::pin_lesson_with_test(
                repo_path,
                target_id,
                &reflexion.actionable_directive,
                &reflexion.failure_mode,
                &first_survived.mutation,
                Some(test_target),
            );
            causal_reflexion = Some(reflexion);
            if killed == 0 && infra_timeouts == 0 {
                (
                    "weak_assertions".to_string(),
                    "BRONZE".to_string(),
                    format!(
                        "BRONZE (0/{} mutants killed): All {} mutant(s) SURVIVED at line {} ({}: `{}`).",
                        total,
                        survived,
                        first_survived.line,
                        first_survived.mutation,
                        first_survived.original_code
                    ),
                )
            } else {
                (
                    "weak_assertions".to_string(),
                    "SILVER".to_string(),
                    format!(
                        "WEAK ASSERTION DETECTED: {}/{} mutant(s) SURVIVED at line {} ({}: `{}`).",
                        survived,
                        total,
                        first_survived.line,
                        first_survived.mutation,
                        first_survived.original_code
                    ),
                )
            }
        } else if infra_timeouts > 0 {
            (
                "infra_timeout".to_string(),
                "SILVER".to_string(),
                format!(
                    "INFRA_TIMEOUT: {}/{} mutant(s) hit timeout near baseline latency ({}ms vs {}ms cap). Increase [runners].max_timeout_ms in proven.toml.",
                    infra_timeouts, total, baseline_ms, mutant_timeout_ms
                ),
            )
        } else {
            (
                "passed".to_string(),
                "TITANIUM".to_string(),
                format!(
                    "TITANIUM PROOF CONFIRMED: All {}/{} mutants were KILLED!",
                    killed, total
                ),
            )
        };

        let result_status = if proof_grade == "BRONZE" {
            "error".to_string()
        } else {
            "success".to_string()
        };

        MutationGateResult {
            status: result_status,
            mutation_gate_status: gate_status,
            mutants_total: total,
            mutants_killed: killed,
            mutants_survived: survived,
            mutation_score: score,
            proof_grade,
            message,
            details,
            causal_reflexion,
        }
    }

    pub fn verify_proof(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> VerifyProofResult {
        if let Some(explicit_src) = source_file
            && !explicit_src.trim().is_empty()
                && sanitize_repo_relative_path(repo_path, explicit_src).is_none()
            {
                return VerifyProofResult {
                    status: "error".to_string(),
                    track: "rust_native".to_string(),
                    proof_status: "fail".to_string(),
                    proof_grade: "FAILED".to_string(),
                    target_id: target_id.to_string(),
                    test_target: test_target.to_string(),
                    pytest_passed: false,
                    pytest_returncode: 1,
                    message: format!(
                        "Security boundary violation: rejected unsafe source_file path '{}'",
                        explicit_src
                    ),
                    covered_fraction: 0.0,
                    covered_lines: Vec::new(),
                    covered_line_count: 0,
                    function_line_count: 0,
                    mutation_proof: None,
                };
            }

        let cfg = ProvenConfig::load(repo_path);
        let _repo_lock = if cfg.runners.sandbox {
            None
        } else {
            Some(RepoMutationLockGuard::acquire(repo_path))
        };
        let resolved_source =
            resolve_source_file(repo_path, target_id, source_file).unwrap_or_default();
        let t0 = Instant::now();
        let (passed, code, output) = Self::run_test_runner_with_config(
            repo_path,
            repo_path,
            test_target,
            pytest_args,
            &cfg.runners,
            Some(cfg.runners.max_timeout_ms),
        );
        let baseline_ms = (t0.elapsed().as_millis() as u64).max(1);

        if !passed {
            let err_msg = if code == 124 {
                format!(
                    "BASELINE_TIMEOUT: Test runner exceeded {}ms ([runners].max_timeout_ms). Output: {}",
                    cfg.runners.max_timeout_ms,
                    output.lines().last().unwrap_or("")
                )
            } else {
                format!(
                    "Test runner failed with exit code {}. Output: {}",
                    code,
                    output.lines().last().unwrap_or("")
                )
            };
            let audit_file = if resolved_source.is_empty() {
                source_file
            } else {
                Some(resolved_source.as_str())
            };
            crate::audit::record_audit_event(
                repo_path,
                "BASELINE_BUG_CAUGHT",
                audit_file,
                Some(target_id),
                &err_msg,
                Some(json!({
                    "test_target": test_target,
                    "returncode": code,
                })),
            );
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: false,
                pytest_returncode: code,
                message: err_msg,
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        }

        let runner_notes: Vec<String> = output
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("[proven note:"))
            .map(ToString::to_string)
            .collect();

        // Verify that the test actually references/invokes the target symbol in executable code
        let clean_sym = target_id
            .strip_prefix("FUNC:")
            .or_else(|| target_id.strip_prefix("CLASS:"))
            .or_else(|| target_id.strip_prefix("FILE:"))
            .unwrap_or(target_id);
        let after_file = clean_sym.rsplit("::").next().unwrap_or(clean_sym);
        let is_file_target = target_id.trim().starts_with("FILE:")
            || Path::new(after_file)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext)
                .is_some();
        let short_sym = if is_file_target {
            Path::new(after_file)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(after_file)
        } else {
            after_file.split('.').next_back().unwrap_or(after_file)
        };
        let raw_test_file = test_target.split("::").next().unwrap_or(test_target);
        let Some(safe_test_rel) = sanitize_repo_relative_path(repo_path, raw_test_file) else {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: false,
                pytest_returncode: 1,
                message: format!(
                    "Security boundary violation: rejected unsafe test_target path '{}'",
                    test_target
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        };
        let test_path = repo_path.join(&safe_test_rel);
        let test_content = read_bounded_source_file(&test_path).unwrap_or_default();

        let abs_src = repo_path.join(&resolved_source);
        let src_content_opt = if resolved_source.is_empty() {
            None
        } else {
            read_bounded_source_file(&abs_src)
        };

        let ext = abs_src.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed_opt = src_content_opt
            .as_deref()
            .map(|sc| parse_source_content(sc, &resolved_source, lang));
        let matched_fn_owned = parsed_opt
            .as_ref()
            .and_then(|p| find_matching_function(&p.functions, target_id).cloned());

        let mut target_invoked = is_target_invoked_in_test(&test_content, short_sym);
        let mut transitive_slice_info: Option<(String, usize)> = None;
        let mut entry_trap_confirmed = false;
        if !target_invoked
            && short_sym.starts_with("__")
            && short_sym.ends_with("__")
            && let Some((cls_prefix, _)) = after_file.rsplit_once('.')
        {
            let cls_short = cls_prefix.split('.').next_back().unwrap_or(cls_prefix);
            target_invoked = is_target_invoked_in_test(&test_content, cls_short);
        }
        if !target_invoked
            && is_file_target
            && let Some(ref p) = parsed_opt
        {
            target_invoked = p.functions.iter().any(|f| {
                let s = f.name.split('.').next_back().unwrap_or(&f.name);
                is_target_invoked_in_test(&test_content, s)
            }) || p
                .classes
                .iter()
                .any(|c| is_target_invoked_in_test(&test_content, c));
        }
        if !target_invoked && !is_file_target && !short_sym.is_empty() && src_content_opt.is_some()
            && let Some(found_slice) = Self::find_transitive_caller_invoked_in_test(
                repo_path,
                &resolved_source,
                &safe_test_rel,
                target_id,
                after_file,
                short_sym,
                &test_content,
                6,
            )
        {
            target_invoked = true;
            transitive_slice_info = Some(found_slice);
        }
        if !target_invoked
            && !is_file_target
            && let (Some(sc), Some(fn_span)) = (src_content_opt.as_deref(), matched_fn_owned.as_ref())
            && Self::run_runtime_entry_trap_probe(
                repo_path,
                &resolved_source,
                lang,
                sc,
                fn_span,
                test_target,
                pytest_args,
                &cfg.runners,
                baseline_ms,
            )
        {
            target_invoked = true;
            entry_trap_confirmed = true;
        }
        if !target_invoked {
            let none_msg = format!(
                "Runtime proof FAILED: Test '{}' passed but did NOT invoke target '{}' (directly, within 6 call-graph hops, or via runtime entry-trap probe).",
                test_target, target_id
            );
            crate::audit::record_audit_event(
                repo_path,
                "MUTATION_PROOF_RECORDED",
                if resolved_source.is_empty() {
                    source_file
                } else {
                    Some(resolved_source.as_str())
                },
                Some(target_id),
                &none_msg,
                Some(json!({
                    "proof_grade": "NONE",
                    "mutants_killed": 0,
                    "mutants_total": 0,
                    "mutation_score": 0.0,
                    "test_target": test_target,
                })),
            );
            return VerifyProofResult {
                status: "success".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "NONE".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: none_msg,
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 1,
                mutation_proof: None,
            };
        }

        let (Some(src_content), Some(parsed)) = (src_content_opt, parsed_opt) else {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: format!(
                    "Source file not found or exceeds 1MB limit for target '{}'.",
                    target_id
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        };

        let matched = matched_fn_owned.as_ref();
        let has_class = parsed.classes.iter().any(|c| c == short_sym || c == after_file);
        if (target_id.trim().starts_with("FUNC:") && matched.is_none())
            || (!is_file_target && matched.is_none() && !has_class)
        {
            return VerifyProofResult {
                status: "error".to_string(),
                track: "rust_native".to_string(),
                proof_status: "fail".to_string(),
                proof_grade: "FAILED".to_string(),
                target_id: target_id.to_string(),
                test_target: test_target.to_string(),
                pytest_passed: true,
                pytest_returncode: 0,
                message: format!(
                    "Target '{}' not found in source file '{}'.",
                    target_id, resolved_source
                ),
                covered_fraction: 0.0,
                covered_lines: Vec::new(),
                covered_line_count: 0,
                function_line_count: 0,
                mutation_proof: None,
            };
        }

        let (start_l, end_l) = matched
            .map(|f| (f.start, f.end))
            .unwrap_or((1, src_content.lines().count().max(1)));
        let covered_lines: Vec<usize> = (start_l..=end_l).collect();
        let fn_len = covered_lines.len().max(1);

        let has_assertions = test_content_has_assertions(&test_content, &safe_test_rel);
        let proof_grade;
        let mut mutation_res = None;
        let mut msg = if let Some((via_caller, hop)) = transitive_slice_info {
            format!(
                "Runtime proof CONFIRMED (transitive {}-hop slice via {}): {} -> {} (100% execution verified).",
                hop, via_caller, test_target, target_id
            )
        } else if entry_trap_confirmed {
            format!(
                "Runtime proof CONFIRMED (sandboxed entry-trap probe): {} -> {} (100% execution verified).",
                test_target, target_id
            )
        } else {
            format!(
                "Runtime proof CONFIRMED: {} -> {} (100% execution verified).",
                test_target, target_id
            )
        };

        if mutation_check {
            let m_res = Self::evaluate_mutations_internal(
                repo_path,
                target_id,
                &resolved_source,
                test_target,
                max_mutants.max(1),
                pytest_args,
                Some(baseline_ms),
            );
            proof_grade = m_res.proof_grade.clone();
            msg.push('\n');
            msg.push_str(&m_res.message);
            mutation_res = Some(m_res);
        } else {
            let src_lang_opt = Path::new(&resolved_source)
                .extension()
                .and_then(|s| s.to_str())
                .and_then(detect_language_for_ext);
            let probe_mutants = Self::collect_mutants_for_target_with_context(
                &src_content,
                Some(&resolved_source),
                src_lang_opt,
                start_l,
                end_l,
                1,
            );
            if !probe_mutants.is_empty() || !has_assertions {
                proof_grade = "BRONZE".to_string();
                msg.push_str("\nBRONZE: Target has mutatable AST operators or test lacks assertions; re-run with `--mutation-check` to achieve SILVER/TITANIUM.");
            } else {
                proof_grade = "SILVER".to_string();
            }
        }

        for note in &runner_notes {
            if !msg.contains(note.as_str()) {
                msg.push('\n');
                msg.push_str(note);
            }
        }

        let proof_status = if matches!(proof_grade.as_str(), "TITANIUM" | "SILVER") {
            "pass".to_string()
        } else {
            "fail".to_string()
        };

        let norm_src = crate::config::normalize_rel_path(&resolved_source);
        if proof_status == "pass" {
            let _ledger_lock = RepoMutationLockGuard::acquire(repo_path);
            let fn_src_slice = matched
                .map(|f| f.source.as_str())
                .unwrap_or(src_content.as_str());
            let norm_ast_sha = normalized_ast_sha256(fn_src_slice, lang);
            let sealed_grade_val = format!("{}:{}", proof_grade, norm_ast_sha);

            let mut state = crate::config::SessionState::load(repo_path);
            state
                .verified_targets
                .insert(format!("{}::{}", norm_src, short_sym), sealed_grade_val.clone());
            if let Some(m) = matched {
                state
                    .verified_targets
                    .insert(format!("{}::{}", norm_src, m.name), sealed_grade_val.clone());
            }
            if is_file_target {
                state
                    .verified_targets
                    .insert(norm_src.clone(), sealed_grade_val);
            }
            state.breaking_approved_targets.retain(|entry| {
                !crate::test_graph::is_target_breaking_approved(
                    std::slice::from_ref(entry),
                    &norm_src,
                    short_sym,
                    target_id,
                )
            });
            let _ = state.save(repo_path);

            let (mutants_killed, mutants_total, mutation_score) = mutation_res
                .as_ref()
                .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
                .unwrap_or((0, 0, 0.0));
            let canonical_sym = matched.map(|m| m.name.as_str()).unwrap_or(short_sym);
            let _ = crate::test_graph::record_verified_test_binding(
                repo_path,
                target_id,
                &norm_src,
                canonical_sym,
                &safe_test_rel,
                fn_src_slice,
                &test_content,
                &proof_grade,
                mutants_killed,
                mutants_total,
                mutation_score,
            );

            if mutation_check && (proof_grade == "TITANIUM" || proof_grade == "SILVER") {
                crate::spec_manager::seal_verified_snapshot(
                    repo_path,
                    &norm_src,
                    short_sym,
                    fn_src_slice,
                    &proof_grade,
                );
            }
            if proof_grade == "TITANIUM" {
                GraphMemoryManager::resolve_lessons_for_verified_pair(
                    repo_path,
                    target_id,
                    short_sym,
                    &safe_test_rel,
                );
            }
        }

        let (audit_killed, audit_total, audit_score) = mutation_res
            .as_ref()
            .map(|m| (m.mutants_killed, m.mutants_total, m.mutation_score))
            .unwrap_or((0, 0, 0.0));
        crate::audit::record_audit_event(
            repo_path,
            "MUTATION_PROOF_RECORDED",
            Some(&norm_src),
            Some(target_id),
            msg.lines().next().unwrap_or(&proof_grade),
            Some(json!({
                "proof_grade": proof_grade,
                "proof_status": proof_status,
                "mutants_killed": audit_killed,
                "mutants_total": audit_total,
                "mutation_score": audit_score,
                "test_target": test_target,
            })),
        );

        VerifyProofResult {
            status: if proof_status == "pass" {
                "success".to_string()
            } else {
                "error".to_string()
            },
            track: "rust_native".to_string(),
            proof_status,
            proof_grade,
            target_id: target_id.to_string(),
            test_target: test_target.to_string(),
            pytest_passed: true,
            pytest_returncode: 0,
            message: msg,
            covered_fraction: 1.0,
            covered_lines,
            covered_line_count: fn_len,
            function_line_count: fn_len,
            mutation_proof: mutation_res,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_runtime_entry_trap_probe(
        repo_path: &Path,
        resolved_source: &str,
        lang: &str,
        src_content: &str,
        fn_span: &FunctionSpan,
        test_target: &str,
        pytest_args: Option<&str>,
        runners_cfg: &RunnersConfig,
        baseline_ms: u64,
    ) -> bool {
        let Some((probe_source, grammar_tag)) =
            build_entry_trap_source(src_content, resolved_source, lang, fn_span)
        else {
            return false;
        };
        let Ok(sandbox) = MutationSandbox::create(repo_path) else {
            return false;
        };
        let probe_file = sandbox.path().join(resolved_source);
        if let Some(parent) = probe_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&probe_file, &probe_source).is_err() {
            return false;
        }
        let probe_timeout_ms = baseline_ms
            .saturating_mul(runners_cfg.timeout_multiplier)
            .clamp(runners_cfg.min_timeout_ms, runners_cfg.max_timeout_ms);
        let (probe_passed, _probe_code, probe_output) = Self::run_test_runner_with_config(
            sandbox.path(),
            repo_path,
            test_target,
            pytest_args,
            runners_cfg,
            Some(probe_timeout_ms),
        );
        !probe_passed && !is_probe_syntax_or_compile_error(grammar_tag, &probe_output)
    }

    /// Searches file-qualified reverse `calls` / `instantiates` edges up to `max_hops` (`1..=6`)
    /// to check whether `test_content` invokes an ancestor caller leading to `target_id`,
    /// preserving distinct nodes when multiple files or classes define the same symbol name.
    #[allow(clippy::too_many_arguments)]
    fn find_transitive_caller_invoked_in_test(
        repo_path: &Path,
        resolved_source: &str,
        safe_test_rel: &str,
        target_id: &str,
        after_file: &str,
        short_sym: &str,
        test_content: &str,
        max_hops: usize,
    ) -> Option<(String, usize)> {
        struct QualifiedGraphNode {
            rel_path: String,
            dir_rel: String,
            parent_dir: String,
            file_stem: String,
            language: String,
            is_class: bool,
            node_id: String,
            name: String,
            short_name: String,
            class_prefix: Option<String>,
            imports_text: String,
            calls: Vec<String>,
            uses: Vec<String>,
        }

        let mut source_files: Vec<(PathBuf, String, String)> = Vec::new();
        let walker = WalkDir::new(repo_path)
            .max_depth(16)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    if e.depth() == 0 {
                        return true;
                    }
                    let name = e.file_name().to_string_lossy();
                    let rel = e
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(e.path())
                        .to_string_lossy();
                    return !is_noisy_dir(&name, &rel);
                }
                true
            });

        for entry in walker.flatten() {
            if entry.file_type().is_file()
                && let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
                && let Some(lang) = detect_language_for_ext(ext)
            {
                let rel = entry
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if !is_declaration_file(&rel) && !is_test_file_path(&rel) {
                    source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                }
            }
        }
        source_files.sort_by(|a, b| a.1.cmp(&b.1));

        let summaries: Vec<ParsedFileSummary> = source_files
            .par_iter()
            .filter_map(|(abs_p, rel_p, lang)| {
                let content = read_bounded_source_file(abs_p)?;
                Some(parse_source_content(&content, rel_p, lang))
            })
            .collect();

        let mut nodes: Vec<QualifiedGraphNode> = Vec::new();
        for summary in &summaries {
            let p = Path::new(&summary.rel_path);
            let dir_rel = p
                .parent()
                .and_then(|d| d.to_str())
                .unwrap_or("")
                .replace('\\', "/");
            let parent_dir = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let file_stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let imports_text = summary.imports.join("\n");

            for cls in &summary.classes {
                nodes.push(QualifiedGraphNode {
                    rel_path: summary.rel_path.clone(),
                    dir_rel: dir_rel.clone(),
                    parent_dir: parent_dir.clone(),
                    file_stem: file_stem.clone(),
                    language: summary.language.clone(),
                    is_class: true,
                    node_id: format!("CLASS:{}", cls),
                    name: cls.clone(),
                    short_name: cls.clone(),
                    class_prefix: Some(cls.clone()),
                    imports_text: imports_text.clone(),
                    calls: Vec::new(),
                    uses: Vec::new(),
                });
            }
            for fn_span in &summary.functions {
                let (cls_opt, short) = if let Some((cls, meth)) = fn_span.name.rsplit_once('.') {
                    (
                        Some(cls.split('.').next_back().unwrap_or(cls).to_string()),
                        meth.to_string(),
                    )
                } else {
                    (None, fn_span.name.clone())
                };
                nodes.push(QualifiedGraphNode {
                    rel_path: summary.rel_path.clone(),
                    dir_rel: dir_rel.clone(),
                    parent_dir: parent_dir.clone(),
                    file_stem: file_stem.clone(),
                    language: summary.language.clone(),
                    is_class: false,
                    node_id: fn_span.function_id.clone(),
                    name: fn_span.name.clone(),
                    short_name: short,
                    class_prefix: cls_opt,
                    imports_text: imports_text.clone(),
                    calls: fn_span.calls.clone(),
                    uses: fn_span.uses.clone(),
                });
            }
        }

        if nodes.is_empty() {
            return None;
        }

        let mut short_files: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut short_classes: HashMap<&str, HashSet<Option<&str>>> = HashMap::new();
        let mut file_defined_shorts: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut file_short_classes: HashMap<(&str, &str), HashSet<Option<&str>>> = HashMap::new();

        for n in &nodes {
            if n.is_class {
                continue;
            }
            short_files
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.rel_path.as_str());
            short_classes
                .entry(n.short_name.as_str())
                .or_default()
                .insert(n.class_prefix.as_deref());
            file_defined_shorts
                .entry(n.rel_path.as_str())
                .or_default()
                .insert(n.short_name.as_str());
            file_short_classes
                .entry((n.rel_path.as_str(), n.short_name.as_str()))
                .or_default()
                .insert(n.class_prefix.as_deref());
        }

        let dot_suffix = format!(".{}", short_sym);
        let dot_after = format!(".{}", after_file);
        let after_has_dot = after_file.contains('.');
        let full_func_id = format!("FUNC:{}", after_file);
        let full_class_id = format!("CLASS:{}", after_file);
        let trimmed_tid = target_id.trim();

        let mut visited: HashSet<usize> = HashSet::new();
        let mut frontier: Vec<usize> = Vec::new();

        for (idx, node) in nodes.iter().enumerate() {
            if !resolved_source.is_empty() && node.rel_path != resolved_source {
                continue;
            }
            let matches_target = node.node_id == trimmed_tid
                || node.node_id == full_func_id
                || node.node_id == full_class_id
                || node.name == after_file
                || (after_has_dot && node.name.ends_with(&dot_after))
                || (!after_has_dot
                    && (node.short_name == short_sym || node.name.ends_with(&dot_suffix)));
            if matches_target && visited.insert(idx) {
                frontier.push(idx);
            }
        }

        if frontier.is_empty() {
            return None;
        }

        let test_dir = Path::new(safe_test_rel)
            .parent()
            .and_then(|d| d.to_str())
            .unwrap_or("")
            .replace('\\', "/");
        let test_no_comments: String = test_content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with('#') && !t.starts_with("//")
            })
            .collect::<Vec<_>>()
            .join("\n");

        for hop in 1..=max_hops {
            let mut next_frontier = Vec::new();
            for &callee_idx in &frontier {
                let callee = &nodes[callee_idx];
                let dot_callee = format!(".{}", callee.short_name);
                let qualified_mod_call = format!("{}.{}", callee.file_stem, callee.short_name);
                let callee_file_count = short_files
                    .get(callee.short_name.as_str())
                    .map_or(1, HashSet::len);

                for (caller_idx, caller) in nodes.iter().enumerate() {
                    if caller.is_class || visited.contains(&caller_idx) {
                        continue;
                    }
                    let raw_calls_callee = caller.calls.iter().any(|c| {
                        c == &callee.name || c == &callee.short_name || c.ends_with(&dot_callee)
                    }) || (callee.is_class
                        && caller
                            .uses
                            .iter()
                            .any(|u| u == &callee.name || u == &callee.short_name));
                    if !raw_calls_callee {
                        continue;
                    }

                    if caller.rel_path == callee.rel_path {
                        if let Some(ref callee_cls) = callee.class_prefix {
                            let same_file_cls_count = file_short_classes
                                .get(&(callee.rel_path.as_str(), callee.short_name.as_str()))
                                .map_or(1, HashSet::len);
                            if same_file_cls_count > 1
                                && caller.class_prefix.as_deref() != Some(callee_cls.as_str())
                                && !caller.calls.iter().any(|c| c == &callee.name)
                                && !caller.uses.iter().any(|u| u == callee_cls)
                            {
                                continue;
                            }
                        }
                    } else {
                        let mentions_callee_origin = caller.calls.iter().any(|c| {
                            c == &qualified_mod_call
                                || (callee.name.contains('.') && c == &callee.name)
                        }) || (!callee.file_stem.is_empty()
                            && caller.imports_text.contains(&callee.file_stem))
                            || (!callee.parent_dir.is_empty()
                                && !matches!(
                                    callee.parent_dir.as_str(),
                                    "src" | "lib" | "app" | "pkg" | "cmd" | "internal"
                                )
                                && caller.imports_text.contains(&callee.parent_dir))
                            || callee
                                .class_prefix
                                .as_ref()
                                .map(|cls| {
                                    caller.imports_text.contains(cls.as_str())
                                        || caller.uses.contains(cls)
                                })
                                .unwrap_or(false);

                        let caller_shadows_short = file_defined_shorts
                            .get(caller.rel_path.as_str())
                            .map(|s| s.contains(callee.short_name.as_str()))
                            .unwrap_or(false);
                        if caller_shadows_short && !mentions_callee_origin {
                            continue;
                        }
                        if callee_file_count > 1 && !mentions_callee_origin {
                            let same_pkg_no_import = caller.dir_rel == callee.dir_rel
                                && matches!(
                                    caller.language.as_str(),
                                    "go" | "java" | "csharp" | "cpp"
                                );
                            if !same_pkg_no_import {
                                continue;
                            }
                        }
                    }

                    let mut invoked = is_target_invoked_in_test(test_content, &caller.short_name);
                    if !invoked
                        && caller.short_name.starts_with("__")
                        && caller.short_name.ends_with("__")
                        && let Some(ref cls_short) = caller.class_prefix
                    {
                        invoked = is_target_invoked_in_test(test_content, cls_short);
                    }

                    if invoked {
                        let distinct_cls_count = short_classes
                            .get(caller.short_name.as_str())
                            .map_or(1, HashSet::len);
                        if distinct_cls_count > 1
                            && let Some(ref cls_short) = caller.class_prefix
                            && !is_target_invoked_in_test(test_content, cls_short)
                        {
                            invoked = false;
                        }

                        let distinct_file_count = short_files
                            .get(caller.short_name.as_str())
                            .map_or(1, HashSet::len);
                        if invoked && distinct_file_count > 1 {
                            let same_pkg_test =
                                !test_dir.is_empty() && test_dir == caller.dir_rel;
                            let test_mentions_origin = same_pkg_test
                                || (!caller.file_stem.is_empty()
                                    && test_no_comments.contains(&caller.file_stem))
                                || (!caller.parent_dir.is_empty()
                                    && !matches!(caller.parent_dir.as_str(), "src" | "lib" | "app")
                                    && test_no_comments.contains(&caller.parent_dir))
                                || caller
                                    .class_prefix
                                    .as_ref()
                                    .map(|cls| is_target_invoked_in_test(test_content, cls))
                                    .unwrap_or(false);
                            if !test_mentions_origin {
                                invoked = false;
                            }
                        }
                    }

                    if invoked {
                        return Some((caller.node_id.clone(), hop));
                    }

                    visited.insert(caller_idx);
                    next_frontier.push(caller_idx);
                }
            }
            if next_frontier.is_empty() {
                break;
            }
            frontier = next_frontier;
        }

        None
    }

    pub fn select_go_gomaxprocs_and_race(
        go_test_src: &str,
        extra_args: Option<&str>,
    ) -> (&'static str, bool) {
        let wants_race = extra_args
            .map(|a| a.split_whitespace().any(|tok| tok == "-race"))
            .unwrap_or(false);
        let uses_concurrency = wants_race
            || go_test_src.contains("sync.WaitGroup")
            || go_test_src.contains("go func")
            || go_test_src.contains("chan ")
            || go_test_src.contains("<-")
            || go_test_src.contains("sync.Mutex")
            || go_test_src.contains("sync.RWMutex")
            || go_test_src.contains("atomic.");
        let gomaxprocs = if uses_concurrency { "4" } else { "1" };
        (gomaxprocs, wants_race)
    }

    pub fn is_go_race_cgo_unavailable_error(output: &str) -> bool {
        if output.contains("WARNING: DATA RACE") {
            return false;
        }
        let lower = output.to_ascii_lowercase();
        lower.contains("-race requires cgo")
            || lower.contains("cgo: c compiler")
            || lower.contains("cgo_enabled=0")
            || (lower.contains("race") && lower.contains("cgo"))
            || (lower.contains("gcc") && lower.contains("executable file not found"))
    }

    fn extract_proven_compile_sources(repo_path: &Path, safe_file_rel: &str) -> Vec<String> {
        let mut extra = Vec::new();
        let test_path = repo_path.join(safe_file_rel);
        let Ok(content) = fs::read_to_string(&test_path) else {
            return extra;
        };
        for line in content.lines().take(30) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("// PROVEN_COMPILE:") {
                for tok in rest.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                    if !tok.is_empty()
                        && let Some(safe) = sanitize_repo_relative_path(repo_path, tok) {
                            extra.push(safe);
                        }
                }
            }
        }
        extra
    }

    fn run_test_runner_with_config(
        run_root: &Path,
        config_root: &Path,
        test_target: &str,
        extra_args: Option<&str>,
        runners_cfg: &RunnersConfig,
        timeout_override_ms: Option<u64>,
    ) -> (bool, i32, String) {
        let trimmed_target = test_target.trim();
        let mut parts = trimmed_target.splitn(2, "::");
        let file_part = parts.next().unwrap_or(trimmed_target);
        let selector_part = parts.next().unwrap_or("");
        let unsafe_selector = selector_part.contains("..")
            || selector_part.contains('\0')
            || selector_part.contains('\r')
            || selector_part.contains('\n');
        let Some(safe_file_rel) = sanitize_repo_relative_path(run_root, file_part) else {
            return (
                false,
                1,
                format!(
                    "Security boundary violation: rejected unsafe test_target '{}'",
                    test_target
                ),
            );
        };
        if trimmed_target.starts_with('-') || unsafe_selector {
            return (
                false,
                1,
                format!(
                    "Security boundary violation: rejected unsafe test_target '{}'",
                    test_target
                ),
            );
        }

        let ext = Path::new(&safe_file_rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("py")
            .to_lowercase();

        let timeout_for = |default_ms: u64| -> u64 {
            timeout_override_ms.unwrap_or_else(|| {
                default_ms.clamp(runners_cfg.min_timeout_ms, runners_cfg.max_timeout_ms)
            })
        };

        fn run_cmd_bounded(cmd: &mut Command, timeout_ms: u64) -> (bool, i32, String) {
            use std::io::Read;
            use std::process::Stdio;
            use std::time::{Duration, Instant};

            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => return (false, 1, e.to_string()),
            };
            let mut stdout_pipe = child.stdout.take();
            let mut stderr_pipe = child.stderr.take();
            let out_handle = std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(ref mut p) = stdout_pipe {
                    let _ = p.read_to_end(&mut buf);
                }
                buf
            });
            let err_handle = std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Some(ref mut p) = stderr_pipe {
                    let _ = p.read_to_end(&mut buf);
                }
                buf
            });

            let start = Instant::now();
            let limit = Duration::from_millis(timeout_ms);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let out_bytes = out_handle.join().unwrap_or_default();
                        let err_bytes = err_handle.join().unwrap_or_default();
                        let code = status.code().unwrap_or(1);
                        let combined = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&out_bytes),
                            String::from_utf8_lossy(&err_bytes)
                        );
                        return (status.success(), code, combined);
                    }
                    Ok(None) => {
                        if start.elapsed() >= limit {
                            let _ = child.kill();
                            let _ = child.wait();
                            return (
                                false,
                                124,
                                "Test timed out (infinite loop mutant killed)".to_string(),
                            );
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => {
                        let _ = child.kill();
                        return (false, 1, e.to_string());
                    }
                }
            }
        }

        fn resolve_on_path(bin_name: &str) -> Option<PathBuf> {
            let path_var = std::env::var_os("PATH")?;
            for dir in std::env::split_paths(&path_var) {
                let direct = dir.join(bin_name);
                if direct.is_file() {
                    return Some(direct);
                }
                #[cfg(windows)]
                if Path::new(bin_name).extension().is_none() {
                    for suffix in [".exe", ".cmd", ".bat"] {
                        let cand = dir.join(format!("{}{}", bin_name, suffix));
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
            None
        }

        fn build_resolved_command(prog: &str, args: &[String]) -> Command {
            let prog_path = Path::new(prog);
            let resolved = if prog_path.is_file() {
                prog_path.to_path_buf()
            } else if prog.contains('/') || prog.contains('\\') {
                #[cfg(windows)]
                {
                    let mut found = None;
                    for suffix in [".exe", ".cmd", ".bat"] {
                        let cand = PathBuf::from(format!("{}{}", prog, suffix));
                        if cand.is_file() {
                            found = Some(cand);
                            break;
                        }
                    }
                    found.unwrap_or_else(|| prog_path.to_path_buf())
                }
                #[cfg(not(windows))]
                {
                    prog_path.to_path_buf()
                }
            } else {
                resolve_on_path(prog).unwrap_or_else(|| prog_path.to_path_buf())
            };

            #[cfg(windows)]
            if resolved
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
            {
                let mut c = Command::new("cmd");
                c.arg("/c").arg(&resolved).args(args);
                return c;
            }
            let mut c = Command::new(&resolved);
            c.args(args);
            c
        }

        fn split_shell_like_args(raw: &str) -> Vec<String> {
            let mut tokens = Vec::new();
            let mut cur = String::new();
            let mut in_single = false;
            let mut in_double = false;
            let mut escaped = false;
            for ch in raw.chars() {
                if escaped {
                    cur.push(ch);
                    escaped = false;
                    continue;
                }
                if ch == '\\' && !in_single {
                    escaped = true;
                    continue;
                }
                if ch == '\'' && !in_double {
                    in_single = !in_single;
                    continue;
                }
                if ch == '"' && !in_single {
                    in_double = !in_double;
                    continue;
                }
                if ch.is_whitespace() && !in_single && !in_double {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                    continue;
                }
                cur.push(ch);
            }
            if !cur.is_empty() {
                tokens.push(cur);
            }
            tokens
        }

        fn resolve_python_bin(run_root: &Path) -> String {
            let venv_candidates = [
                run_root.join(".venv").join("Scripts").join("python.exe"),
                run_root.join(".venv").join("bin").join("python"),
                run_root.join("venv").join("Scripts").join("python.exe"),
                run_root.join("venv").join("bin").join("python"),
            ];
            for cand in venv_candidates {
                if cand.is_file() {
                    return cand.to_string_lossy().to_string();
                }
            }
            if let Some(p) = resolve_on_path("python") {
                return p.to_string_lossy().to_string();
            }
            if let Some(p) = resolve_on_path("python3") {
                return p.to_string_lossy().to_string();
            }
            "python".to_string()
        }

        fn resolve_local_node_bin(run_root: &Path, name: &str) -> Option<PathBuf> {
            #[cfg(windows)]
            let candidates = [
                run_root.join("node_modules").join(".bin").join(format!("{}.cmd", name)),
                run_root.join("node_modules").join(".bin").join(format!("{}.exe", name)),
                run_root.join("node_modules").join(".bin").join(name),
            ];
            #[cfg(not(windows))]
            let candidates = [run_root.join("node_modules").join(".bin").join(name)];
            candidates.into_iter().find(|p| p.is_file())
        }

        fn resolve_java_tool(tool: &str) -> String {
            let exe_name = if cfg!(windows) {
                format!("{}.exe", tool)
            } else {
                tool.to_string()
            };
            if let Some(jh) = std::env::var_os("JAVA_HOME") {
                let p = PathBuf::from(jh).join("bin").join(&exe_name);
                if p.is_file() {
                    return p.to_string_lossy().to_string();
                }
            }
            if let Some(p) = resolve_on_path(tool) {
                return p.to_string_lossy().to_string();
            }
            let std_roots: &[&str] = if cfg!(windows) {
                &[
                    r"C:\Java",
                    r"C:\Program Files\Java",
                    r"C:\Program Files\Eclipse Adoptium",
                ]
            } else {
                &["/usr/lib/jvm", "/Library/Java/JavaVirtualMachines"]
            };
            for base in std_roots {
                if let Ok(entries) = fs::read_dir(base) {
                    let mut dirs: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect();
                    dirs.sort();
                    for d in dirs.into_iter().rev() {
                        let direct = d.join("bin").join(&exe_name);
                        if direct.is_file() {
                            return direct.to_string_lossy().to_string();
                        }
                        let mac_home = d.join("Contents").join("Home").join("bin").join(&exe_name);
                        if mac_home.is_file() {
                            return mac_home.to_string_lossy().to_string();
                        }
                    }
                }
            }
            tool.to_string()
        }

        fn find_csproj_near_root(run_root: &Path) -> Option<PathBuf> {
            for entry in WalkDir::new(run_root)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file()
                    && entry
                        .path()
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("csproj"))
                {
                    return Some(entry.path().to_path_buf());
                }
            }
            None
        }

        fn resolve_go_bin() -> String {
            if let Some(gr) = std::env::var_os("GOROOT") {
                let exe = if cfg!(windows) { "go.exe" } else { "go" };
                let p = PathBuf::from(gr).join("bin").join(exe);
                if p.is_file() {
                    return p.to_string_lossy().to_string();
                }
            }
            if let Some(p) = resolve_on_path("go") {
                return p.to_string_lossy().to_string();
            }
            let std_candidates: &[&str] = if cfg!(windows) {
                &[r"C:\Program Files\Go\bin\go.exe"]
            } else {
                &["/usr/local/go/bin/go", "/opt/homebrew/bin/go"]
            };
            for c in std_candidates {
                if Path::new(c).is_file() {
                    return (*c).to_string();
                }
            }
            let portable_go = std::env::temp_dir()
                .join("go_sdk")
                .join("go")
                .join("bin")
                .join(if cfg!(windows) { "go.exe" } else { "go" });
            if portable_go.is_file() {
                return portable_go.to_string_lossy().to_string();
            }
            "go".to_string()
        }

        // 1. Honor explicit [runners.custom] overrides configured in proven.toml
        let lang_key = match ext.as_str() {
            "py" => "python",
            "js" | "mjs" | "cjs" => "javascript",
            "ts" | "tsx" | "jsx" => "typescript",
            "java" => "java",
            "cs" => "csharp",
            "c" => "c",
            "cpp" | "cc" => "cpp",
            "go" => "go",
            "rs" => "rust",
            _ => ext.as_str(),
        };
        let custom_tmpl = runners_cfg
            .custom
            .get(lang_key)
            .or_else(|| runners_cfg.custom.get(ext.as_str()));
        if let Some(tmpl) = custom_tmpl
            && !tmpl.trim().is_empty()
        {
            let tokens = split_shell_like_args(tmpl);
            if let Some((prog, raw_args)) = tokens.split_first() {
                let is_unsafe_interp = |s: &str| {
                    s.chars()
                        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$'))
                };
                if is_unsafe_interp(&safe_file_rel) || is_unsafe_interp(selector_part) {
                    return (
                        false,
                        1,
                        "Security boundary violation: rejected unsafe placeholder substitution"
                            .to_string(),
                    );
                }
                let mut final_args: Vec<String> = Vec::with_capacity(raw_args.len() + 2);
                let mut substituted_test = false;
                for arg in raw_args {
                    if arg.contains("{test}") || arg.contains("{file}") || arg.contains("{selector}") {
                        substituted_test = true;
                    }
                    final_args.push(
                        arg.replace("{test}", trimmed_target)
                            .replace("{file}", &safe_file_rel)
                            .replace("{selector}", selector_part),
                    );
                }
                if !substituted_test {
                    final_args.push(trimmed_target.to_string());
                }
                let mut cmd = build_resolved_command(prog, &final_args);
                cmd.current_dir(run_root);
                if lang_key == "python" {
                    cmd.env("PYTHONPATH", build_safe_pythonpath(run_root, true));
                    cmd.env("PYTHONDONTWRITEBYTECODE", "1");
                }
                return run_cmd_bounded(&mut cmd, timeout_for(runners_cfg.min_timeout_ms));
            }
        }

        match ext.as_str() {
            "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" => {
                let to_ms = timeout_for(runners_cfg.min_timeout_ms);
                let is_ts = matches!(ext.as_str(), "ts" | "tsx" | "jsx");
                if let Some(vitest_bin) = resolve_local_node_bin(run_root, "vitest") {
                    let mut c = build_resolved_command(
                        &vitest_bin.to_string_lossy(),
                        &["run".to_string(), safe_file_rel.clone()],
                    );
                    c.current_dir(run_root);
                    run_cmd_bounded(&mut c, to_ms)
                } else if let Some(jest_bin) = resolve_local_node_bin(run_root, "jest") {
                    let mut c = build_resolved_command(
                        &jest_bin.to_string_lossy(),
                        &["--".to_string(), safe_file_rel.clone()],
                    );
                    c.current_dir(run_root);
                    run_cmd_bounded(&mut c, to_ms)
                } else if is_ts
                    && let Some(tsx_bin) = resolve_local_node_bin(run_root, "tsx")
                {
                    let mut c = build_resolved_command(
                        &tsx_bin.to_string_lossy(),
                        std::slice::from_ref(&safe_file_rel),
                    );
                    c.current_dir(run_root);
                    run_cmd_bounded(&mut c, to_ms)
                } else if is_ts
                    && let Some(ts_node_bin) = resolve_local_node_bin(run_root, "ts-node")
                {
                    let mut c = build_resolved_command(
                        &ts_node_bin.to_string_lossy(),
                        std::slice::from_ref(&safe_file_rel),
                    );
                    c.current_dir(run_root);
                    run_cmd_bounded(&mut c, to_ms)
                } else {
                    let test_txt = fs::read_to_string(run_root.join(&safe_file_rel)).unwrap_or_default();
                    let uses_node_test = test_txt.contains("node:test");
                    let mut c = Command::new("node");
                    if uses_node_test {
                        c.arg("--test");
                    }
                    c.arg(&safe_file_rel).current_dir(run_root);
                    run_cmd_bounded(&mut c, to_ms)
                }
            }
            "c" | "cpp" | "cc" => {
                if run_root.join("build").join("CTestTestfile.cmake").is_file()
                    && resolve_on_path("ctest").is_some()
                {
                    let mut c = Command::new("ctest");
                    c.args(["--test-dir", "build", "--output-on-failure"])
                        .current_dir(run_root);
                    return run_cmd_bounded(&mut c, timeout_for(runners_cfg.min_timeout_ms));
                }

                let extra_sources = Self::extract_proven_compile_sources(run_root, &safe_file_rel);
                let tmp_seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let exe_suffix = if cfg!(windows) { ".exe" } else { "" };
                let out_exe = std::env::temp_dir().join(format!(
                    "proven_c_test_{}_{}{}",
                    std::process::id(),
                    tmp_seq,
                    exe_suffix
                ));
                let preferred = if ext == "c" {
                    ["clang", "gcc"]
                } else {
                    ["clang++", "g++"]
                };
                let compiler_bin = preferred
                    .iter()
                    .find_map(|c| resolve_on_path(c))
                    .map(|p| p.to_string_lossy().to_string());

                let mut compile_cmd = if let Some(bin) = compiler_bin {
                    let mut c = Command::new(bin);
                    c.args(["-O0", "-I."]);
                    c
                } else {
                    let py_bin = resolve_python_bin(run_root);
                    let subcmd = if ext == "c" { "cc" } else { "c++" };
                    let mut c = Command::new(py_bin);
                    c.args(["-m", "ziglang", subcmd, "-O0", "-I."]);
                    c
                };

                let mut inc_dirs: Vec<String> = Vec::new();
                for src in &extra_sources {
                    if let Some(p) = Path::new(src).parent().filter(|p| !p.as_os_str().is_empty()) {
                        let d = p.to_string_lossy().replace('\\', "/");
                        if !inc_dirs.contains(&d) {
                            inc_dirs.push(d);
                        }
                    }
                }
                for d in &inc_dirs {
                    compile_cmd.arg(format!("-I{}", d));
                }
                compile_cmd.arg(&safe_file_rel);
                for src in &extra_sources {
                    compile_cmd.arg(src);
                }
                compile_cmd
                    .arg("-o")
                    .arg(&out_exe)
                    .current_dir(run_root);
                let comp_res = run_cmd_bounded(&mut compile_cmd, timeout_for(20_000));
                if !comp_res.0 {
                    let _ = fs::remove_file(&out_exe);
                    return comp_res;
                }
                let mut run_cmd = Command::new(&out_exe);
                run_cmd.current_dir(run_root);
                let res = run_cmd_bounded(&mut run_cmd, timeout_for(runners_cfg.min_timeout_ms));
                let _ = fs::remove_file(&out_exe);
                res
            }
            "java" => {
                let class_stem = Path::new(&safe_file_rel)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("AbTest");
                let extra_sources = Self::extract_proven_compile_sources(run_root, &safe_file_rel);
                if extra_sources.is_empty() && run_root.join("pom.xml").is_file() {
                    let mvnw = if cfg!(windows) {
                        run_root.join("mvnw.cmd")
                    } else {
                        run_root.join("mvnw")
                    };
                    let mvn_prog = if mvnw.is_file() {
                        Some(mvnw.to_string_lossy().to_string())
                    } else {
                        resolve_on_path("mvn").map(|p| p.to_string_lossy().to_string())
                    };
                    if let Some(mvn) = mvn_prog {
                        let mut c = build_resolved_command(
                            &mvn,
                            &[
                                "-q".to_string(),
                                "test".to_string(),
                                format!("-Dtest={}", class_stem),
                            ],
                        );
                        c.current_dir(run_root);
                        return run_cmd_bounded(&mut c, timeout_for(30_000));
                    }
                }
                if extra_sources.is_empty()
                    && (run_root.join("build.gradle").is_file()
                        || run_root.join("build.gradle.kts").is_file())
                {
                    let gradlew = if cfg!(windows) {
                        run_root.join("gradlew.bat")
                    } else {
                        run_root.join("gradlew")
                    };
                    let gradle_prog = if gradlew.is_file() {
                        Some(gradlew.to_string_lossy().to_string())
                    } else {
                        resolve_on_path("gradle").map(|p| p.to_string_lossy().to_string())
                    };
                    if let Some(gr) = gradle_prog {
                        let mut c = build_resolved_command(
                            &gr,
                            &[
                                "test".to_string(),
                                "--tests".to_string(),
                                format!("*{}", class_stem),
                            ],
                        );
                        c.current_dir(run_root);
                        return run_cmd_bounded(&mut c, timeout_for(30_000));
                    }
                }

                let javac_bin = resolve_java_tool("javac");
                let java_bin = resolve_java_tool("java");
                let tmp_seq = RUNNER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let out_dir = std::env::temp_dir().join(format!(
                    "proven_java_classes_{}_{}",
                    std::process::id(),
                    tmp_seq
                ));
                let _ = fs::remove_dir_all(&out_dir);
                let _ = fs::create_dir_all(&out_dir);

                let mut source_roots: Vec<String> = vec![".".to_string()];
                if run_root.join("src").is_dir() {
                    source_roots.push("src".to_string());
                }
                if run_root.join("src/main/java").is_dir() {
                    source_roots.push("src/main/java".to_string());
                }
                for src in &extra_sources {
                    let norm = src.replace('\\', "/");
                    if let Some(idx) = norm.find("src/main/java/") {
                        let root_rel = norm[..idx + "src/main/java".len()].to_string();
                        if !source_roots.contains(&root_rel) {
                            source_roots.push(root_rel);
                        }
                    } else if let Some(parent_rel) =
                        Path::new(&norm).parent().filter(|p| !p.as_os_str().is_empty())
                    {
                        let p_str = parent_rel.to_string_lossy().replace('\\', "/");
                        if !source_roots.contains(&p_str) {
                            source_roots.push(p_str);
                        }
                    }
                }
                let mut direct_cmd = Command::new(&javac_bin);
                direct_cmd.arg("-d").arg(&out_dir).arg(&safe_file_rel);
                for src in &extra_sources {
                    direct_cmd.arg(src);
                }
                direct_cmd.current_dir(run_root);
                let mut comp_res = run_cmd_bounded(&mut direct_cmd, timeout_for(20_000));
                if !comp_res.0 && !source_roots.is_empty() {
                    let sep = if cfg!(windows) { ";" } else { ":" };
                    let mut fb_cmd = Command::new(&javac_bin);
                    fb_cmd
                        .arg("-sourcepath")
                        .arg(source_roots.join(sep))
                        .arg("-d")
                        .arg(&out_dir)
                        .arg(&safe_file_rel);
                    for src in &extra_sources {
                        fb_cmd.arg(src);
                    }
                    fb_cmd.current_dir(run_root);
                    comp_res = run_cmd_bounded(&mut fb_cmd, timeout_for(20_000));
                }
                if !comp_res.0 {
                    let _ = fs::remove_dir_all(&out_dir);
                    return comp_res;
                }
                let pkg_prefix = fs::read_to_string(run_root.join(&safe_file_rel))
                    .ok()
                    .and_then(|txt| {
                        for line in txt.lines().take(30) {
                            let t = line.trim();
                            if let Some(rest) = t.strip_prefix("package ") {
                                let pkg = rest.trim_end_matches(';').trim();
                                if !pkg.is_empty() {
                                    return Some(format!("{}.", pkg));
                                }
                            }
                        }
                        None
                    })
                    .unwrap_or_default();
                let fqcn = format!("{}{}", pkg_prefix, class_stem);
                let mut run_cmd = Command::new(&java_bin);
                run_cmd
                    .arg("-ea")
                    .arg("-cp")
                    .arg(&out_dir)
                    .arg(&fqcn)
                    .current_dir(run_root);
                let res = run_cmd_bounded(&mut run_cmd, timeout_for(runners_cfg.min_timeout_ms));
                let _ = fs::remove_dir_all(&out_dir);
                res
            }
            "cs" => {
                let class_stem = Path::new(&safe_file_rel)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("AbTest");
                if let Some(csproj) = find_csproj_near_root(run_root)
                    && resolve_on_path("dotnet").is_some()
                {
                    let mut c = Command::new("dotnet");
                    c.arg("test")
                        .arg(csproj)
                        .arg("--nologo")
                        .args(["--filter", &format!("FullyQualifiedName~{}", class_stem)])
                        .current_dir(run_root);
                    return run_cmd_bounded(&mut c, timeout_for(30_000));
                }

                let extra_sources = Self::extract_proven_compile_sources(run_root, &safe_file_rel);
                if cfg!(windows) {
                    let mut paths_expr =
                        format!("'{}'", safe_file_rel.replace('/', "\\").replace('\'', "''"));
                    for src in &extra_sources {
                        paths_expr.push_str(&format!(
                            ", '{}'",
                            src.replace('/', "\\").replace('\'', "''")
                        ));
                    }
                    let ps_script = format!(
                        "$ErrorActionPreference = 'Stop'; try {{ Add-Type -IgnoreWarnings -Path @({}); $r = [{}]::Main(); if ($r -is [int] -and $r -ne 0) {{ exit $r }} }} catch {{ Write-Error $_; exit 1 }}",
                        paths_expr, class_stem
                    );
                    let mut run_cmd = Command::new("powershell");
                    run_cmd
                        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                        .current_dir(run_root);
                    let res = run_cmd_bounded(&mut run_cmd, timeout_for(15_000));
                    if !res.0
                        && let Some(first_src) = extra_sources.first()
                        && let Some(parent_rel) =
                            Path::new(first_src).parent().filter(|p| !p.as_os_str().is_empty())
                    {
                        let parent_abs = run_root.join(parent_rel);
                        if let Ok(entries) = fs::read_dir(&parent_abs) {
                            let mut sibs: Vec<String> = Vec::new();
                            for ent in entries.flatten() {
                                let fname = ent.file_name().to_string_lossy().to_string();
                                if fname.ends_with(".cs")
                                    && !fname.starts_with("AssemblyInfo")
                                    && !fname.starts_with('_')
                                {
                                    let rel_s = parent_rel
                                        .join(&fname)
                                        .to_string_lossy()
                                        .replace('/', "\\");
                                    sibs.push(rel_s);
                                }
                            }
                            if sibs.len() > 1 && sibs.len() <= 35 {
                                let mut fb_expr = format!(
                                    "'{}'",
                                    safe_file_rel.replace('/', "\\").replace('\'', "''")
                                );
                                for s in &sibs {
                                    fb_expr.push_str(&format!(", '{}'", s.replace('\'', "''")));
                                }
                                let fb_ps = format!(
                                    "$ErrorActionPreference = 'Stop'; try {{ Add-Type -IgnoreWarnings -Path @({}); $r = [{}]::Main(); if ($r -is [int] -and $r -ne 0) {{ exit $r }} }} catch {{ Write-Error $_; exit 1 }}",
                                    fb_expr, class_stem
                                );
                                let mut fb_cmd = Command::new("powershell");
                                fb_cmd
                                    .args(["-NoProfile", "-NonInteractive", "-Command", &fb_ps])
                                    .current_dir(run_root);
                                return run_cmd_bounded(&mut fb_cmd, timeout_for(15_000));
                            }
                        }
                    }
                    res
                } else {
                    (
                        false,
                        1,
                        "No .csproj with `dotnet` SDK found for standalone C# test execution on non-Windows."
                            .to_string(),
                    )
                }
            }
            "go" => {
                let pkg_dir = Path::new(&safe_file_rel)
                    .parent()
                    .and_then(|p| p.to_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| format!("./{}", s.replace('\\', "/")))
                    .unwrap_or_else(|| ".".to_string());
                let go_bin = resolve_go_bin();
                let go_cache = std::env::temp_dir().join("go_cache");
                let go_path = std::env::temp_dir().join("go_path");
                let go_src =
                    fs::read_to_string(run_root.join(&safe_file_rel)).unwrap_or_default();
                let mut go_test_fns: Vec<String> = Vec::new();
                for line in go_src.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("func Test") {
                        let suffix: String = rest
                            .chars()
                            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                            .collect();
                        go_test_fns.push(format!("Test{}", suffix));
                    }
                }
                let (gomaxprocs, wants_race) =
                    Self::select_go_gomaxprocs_and_race(&go_src, extra_args);
                let has_go_mod = run_root.join("go.mod").exists();
                let run_filter = if go_test_fns.is_empty() {
                    None
                } else {
                    Some(format!("^({})$", go_test_fns.join("|")))
                };

                let build_go_cmd = |use_race: bool| -> Command {
                    let mut cmd = Command::new(&go_bin);
                    cmd.arg("test");
                    if use_race {
                        cmd.arg("-race");
                    }
                    cmd.arg(&pkg_dir);
                    if let Some(ref rf) = run_filter {
                        cmd.args(["-run", rf]);
                    }
                    if !has_go_mod {
                        cmd.env("GO111MODULE", "off");
                    }
                    cmd.env("GOMAXPROCS", gomaxprocs).current_dir(run_root);
                    if std::env::var_os("GOCACHE").is_none() {
                        cmd.env("GOCACHE", &go_cache);
                    }
                    // Preserve developer's GOPATH / GOMODCACHE on real module repos
                    if !has_go_mod
                        && std::env::var_os("GOPATH").is_none()
                        && std::env::var_os("GOMODCACHE").is_none()
                    {
                        cmd.env("GOPATH", &go_path);
                    }
                    cmd
                };

                static GO_RACE_CGO_UNAVAILABLE: AtomicBool = AtomicBool::new(false);
                const GO_RACE_FALLBACK_NOTE: &str = "\n[proven note: go test -race unavailable without CGO/C compiler; fell back to GOMAXPROCS=4 execution]";

                if wants_race {
                    if GO_RACE_CGO_UNAVAILABLE.load(Ordering::Relaxed) {
                        let mut fb_cmd = build_go_cmd(false);
                        let mut fb_res = run_cmd_bounded(&mut fb_cmd, timeout_for(25_000));
                        fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                        fb_res
                    } else {
                        let mut race_cmd = build_go_cmd(true);
                        let race_res = run_cmd_bounded(&mut race_cmd, timeout_for(30_000));
                        if !race_res.0 && Self::is_go_race_cgo_unavailable_error(&race_res.2) {
                            GO_RACE_CGO_UNAVAILABLE.store(true, Ordering::Relaxed);
                            let mut fb_cmd = build_go_cmd(false);
                            let mut fb_res = run_cmd_bounded(&mut fb_cmd, timeout_for(25_000));
                            fb_res.2.push_str(GO_RACE_FALLBACK_NOTE);
                            fb_res
                        } else {
                            race_res
                        }
                    }
                } else {
                    let mut c = build_go_cmd(false);
                    run_cmd_bounded(&mut c, timeout_for(25_000))
                }
            }
            "rs" => {
                let mut c_args = vec!["test".to_string(), "--quiet".to_string()];
                if run_root.join("Cargo.toml").exists() {
                    let norm_rel = safe_file_rel.replace('\\', "/");
                    if let Some(after_tests) = norm_rel.strip_prefix("tests/") {
                        if !after_tests.contains('/')
                            && let Some(stem) =
                                Path::new(after_tests).file_stem().and_then(|s| s.to_str())
                        {
                            c_args.push("--test".to_string());
                            c_args.push(stem.to_string());
                        }
                    } else if let Some(after_crates) = norm_rel.strip_prefix("crates/") {
                        let parts: Vec<&str> = after_crates.split('/').collect();
                        if parts.len() == 3
                            && parts[1] == "tests"
                            && let Some(stem) =
                                Path::new(parts[2]).file_stem().and_then(|s| s.to_str())
                        {
                            c_args.push("-p".to_string());
                            c_args.push(parts[0].to_string());
                            c_args.push("--test".to_string());
                            c_args.push(stem.to_string());
                        }
                    }
                    if !selector_part.is_empty()
                        && selector_part
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        c_args.push(selector_part.to_string());
                    }
                }
                let mut c = Command::new("cargo");
                c.args(&c_args)
                    .env("CARGO_BUILD_JOBS", "1")
                    .current_dir(run_root);
                if std::env::var_os("CARGO_TARGET_DIR").is_none()
                    && (run_root != config_root || runners_cfg.sandbox)
                {
                    let existing_target = config_root.join("target");
                    if existing_target.is_dir() {
                        c.env("CARGO_TARGET_DIR", existing_target);
                    } else {
                        ensure_proven_gitignore(config_root);
                        let mut_target = proven_dot_dir(config_root).join("mut_target");
                        let _ = fs::create_dir_all(&mut_target);
                        c.env("CARGO_TARGET_DIR", mut_target);
                    }
                }
                run_cmd_bounded(&mut c, timeout_for(25_000))
            }
            _ => {
                let py_bin = resolve_python_bin(run_root);
                let py_path_env = build_safe_pythonpath(run_root, false);

                let mut args: Vec<String> = vec![
                    "-B".to_string(),
                    "-m".to_string(),
                    "pytest".to_string(),
                    "-q".to_string(),
                    "-p".to_string(),
                    "no:cacheprovider".to_string(),
                ];
                args.extend(sanitize_pytest_extra_args(extra_args));
                args.push("--".to_string());
                args.push(trimmed_target.to_string());

                let to_ms = timeout_for(runners_cfg.min_timeout_ms);
                let mut c1 = Command::new(&py_bin);
                c1.args(&args)
                    .env("PYTHONPATH", &py_path_env)
                    .env("PYTHONDONTWRITEBYTECODE", "1")
                    .current_dir(run_root);
                let first = run_cmd_bounded(&mut c1, to_ms);

                if !first.0 && first.2.contains("PluginValidationError") {
                    let mut retry_args = vec![
                        "-B".to_string(),
                        "-m".to_string(),
                        "pytest".to_string(),
                        "-q".to_string(),
                        "-p".to_string(),
                        "no:cacheprovider".to_string(),
                        "--noconftest".to_string(),
                    ];
                    retry_args.extend(sanitize_pytest_extra_args(extra_args));
                    retry_args.push("--".to_string());
                    retry_args.push(trimmed_target.to_string());
                    let mut c2 = Command::new(&py_bin);
                    c2.args(&retry_args)
                        .env("PYTHONPATH", &py_path_env)
                        .env("PYTHONDONTWRITEBYTECODE", "1")
                        .current_dir(run_root);
                    run_cmd_bounded(&mut c2, to_ms)
                } else {
                    first
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entry_trap_source_across_languages() {
        let py_src = "def calc(x):\n    \"\"\"Docstring.\"\"\"\n    return x + 1\n";
        let py_span = FunctionSpan {
            function_id: "FUNC:calc".to_string(),
            name: "calc".to_string(),
            start: 1,
            end: 3,
            signature: "def calc(x)".to_string(),
            docstring: "Docstring.".to_string(),
            source: py_src.to_string(),
            language: "python".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_py, tag) =
            build_entry_trap_source(py_src, "app.py", "python", &py_span).expect("py trap");
        assert_eq!(tag, "python");
        assert!(trapped_py.contains("\"\"\"Docstring.\"\"\"\n    raise RuntimeError(\"__PROVEN_PROBE__\")\n    return x + 1"));

        let py_one = "def f(x): return x * 2\n";
        let py_one_span = FunctionSpan {
            start: 1,
            end: 1,
            source: py_one.to_string(),
            ..py_span.clone()
        };
        let (trapped_one, _) =
            build_entry_trap_source(py_one, "one.py", "python", &py_one_span).expect("py one trap");
        assert!(trapped_one.contains("raise RuntimeError(\"__PROVEN_PROBE__\")"));
        assert!(trapped_one.contains("\n    return x * 2"));

        let ts_arrow = "export const doubleIt = (x: number): number => x * 2;\n";
        let ts_span = FunctionSpan {
            function_id: "FUNC:doubleIt".to_string(),
            name: "doubleIt".to_string(),
            start: 1,
            end: 1,
            signature: "doubleIt(x: number)".to_string(),
            docstring: String::new(),
            source: ts_arrow.to_string(),
            language: "typescript".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_ts, ts_tag) =
            build_entry_trap_source(ts_arrow, "app.ts", "typescript", &ts_span).expect("ts trap");
        assert_eq!(ts_tag, "typescript");
        assert!(trapped_ts.contains("{ throw new Error(\"__PROVEN_PROBE__\"); }"));

        let c_src = "int add(int a, int b) {\n    return a + b;\n}\n";
        let c_span = FunctionSpan {
            function_id: "FUNC:add".to_string(),
            name: "add".to_string(),
            start: 1,
            end: 3,
            signature: "int add(int a, int b)".to_string(),
            docstring: String::new(),
            source: c_src.to_string(),
            language: "cpp".to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        };
        let (trapped_c, c_tag) =
            build_entry_trap_source(c_src, "math.c", "cpp", &c_span).expect("c trap");
        assert_eq!(c_tag, "c");
        assert!(trapped_c.starts_with("#include <stdlib.h>\n"));
        assert!(trapped_c.contains("abort();"));
    }

    #[test]
    fn test_probe_error_classification_and_assertion_fallback() {
        assert!(!is_probe_syntax_or_compile_error(
            "python",
            "FAILED test_api.py - AssertionError: assert 500 == 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "python",
            "IndentationError: unexpected indent"
        ));
        assert!(!is_probe_syntax_or_compile_error(
            "typescript",
            "AssertionError: expected 500 to equal 200"
        ));
        assert!(is_probe_syntax_or_compile_error(
            "typescript",
            "src/app.ts(3,5): error TS1005: ';' expected."
        ));

        assert!(test_content_has_assertions(
            "from app import calc\nassert calc(2) == 4\n",
            "tests/script_check.py"
        ));
        assert!(!test_content_has_assertions(
            "def test_empty():\n    x = 1\n",
            "tests/test_empty.py"
        ));

        let tmp = tempfile::tempdir().expect("tempdir");
        let clean_src = tmp.path().join("src");
        fs::create_dir_all(&clean_src).expect("mkdir src");
        fs::write(clean_src.join("rebate.py"), "x = 1\n").expect("write rebate.py");
        assert!(!src_dir_shadows_python_stdlib(&clean_src));

        fs::write(clean_src.join("math.py"), "x = 2\n").expect("write math.py");
        assert!(src_dir_shadows_python_stdlib(&clean_src));
    }
}
