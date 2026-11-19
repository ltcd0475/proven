use crate::ast_graph::{
    ParsedFileSummary, extract_brace_docstring, is_brace_language_source,
    strip_python_string_prefix,
};
use crate::models::FunctionSpan;
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

/// Selects the matching Tree-sitter grammar and canonical grammar tag for a file path or language hint.
pub fn select_ts_language(rel_path: &str, lang: &str) -> Option<(Language, &'static str)> {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);

    if let Some(ref e) = ext {
        match e.as_str() {
            "py" => return Some((tree_sitter_python::LANGUAGE.into(), "python")),
            "rs" => return Some((tree_sitter_rust::LANGUAGE.into(), "rust")),
            "go" => return Some((tree_sitter_go::LANGUAGE.into(), "go")),
            "tsx" => return Some((tree_sitter_typescript::LANGUAGE_TSX.into(), "tsx")),
            "ts" => return Some((tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(), "typescript")),
            "js" | "jsx" | "mjs" | "cjs" => {
                return Some((tree_sitter_javascript::LANGUAGE.into(), "javascript"));
            }
            "c" => return Some((tree_sitter_c::LANGUAGE.into(), "c")),
            "cpp" | "cc" | "cxx" | "h" | "hpp" => {
                return Some((tree_sitter_cpp::LANGUAGE.into(), "cpp"));
            }
            "java" => return Some((tree_sitter_java::LANGUAGE.into(), "java")),
            "cs" => return Some((tree_sitter_c_sharp::LANGUAGE.into(), "csharp")),
            _ => {}
        }
    }

    match lang.trim().to_ascii_lowercase().as_str() {
        "python" | "py" => Some((tree_sitter_python::LANGUAGE.into(), "python")),
        "rust" | "rs" => Some((tree_sitter_rust::LANGUAGE.into(), "rust")),
        "go" => Some((tree_sitter_go::LANGUAGE.into(), "go")),
        "tsx" => Some((tree_sitter_typescript::LANGUAGE_TSX.into(), "tsx")),
        "typescript" | "ts" => {
            Some((tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(), "typescript"))
        }
        "javascript" | "js" | "jsx" | "mjs" | "cjs" => {
            Some((tree_sitter_javascript::LANGUAGE.into(), "javascript"))
        }
        "c" => Some((tree_sitter_c::LANGUAGE.into(), "c")),
        "cpp" | "cc" | "c++" => Some((tree_sitter_cpp::LANGUAGE.into(), "cpp")),
        "java" => Some((tree_sitter_java::LANGUAGE.into(), "java")),
        "csharp" | "cs" | "c#" => Some((tree_sitter_c_sharp::LANGUAGE.into(), "csharp")),
        _ => None,
    }
}

/// Infers a Tree-sitter language tag when only raw source code is passed without a file path.
pub fn infer_brace_ts_language_from_source(source_code: &str) -> &'static str {
    if !is_brace_language_source(source_code) {
        return "python";
    }
    let has_line_prefix = |prefixes: &[&str]| -> bool {
        source_code.lines().any(|line| {
            let trimmed = line.trim_start();
            prefixes.iter().any(|p| trimmed.starts_with(p))
        })
    };

    if has_line_prefix(&["#include", "template<", "template <"]) || source_code.contains("std::") {
        return "cpp";
    }
    if has_line_prefix(&["namespace ", "#region", "#endregion", "using System"])
        || source_code.contains("Dictionary<")
        || source_code.contains("List<")
    {
        return "csharp";
    }
    if has_line_prefix(&["pub fn ", "pub async fn ", "fn ", "impl ", "use "])
        || source_code.contains("let mut ")
    {
        return "rust";
    }
    if has_line_prefix(&["package ", "func "]) {
        return "go";
    }
    if has_line_prefix(&["public class ", "import java.", "private static "]) {
        return "java";
    }
    "typescript"
}

fn compute_line_starts(content: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' && idx < content.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_to_line_1based(line_starts: &[usize], byte_idx: usize) -> usize {
    match line_starts.binary_search(&byte_idx) {
        Ok(idx) => idx + 1,
        Err(ins) => ins.max(1),
    }
}

fn trimmed_end_line_1based(
    content: &str,
    line_starts: &[usize],
    start_byte: usize,
    raw_end_byte: usize,
) -> usize {
    let bytes = content.as_bytes();
    let mut end = raw_end_byte.min(bytes.len());
    while end > start_byte {
        let prev = bytes[end - 1];
        if matches!(prev, b' ' | b'\t' | b'\r' | b'\n') {
            end -= 1;
        } else {
            break;
        }
    }
    let anchor = end.saturating_sub(1).max(start_byte);
    byte_to_line_1based(line_starts, anchor)
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    let s = node.start_byte().min(src.len());
    let e = node.end_byte().min(src.len());
    if s <= e { &src[s..e] } else { "" }
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

fn is_ignored_call_name(sym: &str, is_brace: bool) -> bool {
    if is_brace {
        matches!(
            sym,
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "match"
                | "return"
                | "sizeof"
                | "typedef"
                | "defined"
                | "Some"
                | "Ok"
                | "Err"
        )
    } else {
        matches!(
            sym,
            "if" | "for"
                | "while"
                | "return"
                | "print"
                | "len"
                | "range"
                | "isinstance"
                | "super"
        )
    }
}

fn record_call_symbol(sym: &str, is_brace: bool, calls: &mut Vec<String>, uses: &mut Vec<String>) {
    let trimmed = sym.trim();
    if trimmed.is_empty() || is_ignored_call_name(trimmed, is_brace) {
        return;
    }
    if trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
    {
        push_unique(uses, trimmed.to_string());
    }
    push_unique(calls, trimmed.to_string());
}

fn strip_python_inline_comment_preserving_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<&[u8]> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(delim) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if i + delim.len() <= bytes.len() && &bytes[i..i + delim.len()] == delim {
                in_quote = None;
                i += delim.len();
                continue;
            }
            i += 1;
        } else {
            if b == b'#' {
                return &line[..i];
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
                in_quote = Some(b"\"\"\"");
                i += 3;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
                in_quote = Some(b"'''");
                i += 3;
                continue;
            }
            if b == b'"' {
                in_quote = Some(b"\"");
                i += 1;
                continue;
            }
            if b == b'\'' {
                in_quote = Some(b"'");
                i += 1;
                continue;
            }
            i += 1;
        }
    }
    line
}

fn format_python_signature(src: &str, raw_name: &str, params_node: Option<Node<'_>>) -> String {
    let Some(pnode) = params_node else {
        return format!("def {}()", raw_name);
    };
    let s = pnode.start_byte().min(src.len());
    let e = pnode.end_byte().min(src.len());
    if e <= s {
        return format!("def {}()", raw_name);
    }
    let slice = &src[s..e];
    let inner = slice
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(slice);
    let cleaned_lines: Vec<&str> = inner
        .lines()
        .map(|l| strip_python_inline_comment_preserving_quotes(l).trim())
        .filter(|l| !l.is_empty())
        .collect();
    let joined = cleaned_lines.join(" ");
    format!("def {}({})", raw_name, joined.trim())
}

fn extract_python_docstring(src: &str, body_node: Node<'_>) -> (String, Option<(usize, usize)>) {
    let mut cursor = body_node.walk();
    let first_named = body_node.named_children(&mut cursor).next();
    let Some(stmt) = first_named else {
        return (String::new(), None);
    };
    if stmt.kind() != "expression_statement" {
        return (String::new(), None);
    }
    let mut inner_cursor = stmt.walk();
    let Some(str_node) = stmt.named_children(&mut inner_cursor).next() else {
        return (String::new(), None);
    };
    if str_node.kind() != "string" {
        return (String::new(), None);
    }
    let raw = node_text(str_node, src).trim();
    let no_prefix = strip_python_string_prefix(raw);
    let unquoted = if ((no_prefix.starts_with("\"\"\"") && no_prefix.ends_with("\"\"\""))
        || (no_prefix.starts_with("'''") && no_prefix.ends_with("'''")))
        && no_prefix.len() >= 6
    {
        &no_prefix[3..no_prefix.len() - 3]
    } else if ((no_prefix.starts_with('"') && no_prefix.ends_with('"'))
        || (no_prefix.starts_with('\'') && no_prefix.ends_with('\'')))
        && no_prefix.len() >= 2
    {
        &no_prefix[1..no_prefix.len() - 1]
    } else {
        no_prefix
    };
    let doc_lines: Vec<&str> = unquoted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    (doc_lines.join(" "), Some((stmt.start_byte(), stmt.end_byte())))
}

fn extract_python_callable_name(func_node: Node<'_>, src: &str) -> Option<String> {
    match func_node.kind() {
        "identifier" => Some(node_text(func_node, src).to_string()),
        "attribute" => {
            let mut parts_rev = Vec::new();
            let mut cur = func_node;
            loop {
                match cur.kind() {
                    "attribute" => {
                        let attr = cur.child_by_field_name("attribute")?;
                        parts_rev.push(node_text(attr, src));
                        cur = cur.child_by_field_name("object")?;
                    }
                    "identifier" => {
                        let root = node_text(cur, src);
                        if root != "self" {
                            parts_rev.push(root);
                        }
                        break;
                    }
                    "call" => {
                        // Chained call foo().bar() -> record only `bar` attribute since `foo()` is visited separately.
                        break;
                    }
                    _ => break,
                }
            }
            if parts_rev.is_empty() {
                return None;
            }
            parts_rev.reverse();
            Some(parts_rev.join("."))
        }
        _ => None,
    }
}

fn collect_python_body_calls(
    node: Node<'_>,
    src: &str,
    skip_range: Option<(usize, usize)>,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some((ds, de)) = skip_range
        && node.start_byte() >= ds
        && node.end_byte() <= de
    {
        return;
    }
    if node.kind() == "call"
        && let Some(fn_node) = node.child_by_field_name("function")
        && let Some(sym) = extract_python_callable_name(fn_node, src)
    {
        record_call_symbol(&sym, false, calls, uses);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_body_calls(child, src, skip_range, calls, uses);
    }
}

struct WalkCtx<'a> {
    content: &'a str,
    lines: &'a [&'a str],
    line_starts: &'a [usize],
    grammar_tag: &'a str,
    file_lang: &'a str,
    imports: Vec<String>,
    classes: Vec<String>,
    functions: Vec<FunctionSpan>,
}

fn walk_python_ast(node: Node<'_>, enclosing_class: Option<&str>, ctx: &mut WalkCtx<'_>) {
    match node.kind() {
        "import_statement" | "import_from_statement" => {
            let imp = collapse_whitespace(node_text(node, ctx.content));
            if !imp.is_empty() {
                ctx.imports.push(imp);
            }
            return;
        }
        "class_definition" => {
            let cls_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, ctx.content).to_string())
                .unwrap_or_default();
            if !cls_name.is_empty() {
                push_unique(&mut ctx.classes, cls_name.clone());
            }
            if let Some(body) = node.child_by_field_name("body") {
                let next_cls = if cls_name.is_empty() {
                    enclosing_class
                } else {
                    Some(cls_name.as_str())
                };
                let mut cursor = body.walk();
                for child in body.named_children(&mut cursor) {
                    walk_python_ast(child, next_cls, ctx);
                }
            }
            return;
        }
        "function_definition" => {
            let Some(name_node) = node.child_by_field_name("name") else {
                return;
            };
            let raw_name = node_text(name_node, ctx.content);
            let body_node = node.child_by_field_name("body");
            let start_line = byte_to_line_1based(ctx.line_starts, node.start_byte());
            let end_line = trimmed_end_line_1based(
                ctx.content,
                ctx.line_starts,
                node.start_byte(),
                node.end_byte(),
            )
            .max(start_line);
            let qual_name = match enclosing_class {
                Some(cls) if !cls.is_empty() => format!("{}.{}", cls, raw_name),
                _ => raw_name.to_string(),
            };
            let signature =
                format_python_signature(ctx.content, raw_name, node.child_by_field_name("parameters"));
            let (docstring, skip_doc) = body_node
                .map(|b| extract_python_docstring(ctx.content, b))
                .unwrap_or_default();
            let mut calls = Vec::new();
            let mut uses = Vec::new();
            if let Some(b) = body_node {
                collect_python_body_calls(b, ctx.content, skip_doc, &mut calls, &mut uses);
            }
            let slice_end = end_line.min(ctx.lines.len());
            let fn_source = if start_line >= 1 && start_line <= slice_end {
                ctx.lines[start_line - 1..slice_end].join("\n")
            } else {
                String::new()
            };
            ctx.functions.push(FunctionSpan {
                function_id: format!("FUNC:{}", qual_name),
                name: qual_name,
                start: start_line,
                end: end_line,
                signature,
                docstring,
                source: fn_source,
                language: "python".to_string(),
                calls,
                uses,
            });
            // Nested inner defs belong to their lexical enclosing function scope (no class prefix).
            if let Some(b) = body_node {
                let mut cursor = b.walk();
                for child in b.named_children(&mut cursor) {
                    walk_python_ast(child, None, ctx);
                }
            }
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_python_ast(child, enclosing_class, ctx);
    }
}

fn clean_brace_signature_header(raw_header: &str) -> String {
    let mut in_block_comment = false;
    let parts: Vec<String> = raw_header
        .lines()
        .map(|l| strip_comments_only(l, &mut in_block_comment))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    collapse_whitespace(&parts.join(" "))
}

fn strip_comments_only(line: &str, in_block_comment: &mut bool) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();
    let mut in_quote: Option<char> = None;

    while let Some((_, ch)) = chars.next() {
        if *in_block_comment {
            if ch == '*' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '/') {
                let _ = chars.next();
                *in_block_comment = false;
            }
            continue;
        }
        if let Some(q) = in_quote {
            out.push(ch);
            if ch == '\\' {
                if let Some((_, esc)) = chars.next() {
                    out.push(esc);
                }
                continue;
            }
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '/' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '/') {
            break;
        }
        if ch == '/' && chars.peek().is_some_and(|&(_, next_ch)| next_ch == '*') {
            let _ = chars.next();
            *in_block_comment = true;
            continue;
        }
        if matches!(ch, '"' | '`' | '\'') {
            // Preserve Rust `'a` lifetime apostrophes rather than opening a char quote across commas
            if ch == '\'' {
                let is_short_char = {
                    let mut look = chars.clone();
                    match look.next() {
                        Some((_, '\\')) => {
                            let _ = look.next();
                            matches!(look.next(), Some((_, '\'')))
                        }
                        Some((_, next_c)) if next_c != '\'' => {
                            matches!(look.next(), Some((_, '\'')))
                        }
                        _ => false,
                    }
                };
                if !is_short_char {
                    out.push(ch);
                    continue;
                }
            }
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        out.push(ch);
    }
    out
}

fn extract_cpp_fn_name<'a>(decl_node: Node<'_>, src: &'a str) -> Option<&'a str> {
    let mut cur = decl_node;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" | "field_identifier" | "destructor_name" | "operator_name" => {
                return Some(node_text(cur, src));
            }
            "qualified_identifier" => {
                if let Some(name) = cur.child_by_field_name("name") {
                    cur = name;
                    continue;
                }
                return Some(node_text(cur, src));
            }
            "function_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator" => {
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    cur = inner;
                    continue;
                }
                let mut cursor = cur.walk();
                let next_named = cur.named_children(&mut cursor).find(|c| {
                    matches!(
                        c.kind(),
                        "identifier"
                            | "field_identifier"
                            | "qualified_identifier"
                            | "function_declarator"
                            | "pointer_declarator"
                            | "reference_declarator"
                            | "parenthesized_declarator"
                    )
                });
                if let Some(next_node) = next_named {
                    cur = next_node;
                    continue;
                }
                return None;
            }
            _ => {
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    cur = inner;
                    continue;
                }
                return None;
            }
        }
    }
    None
}

fn extract_scoped_call_name(scoped_text: &str, preserve_module_prefix: bool) -> String {
    let stripped = scoped_text
        .trim()
        .trim_start_matches("::")
        .strip_prefix("crate::")
        .or_else(|| scoped_text.trim().strip_prefix("self::"))
        .or_else(|| scoped_text.trim().strip_prefix("super::"))
        .unwrap_or_else(|| scoped_text.trim());

    if preserve_module_prefix {
        let first_seg = stripped.split("::").next().unwrap_or("");
        if first_seg.starts_with(|c: char| c.is_ascii_lowercase()) && stripped.contains("::") {
            if first_seg == "std" {
                return stripped.rsplit("::").next().unwrap_or(stripped).to_string();
            }
            return stripped.replace("::", ".");
        }
    }
    stripped.rsplit("::").next().unwrap_or(stripped).to_string()
}

fn extract_brace_call_symbol(call_node: Node<'_>, src: &str, grammar_tag: &str) -> Option<String> {
    match call_node.kind() {
        "call_expression" => {
            let fn_node = call_node.child_by_field_name("function")?;
            match fn_node.kind() {
                "identifier" | "type_identifier" => Some(node_text(fn_node, src).to_string()),
                "field_expression" => {
                    // Rust `input.is_empty()` / C++ `obj.run()` -> field name for compatibility
                    let field = fn_node.child_by_field_name("field")?;
                    Some(node_text(field, src).to_string())
                }
                "selector_expression" => {
                    let field = fn_node.child_by_field_name("field")?;
                    let field_txt = node_text(field, src);
                    if let Some(op) = fn_node.child_by_field_name("operand")
                        && op.kind() == "identifier"
                    {
                        let op_txt = node_text(op, src);
                        if !op_txt.is_empty() && !matches!(op_txt, "this" | "self" | "fmt" | "log")
                        {
                            return Some(format!("{}.{}", op_txt, field_txt));
                        }
                    }
                    Some(field_txt.to_string())
                }
                "member_expression" => {
                    let prop = fn_node.child_by_field_name("property")?;
                    let prop_txt = node_text(prop, src);
                    if let Some(obj) = fn_node.child_by_field_name("object")
                        && obj.kind() == "identifier"
                    {
                        let obj_txt = node_text(obj, src);
                        if !matches!(obj_txt, "this" | "self" | "console" | "Math") {
                            return Some(format!("{}.{}", obj_txt, prop_txt));
                        }
                    }
                    Some(prop_txt.to_string())
                }
                "scoped_identifier" | "qualified_identifier" => Some(extract_scoped_call_name(
                    node_text(fn_node, src),
                    matches!(grammar_tag, "rust" | "cpp"),
                )),
                "generic_function" => {
                    let inner = fn_node.child_by_field_name("function")?;
                    Some(extract_scoped_call_name(
                        node_text(inner, src),
                        matches!(grammar_tag, "rust" | "cpp"),
                    ))
                }
                _ => None,
            }
        }
        "method_invocation" => {
            let name = call_node.child_by_field_name("name")?;
            let name_txt = node_text(name, src);
            if let Some(obj) = call_node.child_by_field_name("object")
                && obj.kind() == "identifier"
            {
                let obj_txt = node_text(obj, src);
                if !matches!(obj_txt, "this" | "super" | "System") {
                    return Some(format!("{}.{}", obj_txt, name_txt));
                }
            }
            Some(name_txt.to_string())
        }
        "invocation_expression" => {
            let fn_node = call_node.child_by_field_name("function")?;
            match fn_node.kind() {
                "identifier" => Some(node_text(fn_node, src).to_string()),
                "member_access_expression" => {
                    let name = fn_node.child_by_field_name("name")?;
                    let name_txt = node_text(name, src);
                    if let Some(expr) = fn_node.child_by_field_name("expression")
                        && expr.kind() == "identifier"
                    {
                        let expr_txt = node_text(expr, src);
                        if !matches!(expr_txt, "this" | "base" | "Console" | "Math") {
                            return Some(format!("{}.{}", expr_txt, name_txt));
                        }
                    }
                    Some(name_txt.to_string())
                }
                "generic_name" => Some(
                    node_text(fn_node, src)
                        .split('<')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                ),
                _ => None,
            }
        }
        "new_expression" => {
            let ctor = call_node
                .child_by_field_name("constructor")
                .or_else(|| call_node.child_by_field_name("type"))?;
            Some(
                node_text(ctor, src)
                    .split('<')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
            )
        }
        "object_creation_expression" => {
            let typ = call_node.child_by_field_name("type")?;
            Some(
                node_text(typ, src)
                    .split('<')
                    .next()
                    .unwrap_or("")
                    .rsplit("::")
                    .next()
                    .unwrap_or("")
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
            )
        }
        _ => None,
    }
}

fn collect_brace_body_calls(
    node: Node<'_>,
    src: &str,
    grammar_tag: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some(sym) = extract_brace_call_symbol(node, src, grammar_tag) {
        record_call_symbol(&sym, true, calls, uses);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_brace_body_calls(child, src, grammar_tag, calls, uses);
    }
}

fn push_brace_function(
    ctx: &mut WalkCtx<'_>,
    fn_name: &str,
    span_start_byte: usize,
    span_end_byte: usize,
    body_node: Node<'_>,
) {
    if fn_name.is_empty()
        || matches!(
            fn_name,
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "match"
                | "return"
                | "sizeof"
                | "constructor"
                | "function"
                | "fn"
                | "func"
                | "delete"
                | "new"
                | "throw"
                | "typedef"
                | "defined"
        )
    {
        return;
    }

    let start_line = byte_to_line_1based(ctx.line_starts, span_start_byte);
    let end_line =
        trimmed_end_line_1based(ctx.content, ctx.line_starts, span_start_byte, span_end_byte)
            .max(start_line);

    let sig_end = body_node
        .start_byte()
        .max(span_start_byte)
        .min(ctx.content.len());
    let raw_header = &ctx.content[span_start_byte.min(ctx.content.len())..sig_end];
    let signature = clean_brace_signature_header(raw_header);
    let docstring = extract_brace_docstring(ctx.lines, start_line.saturating_sub(1));

    let mut calls = Vec::new();
    let mut uses = Vec::new();
    collect_brace_body_calls(body_node, ctx.content, ctx.grammar_tag, &mut calls, &mut uses);

    let slice_end = end_line.min(ctx.lines.len());
    let fn_source = if start_line >= 1 && start_line <= slice_end {
        ctx.lines[start_line - 1..slice_end].join("\n")
    } else {
        String::new()
    };

    ctx.functions.push(FunctionSpan {
        function_id: format!("FUNC:{}", fn_name),
        name: fn_name.to_string(),
        start: start_line,
        end: end_line,
        signature,
        docstring,
        source: fn_source,
        language: ctx.file_lang.to_string(),
        calls,
        uses,
    });
}

fn find_export_ancestor_start(node: Node<'_>) -> usize {
    let mut start = node.start_byte();
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "export_statement" {
            start = p.start_byte();
            break;
        }
        if !matches!(
            p.kind(),
            "variable_declarator"
                | "lexical_declaration"
                | "variable_declaration"
                | "parenthesized_expression"
        ) {
            break;
        }
        if matches!(p.kind(), "lexical_declaration" | "variable_declaration") {
            let mut c = p.walk();
            let decl_count = p
                .named_children(&mut c)
                .filter(|ch| ch.kind() == "variable_declarator")
                .count();
            if decl_count <= 1 {
                start = p.start_byte();
                cur = p.parent();
                continue;
            }
            break;
        }
        cur = p.parent();
    }
    start
}

fn unwrap_paren_expr(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(inner) = node.named_children(&mut cursor).next() else {
            break;
        };
        node = inner;
    }
    node
}

fn walk_brace_ast(node: Node<'_>, ctx: &mut WalkCtx<'_>) {
    let kind = node.kind();

    // 1. Imports / includes / using directives
    if matches!(
        kind,
        "use_declaration"
            | "import_statement"
            | "import_declaration"
            | "preproc_include"
            | "using_directive"
    ) {
        let imp = collapse_whitespace(node_text(node, ctx.content));
        if !imp.is_empty() {
            ctx.imports.push(imp);
        }
        return;
    }
    if ctx.grammar_tag == "go" && kind == "import_spec" {
        let path_txt = node_text(node, ctx.content).trim().to_string();
        if !path_txt.is_empty() {
            ctx.imports.push(format!("import {}", path_txt));
        }
        return;
    }

    // 2. Classes / structs
    if matches!(
        kind,
        "class_declaration" | "struct_item" | "struct_declaration" | "record_declaration"
    ) && let Some(name_node) = node.child_by_field_name("name")
    {
        push_unique(&mut ctx.classes, node_text(name_node, ctx.content).to_string());
    } else if matches!(kind, "class_specifier" | "struct_specifier")
        && node.child_by_field_name("body").is_some()
        && let Some(name_node) = node.child_by_field_name("name")
    {
        push_unique(&mut ctx.classes, node_text(name_node, ctx.content).to_string());
    } else if ctx.grammar_tag == "go"
        && kind == "type_spec"
        && node
            .child_by_field_name("type")
            .is_some_and(|t| t.kind() == "struct_type")
        && let Some(name_node) = node.child_by_field_name("name")
    {
        push_unique(&mut ctx.classes, node_text(name_node, ctx.content).to_string());
    }

    // 3. Functions & methods with bodies (prototypes without `body` are ignored automatically)
    match kind {
        "function_item" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let fn_name = node_text(name_node, ctx.content).to_string();
                push_brace_function(
                    ctx,
                    &fn_name,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, ctx);
                }
                return;
            }
        }
        "function_declaration" | "generator_function_declaration" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let start_byte = if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") {
                    find_export_ancestor_start(node)
                } else {
                    node.start_byte()
                };
                let fn_name = node_text(name_node, ctx.content).to_string();
                push_brace_function(ctx, &fn_name, start_byte, node.end_byte(), body_node);
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, ctx);
                }
                return;
            }
        }
        "method_declaration" | "method_definition" | "local_function_statement" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let fn_name = node_text(name_node, ctx.content).to_string();
                push_brace_function(
                    ctx,
                    &fn_name,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, ctx);
                }
                return;
            }
        }
        "variable_declarator" if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") => {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) && name_node.kind() == "identifier"
            {
                let unwrapped = unwrap_paren_expr(val_node);
                if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                    && let Some(body_node) = unwrapped.child_by_field_name("body")
                {
                    let start_byte = find_export_ancestor_start(node);
                    let end_byte = node
                        .parent()
                        .filter(|p| {
                            matches!(p.kind(), "lexical_declaration" | "variable_declaration")
                                && p.named_child_count() <= 1
                        })
                        .map_or_else(|| node.end_byte(), |p| p.end_byte());
                    let fn_name = node_text(name_node, ctx.content).to_string();
                    push_brace_function(ctx, &fn_name, start_byte, end_byte, body_node);
                    let mut cursor = body_node.walk();
                    for child in body_node.named_children(&mut cursor) {
                        walk_brace_ast(child, ctx);
                    }
                    return;
                }
            }
        }
        "function_definition" => {
            if let (Some(decl_node), Some(body_node)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("body"),
            ) && let Some(fn_name) = extract_cpp_fn_name(decl_node, ctx.content)
            {
                let owned_name = fn_name.to_string();
                push_brace_function(
                    ctx,
                    &owned_name,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, ctx);
                }
                return;
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_brace_ast(child, ctx);
    }
}

/// Parses a supported source file using Tree-sitter into `ParsedFileSummary`.
pub fn parse_file_with_treesitter(
    content: &str,
    rel_path: &str,
    lang: &str,
) -> Option<ParsedFileSummary> {
    let (ts_lang, grammar_tag) = select_ts_language(rel_path, lang)?;
    let mut parser = Parser::new();
    parser.set_language(&ts_lang).ok()?;
    let tree = parser.parse(content, None)?;
    let lines: Vec<&str> = content.lines().collect();
    let line_starts = compute_line_starts(content);

    let mut ctx = WalkCtx {
        content,
        lines: &lines,
        line_starts: &line_starts,
        grammar_tag,
        file_lang: lang,
        imports: Vec::new(),
        classes: Vec::new(),
        functions: Vec::new(),
    };

    if grammar_tag == "python" {
        walk_python_ast(tree.root_node(), None, &mut ctx);
    } else {
        walk_brace_ast(tree.root_node(), &mut ctx);
    }

    Some(ParsedFileSummary {
        rel_path: rel_path.to_string(),
        language: lang.to_string(),
        imports: ctx.imports,
        classes: ctx.classes,
        functions: ctx.functions,
    })
}

fn mark_range(flags: &mut [bool], start: usize, end: usize) {
    let s = start.min(flags.len());
    let e = end.min(flags.len());
    if s < e {
        flags[s..e].fill(true);
    }
}

fn mark_non_executable_ast_nodes(node: Node<'_>, flags: &mut [bool]) {
    let kind = node.kind();

    if matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "char_literal"
            | "character_literal"
            | "interpreted_string_literal"
            | "template_string"
            | "verbatim_string_literal"
            | "decorator"
            | "attribute_item"
            | "attribute_list"
            | "annotation"
            | "marker_annotation"
            | "preproc_include"
            | "preproc_def"
            | "preproc_function_def"
            | "preproc_call"
            | "preproc_directive"
            | "preproc_region"
            | "preproc_endregion"
            | "region_directive"
            | "endregion_directive"
            | "type_parameters"
            | "type_arguments"
            | "type_parameter_list"
            | "type_argument_list"
            | "template_parameter_list"
            | "template_argument_list"
            | "type_annotation"
            | "opting_type_annotation"
            | "type_predicate_annotation"
            | "asserts_annotation"
            | "type_alias_declaration"
            | "interface_declaration"
            | "lifetime"
            | "where_clause"
            | "parameters"
            | "formal_parameters"
            | "parameter_list"
            | "closure_parameters"
    ) {
        mark_range(flags, node.start_byte(), node.end_byte());
        return;
    }

    // Mask Python/C++/Rust/TS/Java/C#/Go function & lambda signature headers (everything before `body`)
    if matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "local_function_statement"
            | "arrow_function"
            | "function_expression"
            | "lambda_expression"
            | "closure_expression"
    ) && let Some(body) = node.child_by_field_name("body")
    {
        mark_range(flags, node.start_byte(), body.start_byte());
        mark_non_executable_ast_nodes(body, flags);
        return;
    }

    // Mask explicit type annotation fields on variable bindings, type assertions, and return types
    for field_name in ["return_type", "result"] {
        if let Some(rt) = node.child_by_field_name(field_name) {
            mark_range(flags, rt.start_byte(), rt.end_byte());
        }
    }
    if matches!(
        kind,
        "let_declaration"
            | "variable_declarator"
            | "local_declaration_statement"
            | "local_variable_declaration"
            | "variable_declaration"
            | "short_var_declaration"
            | "var_spec"
            | "assignment"
            | "typed_parameter"
            | "typed_default_parameter"
            | "parameter_declaration"
            | "parameter"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
    ) && let Some(ty) = node.child_by_field_name("type")
    {
        mark_range(flags, ty.start_byte(), ty.end_byte());
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        mark_non_executable_ast_nodes(child, flags);
    }
}

/// Builds a byte-level mask (`true` = non-executable syntax like comments, strings,
/// generics `<T>`, `>>` nested types, signatures, and closure parameter bars) using Tree-sitter.
pub fn build_ast_masked_byte_flags(
    content: &str,
    rel_path: Option<&str>,
    lang: Option<&str>,
) -> Option<Vec<bool>> {
    let inferred_lang = lang
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| infer_brace_ts_language_from_source(content));
    let (ts_lang, _) = select_ts_language(rel_path.unwrap_or(""), inferred_lang)?;
    let mut parser = Parser::new();
    parser.set_language(&ts_lang).ok()?;
    let tree = parser.parse(content, None)?;
    let mut flags = vec![false; content.len()];
    mark_non_executable_ast_nodes(tree.root_node(), &mut flags);
    Some(flags)
}
