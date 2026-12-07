use crate::ast_graph::{
    ParsedFileSummary, extract_brace_docstring, is_brace_language_source,
    strip_python_string_prefix,
};
use crate::models::FunctionSpan;
use std::collections::HashMap;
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

fn format_python_signature(
    src: &str,
    fn_node: Node<'_>,
    raw_name: &str,
    params_node: Option<Node<'_>>,
) -> String {
    let mut fn_cursor = fn_node.walk();
    let is_async = fn_node
        .children(&mut fn_cursor)
        .any(|ch| !ch.is_named() && node_text(ch, src) == "async");
    let prefix = if is_async { "async def" } else { "def" };

    let params_part = if let Some(pnode) = params_node {
        let s = pnode.start_byte().min(src.len());
        let e = pnode.end_byte().min(src.len());
        if e > s {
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
            cleaned_lines.join(" ").trim().to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let ret_part = fn_node
        .child_by_field_name("return_type")
        .map(|rt| {
            let raw = node_text(rt, src);
            let cleaned: Vec<&str> = raw
                .lines()
                .map(|l| strip_python_inline_comment_preserving_quotes(l).trim())
                .filter(|l| !l.is_empty())
                .collect();
            cleaned.join(" ").trim().to_string()
        })
        .filter(|s| !s.is_empty());

    match ret_part {
        Some(rt) => format!("{} {}({}) -> {}", prefix, raw_name, params_part, rt),
        None => format!("{} {}({})", prefix, raw_name, params_part),
    }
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

fn is_ignored_python_type(sym: &str) -> bool {
    matches!(
        sym,
        "int"
            | "str"
            | "float"
            | "bool"
            | "bytes"
            | "bytearray"
            | "complex"
            | "object"
            | "None"
            | "Any"
            | "Optional"
            | "Union"
            | "List"
            | "Dict"
            | "Set"
            | "FrozenSet"
            | "Tuple"
            | "Sequence"
            | "Mapping"
            | "MutableMapping"
            | "Iterable"
            | "Iterator"
            | "Callable"
            | "Type"
            | "Literal"
            | "Annotated"
            | "Final"
            | "ClassVar"
            | "Self"
            | "Never"
            | "NoReturn"
            | "Awaitable"
            | "Coroutine"
            | "Generator"
            | "AsyncGenerator"
            | "list"
            | "dict"
            | "set"
            | "frozenset"
            | "tuple"
            | "type"
            | "callable"
            | "Depends"
    )
}

fn collect_python_type_uses(node: Node<'_>, src: &str, uses: &mut Vec<String>) {
    match node.kind() {
        "call" => return,
        "identifier" => {
            let sym = node_text(node, src).trim();
            if !sym.is_empty() && !is_ignored_python_type(sym) {
                push_unique(uses, sym.to_string());
            }
            return;
        }
        "attribute" => {
            if let Some(sym) = extract_python_callable_name(node, src) {
                let tail = sym.rsplit('.').next().unwrap_or(&sym);
                if !is_ignored_python_type(&sym) && !is_ignored_python_type(tail) {
                    push_unique(uses, sym);
                }
            }
            return;
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_type_uses(child, src, uses);
    }
}

fn collect_python_depends_and_calls(
    node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if node.kind() == "call"
        && let Some(fn_node) = node.child_by_field_name("function")
        && let Some(sym) = extract_python_callable_name(fn_node, src)
    {
        record_call_symbol(&sym, false, calls, uses);
        if (sym == "Depends" || sym.ends_with(".Depends"))
            && let Some(args_node) = node.child_by_field_name("arguments")
        {
            let mut arg_cur = args_node.walk();
            for arg in args_node.named_children(&mut arg_cur) {
                let target_node = if arg.kind() == "keyword_argument" {
                    arg.child_by_field_name("value")
                } else {
                    Some(arg)
                };
                if let Some(tn) = target_node
                    && let Some(dep_sym) = extract_python_callable_name(tn, src)
                {
                    record_call_symbol(&dep_sym, false, calls, uses);
                }
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_python_depends_and_calls(child, src, calls, uses);
    }
}

fn collect_python_param_and_return_deps(
    fn_node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if let Some(params_node) = fn_node.child_by_field_name("parameters") {
        collect_python_depends_and_calls(params_node, src, calls, uses);
        let mut cursor = params_node.walk();
        for child in params_node.named_children(&mut cursor) {
            if let Some(ty_node) = child.child_by_field_name("type") {
                collect_python_type_uses(ty_node, src, uses);
            } else if child.kind() == "type" {
                collect_python_type_uses(child, src, uses);
            }
        }
    }
    if let Some(ret_node) = fn_node.child_by_field_name("return_type") {
        collect_python_type_uses(ret_node, src, uses);
    }
}

fn extract_python_decorator_calls(
    dec_node: Node<'_>,
    src: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    let mut cursor = dec_node.walk();
    for child in dec_node.named_children(&mut cursor) {
        match child.kind() {
            "call" => {
                if let Some(fn_node) = child.child_by_field_name("function")
                    && let Some(sym) = extract_python_callable_name(fn_node, src)
                {
                    record_call_symbol(&sym, false, calls, uses);
                }
                if let Some(args_node) = child.child_by_field_name("arguments") {
                    collect_python_depends_and_calls(args_node, src, calls, uses);
                }
            }
            "identifier" | "attribute" => {
                if let Some(sym) = extract_python_callable_name(child, src) {
                    record_call_symbol(&sym, false, calls, uses);
                }
            }
            _ => {}
        }
    }
}

fn extract_python_class_fields(
    body_node: Node<'_>,
    src: &str,
) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut cls_uses = Vec::new();
    let mut cursor = body_node.walk();
    for stmt in body_node.named_children(&mut cursor) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        let mut inner_cur = stmt.walk();
        let Some(expr) = stmt.named_children(&mut inner_cur).next() else {
            continue;
        };
        if expr.kind() == "assignment"
            && let (Some(left), Some(ty)) = (
                expr.child_by_field_name("left"),
                expr.child_by_field_name("type"),
            )
            && left.kind() == "identifier"
        {
            let fname = node_text(left, src).trim();
            let ftype = collapse_whitespace(node_text(ty, src));
            if !fname.is_empty() && !ftype.is_empty() && fields.len() < 20 {
                fields.push(format!("{}: {}", fname, ftype));
            }
            collect_python_type_uses(ty, src, &mut cls_uses);
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, cls_uses)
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
    class_signatures: HashMap<String, String>,
    class_uses: HashMap<String, Vec<String>>,
    functions: Vec<FunctionSpan>,
}

fn handle_python_class(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    extra_uses: &[String],
    ctx: &mut WalkCtx<'_>,
) {
    let cls_name = node
        .child_by_field_name("name")
        .map(|n| node_text(n, ctx.content).to_string())
        .unwrap_or_default();
    if !cls_name.is_empty() {
        push_unique(&mut ctx.classes, cls_name.clone());
        for u in extra_uses {
            push_unique(ctx.class_uses.entry(cls_name.clone()).or_default(), u.clone());
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        if !cls_name.is_empty() {
            let (sig_opt, field_uses) = extract_python_class_fields(body, ctx.content);
            if let Some(sig) = sig_opt {
                ctx.class_signatures.insert(cls_name.clone(), sig);
            }
            for u in field_uses {
                push_unique(ctx.class_uses.entry(cls_name.clone()).or_default(), u);
            }
        }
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
}

fn handle_python_function(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    extra_calls: &[String],
    extra_uses: &[String],
    ctx: &mut WalkCtx<'_>,
) {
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
    let signature = format_python_signature(
        ctx.content,
        node,
        raw_name,
        node.child_by_field_name("parameters"),
    );
    let (docstring, skip_doc) = body_node
        .map(|b| extract_python_docstring(ctx.content, b))
        .unwrap_or_default();
    let mut calls = Vec::new();
    let mut uses = Vec::new();
    for c in extra_calls {
        push_unique(&mut calls, c.clone());
    }
    for u in extra_uses {
        push_unique(&mut uses, u.clone());
    }
    collect_python_param_and_return_deps(node, ctx.content, &mut calls, &mut uses);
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
        "decorated_definition" => {
            let mut dec_calls = Vec::new();
            let mut dec_uses = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "decorator" {
                    extract_python_decorator_calls(child, ctx.content, &mut dec_calls, &mut dec_uses);
                }
            }
            if let Some(def_node) = node.child_by_field_name("definition") {
                match def_node.kind() {
                    "function_definition" => {
                        handle_python_function(
                            def_node,
                            enclosing_class,
                            &dec_calls,
                            &dec_uses,
                            ctx,
                        );
                    }
                    "class_definition" => {
                        handle_python_class(def_node, enclosing_class, &dec_uses, ctx);
                    }
                    _ => {
                        walk_python_ast(def_node, enclosing_class, ctx);
                    }
                }
            }
            return;
        }
        "class_definition" => {
            handle_python_class(node, enclosing_class, &[], ctx);
            return;
        }
        "function_definition" => {
            handle_python_function(node, enclosing_class, &[], &[], ctx);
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

fn extract_cpp_fn_name(decl_node: Node<'_>, src: &str) -> Option<(Option<String>, String)> {
    let mut cur = decl_node;
    let mut scope_cls: Option<String> = None;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" | "field_identifier" | "destructor_name" | "operator_name" => {
                return Some((scope_cls, node_text(cur, src).to_string()));
            }
            "qualified_identifier" => {
                if scope_cls.is_none()
                    && let Some(sc) = cur.child_by_field_name("scope")
                {
                    let sc_txt = node_text(sc, src).trim();
                    let last_sc = sc_txt.rsplit("::").next().unwrap_or(sc_txt).trim();
                    if !last_sc.is_empty() {
                        scope_cls = Some(last_sc.to_string());
                    }
                }
                if let Some(name) = cur.child_by_field_name("name") {
                    cur = name;
                    continue;
                }
                return Some((scope_cls, node_text(cur, src).to_string()));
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

fn unquote_route_string(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('`') && t.ends_with('`')))
    {
        return Some(t[1..t.len() - 1].to_string());
    }
    None
}

fn is_route_http_method_name(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "get" => Some("GET"),
        "post" => Some("POST"),
        "put" => Some("PUT"),
        "delete" | "del" => Some("DELETE"),
        "patch" => Some("PATCH"),
        "options" => Some("OPTIONS"),
        "head" => Some("HEAD"),
        "all" => Some("ALL"),
        "any" | "handle" | "handlefunc" => Some("ANY"),
        _ => None,
    }
}

fn extract_route_call_info<'a>(
    call_node: Node<'a>,
    src: &str,
    grammar_tag: &str,
) -> Option<(&'static str, String, Vec<Node<'a>>)> {
    if call_node.kind() != "call_expression" {
        return None;
    }
    let fn_node = call_node.child_by_field_name("function")?;
    let args_node = call_node.child_by_field_name("arguments")?;
    let mut args = Vec::new();
    let mut ac = args_node.walk();
    for ch in args_node.named_children(&mut ac) {
        args.push(ch);
    }

    let (method_raw, receiver_opt) = match fn_node.kind() {
        "member_expression" => (
            fn_node
                .child_by_field_name("property")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("object"),
        ),
        "selector_expression" => (
            fn_node
                .child_by_field_name("field")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("operand"),
        ),
        "field_expression" => (
            fn_node
                .child_by_field_name("field")
                .map(|p| node_text(p, src))?,
            fn_node.child_by_field_name("value"),
        ),
        "scoped_identifier" => {
            let full = node_text(fn_node, src);
            let tail = full.rsplit("::").next().unwrap_or(full);
            (tail, None)
        }
        _ => return None,
    };

    let method_lower = method_raw.trim().to_ascii_lowercase();
    if method_lower == "route" {
        let first = args.first()?;
        let path = unquote_route_string(node_text(*first, src))?;
        return Some(("ROUTE", path, args.into_iter().skip(1).collect()));
    }

    let http_method = is_route_http_method_name(&method_lower)?;

    // Pattern: `app.get("/path", ...)` / `mux.HandleFunc("/path", ...)` / `r.GET("/path", ...)`
    if let Some(first) = args.first()
        && let Some(path) = unquote_route_string(node_text(*first, src))
        && (path.starts_with('/') || method_lower == "handlefunc" || method_lower == "handle")
    {
        return Some((http_method, path, args.into_iter().skip(1).collect()));
    }

    // Pattern: `app.route("/path").get(handler)` in TS/JS
    if matches!(grammar_tag, "typescript" | "tsx" | "javascript")
        && let Some(recv) = receiver_opt
        && recv.kind() == "call_expression"
        && let Some(recv_fn) = recv.child_by_field_name("function")
        && recv_fn.kind() == "member_expression"
        && recv_fn
            .child_by_field_name("property")
            .is_some_and(|p| node_text(p, src).eq_ignore_ascii_case("route"))
        && let Some(recv_args) = recv.child_by_field_name("arguments")
        && let Some(first_path_node) = recv_args.named_children(&mut recv_args.walk()).next()
        && let Some(path) = unquote_route_string(node_text(first_path_node, src))
    {
        return Some((http_method, path, args));
    }

    None
}

fn extract_handler_ref_symbol(node: Node<'_>, src: &str, grammar_tag: &str) -> Option<String> {
    let unwrapped = unwrap_paren_expr(node);
    match unwrapped.kind() {
        "identifier" => {
            let txt = node_text(unwrapped, src).trim();
            if !txt.is_empty() && !matches!(txt, "null" | "undefined" | "nil" | "true" | "false")
            {
                Some(txt.to_string())
            } else {
                None
            }
        }
        "member_expression" => {
            let prop = unwrapped.child_by_field_name("property")?;
            let prop_txt = node_text(prop, src);
            if let Some(obj) = unwrapped.child_by_field_name("object")
                && obj.kind() == "identifier"
            {
                let obj_txt = node_text(obj, src);
                if !matches!(obj_txt, "this" | "self") {
                    return Some(format!("{}.{}", obj_txt, prop_txt));
                }
            }
            Some(prop_txt.to_string())
        }
        "selector_expression" => {
            let field = unwrapped.child_by_field_name("field")?;
            let field_txt = node_text(field, src);
            if let Some(op) = unwrapped.child_by_field_name("operand")
                && op.kind() == "identifier"
            {
                let op_txt = node_text(op, src);
                if !matches!(op_txt, "this" | "self") {
                    return Some(format!("{}.{}", op_txt, field_txt));
                }
            }
            Some(field_txt.to_string())
        }
        "scoped_identifier" => Some(extract_scoped_call_name(
            node_text(unwrapped, src),
            matches!(grammar_tag, "rust" | "cpp"),
        )),
        _ => None,
    }
}

fn collect_rust_route_arg_refs(
    node: Node<'_>,
    src: &str,
    grammar_tag: &str,
    calls: &mut Vec<String>,
    uses: &mut Vec<String>,
) {
    if node.kind() == "call_expression" {
        if let Some(fn_node) = node.child_by_field_name("function") {
            let tail = match fn_node.kind() {
                "identifier" => node_text(fn_node, src),
                "field_expression" => fn_node
                    .child_by_field_name("field")
                    .map(|f| node_text(f, src))
                    .unwrap_or(""),
                "scoped_identifier" => node_text(fn_node, src)
                    .rsplit("::")
                    .next()
                    .unwrap_or(""),
                _ => "",
            };
            if (is_route_http_method_name(tail).is_some() || tail == "to")
                && let Some(args_node) = node.child_by_field_name("arguments")
            {
                let mut ac = args_node.walk();
                for arg in args_node.named_children(&mut ac) {
                    if let Some(sym) = extract_handler_ref_symbol(arg, src, grammar_tag) {
                        record_call_symbol(&sym, true, calls, uses);
                    }
                }
            }
            if fn_node.kind() == "field_expression"
                && let Some(val) = fn_node.child_by_field_name("value")
            {
                collect_rust_route_arg_refs(val, src, grammar_tag, calls, uses);
            }
        }
        return;
    }
    if let Some(sym) = extract_handler_ref_symbol(node, src, grammar_tag) {
        record_call_symbol(&sym, true, calls, uses);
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
    if let Some((_method, _path, route_args)) = extract_route_call_info(node, src, grammar_tag) {
        for arg in route_args {
            if grammar_tag == "rust" {
                collect_rust_route_arg_refs(arg, src, grammar_tag, calls, uses);
            } else if let Some(sym) = extract_handler_ref_symbol(arg, src, grammar_tag) {
                record_call_symbol(&sym, true, calls, uses);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_brace_body_calls(child, src, grammar_tag, calls, uses);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_brace_function(
    ctx: &mut WalkCtx<'_>,
    raw_name: &str,
    qual_name: &str,
    allow_constructor: bool,
    span_start_byte: usize,
    span_end_byte: usize,
    body_node: Node<'_>,
    extra_calls: &[String],
) {
    if raw_name.is_empty()
        || qual_name.is_empty()
        || matches!(
            raw_name,
            "if" | "else"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "match"
                | "return"
                | "sizeof"
                | "function"
                | "fn"
                | "func"
                | "delete"
                | "new"
                | "throw"
                | "typedef"
                | "defined"
        )
        || (raw_name == "constructor" && !allow_constructor)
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
    for c in extra_calls {
        record_call_symbol(c, true, &mut calls, &mut uses);
    }
    collect_brace_body_calls(body_node, ctx.content, ctx.grammar_tag, &mut calls, &mut uses);

    let slice_end = end_line.min(ctx.lines.len());
    let fn_source = if start_line >= 1 && start_line <= slice_end {
        ctx.lines[start_line - 1..slice_end].join("\n")
    } else {
        String::new()
    };

    ctx.functions.push(FunctionSpan {
        function_id: format!("FUNC:{}", qual_name),
        name: qual_name.to_string(),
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

fn extract_rust_impl_type_name(node: Node<'_>, src: &str) -> Option<String> {
    let mut cur = node;
    for _ in 0..8 {
        match cur.kind() {
            "type_identifier" => return Some(node_text(cur, src).trim().to_string()),
            "generic_type" | "reference_type" | "pointer_type" => {
                cur = cur.child_by_field_name("type")?;
            }
            "scoped_type_identifier" => {
                cur = cur.child_by_field_name("name")?;
            }
            _ => {
                let raw = node_text(cur, src).split('<').next().unwrap_or("").trim();
                let tail = raw.rsplit("::").next().unwrap_or(raw).trim();
                return if tail.is_empty() {
                    None
                } else {
                    Some(tail.to_string())
                };
            }
        }
    }
    None
}

fn extract_go_receiver_type_name(recv_node: Node<'_>, src: &str) -> Option<String> {
    let mut cursor = recv_node.walk();
    for param in recv_node.named_children(&mut cursor) {
        if param.kind() == "parameter_declaration"
            && let Some(ty) = param.child_by_field_name("type")
        {
            let mut cur = ty;
            for _ in 0..6 {
                match cur.kind() {
                    "type_identifier" => return Some(node_text(cur, src).trim().to_string()),
                    "pointer_type" => {
                        let mut pc = cur.walk();
                        if let Some(inner) = cur.named_children(&mut pc).next() {
                            cur = inner;
                            continue;
                        }
                        break;
                    }
                    "generic_type" => {
                        if let Some(inner) = cur.child_by_field_name("type") {
                            cur = inner;
                            continue;
                        }
                        break;
                    }
                    "qualified_type" => {
                        if let Some(name) = cur.child_by_field_name("name") {
                            cur = name;
                            continue;
                        }
                        break;
                    }
                    _ => break,
                }
            }
            let cleaned = node_text(cur, src)
                .trim()
                .trim_start_matches('*')
                .split('[')
                .next()
                .unwrap_or("")
                .trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn is_ignored_brace_type(sym: &str) -> bool {
    matches!(
        sym,
        "string"
            | "number"
            | "boolean"
            | "void"
            | "any"
            | "unknown"
            | "never"
            | "null"
            | "undefined"
            | "object"
            | "Array"
            | "Record"
            | "Partial"
            | "Required"
            | "Readonly"
            | "Pick"
            | "Omit"
            | "Promise"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "float32"
            | "float64"
            | "bool"
            | "byte"
            | "rune"
            | "error"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "String"
            | "str"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Arc"
            | "Rc"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
    )
}

fn collect_brace_type_uses(node: Node<'_>, src: &str, uses: &mut Vec<String>) {
    if matches!(node.kind(), "type_identifier" | "identifier") {
        let sym = node_text(node, src).trim();
        if !sym.is_empty() && !is_ignored_brace_type(sym) {
            push_unique(uses, sym.to_string());
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_brace_type_uses(child, src, uses);
    }
}

fn extract_ts_object_fields(
    body_node: Node<'_>,
    src: &str,
) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    let mut cursor = body_node.walk();
    for ch in body_node.named_children(&mut cursor) {
        if ch.kind() == "property_signature"
            && let Some(name_node) = ch.child_by_field_name("name")
        {
            let fname = node_text(name_node, src).trim();
            let ftype = ch
                .child_by_field_name("type")
                .map(|ty| {
                    collect_brace_type_uses(ty, src, &mut uses);
                    collapse_whitespace(node_text(ty, src))
                        .trim_start_matches(':')
                        .trim()
                        .to_string()
                })
                .unwrap_or_else(|| "any".to_string());
            if !fname.is_empty() && fields.len() < 20 {
                fields.push(format!("{}: {}", fname, ftype));
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn extract_go_struct_fields(
    struct_node: Node<'_>,
    src: &str,
) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    let mut sc = struct_node.walk();
    for ch in struct_node.named_children(&mut sc) {
        if ch.kind() == "field_declaration_list" {
            let mut fc = ch.walk();
            for field in ch.named_children(&mut fc) {
                if field.kind() == "field_declaration" {
                    let fname = field
                        .child_by_field_name("name")
                        .map(|n| collapse_whitespace(node_text(n, src)))
                        .unwrap_or_default();
                    if let Some(ty) = field.child_by_field_name("type") {
                        collect_brace_type_uses(ty, src, &mut uses);
                        let ftype = collapse_whitespace(node_text(ty, src));
                        if !fname.is_empty() && fields.len() < 20 {
                            fields.push(format!("{}: {}", fname, ftype));
                        } else if !ftype.is_empty() && fields.len() < 20 {
                            fields.push(ftype);
                        }
                    }
                }
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn extract_rust_struct_fields(
    struct_node: Node<'_>,
    src: &str,
) -> (Option<String>, Vec<String>) {
    let mut fields = Vec::new();
    let mut uses = Vec::new();
    if let Some(body) = struct_node.child_by_field_name("body")
        && body.kind() == "field_declaration_list"
    {
        let mut fc = body.walk();
        for field in body.named_children(&mut fc) {
            if field.kind() == "field_declaration"
                && let (Some(name_node), Some(ty_node)) = (
                    field.child_by_field_name("name"),
                    field.child_by_field_name("type"),
                )
            {
                let fname = node_text(name_node, src).trim();
                let ftype = collapse_whitespace(node_text(ty_node, src));
                collect_brace_type_uses(ty_node, src, &mut uses);
                if !fname.is_empty() && !ftype.is_empty() && fields.len() < 20 {
                    fields.push(format!("{}: {}", fname, ftype));
                }
            }
        }
    }
    let sig = if fields.is_empty() {
        None
    } else {
        Some(format!("fields: {}", fields.join(", ")))
    };
    (sig, uses)
}

fn collect_rust_inline_route_handlers<'a>(
    node: Node<'a>,
    default_method: &'static str,
    src: &str,
    out: &mut Vec<(&'static str, Node<'a>, Node<'a>)>,
) {
    let unwrapped = unwrap_paren_expr(node);
    match unwrapped.kind() {
        "closure_expression" => {
            if let Some(body) = unwrapped.child_by_field_name("body") {
                out.push((default_method, unwrapped, body));
            }
        }
        "call_expression" => {
            if let Some(fn_node) = unwrapped.child_by_field_name("function") {
                let tail = match fn_node.kind() {
                    "identifier" => node_text(fn_node, src),
                    "field_expression" => fn_node
                        .child_by_field_name("field")
                        .map(|f| node_text(f, src))
                        .unwrap_or(""),
                    "scoped_identifier" => node_text(fn_node, src)
                        .rsplit("::")
                        .next()
                        .unwrap_or(""),
                    _ => "",
                };
                let next_method = is_route_http_method_name(tail).unwrap_or(default_method);
                if fn_node.kind() == "field_expression"
                    && let Some(recv) = fn_node.child_by_field_name("value")
                {
                    collect_rust_inline_route_handlers(recv, default_method, src, out);
                }
                if let Some(args_node) = unwrapped.child_by_field_name("arguments") {
                    let mut ac = args_node.walk();
                    for arg in args_node.named_children(&mut ac) {
                        collect_rust_inline_route_handlers(arg, next_method, src, out);
                    }
                }
            }
        }
        _ => {}
    }
}

fn handle_route_call_node(
    call_node: Node<'_>,
    in_function: bool,
    ctx: &mut WalkCtx<'_>,
) -> bool {
    let Some((raw_method, path, route_args)) =
        extract_route_call_info(call_node, ctx.content, ctx.grammar_tag)
    else {
        return false;
    };

    // Always walk receiver chain first (e.g., `Router::new().route("/a", ...).route("/b", ...)`).
    if let Some(fn_node) = call_node.child_by_field_name("function") {
        let mut fc = fn_node.walk();
        for ch in fn_node.named_children(&mut fc) {
            if ch.kind() == "call_expression" {
                walk_brace_ast(ch, None, in_function, ctx);
            }
        }
    }

    let mut emitted_inline = false;
    let mut handler_refs: Vec<String> = Vec::new();
    let default_method = if raw_method == "ROUTE" {
        "ANY"
    } else {
        raw_method
    };

    for arg in route_args {
        let unwrapped = unwrap_paren_expr(arg);
        if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript") {
            if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                && let Some(body_node) = unwrapped.child_by_field_name("body")
            {
                let route_name = format!("route:{}:{}", default_method, path);
                push_brace_function(
                    ctx,
                    &route_name,
                    &route_name,
                    false,
                    unwrapped.start_byte(),
                    unwrapped.end_byte(),
                    body_node,
                    &[],
                );
                emitted_inline = true;
                let mut bc = body_node.walk();
                for ch in body_node.named_children(&mut bc) {
                    walk_brace_ast(ch, None, true, ctx);
                }
                continue;
            }
        } else if ctx.grammar_tag == "go" {
            if unwrapped.kind() == "func_literal"
                && let Some(body_node) = unwrapped.child_by_field_name("body")
            {
                let route_name = format!("route:{}:{}", default_method, path);
                push_brace_function(
                    ctx,
                    &route_name,
                    &route_name,
                    false,
                    unwrapped.start_byte(),
                    unwrapped.end_byte(),
                    body_node,
                    &[],
                );
                emitted_inline = true;
                let mut bc = body_node.walk();
                for ch in body_node.named_children(&mut bc) {
                    walk_brace_ast(ch, None, true, ctx);
                }
                continue;
            }
        } else if ctx.grammar_tag == "rust" {
            let mut inline_handlers = Vec::new();
            collect_rust_inline_route_handlers(arg, default_method, ctx.content, &mut inline_handlers);
            if !inline_handlers.is_empty() {
                for (m, handler_node, body_node) in inline_handlers {
                    let route_name = format!("route:{}:{}", m, path);
                    push_brace_function(
                        ctx,
                        &route_name,
                        &route_name,
                        false,
                        handler_node.start_byte(),
                        handler_node.end_byte(),
                        body_node,
                        &[],
                    );
                    emitted_inline = true;
                    let mut bc = body_node.walk();
                    for ch in body_node.named_children(&mut bc) {
                        walk_brace_ast(ch, None, true, ctx);
                    }
                }
                continue;
            }
            collect_rust_route_arg_refs(arg, ctx.content, ctx.grammar_tag, &mut handler_refs, &mut Vec::new());
            continue;
        }

        if let Some(sym) = extract_handler_ref_symbol(arg, ctx.content, ctx.grammar_tag) {
            push_unique(&mut handler_refs, sym);
        }
    }

    if !in_function && !emitted_inline && !handler_refs.is_empty() {
        let route_name = format!("route:{}:{}", default_method, path);
        push_brace_function(
            ctx,
            &route_name,
            &route_name,
            false,
            call_node.start_byte(),
            call_node.end_byte(),
            call_node,
            &handler_refs,
        );
    }

    true
}

fn qualify_brace_name(enclosing_class: Option<&str>, raw_name: &str) -> String {
    match enclosing_class {
        Some(cls) if !cls.is_empty() => format!("{}.{}", cls, raw_name),
        _ => raw_name.to_string(),
    }
}

fn walk_brace_ast(
    node: Node<'_>,
    enclosing_class: Option<&str>,
    in_function: bool,
    ctx: &mut WalkCtx<'_>,
) {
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

    // 2. Classes / structs / interfaces / type aliases / Rust impl blocks
    if matches!(
        kind,
        "class_declaration"
            | "abstract_class_declaration"
            | "struct_item"
            | "struct_declaration"
            | "record_declaration"
    ) && let Some(name_node) = node.child_by_field_name("name")
    {
        let cls_name = node_text(name_node, ctx.content).trim().to_string();
        if !cls_name.is_empty() {
            push_unique(&mut ctx.classes, cls_name.clone());
            if kind == "struct_item" && ctx.grammar_tag == "rust" {
                let (sig_opt, cls_uses) = extract_rust_struct_fields(node, ctx.content);
                if let Some(sig) = sig_opt {
                    ctx.class_signatures.insert(cls_name.clone(), sig);
                }
                if !cls_uses.is_empty() {
                    ctx.class_uses
                        .entry(cls_name.clone())
                        .or_default()
                        .extend(cls_uses);
                }
            }
            if let Some(body) = node.child_by_field_name("body") {
                let mut cursor = body.walk();
                for child in body.named_children(&mut cursor) {
                    walk_brace_ast(child, Some(cls_name.as_str()), false, ctx);
                }
                return;
            }
        }
    } else if matches!(kind, "class_specifier" | "struct_specifier")
        && let Some(body) = node.child_by_field_name("body")
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let cls_name = node_text(name_node, ctx.content).trim().to_string();
        if !cls_name.is_empty() {
            push_unique(&mut ctx.classes, cls_name.clone());
            let mut cursor = body.walk();
            for child in body.named_children(&mut cursor) {
                walk_brace_ast(child, Some(cls_name.as_str()), false, ctx);
            }
            return;
        }
    } else if matches!(ctx.grammar_tag, "typescript" | "tsx")
        && kind == "interface_declaration"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let iface_name = node_text(name_node, ctx.content).trim().to_string();
        if !iface_name.is_empty() {
            push_unique(&mut ctx.classes, iface_name.clone());
            if let Some(body) = node.child_by_field_name("body") {
                let (sig_opt, cls_uses) = extract_ts_object_fields(body, ctx.content);
                if let Some(sig) = sig_opt {
                    ctx.class_signatures.insert(iface_name.clone(), sig);
                }
                if !cls_uses.is_empty() {
                    ctx.class_uses
                        .entry(iface_name)
                        .or_default()
                        .extend(cls_uses);
                }
            }
        }
        return;
    } else if matches!(ctx.grammar_tag, "typescript" | "tsx")
        && kind == "type_alias_declaration"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let alias_name = node_text(name_node, ctx.content).trim().to_string();
        if !alias_name.is_empty() {
            push_unique(&mut ctx.classes, alias_name.clone());
            if let Some(val_node) = node.child_by_field_name("value") {
                if val_node.kind() == "object_type" {
                    let (sig_opt, cls_uses) = extract_ts_object_fields(val_node, ctx.content);
                    if let Some(sig) = sig_opt {
                        ctx.class_signatures.insert(alias_name.clone(), sig);
                    }
                    if !cls_uses.is_empty() {
                        ctx.class_uses
                            .entry(alias_name)
                            .or_default()
                            .extend(cls_uses);
                    }
                } else {
                    let mut cls_uses = Vec::new();
                    collect_brace_type_uses(val_node, ctx.content, &mut cls_uses);
                    let raw_ty = collapse_whitespace(node_text(val_node, ctx.content));
                    if !raw_ty.is_empty() {
                        ctx.class_signatures
                            .insert(alias_name.clone(), format!("type: {}", raw_ty));
                    }
                    if !cls_uses.is_empty() {
                        ctx.class_uses
                            .entry(alias_name)
                            .or_default()
                            .extend(cls_uses);
                    }
                }
            }
        }
        return;
    } else if ctx.grammar_tag == "go"
        && kind == "type_spec"
        && let Some(ty_node) = node.child_by_field_name("type")
        && ty_node.kind() == "struct_type"
        && let Some(name_node) = node.child_by_field_name("name")
    {
        let struct_name = node_text(name_node, ctx.content).trim().to_string();
        if !struct_name.is_empty() {
            push_unique(&mut ctx.classes, struct_name.clone());
            let (sig_opt, cls_uses) = extract_go_struct_fields(ty_node, ctx.content);
            if let Some(sig) = sig_opt {
                ctx.class_signatures.insert(struct_name.clone(), sig);
            }
            if !cls_uses.is_empty() {
                ctx.class_uses
                    .entry(struct_name)
                    .or_default()
                    .extend(cls_uses);
            }
        }
        return;
    } else if ctx.grammar_tag == "rust" && kind == "impl_item" {
        let impl_cls = node
            .child_by_field_name("type")
            .and_then(|t| extract_rust_impl_type_name(t, ctx.content));
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for child in body.named_children(&mut cursor) {
                walk_brace_ast(child, impl_cls.as_deref(), false, ctx);
            }
            return;
        }
    }

    // 3. Functions, methods, and route callbacks
    match kind {
        "call_expression" if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript" | "go" | "rust") => {
            if handle_route_call_node(node, in_function, ctx) {
                return;
            }
        }
        "function_item" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let raw_name = node_text(name_node, ctx.content).trim();
                let qual_name = qualify_brace_name(enclosing_class, raw_name);
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    false,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                    &[],
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, None, true, ctx);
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
                let raw_name = node_text(name_node, ctx.content).trim();
                let qual_name = qualify_brace_name(enclosing_class, raw_name);
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    false,
                    start_byte,
                    node.end_byte(),
                    body_node,
                    &[],
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, None, true, ctx);
                }
                return;
            }
        }
        "method_declaration" | "method_definition" | "local_function_statement" => {
            if let (Some(name_node), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) {
                let raw_name = node_text(name_node, ctx.content).trim();
                let go_recv_cls = if ctx.grammar_tag == "go" && kind == "method_declaration" {
                    node.child_by_field_name("receiver")
                        .and_then(|r| extract_go_receiver_type_name(r, ctx.content))
                } else {
                    None
                };
                let eff_cls = go_recv_cls.as_deref().or(enclosing_class);
                let qual_name = qualify_brace_name(eff_cls, raw_name);
                let allow_ctor = eff_cls.is_some();
                push_brace_function(
                    ctx,
                    raw_name,
                    &qual_name,
                    allow_ctor,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                    &[],
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, None, true, ctx);
                }
                return;
            }
        }
        "public_field_definition" | "field_definition"
            if matches!(ctx.grammar_tag, "typescript" | "tsx" | "javascript")
                && enclosing_class.is_some() =>
        {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                let unwrapped = unwrap_paren_expr(val_node);
                if matches!(unwrapped.kind(), "arrow_function" | "function_expression")
                    && let Some(body_node) = unwrapped.child_by_field_name("body")
                {
                    let raw_name = node_text(name_node, ctx.content).trim();
                    let qual_name = qualify_brace_name(enclosing_class, raw_name);
                    push_brace_function(
                        ctx,
                        raw_name,
                        &qual_name,
                        false,
                        node.start_byte(),
                        node.end_byte(),
                        body_node,
                        &[],
                    );
                    let mut cursor = body_node.walk();
                    for child in body_node.named_children(&mut cursor) {
                        walk_brace_ast(child, None, true, ctx);
                    }
                    return;
                }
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
                    let raw_name = node_text(name_node, ctx.content).trim();
                    let qual_name = qualify_brace_name(enclosing_class, raw_name);
                    push_brace_function(
                        ctx,
                        raw_name,
                        &qual_name,
                        false,
                        start_byte,
                        end_byte,
                        body_node,
                        &[],
                    );
                    let mut cursor = body_node.walk();
                    for child in body_node.named_children(&mut cursor) {
                        walk_brace_ast(child, None, true, ctx);
                    }
                    return;
                }
            }
        }
        "function_definition" => {
            if let (Some(decl_node), Some(body_node)) = (
                node.child_by_field_name("declarator"),
                node.child_by_field_name("body"),
            ) && let Some((scope_cls, raw_name)) = extract_cpp_fn_name(decl_node, ctx.content)
            {
                let eff_cls = enclosing_class.or(scope_cls.as_deref());
                let qual_name = qualify_brace_name(eff_cls, &raw_name);
                push_brace_function(
                    ctx,
                    &raw_name,
                    &qual_name,
                    false,
                    node.start_byte(),
                    node.end_byte(),
                    body_node,
                    &[],
                );
                let mut cursor = body_node.walk();
                for child in body_node.named_children(&mut cursor) {
                    walk_brace_ast(child, None, true, ctx);
                }
                return;
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_brace_ast(child, enclosing_class, in_function, ctx);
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
        class_signatures: HashMap::new(),
        class_uses: HashMap::new(),
        functions: Vec::new(),
    };

    if grammar_tag == "python" {
        walk_python_ast(tree.root_node(), None, &mut ctx);
    } else {
        walk_brace_ast(tree.root_node(), None, false, &mut ctx);
    }

    Some(ParsedFileSummary {
        rel_path: rel_path.to_string(),
        language: lang.to_string(),
        imports: ctx.imports,
        classes: ctx.classes,
        class_signatures: ctx.class_signatures,
        class_uses: ctx.class_uses,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_python_decorators_async_return_depends_and_pydantic_fields() {
        let py = r#"from fastapi import APIRouter, Depends
from pydantic import BaseModel

class ItemOut(BaseModel):
    id: int
    owner: UserRef
    price: float = 0.0

router = APIRouter()

@router.post("/items", response_model=ItemOut)
async def create_item(
    payload: ItemIn,
    db: Session = Depends(get_db),
) -> ItemOut:
    """Create item."""
    return save_item(db, payload)
"#;
        let parsed = parse_file_with_treesitter(py, "src/api.py", "python").expect("parse");
        assert!(parsed.classes.contains(&"ItemOut".to_string()));
        assert_eq!(
            parsed.class_signatures.get("ItemOut").map(String::as_str),
            Some("fields: id: int, owner: UserRef, price: float")
        );
        assert!(
            parsed
                .class_uses
                .get("ItemOut")
                .is_some_and(|u| u.contains(&"UserRef".to_string()))
        );

        let fn_span = parsed
            .functions
            .iter()
            .find(|f| f.name == "create_item")
            .expect("create_item");
        assert_eq!(fn_span.start, 12, "start_line must stay at async def");
        assert_eq!(
            fn_span.signature,
            "async def create_item(payload: ItemIn, db: Session = Depends(get_db),) -> ItemOut"
        );
        assert!(fn_span.calls.contains(&"router.post".to_string()), "{:?}", fn_span.calls);
        assert!(fn_span.calls.contains(&"Depends".to_string()), "{:?}", fn_span.calls);
        assert!(fn_span.calls.contains(&"get_db".to_string()), "{:?}", fn_span.calls);
        assert!(fn_span.calls.contains(&"save_item".to_string()), "{:?}", fn_span.calls);
        assert!(fn_span.uses.contains(&"ItemIn".to_string()), "{:?}", fn_span.uses);
        assert!(fn_span.uses.contains(&"Session".to_string()), "{:?}", fn_span.uses);
        assert!(fn_span.uses.contains(&"ItemOut".to_string()), "{:?}", fn_span.uses);
    }

    #[test]
    fn test_brace_class_methods_constructor_routes_and_schemas() {
        let ts = r#"export interface OrderSpec {
    id: string;
    total: number;
}

export type OrderAlias = {
    code: string;
};

export class OrderService {
    constructor(repo: Repo) {
        initRepo(repo);
    }
    place(qty: number): number {
        return compute(qty);
    }
}

app.get("/orders", (req, res) => {
    return listOrders(req);
});
"#;
        let parsed_ts = parse_file_with_treesitter(ts, "src/orders.ts", "typescript").expect("ts");
        assert!(parsed_ts.classes.contains(&"OrderSpec".to_string()));
        assert!(parsed_ts.classes.contains(&"OrderAlias".to_string()));
        assert_eq!(
            parsed_ts.class_signatures.get("OrderSpec").map(String::as_str),
            Some("fields: id: string, total: number")
        );
        assert_eq!(
            parsed_ts.class_signatures.get("OrderAlias").map(String::as_str),
            Some("fields: code: string")
        );
        let names: Vec<&str> = parsed_ts.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"OrderService.constructor"), "{:?}", names);
        assert!(names.contains(&"OrderService.place"), "{:?}", names);
        assert!(names.contains(&"route:GET:/orders"), "{:?}", names);
        let route_fn = parsed_ts
            .functions
            .iter()
            .find(|f| f.name == "route:GET:/orders")
            .expect("route fn");
        assert!(route_fn.calls.contains(&"listOrders".to_string()));

        let go = r#"package api
type User struct {
    ID int
    Name string
}
func (u *User) Rename(n string) {
    saveUser(u)
}
func Register(mux *http.ServeMux) {
    mux.HandleFunc("/users", handleUsers)
    mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
        writePong(w)
    })
}
"#;
        let parsed_go = parse_file_with_treesitter(go, "api/user.go", "go").expect("go");
        assert_eq!(
            parsed_go.class_signatures.get("User").map(String::as_str),
            Some("fields: ID: int, Name: string")
        );
        let go_names: Vec<&str> = parsed_go.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(go_names.contains(&"User.Rename"), "{:?}", go_names);
        assert!(go_names.contains(&"route:ANY:/ping"), "{:?}", go_names);
        let reg_fn = parsed_go
            .functions
            .iter()
            .find(|f| f.name == "Register")
            .expect("Register");
        assert!(reg_fn.calls.contains(&"handleUsers".to_string()), "{:?}", reg_fn.calls);

        let rs = r#"pub struct Account {
    pub balance: i64,
}
impl Account {
    pub fn debit(&mut self, amt: i64) {
        audit_debit(amt);
    }
}
pub fn router() -> Router {
    Router::new()
        .route("/accounts", get(list_accounts))
        .route("/health", post(|| { check_health(); }))
}
"#;
        let parsed_rs = parse_file_with_treesitter(rs, "src/account.rs", "rust").expect("rs");
        assert_eq!(
            parsed_rs.class_signatures.get("Account").map(String::as_str),
            Some("fields: balance: i64")
        );
        let rs_names: Vec<&str> = parsed_rs.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(rs_names.contains(&"Account.debit"), "{:?}", rs_names);
        assert!(rs_names.contains(&"route:POST:/health"), "{:?}", rs_names);
        let r_fn = parsed_rs
            .functions
            .iter()
            .find(|f| f.name == "router")
            .expect("router");
        assert!(r_fn.calls.contains(&"list_accounts".to_string()), "{:?}", r_fn.calls);
    }
}
