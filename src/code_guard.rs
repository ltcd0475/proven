use crate::ast_graph::{
    detect_language_for_ext, is_declaration_file, is_noisy_dir, is_test_file_path, mask_brace_line,
    mask_python_line, parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
    update_triple_quote_state,
};
use crate::blueprint::assess_file_risk_tier;
use crate::config::{ProvenConfig, SessionState, glob_matches, normalize_rel_path};
use crate::models::{
    CodeCheckReport, CodeViolation, FunctionSpan, FunctionSpecContract, SpecLockEntry, SpecSnippet,
};
use crate::oracle::{
    audit_changed_files_env_keys, collect_unverified_literals,
    detect_missing_sibling_guards_in_file, discover_target_specs,
};
use crate::skill_graph::contains_word_ci;
use crate::spec_manager::load_module_spec;
use regex::Regex;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
struct ParsedSigParts {
    params: Vec<(String, Option<String>, bool)>,
    return_type: Option<String>,
    min_arity: usize,
    max_arity: usize,
}

fn split_top_level_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut angle = 0i32;
    let mut brace = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if !in_single && !in_double {
            match ch {
                '(' => paren += 1,
                ')' => paren = (paren - 1).max(0),
                '[' => bracket += 1,
                ']' => bracket = (bracket - 1).max(0),
                '<' => angle += 1,
                '>' => angle = (angle - 1).max(0),
                '{' => brace += 1,
                '}' => brace = (brace - 1).max(0),
                ',' if paren == 0 && bracket == 0 && angle == 0 && brace == 0 => {
                    let t = cur.trim().to_string();
                    if !t.is_empty() {
                        out.push(t);
                    }
                    cur.clear();
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn find_param_parens(sig: &str, lang: &str) -> Option<(usize, usize)> {
    let bytes = sig.as_bytes();
    let mut start_search = 0usize;
    // Skip Go method receiver `func (s *Svc) Name(...)` or Rust `pub(crate) fn Name(...)`
    if let Some(idx) = sig.find("pub(")
        && let Some(close) = sig[idx..].find(')')
    {
        start_search = idx + close + 1;
    }
    if lang == "go"
        && let Some(func_idx) = sig.find("func ")
    {
        let after_func = sig[func_idx + 5..].trim_start();
        let offset = sig.len() - after_func.len();
        if after_func.starts_with('(')
            && let Some(close_recv) = sig[offset..].find(')')
        {
            start_search = offset + close_recv + 1;
        }
    }

    let open = sig[start_search..].find('(').map(|rel| start_search + rel)?;
    let mut depth = 0i32;
    for (idx, &b) in bytes.iter().enumerate().skip(open) {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((open, idx));
            }
        }
    }
    None
}

fn parse_signature_parts(sig: &str, lang: &str) -> Option<ParsedSigParts> {
    let clean_sig = sig.trim().trim_end_matches('{').trim();
    let (open, close) = find_param_parens(clean_sig, lang)?;
    let inner = &clean_sig[open + 1..close];
    let after = clean_sig[close + 1..].trim();

    let return_type = if let Some(ret) = after.strip_prefix("->") {
        let rt = ret.trim().trim_end_matches(':').trim_end_matches('{').trim();
        if rt.is_empty() {
            None
        } else {
            Some(rt.split_whitespace().collect::<Vec<_>>().join(" "))
        }
    } else if matches!(lang, "typescript" | "javascript")
        && let Some(ret) = after.strip_prefix(':')
    {
        let rt = ret.trim().trim_end_matches('{').trim();
        if rt.is_empty() {
            None
        } else {
            Some(rt.split_whitespace().collect::<Vec<_>>().join(" "))
        }
    } else if lang == "go" && !after.is_empty() {
        Some(after.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        None
    };

    let raw_params = split_top_level_args(inner);
    let mut params = Vec::new();
    let mut min_arity = 0usize;
    let mut is_variadic = false;

    for raw_p in raw_params {
        let trimmed = raw_p.trim();
        if trimmed.is_empty() || trimmed == "void" {
            continue;
        }
        if matches!(trimmed, "self" | "&self" | "&mut self" | "mut self" | "cls") {
            continue;
        }
        if trimmed.starts_with("self:") || trimmed.starts_with("self :") {
            continue;
        }
        if trimmed.starts_with("*args")
            || trimmed.starts_with("**kwargs")
            || trimmed.starts_with("...")
            || trimmed.ends_with("...")
        {
            is_variadic = true;
            continue;
        }

        let has_default = trimmed.contains('=');
        let no_def = trimmed.split('=').next().unwrap_or(trimmed).trim();

        let (p_name, p_type) = if let Some((lhs, rhs)) = no_def.split_once(':') {
            let name = lhs
                .trim()
                .trim_start_matches("mut ")
                .trim_end_matches('?')
                .trim()
                .to_string();
            let ty = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
            (name, if ty.is_empty() { None } else { Some(ty) })
        } else {
            let parts: Vec<&str> = no_def.split_whitespace().collect();
            if parts.len() >= 2 && matches!(lang, "c" | "cpp" | "java" | "csharp" | "go") {
                let raw_name = parts.last().copied().unwrap_or("");
                let name = raw_name.trim_start_matches('*').trim_start_matches('&').to_string();
                let ty = parts[..parts.len() - 1].join(" ");
                (name, if ty.is_empty() { None } else { Some(ty) })
            } else {
                (
                    no_def
                        .trim_end_matches('?')
                        .trim_start_matches("mut ")
                        .trim()
                        .to_string(),
                    None,
                )
            }
        };

        if p_name.is_empty() {
            continue;
        }
        if !has_default && !trimmed.contains('?') {
            min_arity += 1;
        }
        params.push((p_name, p_type, has_default));
    }

    let max_arity = if is_variadic { usize::MAX } else { params.len() };
    Some(ParsedSigParts {
        params,
        return_type,
        min_arity,
        max_arity,
    })
}

fn check_signature_against_spec(
    file: &str,
    fn_span: &FunctionSpan,
    contract: &FunctionSpecContract,
    lang: &str,
) -> Option<CodeViolation> {
    if contract.is_legacy_unverified || contract.signature.trim().is_empty() {
        return None;
    }
    let spec_parts = parse_signature_parts(&contract.signature, lang)?;
    let code_parts = parse_signature_parts(&fn_span.signature, lang)?;

    if spec_parts.params.len() != code_parts.params.len() {
        return Some(CodeViolation {
            rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
            severity: "error".to_string(),
            file: file.to_string(),
            symbol: Some(fn_span.name.clone()),
            line: Some(fn_span.start),
            message: format!(
                "Function '{}' has {} parameter(s) in code `{}` but {} parameter(s) in Spec `{}`.",
                fn_span.name,
                code_parts.params.len(),
                fn_span.signature.trim(),
                spec_parts.params.len(),
                contract.signature.trim()
            ),
            remediation: "Align the implementation parameters with `Signature` in docs/specs/, or update and re-lock the Spec first.".to_string(),
        });
    }

    for (idx, ((sn, st, _), (cn, ct, _))) in spec_parts
        .params
        .iter()
        .zip(code_parts.params.iter())
        .enumerate()
    {
        if sn != cn {
            return Some(CodeViolation {
                rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Parameter #{} of '{}' is `{}` in code but `{}` in Spec (possible swapped arguments).",
                    idx + 1,
                    fn_span.name,
                    cn,
                    sn
                ),
                remediation: "Keep parameter names and ordering identical to the Spec `Signature`."
                    .to_string(),
            });
        }
        if let (Some(sty), Some(cty)) = (st, ct)
            && sty != cty
        {
            return Some(CodeViolation {
                rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Parameter `{}` type of '{}' is `{}` in code but `{}` in Spec.",
                    cn, fn_span.name, cty, sty
                ),
                remediation: "Align parameter types with the Spec `Signature`.".to_string(),
            });
        }
    }

    if let (Some(s_ret), Some(c_ret)) = (&spec_parts.return_type, &code_parts.return_type)
        && s_ret != c_ret
    {
        return Some(CodeViolation {
            rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
            severity: "error".to_string(),
            file: file.to_string(),
            symbol: Some(fn_span.name.clone()),
            line: Some(fn_span.start),
            message: format!(
                "Return type of '{}' is `{}` in code but `{}` in Spec.",
                fn_span.name, c_ret, s_ret
            ),
            remediation: "Align return type annotation with the Spec `Signature`.".to_string(),
        });
    }

    None
}

fn contains_import_pkg(import_line: &str, pkg: &str) -> bool {
    let imp_l = import_line.to_lowercase();
    let pkg_l = pkg.trim().to_lowercase();
    if pkg_l.is_empty() {
        return false;
    }
    contains_word_ci(&imp_l, &pkg_l)
}

fn check_explicit_spec_guards(
    file: &str,
    fn_span: &FunctionSpan,
    guards: &[String],
    lang: &str,
) -> Vec<CodeViolation> {
    let is_brace = lang != "python";
    let mut in_bc = false;
    let masked_lines: Vec<String> = fn_span
        .source
        .lines()
        .map(|l| {
            if is_brace {
                mask_brace_line(l, &mut in_bc)
            } else {
                mask_python_line(l)
            }
        })
        .collect();
    let active_lower = masked_lines.join("\n").to_lowercase();

    let Ok(ident_re) = Regex::new(r"[A-Za-z_][A-Za-z0-9_]{2,}") else {
        return Vec::new();
    };
    const STOPWORDS: &[&str] = &[
        "not", "and", "or", "true", "false", "null", "none", "nil", "self", "cls", "len", "str",
        "int", "bool", "float", "must", "check", "guard", "with", "from", "into",
    ];

    let mut out = Vec::new();
    for guard in guards {
        let g = guard.trim();
        if g.is_empty() || matches!(g.to_lowercase().as_str(), "none" | "n/a" | "-") {
            continue;
        }
        let mut idents: Vec<String> = Vec::new();
        for cap in ident_re.captures_iter(g) {
            if let Some(m) = cap.get(0) {
                let tok = m.as_str().to_lowercase();
                if !STOPWORDS.contains(&tok.as_str()) {
                    idents.push(tok);
                }
            }
        }
        if idents.is_empty() {
            continue;
        }
        // Require either a helper guard call or conditional line using the distinguishing identifier(s)
        let target_ident = idents.last().cloned().unwrap_or_default();
        let has_guard_check = masked_lines.iter().any(|ml| {
            let l = ml.to_lowercase();
            let has_cond_or_call = l.contains("if ")
                || l.contains("if(")
                || l.contains("assert")
                || l.contains("ensure_")
                || l.contains("verify_")
                || l.contains("require_")
                || l.contains("check_")
                || l.contains("validate_")
                || l.contains("match ");
            has_cond_or_call && contains_word_ci(&l, &target_ident)
        }) || (target_ident.starts_with("ensure_")
            || target_ident.starts_with("verify_")
            || target_ident.starts_with("require_"))
            && contains_word_ci(&active_lower, &target_ident);

        if !has_guard_check {
            out.push(CodeViolation {
                rule_id: "MISSING_GUARD".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Function '{}' appears to omit Spec-mandated guard `{}`.",
                    fn_span.name, g
                ),
                remediation: format!("Enforce guard `{}` explicitly in '{}'.", g, fn_span.name),
            });
        }
    }
    out
}

fn check_ai_shortcuts(file: &str, content: &str, lang: &str) -> Vec<CodeViolation> {
    let mut violations = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    if lang == "rust" {
        let mut in_cfg_test = false;
        let mut test_brace_depth: i32 = 0;
        let mut saw_cfg_test_attr = false;
        let mut in_bc = false;

        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("#[cfg(test)]") {
                saw_cfg_test_attr = true;
                continue;
            }
            let masked = mask_brace_line(line, &mut in_bc);
            if saw_cfg_test_attr {
                for ch in masked.chars() {
                    if ch == '{' {
                        if !in_cfg_test {
                            in_cfg_test = true;
                        }
                        test_brace_depth += 1;
                    } else if ch == '}' && in_cfg_test {
                        test_brace_depth -= 1;
                        if test_brace_depth <= 0 {
                            in_cfg_test = false;
                            saw_cfg_test_attr = false;
                            test_brace_depth = 0;
                        }
                    }
                }
                if masked.contains(';') && !in_cfg_test {
                    saw_cfg_test_attr = false;
                }
                if in_cfg_test {
                    continue;
                }
            }

            for pat in [
                concat!(".", "unwrap()"),
                concat!(".", "expect("),
                "panic!(",
                "todo!(",
                "unimplemented!(",
            ] {
                if masked.contains(pat) {
                    violations.push(CodeViolation {
                        rule_id: "AI_SHORTCUT_ANTIPATTERN".to_string(),
                        severity: "error".to_string(),
                        file: file.to_string(),
                        symbol: None,
                        line: Some(line_no),
                        message: format!(
                            "Production Rust code uses shortcut `{}` on line {}.",
                            pat, line_no
                        ),
                        remediation: "Handle errors explicitly with `?`, `if let`, or typed `Result`/`Option` fallbacks.".to_string(),
                    });
                    break;
                }
            }
        }
    } else if lang == "python" {
        let mut in_triple: Option<&str> = None;
        for (idx, line) in lines.iter().enumerate() {
            let was_triple = in_triple.is_some();
            in_triple = update_triple_quote_state(line, in_triple);
            if was_triple || in_triple.is_some() {
                continue;
            }
            let masked = mask_python_line(line);
            let mt = masked.trim();
            let is_broad_except = mt == "except:"
                || mt.starts_with("except Exception:")
                || (mt.starts_with("except Exception ") && mt.ends_with(':'))
                || mt == "except BaseException:";
            if is_broad_except {
                // Find next non-empty, non-comment line
                let mut next_body = "";
                for cand in lines.iter().skip(idx + 1) {
                    let ct = cand.trim();
                    if ct.is_empty() || ct.starts_with('#') {
                        continue;
                    }
                    next_body = ct;
                    break;
                }
                if next_body == "pass" || next_body == "..." {
                    violations.push(CodeViolation {
                        rule_id: "AI_SHORTCUT_ANTIPATTERN".to_string(),
                        severity: "error".to_string(),
                        file: file.to_string(),
                        symbol: None,
                        line: Some(idx + 1),
                        message: format!(
                            "Silent exception swallowing (`{} -> {}`) detected on line {}.",
                            mt,
                            next_body,
                            idx + 1
                        ),
                        remediation: "Re-raise a domain exception, handle the error explicitly, or log failure state.".to_string(),
                    });
                }
            }
        }
    }

    // Check placeholder TODO comments across all languages
    let comment_prefix = if lang == "python" { "#" } else { "//" };
    for (idx, line) in lines.iter().enumerate() {
        if let Some(pos) = line.find(comment_prefix) {
            let comment_l = line[pos..].to_lowercase();
            if comment_l.contains("todo: implement")
                || comment_l.contains("fixme: implement")
                || comment_l.contains("placeholder implementation")
                || comment_l.contains("... rest of")
            {
                violations.push(CodeViolation {
                    rule_id: "AI_SHORTCUT_ANTIPATTERN".to_string(),
                    severity: "error".to_string(),
                    file: file.to_string(),
                    symbol: None,
                    line: Some(idx + 1),
                    message: format!(
                        "Incomplete placeholder comment found on line {}.",
                        idx + 1
                    ),
                    remediation: "Replace placeholder stubs with full contract-compliant implementation.".to_string(),
                });
            }
        }
    }

    violations
}

fn check_caller_signature_breakages(
    repo_path: &Path,
    checked_rel: &str,
    fn_span: &FunctionSpan,
    lang: &str,
) -> Vec<CodeViolation> {
    let short_name = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
    if short_name.len() < 4 || short_name.starts_with("test_") {
        return Vec::new();
    }
    let Some(sig_parts) = parse_signature_parts(&fn_span.signature, lang) else {
        return Vec::new();
    };
    let is_method = fn_span.name.contains('.')
        || fn_span.signature.contains("(self")
        || fn_span.signature.contains("(&self")
        || fn_span.signature.contains("(&mut self");

    let mut violations = Vec::new();
    let call_needle = format!("{}(", short_name);

    let walker = WalkDir::new(repo_path)
        .max_depth(12)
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
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(ext) = entry.path().extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(caller_lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let rel = entry
            .path()
            .strip_prefix(repo_path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if is_declaration_file(&rel) || is_test_file_path(&rel) {
            continue;
        }
        // Restrict cross-language false positives to compatible languages
        if caller_lang != lang
            && !(matches!(lang, "javascript" | "typescript")
                && matches!(caller_lang, "javascript" | "typescript"))
        {
            continue;
        }
        let Some(content) = read_bounded_source_file(entry.path()) else {
            continue;
        };
        if !content.contains(&call_needle) {
            continue;
        }

        // Skip if this other file defines its own independent function with the same short name
        if rel != checked_rel {
            let parsed_other = parse_source_content(&content, &rel, caller_lang);
            if parsed_other
                .functions
                .iter()
                .any(|f| f.name.split('.').next_back().unwrap_or(&f.name) == short_name)
            {
                continue;
            }
        }

        let is_brace = caller_lang != "python";
        let mut in_triple: Option<&str> = None;
        let mut in_bc = false;

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            if rel == checked_rel && line_no >= fn_span.start && line_no <= fn_span.end {
                continue;
            }
            if !is_brace {
                let was = in_triple.is_some();
                in_triple = update_triple_quote_state(line, in_triple);
                if was || in_triple.is_some() {
                    continue;
                }
            }
            let masked = if is_brace {
                mask_brace_line(line, &mut in_bc)
            } else {
                mask_python_line(line)
            };
            let mt = masked.trim_start();
            // Skip declaration lines
            if mt.starts_with("def ")
                || mt.starts_with("async def ")
                || mt.starts_with("fn ")
                || mt.starts_with("pub fn ")
                || mt.starts_with("func ")
                || mt.starts_with("function ")
                || mt.starts_with("export function ")
            {
                continue;
            }

            let mut search_from = 0usize;
            while let Some(rel_pos) = masked[search_from..].find(&call_needle) {
                let pos = search_from + rel_pos;
                search_from = pos + call_needle.len();

                let prev_ch = if pos > 0 {
                    masked[..pos].chars().next_back()
                } else {
                    None
                };
                if prev_ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                if !is_method && prev_ch == Some('.') {
                    // Unlikely free function called via dot, unless Python module prefix `mod.func(...)`
                    if caller_lang != "python" {
                        continue;
                    }
                }

                // Extract balanced parentheses arguments on this call expression
                let args_start = pos + call_needle.len();
                let mut depth = 1i32;
                let mut args_end = None;
                for (off, ch) in masked[args_start..].char_indices() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            args_end = Some(args_start + off);
                            break;
                        }
                    }
                }
                let Some(end_idx) = args_end else {
                    continue;
                };
                let args_slice = line.get(args_start..end_idx).unwrap_or("");
                let call_args = split_top_level_args(args_slice);
                let passed = call_args.len();
                if passed < sig_parts.min_arity || passed > sig_parts.max_arity {
                    violations.push(CodeViolation {
                        rule_id: "CALLER_SIGNATURE_BREAKAGE".to_string(),
                        severity: "error".to_string(),
                        file: rel.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(line_no),
                        message: format!(
                            "Caller `{}` passes {} argument(s) to `{}`, which now expects {}..={} parameter(s).",
                            rel,
                            passed,
                            fn_span.name,
                            sig_parts.min_arity,
                            sig_parts.max_arity
                        ),
                        remediation: format!(
                            "Update call site at {}:{} or preserve backwards-compatible parameter arity on `{}`.",
                            rel, line_no, fn_span.name
                        ),
                    });
                    break;
                }
            }
        }
    }

    violations
}

pub fn check_code_files(repo_path: &Path, files: &[String]) -> CodeCheckReport {
    let cfg = ProvenConfig::load(repo_path);
    let session = SessionState::load(repo_path);

    let mut checked_files = Vec::new();
    let mut violations = Vec::new();
    let mut unverified_business_rules = Vec::new();
    let mut highest_risk = "LOW".to_string();
    let session_active = !session.blueprinted_files.is_empty()
        || !session.modified_files.is_empty()
        || !session.active_read_skills.is_empty()
        || !session.spec_locks.is_empty();

    let risk_rank = |r: &str| match r {
        "HIGH" => 3,
        "MEDIUM" => 2,
        _ => 1,
    };

    for raw_file in files {
        let Some(safe_rel) = sanitize_repo_relative_path(repo_path, raw_file) else {
            continue;
        };
        let norm = normalize_rel_path(&safe_rel);
        let abs = repo_path.join(&norm);
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };

        checked_files.push(norm.clone());
        let parsed = parse_source_content(&content, &norm, lang);

        let file_risk = assess_file_risk_tier(repo_path, &norm, Some(&content), 0);
        if risk_rank(&file_risk) > risk_rank(&highest_risk) {
            highest_risk = file_risk;
        }

        // 1. LAYER_VIOLATION
        for layer in &cfg.architecture_layers {
            if layer.globs.iter().any(|g| glob_matches(g, &norm)) {
                for imp in &parsed.imports {
                    for forbid in &layer.forbid_imports {
                        if contains_import_pkg(imp, forbid) {
                            violations.push(CodeViolation {
                                rule_id: "LAYER_VIOLATION".to_string(),
                                severity: "error".to_string(),
                                file: norm.clone(),
                                symbol: None,
                                line: Some(1),
                                message: format!(
                                    "Layer `{}` forbids importing `{}` (matched `{}`): {}",
                                    layer.name, forbid, imp, layer.reason
                                ),
                                remediation: format!(
                                    "Remove `{}` from `{}` and call an allowed downstream layer.",
                                    forbid, norm
                                ),
                            });
                        }
                    }
                }
            }
        }

        // 2. ENV_CONFIG_DRIFT
        let env_audit = audit_changed_files_env_keys(repo_path, std::slice::from_ref(&norm));
        if !env_audit.env_example_files.is_empty() && !env_audit.missing_env_example_keys.is_empty()
        {
            for mk in &env_audit.missing_env_example_keys {
                violations.push(CodeViolation {
                    rule_id: "ENV_CONFIG_DRIFT".to_string(),
                    severity: "error".to_string(),
                    file: norm.clone(),
                    symbol: None,
                    line: None,
                    message: format!(
                        "Environment key `{}` referenced in `{}` is missing from `.env.example`.",
                        mk, norm
                    ),
                    remediation: format!("Document `{}=` in `.env.example`.", mk),
                });
            }
        }

        // Structured spec + module SpecLock
        let structured_mod = load_module_spec(repo_path, &norm);
        if let Some(ref sm) = structured_mod
            && !sm.header.env_keys.is_empty()
        {
            for usage in &env_audit.referenced_env_keys {
                if !sm.header.env_keys.iter().any(|k| k == &usage.key) {
                    violations.push(CodeViolation {
                        rule_id: "ENV_CONFIG_DRIFT".to_string(),
                        severity: "warning".to_string(),
                        file: norm.clone(),
                        symbol: None,
                        line: Some(usage.line),
                        message: format!(
                            "Environment key `{}` used on line {} is omitted from `Env Keys` in `{}`.",
                            usage.key, usage.line, sm.spec_file
                        ),
                        remediation: format!(
                            "Add `{}` to `- **Env Keys**:` in `{}`.",
                            usage.key, sm.spec_file
                        ),
                    });
                }
            }
        }

        let mod_lock = session
            .spec_locks
            .get(&format!("{}::__module__", norm))
            .cloned();
        let skill_map = if session_active {
            Some(crate::skill_graph::inspect_skills_for_target(
                repo_path, &norm, None,
            ))
        } else {
            None
        };

        // 3. Per-function checks (SPEC_SIGNATURE_MISMATCH, UNVERIFIED_BUSINESS_RULE, MISSING_GUARD, CALLER_SIGNATURE_BREAKAGE, UNLOADED_BOUND_SKILL_ADVISORY)
        for fn_span in &parsed.functions {
            let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short.starts_with("test_") || is_test_file_path(&norm) {
                continue;
            }

            let matched_contract: Option<&FunctionSpecContract> =
                structured_mod.as_ref().and_then(|sm| {
                    sm.functions.iter().find(|fc| {
                        let fs = fc.symbol.split('.').next_back().unwrap_or(&fc.symbol);
                        fc.symbol == fn_span.name || fs == short
                    })
                });
            let fn_lock: Option<&SpecLockEntry> = session
                .spec_locks
                .get(&format!("{}::{}", norm, fn_span.name))
                .or_else(|| session.spec_locks.get(&format!("{}::{}", norm, short)))
                .or(mod_lock.as_ref());

            if let Some(fc) = matched_contract {
                if let Some(v) = check_signature_against_spec(&norm, fn_span, fc, lang) {
                    violations.push(v);
                }
                if !fc.is_legacy_unverified {
                    violations.extend(check_explicit_spec_guards(
                        &norm,
                        fn_span,
                        &fc.guards,
                        lang,
                    ));
                }
            } else if let Some(lock) = fn_lock {
                if let Some(ref locked_sig) = lock.locked_signature {
                    let temp_contract = FunctionSpecContract {
                        symbol: fn_span.name.clone(),
                        signature: locked_sig.clone(),
                        ..FunctionSpecContract::default()
                    };
                    if let Some(v) =
                        check_signature_against_spec(&norm, fn_span, &temp_contract, lang)
                    {
                        violations.push(v);
                    }
                }
                if !lock.locked_guards.is_empty() {
                    violations.extend(check_explicit_spec_guards(
                        &norm,
                        fn_span,
                        &lock.locked_guards,
                        lang,
                    ));
                }
            }

            // MISSING_GUARD via sibling consistency across all 9 languages
            let sibling_missing =
                detect_missing_sibling_guards_in_file(fn_span, &parsed.functions, lang, Some(&content));
            for sg in sibling_missing {
                violations.push(CodeViolation {
                    rule_id: "MISSING_GUARD".to_string(),
                    severity: "error".to_string(),
                    file: norm.clone(),
                    symbol: Some(fn_span.name.clone()),
                    line: Some(fn_span.start),
                    message: format!(
                        "Function '{}' omits guard `{}` enforced by sibling function(s) {:?}.",
                        fn_span.name, sg.guard_pattern, sg.observed_in_siblings
                    ),
                    remediation: sg.suggested_probe,
                });
            }

            // UNVERIFIED_BUSINESS_RULE against SpecLock / Structured Spec / External Docs
            let mut lock_snips: Vec<SpecSnippet> = Vec::new();
            let mut has_spec_authority = false;

            if let Some(fc) = matched_contract
                && !fc.is_legacy_unverified
            {
                has_spec_authority = true;
                let mut text_parts = fc.constants.clone();
                if !fc.returns.is_empty() {
                    text_parts.push(fc.returns.clone());
                }
                if !fc.raises.is_empty() {
                    text_parts.push(fc.raises.clone());
                }
                text_parts.extend(fc.guards.iter().cloned());
                text_parts.extend(fc.canonical_cases.iter().cloned());
                if let Some(ref sm) = structured_mod
                    && !sm.header.module_invariants.is_empty()
                {
                    text_parts.push(sm.header.module_invariants.clone());
                }
                if !text_parts.is_empty() {
                    lock_snips.push(SpecSnippet {
                        source: "structured_spec".to_string(),
                        location: norm.clone(),
                        excerpt: text_parts.join(", "),
                    });
                }
            } else if let Some(lock) = fn_lock {
                has_spec_authority = true;
                if !lock.locked_constants.is_empty() {
                    lock_snips.push(SpecSnippet {
                        source: "spec_lock".to_string(),
                        location: norm.clone(),
                        excerpt: lock.locked_constants.join(", "),
                    });
                }
            }

            let ext_specs = discover_target_specs(
                repo_path,
                &norm,
                short,
                &fn_span.docstring,
                None,
                &[],
            );
            if !ext_specs.is_empty() {
                has_spec_authority = true;
                for es in ext_specs {
                    if es.source != "structured_spec" {
                        lock_snips.push(es);
                    }
                }
            }

            if has_spec_authority {
                let unverified = collect_unverified_literals(
                    &fn_span.source,
                    lang,
                    &lock_snips,
                    &content,
                    fn_span.start,
                );
                for ul in unverified {
                    let rule_msg = format!(
                        "[UNVERIFIED_BUSINESS_RULE] {}::{} line {}: literal `{}` (`{}`) is not backed by locked Spec constants or named module constants.",
                        norm, fn_span.name, ul.line, ul.literal, ul.code_line
                    );
                    unverified_business_rules.push(rule_msg.clone());
                    violations.push(CodeViolation {
                        rule_id: "UNVERIFIED_BUSINESS_RULE".to_string(),
                        severity: "error".to_string(),
                        file: norm.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(ul.line),
                        message: rule_msg,
                        remediation: "Confirm the business rule with the user, document it in `Constants` of docs/specs/, or update code to match Spec Lock.".to_string(),
                    });
                }
            }

            // CALLER_SIGNATURE_BREAKAGE across repository callers
            let caller_breaks = check_caller_signature_breakages(repo_path, &norm, fn_span, lang);
            if !caller_breaks.is_empty() {
                highest_risk = "HIGH".to_string();
                violations.extend(caller_breaks);
            }

            // UNLOADED_BOUND_SKILL_ADVISORY (non-blocking warning if bound skills exist for this function and none was loaded)
            if let Some(ref smap) = skill_map
                && let Some(fn_map) = smap.functions.iter().find(|fm| {
                    let fm_clean = fm.symbol.strip_prefix("FUNC:").unwrap_or(&fm.symbol);
                    let fm_short = fm_clean.split('.').next_back().unwrap_or(fm_clean);
                    fm_clean == fn_span.name || fm_short == short
                })
                && !fn_map.bound_skills.is_empty()
            {
                let any_loaded = fn_map.bound_skills.iter().any(|b| {
                    session
                        .active_read_skills
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&b.skill_id))
                });
                if !any_loaded {
                    let summaries: Vec<String> = fn_map
                        .bound_skills
                        .iter()
                        .map(|b| format!("{} ({})", b.skill_id, b.description))
                        .collect();
                    violations.push(CodeViolation {
                        rule_id: "UNLOADED_BOUND_SKILL_ADVISORY".to_string(),
                        severity: "warning".to_string(),
                        file: norm.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(fn_span.start),
                        message: format!(
                            "Function '{}' has bound skill(s) not yet loaded in this session: {}",
                            fn_span.name,
                            summaries.join("; ")
                        ),
                        remediation: "Run `proven skill show <skill_id>` if your current task touches this skill's domain.".to_string(),
                    });
                }
            }
        }

        // 4. AI_SHORTCUT_ANTIPATTERN
        if cfg.gate.forbid_ai_shortcuts && !is_test_file_path(&norm) {
            violations.extend(check_ai_shortcuts(&norm, &content, lang));
        }
    }

    let has_errors = violations.iter().any(|v| v.severity == "error")
        || !unverified_business_rules.is_empty();

    let report = CodeCheckReport {
        status: if has_errors {
            "violations_found".to_string()
        } else {
            "success".to_string()
        },
        passed: !has_errors,
        risk_tier: highest_risk,
        checked_files,
        violations,
        unverified_business_rules,
    };

    if !report.passed {
        let error_violations: Vec<&CodeViolation> = report
            .violations
            .iter()
            .filter(|v| v.severity == "error")
            .collect();
        let first_err = error_violations.first();
        let first_file = first_err
            .map(|v| v.file.as_str())
            .or_else(|| report.checked_files.first().map(String::as_str));
        let first_sym = first_err.and_then(|v| v.symbol.as_deref());
        let rule_ids: Vec<&str> = error_violations
            .iter()
            .map(|v| v.rule_id.as_str())
            .collect();
        let err_count = error_violations
            .len()
            .max(report.unverified_business_rules.len());
        let first_msg = first_err
            .map(|v| v.message.as_str())
            .or_else(|| report.unverified_business_rules.first().map(String::as_str))
            .unwrap_or("code check failed");
        let detail = format!(
            "CodeGuard caught {} error violation(s) across {} checked file(s): {}",
            err_count,
            report.checked_files.len(),
            first_msg
        );
        crate::audit::record_audit_event(
            repo_path,
            "CODE_GUARD_CATCH",
            first_file,
            first_sym,
            detail,
            Some(serde_json::json!({
                "risk_tier": report.risk_tier,
                "error_count": error_violations.len(),
                "rule_ids": rule_ids,
                "checked_files": report.checked_files,
            })),
        );
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_spec_returns_raises_guards_cases_and_audit_catch() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("docs/specs/src")).expect("mkdir specs");

        fs::write(
            repo.join("docs/specs/src/billing.py.spec.md"),
            r#"# Module Spec: `src/billing.py`
- **Domain**: Billing

## FUNC:compute_fee
- **Signature**: `def compute_fee(amount: int) -> int`
- **Intent**: Compute fee with cap
- **Inputs**:
  - `amount: int` — order amount
- **Output & Errors**:
  - **Returns**: `int` fee capped at 500
  - **Raises**: `ValueError` if amount > 10000
- **Guards**: amount <= 10000
- **Constants**: none
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `(100) -> 25`
"#,
        )
        .expect("write spec");

        fs::write(
            repo.join("src/billing.py"),
            r#"def compute_fee(amount: int) -> int:
    if amount > 10000:
        raise ValueError("too high")
    return min(500, 25)
"#,
        )
        .expect("write billing");

        let ok_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(ok_report.passed, "expected pass, got {:?}", ok_report.violations);

        // Now add an unverified magic number 777 so CodeGuard fails and logs CODE_GUARD_CATCH
        fs::write(
            repo.join("src/billing.py"),
            r#"def compute_fee(amount: int) -> int:
    if amount > 10000:
        raise ValueError("too high")
    return 777
"#,
        )
        .expect("write bad billing");

        let fail_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(!fail_report.passed);
        let events = crate::audit::read_audit_events(repo, Some("CODE_GUARD_CATCH"), None, None);
        assert_eq!(events.len(), 1, "expected 1 CODE_GUARD_CATCH event: {:?}", events);
    }
}
