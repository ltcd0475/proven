use crate::ast_graph::{
    detect_language_for_ext, is_test_file_path, parse_source_content, read_bounded_source_file,
    sanitize_repo_relative_path, suggest_test_file,
};
use crate::blueprint::{assess_file_risk_tier, generate_blueprint, is_non_code_or_doc_path};
use crate::code_guard::check_code_files;
use crate::config::{
    ProvenConfig, SessionState, glob_matches, normalize_rel_path, normalized_ast_sha256,
    now_utc_iso8601, proven_dot_dir, proven_specs_dir, sha256_hex,
};
use crate::models::SpecLockEntry;
use crate::skill_graph::record_learned_skill_binding;
use crate::spec_manager::{
    auto_capture_gradual_spec, compute_contract_sha256, load_module_spec,
    load_snapshots_for_source, parse_spec_markdown, record_spec_snapshot, source_file_from_spec,
    spec_file_for_source,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutcome {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout_json: Option<Value>,
    #[serde(default)]
    pub stderr_msg: Option<String>,
}

fn resolve_hook_rel_path(repo_path: &Path, raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate_path = Path::new(trimmed);
    let rel_candidate = if candidate_path.is_absolute() {
        if let Ok(stripped) = candidate_path.strip_prefix(repo_path) {
            stripped.to_string_lossy().replace('\\', "/")
        } else if let (Ok(canon_repo), Ok(canon_cand)) =
            (repo_path.canonicalize(), candidate_path.canonicalize())
        {
            canon_cand
                .strip_prefix(&canon_repo)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/")
        } else {
            return None;
        }
    } else {
        trimmed.replace('\\', "/")
    };

    sanitize_repo_relative_path(repo_path, &rel_candidate)
}

#[derive(Debug, Clone, Default)]
struct HookInputFields {
    tool_name: String,
    raw_file: String,
    proposed: Option<String>,
    is_full_file: bool,
    read_range: Option<(usize, usize)>,
    shell_command: Option<String>,
    agent_role: Option<String>,
}

fn parse_usize_json(v: &Value) -> Option<usize> {
    v.as_u64()
        .map(|n| n as usize)
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<usize>().ok()))
}

fn extract_hook_fields(stdin_payload: &str) -> HookInputFields {
    let env_role = std::env::var("PROVEN_AGENT_ROLE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !matches!(s.as_str(), "single" | "default" | "none"));

    let Ok(val) = serde_json::from_str::<Value>(stdin_payload) else {
        return HookInputFields {
            agent_role: env_role,
            ..HookInputFields::default()
        };
    };
    let tool_name = val["tool_name"]
        .as_str()
        .or_else(|| val["hook_event_name"].as_str())
        .or_else(|| val["event"].as_str())
        .unwrap_or("")
        .to_string();

    let raw_file = val["tool_input"]["file_path"]
        .as_str()
        .or_else(|| val["tool_input"]["path"].as_str())
        .or_else(|| val["tool_input"]["target_file"].as_str())
        .or_else(|| val["file_path"].as_str())
        .or_else(|| val["path"].as_str())
        .or_else(|| val["edits"][0]["file_path"].as_str())
        .unwrap_or("")
        .to_string();

    let (proposed, is_full_file) = if let Some(c) = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["content"].as_str())
    {
        (Some(c.to_string()), true)
    } else if let Some(ns) = val["tool_input"]["new_string"]
        .as_str()
        .or_else(|| val["tool_input"]["new_text"].as_str())
        .or_else(|| val["new_string"].as_str())
    {
        (Some(ns.to_string()), false)
    } else {
        (None, false)
    };

    let offset_opt = parse_usize_json(&val["tool_input"]["offset"])
        .or_else(|| parse_usize_json(&val["offset"]));
    let limit_opt = parse_usize_json(&val["tool_input"]["limit"])
        .or_else(|| parse_usize_json(&val["limit"]));
    let start_opt = parse_usize_json(&val["tool_input"]["start_line"])
        .or_else(|| parse_usize_json(&val["tool_input"]["StartLine"]))
        .or_else(|| parse_usize_json(&val["start_line"]))
        .or_else(|| parse_usize_json(&val["StartLine"]));
    let end_opt = parse_usize_json(&val["tool_input"]["end_line"])
        .or_else(|| parse_usize_json(&val["tool_input"]["EndLine"]))
        .or_else(|| parse_usize_json(&val["end_line"]))
        .or_else(|| parse_usize_json(&val["EndLine"]));

    let read_range = match (offset_opt, limit_opt) {
        (Some(off), Some(lim)) if lim > 0 => {
            let s = off.max(1);
            let e = s.saturating_add(lim.saturating_sub(1));
            Some((s, e))
        }
        (Some(off), None) => Some((off.max(1), usize::MAX)),
        (None, Some(lim)) if lim > 0 => Some((1, lim)),
        _ => match (start_opt, end_opt) {
            (Some(s), Some(e)) => Some((s.max(1), e.max(s.max(1)))),
            (Some(s), None) => Some((s.max(1), usize::MAX)),
            (None, Some(e)) => Some((1, e.max(1))),
            (None, None) => None,
        },
    };

    let shell_command = val["tool_input"]["command"]
        .as_str()
        .or_else(|| val["tool_input"]["cmd"].as_str())
        .or_else(|| val["command"].as_str())
        .or_else(|| val["cmd"].as_str())
        .map(ToString::to_string);

    let payload_role = val["agent_role"]
        .as_str()
        .or_else(|| val["tool_input"]["agent_role"].as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !matches!(s.as_str(), "single" | "default" | "none"));

    HookInputFields {
        tool_name,
        raw_file,
        proposed,
        is_full_file,
        read_range,
        shell_command,
        agent_role: env_role.or(payload_role),
    }
}

#[derive(Debug, Clone)]
struct StatePathMatch {
    abs_path: PathBuf,
    display_path: String,
    is_spec_doc: bool,
    source_rel_for_spec: Option<String>,
    is_governed_state: bool,
}

fn canonicalize_with_tail(raw_path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in raw_path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut probe = normalized.as_path();
    let mut tail_rev: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        let Some(parent) = probe.parent() else {
            break;
        };
        tail_rev.push(name.to_os_string());
        if parent == probe {
            break;
        }
        probe = parent;
    }

    let mut base = if probe.exists() {
        probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf())
    } else {
        probe.to_path_buf()
    };
    for part in tail_rev.into_iter().rev() {
        base.push(part);
    }
    base
}

fn classify_state_path(
    repo_path: &Path,
    cfg: &ProvenConfig,
    raw_path: &str,
) -> Option<StatePathMatch> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate_raw = Path::new(trimmed);
    let abs_raw = if candidate_raw.is_absolute() {
        candidate_raw.to_path_buf()
    } else {
        repo_path.join(candidate_raw)
    };
    let canon_cand = canonicalize_with_tail(&abs_raw);

    let specs_root = canonicalize_with_tail(&proven_specs_dir(repo_path, cfg));
    if let Ok(rel_in_specs) = canon_cand.strip_prefix(&specs_root) {
        let rel_norm = normalize_rel_path(&rel_in_specs.to_string_lossy());
        let is_snapshot = rel_norm == ".snapshots" || rel_norm.starts_with(".snapshots/");
        let is_spec_doc = !is_snapshot && rel_norm.ends_with(".spec.md");
        let source_rel_for_spec = if is_spec_doc {
            rel_norm
                .strip_suffix(".spec.md")
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let display_path = if let Some(rel) = resolve_hook_rel_path(repo_path, trimmed) {
            rel
        } else {
            canon_cand.to_string_lossy().replace('\\', "/")
        };
        return Some(StatePathMatch {
            abs_path: canon_cand,
            display_path,
            is_spec_doc,
            source_rel_for_spec,
            is_governed_state: true,
        });
    }

    let dot_root = canonicalize_with_tail(&proven_dot_dir(repo_path));
    if canon_cand.starts_with(&dot_root) {
        let display_path = if let Some(rel) = resolve_hook_rel_path(repo_path, trimmed) {
            rel
        } else {
            canon_cand.to_string_lossy().replace('\\', "/")
        };
        return Some(StatePathMatch {
            abs_path: canon_cand,
            display_path,
            is_spec_doc: false,
            source_rel_for_spec: None,
            is_governed_state: true,
        });
    }

    None
}

fn is_architect_allowed_path(
    rel_file: &str,
    is_spec_doc: bool,
    is_governed_state: bool,
) -> bool {
    if is_spec_doc || is_governed_state {
        return true;
    }
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    lower == "docs"
        || lower.starts_with("docs/")
        || lower == "proven.toml"
        || lower == ".env.example"
        || lower.ends_with("/.env.example")
        || lower == ".agents/skills"
        || lower.starts_with(".agents/skills/")
        || lower == "factory.md"
        || lower == "readme.md"
        || lower.ends_with("/readme.md")
}

#[allow(clippy::too_many_arguments)]
fn enforce_agent_role_firewall(
    repo_path: &Path,
    role: &str,
    rel_file: &str,
    is_read: bool,
    is_write: bool,
    is_spec_doc: bool,
    is_governed_state: bool,
    is_test_doc: bool,
    is_skill_doc: bool,
    is_non_code_doc: bool,
) -> Option<HookOutcome> {
    let block = |reason: String| -> HookOutcome {
        crate::audit::record_audit_event_with_role(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            Some(role),
            Some(rel_file),
            None,
            &reason,
            Some(json!({
                "tool_action": if is_write { "write" } else if is_read { "read" } else { "access" },
                "is_spec_doc": is_spec_doc,
                "is_test_doc": is_test_doc,
            })),
        );
        HookOutcome {
            exit_code: 2,
            stdout_json: Some(json!({
                "decision": "block",
                "code": "ROLE_FIREWALL_VIOLATION",
                "role": role,
                "reason": reason,
            })),
            stderr_msg: Some(reason),
        }
    };

    match role {
        "architect" | "planner" => {
            if is_write && !is_architect_allowed_path(rel_file, is_spec_doc, is_governed_state) {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Architect/Planner may only write specs (`docs/specs/**`), `docs/**`, `proven.toml`, `.env.example`, `.agents/skills/**`, `FACTORY.md`, `README.md`, or `PROVEN_STATE_DIR`; blocked write to `{}`.",
                    role, rel_file
                )));
            }
        }
        "coder" | "worker" => {
            if is_write && (is_spec_doc || is_test_doc || is_governed_state) {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Coder/Worker may not tamper with specs, tests, or governed state (`{}`); hand off spec/test changes to Architect or Verifier.",
                    role, rel_file
                )));
            }
        }
        "verifier_blind" => {
            if is_read
                && !is_spec_doc
                && !is_governed_state
                && !is_test_doc
                && !is_skill_doc
                && !is_non_code_doc
            {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot read production source `{}` during Spec-First Phase A. Read `docs/specs/**` or use `proven context --blind`.",
                    rel_file
                )));
            }
            if is_write && !is_test_doc {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`verifier_blind`): Verifier may only write test files; blocked write to `{}`.",
                    rel_file
                )));
            }
        }
        "verifier" if is_write && !is_test_doc => {
            return Some(block(format!(
                "PROVEN ROLE FIREWALL (`verifier`): Verifier may only write test files; blocked write to `{}`.",
                rel_file
            )));
        }
        _ => {}
    }

    None
}

fn split_shell_tokens(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = seg.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && let Some(&next) = chars.peek() {
                cur.push(next);
                chars.next();
                continue;
            }
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                cur.push(ch);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            cur.push(ch);
            i += 1;
        } else {
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
                cur.push(ch);
                i += 1;
                continue;
            }
            if ch == ';' || ch == '\n' || ch == '|' {
                segments.push(std::mem::take(&mut cur));
                if ch == '|' && chars.get(i + 1) == Some(&'|') {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if ch == '&' && chars.get(i + 1) == Some(&'&') {
                segments.push(std::mem::take(&mut cur));
                i += 2;
                continue;
            }
            cur.push(ch);
            i += 1;
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    segments
}

fn is_allowed_blind_shell_path(repo_path: &Path, cfg: &ProvenConfig, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return true;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let Some(rel) = resolve_hook_rel_path(repo_path, cleaned) else {
        return false;
    };
    let lower = rel.to_ascii_lowercase();
    let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
    is_test_file_path(&rel)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
        || lower.starts_with(&specs_prefix)
        || lower == specs_prefix.trim_end_matches('/')
        || lower.starts_with(".agents/skills/")
        || lower == ".agents/skills"
        || lower == "readme.md"
        || lower == "factory.md"
}

fn is_test_target_shell_path(repo_path: &Path, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    let norm = resolve_hook_rel_path(repo_path, cleaned)
        .unwrap_or_else(|| normalize_rel_path(cleaned));
    let lower = norm.to_ascii_lowercase();
    is_test_file_path(&norm)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
}

fn is_spec_or_test_for_coder(repo_path: &Path, cfg: &ProvenConfig, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let norm = resolve_hook_rel_path(repo_path, cleaned)
        .unwrap_or_else(|| normalize_rel_path(cleaned));
    let lower = norm.to_ascii_lowercase();
    let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
    lower.ends_with(".spec.md")
        || lower.starts_with(&specs_prefix)
        || lower.starts_with("docs/specs/")
        || is_test_target_shell_path(repo_path, cleaned)
}

fn extract_shell_redirect_targets(seg: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let tokens = split_shell_tokens(seg);
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" {
            if let Some(next) = tokens.get(i + 1) {
                targets.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = t.strip_prefix(">>").or_else(|| t.strip_prefix('>'))
            && !rest.is_empty()
            && !rest.starts_with('&')
        {
            targets.push(rest.to_string());
        } else if t.eq_ignore_ascii_case("tee") {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                }
            }
        } else if matches!(
            t.to_ascii_lowercase().as_str(),
            "set-content" | "out-file" | "add-content" | "sc"
        ) {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                    break;
                }
            }
        } else if matches!(t.to_ascii_lowercase().as_str(), "cp" | "mv" | "copy" | "move") {
            let non_flags: Vec<&String> = tokens
                .iter()
                .skip(i + 1)
                .filter(|x| !x.starts_with('-'))
                .collect();
            if let Some(last) = non_flags.last() {
                targets.push((*last).clone());
            }
        } else if matches!(t.to_ascii_lowercase().as_str(), "rm" | "del" | "remove-item" | "touch") {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                }
            }
        } else if t.eq_ignore_ascii_case("sed") && tokens.iter().any(|x| x == "-i" || x.starts_with("-i")) {
            let non_flags: Vec<&String> = tokens
                .iter()
                .skip(i + 1)
                .filter(|x| !x.starts_with('-'))
                .collect();
            if non_flags.len() >= 2 {
                for f in non_flags.into_iter().skip(1) {
                    targets.push(f.clone());
                }
            }
        }
        i += 1;
    }
    targets
}

fn enforce_bash_role_firewall(
    repo_path: &Path,
    cfg: &ProvenConfig,
    role: &str,
    cmd: &str,
) -> Option<HookOutcome> {
    let block = |reason: String| -> HookOutcome {
        crate::audit::record_audit_event_with_role(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            Some(role),
            None,
            None,
            &reason,
            Some(json!({ "tool": "Bash", "command": cmd })),
        );
        HookOutcome {
            exit_code: 2,
            stdout_json: Some(json!({
                "decision": "block",
                "code": "ROLE_FIREWALL_VIOLATION",
                "role": role,
                "reason": reason,
            })),
            stderr_msg: Some(reason),
        }
    };

    let segments = split_shell_segments(cmd);
    for (seg_idx, seg) in segments.iter().enumerate() {
        let tokens = split_shell_tokens(seg);
        if tokens.is_empty() {
            continue;
        }
        let cmd_base = tokens[0]
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&tokens[0])
            .trim_end_matches(".exe")
            .trim_end_matches(".cmd")
            .trim_end_matches(".bat")
            .to_ascii_lowercase();

        // 1. Block forbidden `proven` CLI governance subcommands
        if cmd_base == "proven" {
            let sub1 = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let has_allow_breaking = tokens.iter().any(|t| t == "--allow-breaking");
            match role {
                "coder" | "worker" => {
                    if (sub1 == "spec" && sub2 == "upsert")
                        || (sub1 == "test" && sub2 == "unbind")
                        || (sub1 == "doctor" && matches!(sub2.as_str(), "migrate" | "archive"))
                    {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`{}`): Coder/Worker cannot invoke `proven {} {}` via shell.",
                            role, sub1, sub2
                        )));
                    }
                }
                "verifier" => {
                    if (sub1 == "spec" && sub2 == "upsert" && has_allow_breaking)
                        || (sub1 == "doctor" && matches!(sub2.as_str(), "migrate" | "archive"))
                    {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`verifier`): Verifier cannot invoke `proven {} {}` via shell.",
                            sub1, sub2
                        )));
                    }
                }
                "verifier_blind"
                    if (sub1 == "spec" && sub2 == "upsert")
                        || (sub1 == "test" && sub2 == "unbind")
                        || (sub1 == "doctor"
                            && matches!(sub2.as_str(), "migrate" | "archive")) =>
                {
                    return Some(block(format!(
                        "PROVEN ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot invoke `proven {} {}` via shell.",
                        sub1, sub2
                    )));
                }
                _ => {}
            }
        }

        // 2. Check shell writes/mutations per role
        let write_targets = extract_shell_redirect_targets(seg);
        for target in &write_targets {
            if matches!(target.as_str(), "/dev/null" | "NUL" | "nul" | "&1" | "&2") {
                continue;
            }
            match role {
                "verifier_blind" | "verifier" => {
                    if !is_test_target_shell_path(repo_path, target) {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Verifier may only write test files (`tests/**`).",
                            role, target
                        )));
                    }
                }
                "coder" | "worker" => {
                    if is_spec_or_test_for_coder(repo_path, cfg, target) {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Coder/Worker cannot modify specs or tests.",
                            role, target
                        )));
                    }
                }
                "architect" | "planner" => {
                    let state_m = classify_state_path(repo_path, cfg, target);
                    let is_spec_doc = state_m.as_ref().is_some_and(|m| m.is_spec_doc)
                        || target.to_ascii_lowercase().ends_with(".spec.md");
                    let is_gov = state_m.as_ref().is_some_and(|m| m.is_governed_state);
                    let rel_disp = resolve_hook_rel_path(repo_path, target)
                        .unwrap_or_else(|| normalize_rel_path(target));
                    if !is_architect_allowed_path(&rel_disp, is_spec_doc, is_gov) {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`{}`): Shell write to `{}` blocked outside Architect allowlist.",
                            role, target
                        )));
                    }
                }
                _ => {}
            }
        }

        // 3. Inline python/node/powershell file mutations or reads
        let is_python_inline = matches!(cmd_base.as_str(), "python" | "python3" | "py")
            && tokens.iter().any(|t| t == "-c");
        if is_python_inline {
            let lower_seg = seg.to_ascii_lowercase();
            let has_file_io = lower_seg.contains("open(")
                || lower_seg.contains("read_text")
                || lower_seg.contains("read_bytes")
                || lower_seg.contains("write_text")
                || lower_seg.contains("write_bytes")
                || lower_seg.contains("os.walk")
                || lower_seg.contains("glob.");
            if role == "verifier_blind" && has_file_io {
                // Only allow if it strictly does not reference production paths or only reads allowed paths
                let touches_allowed_only = (lower_seg.contains("tests/")
                    || lower_seg.contains("docs/specs/"))
                    && !lower_seg.contains("src/")
                    && !lower_seg.contains("app/")
                    && !lower_seg.contains("lib/");
                if !touches_allowed_only {
                    return Some(block(
                        "PROVEN ROLE FIREWALL (`verifier_blind`): Inline `python -c` file I/O is blocked in blind verification mode."
                            .to_string(),
                    ));
                }
            }
            if matches!(role, "coder" | "worker")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("tests/")
                    || lower_seg.contains("docs/specs/")
                    || lower_seg.contains(".spec.md"))
            {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Inline `python -c` write to specs/tests is blocked.",
                    role
                )));
            }
            if matches!(role, "verifier")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("src/")
                    || lower_seg.contains("app/")
                    || lower_seg.contains("lib/")
                    || lower_seg.contains(".spec.md"))
            {
                return Some(block(
                    "PROVEN ROLE FIREWALL (`verifier`): Inline `python -c` write to production/spec files is blocked."
                        .to_string(),
                ));
            }
            if matches!(role, "architect" | "planner")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("src/")
                    || lower_seg.contains("app/")
                    || lower_seg.contains("lib/")
                    || lower_seg.contains("tests/"))
            {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Inline `python -c` write to production/test files is blocked.",
                    role
                )));
            }
        }

        // 4. Verifier Blind read/search/print firewall
        if role == "verifier_blind" {
            let is_git_inspect = cmd_base == "git"
                && tokens
                    .get(1)
                    .is_some_and(|s| matches!(s.as_str(), "show" | "diff"));
            if is_git_inspect {
                let path_args: Vec<&String> = tokens
                    .iter()
                    .skip(2)
                    .filter(|t| !t.starts_with('-') && *t != "--")
                    .collect();
                let all_allowed = !path_args.is_empty()
                    && path_args
                        .iter()
                        .all(|p| is_allowed_blind_shell_path(repo_path, cfg, p));
                if !all_allowed {
                    return Some(block(format!(
                        "PROVEN ROLE FIREWALL (`verifier_blind`): `git {}` may reveal production source code; only `tests/**` or `docs/specs/**` paths are permitted.",
                        tokens.get(1).map(String::as_str).unwrap_or("diff")
                    )));
                }
            }

            let is_read_cmd = matches!(
                cmd_base.as_str(),
                "cat"
                    | "get-content"
                    | "gc"
                    | "type"
                    | "head"
                    | "tail"
                    | "sed"
                    | "awk"
                    | "less"
                    | "more"
                    | "rg"
                    | "grep"
                    | "select-string"
                    | "sls"
                    | "find"
                    | "bat"
            );
            if is_read_cmd {
                let is_search_tool =
                    matches!(cmd_base.as_str(), "rg" | "grep" | "select-string" | "sls" | "find");
                let is_head_or_tail = matches!(cmd_base.as_str(), "head" | "tail");
                let mut positional_args: Vec<&str> = Vec::new();
                let mut explicit_path_args: Vec<&str> = Vec::new();
                let mut has_explicit_pattern = false;

                enum NextArgKind {
                    None,
                    Skip,
                    SkipIfNumeric,
                    ExplicitPath,
                }
                let mut next_kind = NextArgKind::None;

                for t in tokens.iter().skip(1) {
                    match next_kind {
                        NextArgKind::Skip => {
                            next_kind = NextArgKind::None;
                            continue;
                        }
                        NextArgKind::SkipIfNumeric => {
                            next_kind = NextArgKind::None;
                            let trimmed = t.trim_start_matches(['+', '-']);
                            if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
                                continue;
                            }
                        }
                        NextArgKind::ExplicitPath => {
                            next_kind = NextArgKind::None;
                            explicit_path_args.push(t.as_str());
                            continue;
                        }
                        NextArgKind::None => {}
                    }

                    if matches!(t.as_str(), ">" | ">>" | "1>" | "1>>" | "2>") {
                        next_kind = NextArgKind::Skip;
                        continue;
                    }
                    if t.starts_with('>') {
                        continue;
                    }

                    if t.starts_with('-') {
                        let t_l = t.to_ascii_lowercase();

                        // Handle embedded path flags: -Path:..., -LiteralPath=..., --file=..., -File:..., -f<path>
                        if let Some(val) = t_l
                            .strip_prefix("-path:")
                            .or_else(|| t_l.strip_prefix("-path="))
                            .or_else(|| t_l.strip_prefix("-literalpath:"))
                            .or_else(|| t_l.strip_prefix("-literalpath="))
                            .or_else(|| t_l.strip_prefix("--file="))
                            .or_else(|| t_l.strip_prefix("-file:"))
                            .or_else(|| t_l.strip_prefix("-file="))
                        {
                            let orig_val = &t[t.len() - val.len()..];
                            if !orig_val.is_empty() {
                                explicit_path_args.push(orig_val);
                            }
                            if t_l.starts_with("--file=") || t_l.starts_with("-file") {
                                has_explicit_pattern = true;
                            }
                            continue;
                        }
                        if t.starts_with("-f") && t.len() > 2 && !t_l.starts_with("-file") {
                            explicit_path_args.push(&t[2..]);
                            has_explicit_pattern = true;
                            continue;
                        }

                        // Next token is ALWAYS a file path (never skipped!)
                        if matches!(
                            t_l.as_str(),
                            "-path" | "-literalpath" | "-file" | "--file" | "-f"
                        ) {
                            next_kind = NextArgKind::ExplicitPath;
                            if matches!(t_l.as_str(), "-file" | "--file" | "-f") {
                                has_explicit_pattern = true;
                            }
                            continue;
                        }

                        // Pattern flags
                        if t_l.starts_with("-e=")
                            || t_l.starts_with("--regexp=")
                            || t_l.starts_with("-pattern:")
                            || t_l.starts_with("-pattern=")
                        {
                            has_explicit_pattern = true;
                            continue;
                        }
                        if matches!(t_l.as_str(), "-e" | "--regexp" | "-pattern") {
                            has_explicit_pattern = true;
                            next_kind = NextArgKind::Skip;
                            continue;
                        }

                        // Count flags: -n / -c / --lines / --bytes ONLY take numeric arg on head/tail
                        if is_head_or_tail
                            && matches!(t_l.as_str(), "-n" | "-c" | "--lines" | "--bytes")
                        {
                            next_kind = NextArgKind::SkipIfNumeric;
                            continue;
                        }

                        if matches!(t_l.as_str(), "-a" | "-b" | "-c" | "-totalcount" | "-tail")
                            && !is_head_or_tail
                        {
                            next_kind = NextArgKind::SkipIfNumeric;
                            continue;
                        }

                        if matches!(t_l.as_str(), "-g" | "--glob" | "-t" | "--type") {
                            next_kind = NextArgKind::Skip;
                        }
                        continue;
                    }

                    positional_args.push(t.as_str());
                }

                let mut path_candidates: Vec<&str> = explicit_path_args;

                // For search tools (`rg`/`grep`/`sls`), first positional arg is pattern unless it's `find` or `-e`/`-f`/`-Pattern` was passed
                if is_search_tool && cmd_base != "find" {
                    if has_explicit_pattern {
                        path_candidates.extend(positional_args);
                    } else if positional_args.len() > 1 {
                        path_candidates.extend(positional_args[1..].iter().copied());
                    } else if seg_idx == 0 && path_candidates.is_empty() {
                        // Standalone `rg pattern` with no path searches `.` (including src/) -> block!
                        path_candidates.push(".");
                    }
                } else if matches!(cmd_base.as_str(), "sed" | "awk") {
                    if has_explicit_pattern {
                        path_candidates.extend(positional_args);
                    } else if positional_args.len() > 1 {
                        path_candidates.extend(positional_args[1..].iter().copied());
                    }
                } else {
                    path_candidates.extend(positional_args);
                }

                for cand in path_candidates {
                    if !is_allowed_blind_shell_path(repo_path, cfg, cand) {
                        return Some(block(format!(
                            "PROVEN ROLE FIREWALL (`verifier_blind`): Shell command `{}` targeting `{}` is blocked in blind verification mode.",
                            cmd_base, cand
                        )));
                    }
                }
            }
        }
    }

    None
}

fn is_raw_test_runner_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    if lower.contains("proven")
        || lower.contains("verify_runtime_proof")
        || lower.contains("run_arena")
        || lower.contains("selftest")
    {
        return false;
    }

    for seg in lower.split([';', '|', '&', '\n']) {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        for (i, tok) in tokens.iter().enumerate() {
            let base = tok
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(tok)
                .trim_end_matches(".exe")
                .trim_end_matches(".cmd")
                .trim_end_matches(".bat");
            if matches!(base, "pytest" | "py.test" | "vitest" | "jest") {
                return true;
            }
            if matches!(base, "cargo" | "go" | "dotnet" | "mvn" | "gradle" | "gradlew")
                && tokens.get(i + 1) == Some(&"test")
            {
                return true;
            }
            if matches!(base, "node" | "tsx")
                && tokens[i + 1..].contains(&"--test")
            {
                return true;
            }
            if matches!(base, "python" | "python3" | "py")
                && tokens.get(i + 1) == Some(&"-m")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "unittest"))
            {
                return true;
            }
            if base == "uv"
                && tokens.get(i + 1) == Some(&"run")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "py.test"))
            {
                return true;
            }
        }
    }
    false
}

fn extract_proposed_full_test_content(
    repo_path: &Path,
    rel_file: &str,
    stdin_payload: &str,
) -> Option<String> {
    let val = serde_json::from_str::<Value>(stdin_payload).ok()?;
    if let Some(c) = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["content"].as_str())
    {
        return Some(c.to_string());
    }
    let abs_p = repo_path.join(rel_file);
    let mut disk = read_bounded_source_file(&abs_p)?;
    if let (Some(old_s), Some(new_s)) = (
        val["tool_input"]["old_string"]
            .as_str()
            .or_else(|| val["tool_input"]["old_text"].as_str())
            .or_else(|| val["old_string"].as_str()),
        val["tool_input"]["new_string"]
            .as_str()
            .or_else(|| val["tool_input"]["new_text"].as_str())
            .or_else(|| val["new_string"].as_str()),
    ) && disk.contains(old_s)
    {
        disk = disk.replacen(old_s, new_s, 1);
        return Some(disk);
    }
    if let Some(edits) = val["tool_input"]["edits"]
        .as_array()
        .or_else(|| val["edits"].as_array())
    {
        let mut applied = false;
        for ed in edits {
            if let (Some(old_s), Some(new_s)) = (
                ed["old_string"].as_str().or_else(|| ed["old_text"].as_str()),
                ed["new_string"].as_str().or_else(|| ed["new_text"].as_str()),
            ) && disk.contains(old_s)
            {
                disk = disk.replacen(old_s, new_s, 1);
                applied = true;
            }
        }
        if applied {
            return Some(disk);
        }
    }
    None
}

fn is_high_risk_configured_path(cfg: &ProvenConfig, rel_file: &str) -> bool {
    cfg.gate
        .high_risk_paths
        .iter()
        .any(|pat| glob_matches(pat, rel_file))
}

fn is_skill_or_rule_file(rel_file: &str) -> Option<String> {
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with("/skill.md") || lower == "skill.md" {
        let skill_dir = Path::new(&norm)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("skill")
            .to_lowercase();
        if skill_dir != "proven" {
            return Some(skill_dir);
        }
    } else if lower.starts_with(".cursor/rules/") && (lower.ends_with(".mdc") || lower.ends_with(".md"))
    {
        let stem = Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_lowercase();
        return Some(stem);
    } else if lower == "claude.md" || lower == "agents.md" {
        return Some(lower.trim_end_matches(".md").to_string());
    }
    None
}

fn format_blueprint_brief(bp: &crate::models::CodeBlueprint) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "[PROVEN BLUEPRINT | {} | risk={}]",
        bp.target_file, bp.risk_tier
    ));
    lines.push(format!(
        "Spec file: `{}` (exists={})",
        bp.spec_file, bp.spec_exists
    ));
    if !bp.applicable_layer_rules.is_empty() {
        lines.push(format!("Layer rules: {}", bp.applicable_layer_rules.join(" | ")));
    }
    if !bp.sibling_archetype.common_guards.is_empty() {
        lines.push(format!(
            "Mandatory Sibling Guards: {}",
            bp.sibling_archetype.common_guards.join(", ")
        ));
    }
    if let Some(ref ret) = bp.sibling_archetype.common_return_style {
        lines.push(format!("Module Return Style: {}", ret));
    }
    if !bp.allowed_env_keys.is_empty() {
        lines.push(format!(
            "Allowed .env.example Keys: {}",
            bp.allowed_env_keys.join(", ")
        ));
    }
    if !bp.skill_map.all_skills_summary.is_empty() {
        lines.push("File Skill Union Summary (applies_to):".to_string());
        for sk in &bp.skill_map.all_skills_summary {
            let scope_disp = if sk.applies_to.is_empty() {
                "*".to_string()
            } else {
                sk.applies_to.join(", ")
            };
            lines.push(format!(
                "  - {} [{}]: {}",
                sk.skill_id, scope_disp, sk.description
            ));
        }
    }
    if !bp.skill_map.file_bound_skills.is_empty() {
        lines.push("File-Level Bound Skills (inherited by all functions):".to_string());
        for sk in &bp.skill_map.file_bound_skills {
            lines.push(format!("  - {}: {}", sk.skill_id, sk.description));
        }
    }
    if !bp.skill_map.file_suggested_skills.is_empty() {
        lines.push("Module/File Suggested Skills:".to_string());
        for sk in &bp.skill_map.file_suggested_skills {
            lines.push(format!(
                "  - [{}] {}: {} ({})",
                sk.scope,
                sk.skill_id,
                sk.description,
                sk.matched_reasons.join(", ")
            ));
        }
    }
    if !bp.skill_map.functions.is_empty() {
        lines.push("Function Skill Map:".to_string());
        for f_map in &bp.skill_map.functions {
            if f_map.bound_skills.is_empty() && f_map.suggested_skills.is_empty() {
                continue;
            }
            lines.push(format!("  [{}]", f_map.symbol));
            for b in &f_map.bound_skills {
                lines.push(format!(
                    "    * [BOUND | {}] {}: {} ({})",
                    b.scope,
                    b.skill_id,
                    b.description,
                    b.matched_reasons.join(", ")
                ));
            }
            for s in &f_map.suggested_skills {
                lines.push(format!(
                    "    * [SUGGESTED | {}] {}: {} ({})",
                    s.scope,
                    s.skill_id,
                    s.description,
                    s.matched_reasons.join(", ")
                ));
            }
        }
    }
    if !bp.skill_map.all_skills_summary.is_empty() {
        lines.push(
            "Tip: Run `proven skill show <skill_id>` to load 100% untruncated SKILL.md instructions for your current goal."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn format_read_blueprint_brief(
    repo_path: &Path,
    rel_file: &str,
    bp: &crate::models::CodeBlueprint,
    read_range: Option<(usize, usize)>,
) -> String {
    let mut out = format_blueprint_brief(bp);
    let abs = repo_path.join(rel_file);
    let Some(content) = read_bounded_source_file(&abs) else {
        return out;
    };
    let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return out;
    };

    let parsed = parse_source_content(&content, rel_file, lang);
    let matched_fns: Vec<&crate::models::FunctionSpan> = parsed
        .functions
        .iter()
        .filter(|f| {
            let short = f.name.split('.').next_back().unwrap_or(&f.name);
            if short.starts_with("test_") {
                return false;
            }
            if let Some((rs, re)) = read_range {
                f.end >= rs && f.start <= re
            } else {
                true
            }
        })
        .collect();

    if matched_fns.is_empty() {
        return out;
    }

    let snaps = load_snapshots_for_source(repo_path, rel_file);
    let test_store = crate::test_graph::load_test_graph_store(repo_path);
    let norm_rel = normalize_rel_path(rel_file);
    let expand_all = read_range.is_some() || matched_fns.len() <= 5;

    let mut card_lines = Vec::new();
    match read_range {
        Some((rs, re)) if re < usize::MAX => card_lines.push(format!(
            "\nInline Function Spec Cards (L{}-L{}, {} matched):",
            rs,
            re,
            matched_fns.len()
        )),
        Some((rs, _)) => card_lines.push(format!(
            "\nInline Function Spec Cards (from L{}, {} matched):",
            rs,
            matched_fns.len()
        )),
        None => card_lines.push(format!(
            "\nInline Function Spec Cards ({} functions, adaptive budget):",
            matched_fns.len()
        )),
    }

    for fn_span in &matched_fns {
        let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
        let ast_hash = normalized_ast_sha256(&fn_span.source, lang);
        let contract = bp.structured_specs.iter().find(|fc| {
            fc.symbol == fn_span.name || fc.symbol.split('.').next_back() == Some(short)
        });

        let latest_snap = snaps.iter().rev().find(|s| {
            let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
            c == short || c == fn_span.name
        });
        let latest_tb = test_store.bindings.iter().find(|tb| {
            normalize_rel_path(&tb.source_file) == norm_rel
                && crate::skill_graph::symbols_match(&tb.symbol_id, &fn_span.name)
        });

        let mut is_drift = false;
        let status_badge = if let Some(snap) = latest_snap
            && let Some(ref sealed) = snap.ast_sha256
            && sealed != &ast_hash
        {
            is_drift = true;
            format!(
                "[SPEC_DRIFT ({}->{})]",
                &sealed[..sealed.len().min(8)],
                &ast_hash[..ast_hash.len().min(8)]
            )
        } else if let Some(tb) = latest_tb
            && tb.ast_sha256 != ast_hash
        {
            is_drift = true;
            format!(
                "[SPEC_DRIFT ({}->{})]",
                &tb.ast_sha256[..tb.ast_sha256.len().min(8)],
                &ast_hash[..ast_hash.len().min(8)]
            )
        } else if latest_snap.is_some_and(|s| {
            s.verification_state == "TITANIUM_VERIFIED"
                && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
        }) || latest_tb.is_some_and(|tb| tb.proof_grade == "TITANIUM" && tb.ast_sha256 == ast_hash)
        {
            "[TITANIUM]".to_string()
        } else if latest_snap.is_some_and(|s| {
            s.verification_state == "SILVER_VERIFIED"
                && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
        }) || latest_tb.is_some_and(|tb| tb.proof_grade == "SILVER" && tb.ast_sha256 == ast_hash)
        {
            "[SILVER]".to_string()
        } else if contract.is_some_and(|c| c.is_legacy_unverified) {
            "[LEGACY_DRAFT]".to_string()
        } else if contract.is_some() {
            "[DRAFT_SPEC]".to_string()
        } else {
            "[UNSPECIFIED]".to_string()
        };

        let lessons = crate::memory_cls::GraphMemoryManager::get_pinned_lessons(
            repo_path,
            Some(&fn_span.function_id),
        );
        let expand_full = expand_all || is_drift || !lessons.is_empty();

        if expand_full {
            card_lines.push(format!(
                "  ### FUNC:{} (L{}-L{}) {}",
                fn_span.name, fn_span.start, fn_span.end, status_badge
            ));
            if let Some(c) = contract {
                if !c.intent.trim().is_empty() {
                    card_lines.push(format!("    Intent: {}", c.intent.trim()));
                }
                if !c.guards.is_empty() {
                    card_lines.push(format!("    Guards: {}", c.guards.join("; ")));
                }
                if !c.constants.is_empty() {
                    card_lines.push(format!("    Constants: {}", c.constants.join(", ")));
                }
                let inv = c.side_effects_and_invariants.trim();
                if !inv.is_empty() && !inv.eq_ignore_ascii_case("none") {
                    card_lines.push(format!("    Invariants: {}", inv));
                }
                if !c.canonical_cases.is_empty() {
                    let cases: Vec<&str> =
                        c.canonical_cases.iter().take(4).map(String::as_str).collect();
                    card_lines.push(format!("    Canonical Cases: {}", cases.join(" | ")));
                }
            } else {
                card_lines.push("    Spec: none (run `proven spec upsert` to lock contract)".to_string());
            }
            for lesson in lessons.iter().take(2) {
                card_lines.push(format!("    CLS Pitfall: {}", lesson.lesson));
            }
        } else {
            let intent_brief = contract
                .map(|c| c.intent.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("no spec contract");
            card_lines.push(format!(
                "  - FUNC:{} (L{}-L{}) {}: {}",
                fn_span.name, fn_span.start, fn_span.end, status_badge, intent_brief
            ));
        }
    }

    if !expand_all {
        card_lines.push(
            "  (Read with offset/limit or run `proven spec show FUNC:<name>` to expand full 8-field cards.)"
                .to_string(),
        );
    }
    out.push_str(&card_lines.join("\n"));
    out
}

fn compute_file_fn_hashes(
    repo_path: &Path,
    rel_file: &str,
) -> HashMap<String, String> {
    let abs = repo_path.join(rel_file);
    let Some(content) = read_bounded_source_file(&abs) else {
        return HashMap::new();
    };
    let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return HashMap::new();
    };
    let parsed = parse_source_content(&content, rel_file, lang);
    let mut map = HashMap::new();
    for f in parsed.functions {
        map.insert(f.name, sha256_hex(f.source.trim().as_bytes()));
    }
    map
}

fn detect_changed_functions(
    old_hashes: &HashMap<String, String>,
    new_content: &str,
    rel_file: &str,
    lang: &str,
) -> (Vec<String>, bool) {
    let parsed = parse_source_content(new_content, rel_file, lang);
    let has_any_fn = !parsed.functions.is_empty();
    let mut changed = Vec::new();
    for f in parsed.functions {
        let h = sha256_hex(f.source.trim().as_bytes());
        if old_hashes.get(&f.name) != Some(&h) {
            changed.push(f.name);
        }
    }
    (changed, has_any_fn)
}

fn learn_skills_for_edit(
    repo_path: &Path,
    rel_file: &str,
    old_hashes: &HashMap<String, String>,
    new_content: &str,
    active_skills: &[String],
    reason_prefix: &str,
) {
    if active_skills.is_empty() {
        return;
    }
    let ext = Path::new(rel_file)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return;
    };
    let (changed_fns, has_any_fn) = detect_changed_functions(old_hashes, new_content, rel_file, lang);
    if !changed_fns.is_empty() {
        for sk in active_skills {
            for fn_name in &changed_fns {
                let sym = format!("FUNC:{}", fn_name);
                let _ = record_learned_skill_binding(
                    repo_path,
                    sk,
                    rel_file,
                    Some(&sym),
                    &format!("{} ({}::{})", reason_prefix, rel_file, sym),
                );
            }
        }
    } else if !has_any_fn {
        for sk in active_skills {
            let _ = record_learned_skill_binding(
                repo_path,
                sk,
                rel_file,
                None,
                &format!("{} ({})", reason_prefix, rel_file),
            );
        }
    }
}

fn gather_modified_source_files(repo_path: &Path, state: &SessionState) -> Vec<String> {
    let mut set = HashSet::new();
    let mut out = Vec::new();

    for f in &state.modified_files {
        let norm = normalize_rel_path(f);
        if !norm.is_empty()
            && !is_test_file_path(&norm)
            && !is_non_code_or_doc_path(&norm)
            && repo_path.join(&norm).is_file()
            && set.insert(norm.clone())
        {
            out.push(norm);
        }
    }

    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = Command::new("git").args(&args).current_dir(repo_path).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line)
                        && !is_test_file_path(&safe)
                        && !is_non_code_or_doc_path(&safe)
                        && repo_path.join(&safe).is_file()
                        && set.insert(safe.clone())
                    {
                        out.push(safe);
                    }
                }
            }
        }
    }

    out.sort();
    out
}

fn normalize_case_for_spec_diff(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_breaking_reason_for_symbol(spec_txt: &str, symbol: &str) -> Option<String> {
    let short = symbol.split('.').next_back().unwrap_or(symbol);
    let mut in_target_block = false;
    let mut in_header = true;
    let mut block_lines: Vec<&str> = Vec::new();
    let mut header_lines: Vec<&str> = Vec::new();

    for line in spec_txt.lines() {
        let trimmed = line.trim();
        if let Some(h) = trimmed.strip_prefix("## ") {
            in_header = false;
            if let Some(raw_sym) = h.trim().strip_prefix("FUNC:") {
                let sym_clean = raw_sym
                    .replace("[LEGACY_UNVERIFIED]", "")
                    .trim()
                    .trim_matches('`')
                    .to_string();
                let sym_short = sym_clean.split('.').next_back().unwrap_or(&sym_clean);
                in_target_block = sym_clean == symbol || sym_short == short;
                continue;
            }
            in_target_block = false;
            continue;
        }
        if in_header {
            header_lines.push(line);
        } else if in_target_block {
            block_lines.push(line);
        }
    }

    let parse_lines = |lines: &[&str]| -> Option<String> {
        for line in lines {
            let trimmed = line.trim();
            let lower = trimmed.to_ascii_lowercase();
            if let Some(rest) = trimmed
                .strip_prefix("- **")
                .or_else(|| trimmed.strip_prefix("* **"))
                && let Some((key, val)) = rest.split_once("**:")
                && key.trim().eq_ignore_ascii_case("breaking reason")
            {
                let v = val.trim().trim_matches('`').trim();
                if !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "none" | "n/a" | "-") {
                    return Some(v.to_string());
                }
            }
            if let Some(pos) = lower.find("<!-- allow-breaking:") {
                let after = &trimmed[pos + "<!-- allow-breaking:".len()..];
                let inner = after.split("-->").next().unwrap_or(after).trim();
                if !inner.is_empty()
                    && !matches!(inner.to_ascii_lowercase().as_str(), "none" | "n/a" | "-")
                {
                    return Some(inner.to_string());
                }
            }
        }
        None
    };

    parse_lines(&block_lines).or_else(|| parse_lines(&header_lines))
}

fn is_binding_qualifying_for_stop(
    tb: &crate::models::TestProofBinding,
    ast_hash: &str,
) -> bool {
    if tb.ast_sha256 != ast_hash {
        return false;
    }
    if tb.proof_grade == "TITANIUM" {
        return true;
    }
    if tb.proof_grade == "SILVER" {
        let survived = tb.mutants_total.saturating_sub(tb.mutants_killed);
        return tb.mutation_score >= 0.80 || (survived <= 1 && tb.run_count >= 2);
    }
    false
}

fn collect_unverified_modified_function_cmds(
    repo_path: &Path,
    state: &SessionState,
    test_store: &crate::test_graph::TestGraphStore,
    candidates: &[String],
) -> Vec<String> {
    let mut missing_verify_cmds = Vec::new();
    for rel_file in candidates {
        let abs = repo_path.join(rel_file);
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        let f_risk = assess_file_risk_tier(repo_path, rel_file, Some(&content), 0);
        if f_risk == "LOW" {
            continue;
        }
        let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let parsed = parse_source_content(&content, rel_file, lang);
        let snaps = load_snapshots_for_source(repo_path, rel_file);
        let norm_rel = normalize_rel_path(rel_file);

        for fn_span in &parsed.functions {
            let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short.starts_with("test_")
                || matches!(short, "__init__" | "__repr__" | "new" | "default")
            {
                continue;
            }
            let reg_tests = crate::test_graph::get_registered_test_files(
                repo_path,
                rel_file,
                Some(&fn_span.name),
            );
            let target_test = reg_tests
                .first()
                .cloned()
                .unwrap_or_else(|| suggest_test_file(rel_file));
            let ast_hash = normalized_ast_sha256(&fn_span.source, lang);

            let matching_bindings: Vec<&crate::models::TestProofBinding> = test_store
                .bindings
                .iter()
                .filter(|tb| {
                    normalize_rel_path(&tb.source_file) == norm_rel
                        && crate::skill_graph::symbols_match(&tb.symbol_id, &fn_span.name)
                })
                .collect();

            let in_test_graph = matching_bindings
                .iter()
                .any(|tb| is_binding_qualifying_for_stop(tb, &ast_hash));

            let has_non_qualifying_current_binding = !in_test_graph
                && matching_bindings
                    .iter()
                    .any(|tb| tb.ast_sha256 == ast_hash);

            let session_val = state
                .verified_targets
                .get(&format!("{}::{}", norm_rel, short))
                .or_else(|| state.verified_targets.get(&format!("{}::{}", norm_rel, fn_span.name)))
                .or_else(|| state.verified_targets.get(&format!("{}::FUNC:{}", norm_rel, short)))
                .or_else(|| state.verified_targets.get(&format!("{}::FUNC:{}", norm_rel, fn_span.name)))
                .or_else(|| state.verified_targets.get(&norm_rel));

            let in_session = session_val.is_some_and(|raw| {
                if let Some((grade, hash)) = raw.split_once(':') {
                    if hash != ast_hash {
                        return false;
                    }
                    match grade {
                        "TITANIUM" => true,
                        "SILVER" => !has_non_qualifying_current_binding,
                        _ => false,
                    }
                } else {
                    match raw.as_str() {
                        "TITANIUM" => true,
                        "SILVER" => !has_non_qualifying_current_binding,
                        _ => false,
                    }
                }
            });

            let in_snapshot = snaps.iter().rev().any(|s| {
                let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
                if c != short && c != fn_span.name {
                    return false;
                }
                if s.ast_sha256.as_deref() != Some(ast_hash.as_str()) {
                    return false;
                }
                match s.verification_state.as_str() {
                    "TITANIUM_VERIFIED" => true,
                    "SILVER_VERIFIED" => !has_non_qualifying_current_binding,
                    _ => false,
                }
            });

            if !in_session && !in_snapshot && !in_test_graph {
                missing_verify_cmds.push(format!(
                    "proven verify-proof --target \"{}\" --test \"{}\" --file \"{}\" --mutation-check --json",
                    fn_span.function_id, target_test, rel_file
                ));
            }
        }
    }
    missing_verify_cmds
}

fn gather_test_files_for_blind_stop(
    repo_path: &Path,
    state: &SessionState,
    test_store: &crate::test_graph::TestGraphStore,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_if_test = |rel: &str| {
        let norm = normalize_rel_path(rel);
        if !norm.is_empty()
            && (is_test_file_path(&norm) || crate::test_graph::is_registered_test_file(repo_path, &norm))
            && repo_path.join(&norm).is_file()
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    };

    for tb in &test_store.bindings {
        push_if_test(&tb.test_file);
    }
    for f in &state.modified_files {
        push_if_test(f);
    }
    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = Command::new("git").args(&args).current_dir(repo_path).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line) {
                        push_if_test(&safe);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

pub fn run_hook_event(repo_path: &Path, event: &str, stdin_payload: &str) -> HookOutcome {
    let ev_lower = event.trim().to_lowercase();
    let cfg = ProvenConfig::load(repo_path);

    match ev_lower.as_str() {
        "pre-tool" | "pretooluse" | "before-read-file" | "beforereadfile" => {
            let fields = extract_hook_fields(stdin_payload);
            let tool_name = fields.tool_name;
            let raw_file = fields.raw_file;
            let proposed = fields.proposed;
            let is_full_file = fields.is_full_file;
            let read_range = fields.read_range;
            let agent_role = fields.agent_role;

            let tool_l = tool_name.to_lowercase();
            let is_shell_tool = tool_l.contains("bash")
                || tool_l.contains("shell")
                || tool_l.contains("command")
                || tool_l.contains("terminal")
                || ev_lower.contains("shell");

            if is_shell_tool {
                if let Some(ref role) = agent_role
                    && let Some(ref cmd_str) = fields.shell_command
                    && let Some(blocked) =
                        enforce_bash_role_firewall(repo_path, &cfg, role, cmd_str)
                {
                    return blocked;
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let is_read =
                tool_l.contains("read") || tool_l.contains("view") || ev_lower.contains("read");
            let is_write = tool_l.contains("write") || tool_l.contains("edit");
            let state_match = classify_state_path(repo_path, &cfg, &raw_file);

            let Some(rel_file) = resolve_hook_rel_path(repo_path, &raw_file) else {
                if let Some(sm) = state_match
                    && let Some(ref role) = agent_role
                    && let Some(blocked) = enforce_agent_role_firewall(
                        repo_path,
                        role,
                        &sm.display_path,
                        is_read,
                        is_write,
                        sm.is_spec_doc,
                        sm.is_governed_state,
                        false,
                        false,
                        true,
                    )
                {
                    return blocked;
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            };

            let mut state = SessionState::load(repo_path);

            // Track SKILL.md / rule reads so subsequent code edits learn Skill -> File edges automatically
            let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
            let is_spec_doc = state_match.as_ref().is_some_and(|m| m.is_spec_doc)
                || (rel_file.starts_with(&specs_prefix) && rel_file.ends_with(".spec.md"));
            let is_governed_state = state_match.as_ref().is_some_and(|m| m.is_governed_state);
            let is_skill_doc = is_skill_or_rule_file(&rel_file).is_some();
            let is_test_doc = is_test_file_path(&rel_file)
                || crate::test_graph::is_registered_test_file(repo_path, &rel_file);
            let is_non_code_doc = is_non_code_or_doc_path(&rel_file);

            if let Some(ref role) = agent_role
                && let Some(blocked) = enforce_agent_role_firewall(
                    repo_path,
                    role,
                    &rel_file,
                    is_read,
                    is_write,
                    is_spec_doc,
                    is_governed_state,
                    is_test_doc,
                    is_skill_doc,
                    is_non_code_doc,
                )
            {
                return blocked;
            }

            if let Some(skill_id) = is_skill_or_rule_file(&rel_file) {
                SessionState::push_unique(&mut state.active_read_skills, &skill_id);
                let _ = state.save(repo_path);
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            // Always allow editing structured spec docs
            if is_spec_doc {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            if is_test_doc {
                if is_write
                    && let Some(proposed_full) =
                        extract_proposed_full_test_content(repo_path, &rel_file, stdin_payload)
                {
                    let reg_issues = crate::test_graph::audit_test_file_regression(
                        repo_path,
                        &rel_file,
                        &proposed_full,
                        &state.breaking_approved_targets,
                    );
                    if !reg_issues.is_empty() {
                        let lines: Vec<String> = reg_issues
                            .iter()
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "PROVEN ADDITIVE REGRESSION GUARD BLOCKED `{}`:\n{}",
                            rel_file,
                            lines.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            Some(&rel_file),
                            None,
                            &msg,
                            Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": "PreToolUse" })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "REGRESSION_TEST_DROPPED",
                                "reason": msg,
                                "issues": reg_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            if is_non_code_or_doc_path(&rel_file) {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            if is_read || (!is_write && !tool_l.is_empty()) {
                let bp = generate_blueprint(repo_path, &rel_file, None, "edit", None);
                let brief = format_read_blueprint_brief(repo_path, &rel_file, &bp, read_range);
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": brief,
                            "blueprint": bp,
                        }
                    })),
                    stderr_msg: None,
                };
            }

            // Write / Edit on a production source file
            let old_hashes = compute_file_fn_hashes(repo_path, &rel_file);
            state.pre_edit_fn_hashes.insert(rel_file.clone(), old_hashes.clone());
            let _ = state.save(repo_path);

            if is_full_file
                && let Some(ref prop) = proposed
                && !state.active_read_skills.is_empty()
            {
                learn_skills_for_edit(
                    repo_path,
                    &rel_file,
                    &old_hashes,
                    prop,
                    &state.active_read_skills,
                    "Auto-learned by hook: read SKILL.md prior to editing function",
                );
            }

            let prelim_risk =
                assess_file_risk_tier(repo_path, &rel_file, proposed.as_deref(), 0);
            let strict_pre_gate = cfg.gate.mode.eq_ignore_ascii_case("strict")
                || is_high_risk_configured_path(&cfg, &rel_file);

            if !strict_pre_gate {
                SessionState::push_unique(&mut state.blueprinted_files, &rel_file);
                let _ = state.save(repo_path);
                let bp = generate_blueprint(repo_path, &rel_file, None, "edit", None);
                let brief = format_blueprint_brief(&bp);
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": format!(
                                "PROVEN GRADUAL CAPTURE CONTEXT (non-blocking):\n{}",
                                brief
                            ),
                            "blueprint": bp,
                        }
                    })),
                    stderr_msg: None,
                };
            }

            if prelim_risk != "LOW"
                && cfg.project.cold_write_bounce
                && !state.blueprinted_files.contains(&rel_file)
                && !state.bounced_files.contains(&rel_file)
            {
                SessionState::push_unique(&mut state.bounced_files, &rel_file);
                SessionState::push_unique(&mut state.blueprinted_files, &rel_file);
                let _ = state.save(repo_path);

                let bp = generate_blueprint(repo_path, &rel_file, None, "create", None);
                let brief = format_blueprint_brief(&bp);
                let msg = format!(
                    "PROVEN CONTROL GATE (ColdWriteBounce): Before writing `{}` blindly, review its active skills, layer rules, and sibling archetype below, then ensure `{}` is written first.\n\n{}",
                    rel_file, bp.spec_file, brief
                );
                crate::audit::record_audit_event_with_role(
                    repo_path,
                    "COLD_WRITE_BOUNCE",
                    agent_role.as_deref(),
                    Some(&rel_file),
                    None,
                    &msg,
                    Some(json!({ "risk_tier": prelim_risk, "spec_file": bp.spec_file })),
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "reason": msg,
                        "blueprint": bp,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            if prelim_risk != "LOW" && cfg.gate.spec_before_code {
                let expected_spec = spec_file_for_source(&cfg.project.specs_dir, &rel_file);
                let parsed_spec = load_module_spec(repo_path, &rel_file);
                let Some(spec_mod) = parsed_spec else {
                    let msg = format!(
                        "PROVEN SPEC-BEFORE-CODE GATE: `{}` is `{}` risk and lacks a structured 8-field spec at `{}`. Create `{}` (via `proven spec upsert` or Write) defining `# Module Spec` + `## FUNC:<symbol>` (`Signature`, `Intent`, `Inputs`, `Output & Errors`, `Guards`, `Constants`, `Side Effects & Invariants`, `Canonical Cases`) before editing production code.",
                        rel_file, prelim_risk, expected_spec, expected_spec
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        Some(&rel_file),
                        None,
                        &msg,
                        Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                        stderr_msg: Some(msg),
                    };
                };

                if !spec_mod.validation_errors.is_empty() {
                    let msg = format!(
                        "PROVEN SPEC-BEFORE-CODE GATE: `{}` has incomplete 8-field spec errors: {:?}. Complete the spec before modifying `{}`.",
                        spec_mod.spec_file, spec_mod.validation_errors, rel_file
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        Some(&rel_file),
                        None,
                        &msg,
                        Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                        stderr_msg: Some(msg),
                    };
                }

                // If proposed code introduces non-test functions not yet covered in spec_mod, require spec update first
                if let Some(ref prop) = proposed {
                    let ext = Path::new(&rel_file)
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("py");
                    if let Some(lang) = detect_language_for_ext(ext) {
                        let prop_parsed = parse_source_content(prop, &rel_file, lang);
                        let mut missing_syms = Vec::new();
                        for f in &prop_parsed.functions {
                            let short = f.name.split('.').next_back().unwrap_or(&f.name);
                            if short.starts_with("test_")
                                || matches!(short, "__init__" | "__repr__" | "main" | "fmt")
                            {
                                continue;
                            }
                            let covered = spec_mod.functions.iter().any(|sf| {
                                sf.symbol == f.name
                                    || sf.symbol.split('.').next_back() == Some(short)
                            });
                            if !covered && (is_full_file || !prop_parsed.functions.is_empty()) {
                                missing_syms.push(f.name.clone());
                            }
                        }
                        if !missing_syms.is_empty() {
                            let msg = format!(
                                "PROVEN SPEC-BEFORE-CODE GATE: New/modified function(s) {:?} in `{}` do not yet have `## FUNC:<name>` contracts in `{}`. Document their 8-field spec first.",
                                missing_syms, rel_file, spec_mod.spec_file
                            );
                            crate::audit::record_audit_event_with_role(
                                repo_path,
                                "HOOK_BLOCKED",
                                agent_role.as_deref(),
                                Some(&rel_file),
                                None,
                                &msg,
                                Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                                stderr_msg: Some(msg),
                            };
                        }
                    }
                }
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            }
        }

        "post-tool" | "posttooluse" | "after-file-edit" | "afterfileedit"
        | "after-shell-execution" | "aftershellexecution" => {
            let fields = extract_hook_fields(stdin_payload);
            let tool_l = fields.tool_name.to_lowercase();
            let is_shell_tool = tool_l.contains("bash")
                || tool_l.contains("shell")
                || tool_l.contains("command")
                || tool_l.contains("terminal")
                || ev_lower.contains("shell");

            if (is_shell_tool || fields.raw_file.trim().is_empty())
                && let Some(ref cmd_str) = fields.shell_command
                && is_raw_test_runner_command(cmd_str)
            {
                let state = SessionState::load(repo_path);
                let candidates = gather_modified_source_files(repo_path, &state);
                if !candidates.is_empty() {
                    let test_store = crate::test_graph::load_test_graph_store(repo_path);
                    let missing = collect_unverified_modified_function_cmds(
                        repo_path,
                        &state,
                        &test_store,
                        &candidates,
                    );
                    if !missing.is_empty() {
                        let msg = format!(
                            "PROVEN TEST GOVERNANCE NUDGE: Raw test command (`{}`) ran while {} modified function(s) still lack TITANIUM AST mutation proof. Seal them before finishing:\n- {}",
                            cmd_str.trim(),
                            missing.len(),
                            missing.join("\n- ")
                        );
                        return HookOutcome {
                            exit_code: 0,
                            stdout_json: Some(json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "PostToolUse",
                                    "additionalContext": msg,
                                    "required_verifications": missing,
                                }
                            })),
                            stderr_msg: None,
                        };
                    }
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let raw_file = fields.raw_file;
            let state_match = classify_state_path(repo_path, &cfg, &raw_file);
            let rel_file_opt = resolve_hook_rel_path(repo_path, &raw_file);

            let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
            let is_in_repo_spec = rel_file_opt
                .as_deref()
                .is_some_and(|r| r.starts_with(&specs_prefix) && r.ends_with(".spec.md"));
            let is_state_spec = state_match.as_ref().is_some_and(|m| m.is_spec_doc);

            if is_state_spec || is_in_repo_spec {
                let (spec_abs_path, spec_disp, src_rel) = if let Some(ref sm) = state_match
                    && sm.is_spec_doc
                {
                    let src_rel = sm
                        .source_rel_for_spec
                        .clone()
                        .unwrap_or_else(|| sm.display_path.clone());
                    (sm.abs_path.clone(), sm.display_path.clone(), src_rel)
                } else if let Some(ref rel_file) = rel_file_opt {
                    let src_rel = source_file_from_spec(&cfg.project.specs_dir, rel_file)
                        .unwrap_or_else(|| rel_file.clone());
                    (repo_path.join(rel_file), rel_file.clone(), src_rel)
                } else {
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                };

                if let Some(spec_txt) = read_bounded_source_file(&spec_abs_path) {
                    let parsed = parse_spec_markdown(&spec_txt, &spec_disp, &src_rel);
                    if !parsed.validation_errors.is_empty() {
                        let msg = format!(
                            "PROVEN SPEC VALIDATION FAILED in `{}`: {:?}",
                            spec_disp, parsed.validation_errors
                        );
                        return HookOutcome {
                            exit_code: 0,
                            stdout_json: Some(json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "PostToolUse",
                                    "additionalContext": msg,
                                    "validation_errors": parsed.validation_errors,
                                }
                            })),
                            stderr_msg: None,
                        };
                    }

                    // Detect breaking spec edits vs latest non-legacy snapshot before recording any snapshot
                    let existing_snaps = load_snapshots_for_source(repo_path, &parsed.source_file);
                    let mut breaking_reasons: HashMap<String, String> = HashMap::new();
                    for fc in &parsed.functions {
                        if fc.is_legacy_unverified {
                            continue;
                        }
                        if let Some(prev) = existing_snaps.iter().rfind(|s| {
                            crate::skill_graph::symbols_match(&s.symbol_id, &fc.symbol)
                                && !s.contract.is_legacy_unverified
                                && s.verification_state != "ARCHIVED"
                        }) {
                            let sig_changed =
                                prev.contract.signature.trim() != fc.signature.trim();
                            let new_cases_norm: HashSet<String> = fc
                                .canonical_cases
                                .iter()
                                .map(|c| normalize_case_for_spec_diff(c))
                                .collect();
                            let dropped_cases: Vec<String> = prev
                                .contract
                                .canonical_cases
                                .iter()
                                .filter(|c| {
                                    let nc = normalize_case_for_spec_diff(c);
                                    !nc.is_empty()
                                        && nc != "Pending human specification review"
                                        && !new_cases_norm.contains(&nc)
                                })
                                .cloned()
                                .collect();
                            if sig_changed || !dropped_cases.is_empty() {
                                let role_allowed = fields
                                    .agent_role
                                    .as_deref()
                                    .is_none_or(|r| matches!(r, "architect" | "planner"));
                                let reason_opt =
                                    extract_breaking_reason_for_symbol(&spec_txt, &fc.symbol);
                                if !role_allowed || reason_opt.is_none() {
                                    let msg = if !role_allowed {
                                        format!(
                                            "PROVEN BREAKING SPEC CHANGE BLOCKED in `{}` (`FUNC:{}`): role `{}` is not permitted to make breaking spec edits.",
                                            spec_disp,
                                            fc.symbol,
                                            fields.agent_role.as_deref().unwrap_or("unknown")
                                        )
                                    } else {
                                        format!(
                                            "PROVEN BREAKING SPEC CHANGE BLOCKED in `{}` (`FUNC:{}`): Signature or Canonical Cases were altered/removed without `- **Breaking Reason**: <reason>` or `<!-- allow-breaking: <reason> -->`.",
                                            spec_disp, fc.symbol
                                        )
                                    };
                                    crate::audit::record_audit_event_with_role(
                                        repo_path,
                                        "HOOK_BLOCKED",
                                        fields.agent_role.as_deref(),
                                        Some(&parsed.source_file),
                                        Some(&format!("FUNC:{}", fc.symbol)),
                                        &msg,
                                        Some(json!({
                                            "code": "BREAKING_SPEC_CHANGE",
                                            "hook_event": "PostToolUse",
                                            "signature_changed": sig_changed,
                                            "dropped_canonical_cases": dropped_cases,
                                        })),
                                    );
                                    return HookOutcome {
                                        exit_code: 2,
                                        stdout_json: Some(json!({
                                            "decision": "block",
                                            "code": "BREAKING_SPEC_CHANGE",
                                            "symbol": fc.symbol,
                                            "signature_changed": sig_changed,
                                            "dropped_canonical_cases": dropped_cases,
                                            "reason": msg,
                                        })),
                                        stderr_msg: Some(msg),
                                    };
                                }
                                if let Some(rsn) = reason_opt {
                                    breaking_reasons.insert(fc.symbol.clone(), rsn);
                                }
                            }
                        }
                    }

                    let mut state = SessionState::load(repo_path);
                    SessionState::push_unique(&mut state.updated_spec_files, &parsed.source_file);
                    SessionState::push_unique(&mut state.blueprinted_files, &parsed.source_file);
                    let mut snapped = 0usize;
                    for fc in &parsed.functions {
                        if !fc.is_legacy_unverified {
                            let (vstate, snap_reason, is_breaking_approved) =
                                if let Some(rsn) = breaking_reasons.get(&fc.symbol) {
                                    ("BREAKING_DRAFT", rsn.as_str(), true)
                                } else {
                                    ("DRAFT", "Spec updated via editor tool", false)
                                };
                            if let Ok(Some(_)) = record_spec_snapshot(
                                repo_path,
                                &parsed.source_file,
                                fc,
                                None,
                                vstate,
                                snap_reason,
                            ) {
                                snapped += 1;
                            }
                            if is_breaking_approved {
                                let target_ref = format!("{}::FUNC:{}", parsed.source_file, fc.symbol);
                                SessionState::push_unique(
                                    &mut state.breaking_approved_targets,
                                    &target_ref,
                                );
                                crate::audit::record_audit_event_with_role(
                                    repo_path,
                                    "BREAKING_SPEC_APPROVED",
                                    fields.agent_role.as_deref(),
                                    Some(&parsed.source_file),
                                    Some(&format!("FUNC:{}", fc.symbol)),
                                    snap_reason,
                                    Some(json!({
                                        "source": "PostToolUse",
                                        "verification_state": "BREAKING_DRAFT",
                                    })),
                                );
                            }
                            let key = format!("{}::{}", parsed.source_file, fc.symbol);
                            state.spec_locks.insert(
                                key,
                                SpecLockEntry {
                                    source_file: parsed.source_file.clone(),
                                    symbol: Some(fc.symbol.clone()),
                                    locked_signature: Some(fc.signature.clone()),
                                    locked_constants: fc.constants.clone(),
                                    locked_guards: fc.guards.clone(),
                                    spec_sha256: Some(compute_contract_sha256(fc)),
                                    locked_at_utc: now_utc_iso8601(),
                                },
                            );
                        }
                    }
                    let _ = state.save(repo_path);
                    let msg = format!(
                        "PROVEN SPEC LOCKED: Validated 8-field spec `{}` ({} function contracts, {} new snapshot(s) recorded).",
                        spec_disp,
                        parsed.functions.len(),
                        snapped
                    );
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: Some(json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PostToolUse",
                                "additionalContext": msg,
                            }
                        })),
                        stderr_msg: None,
                    };
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let Some(rel_file) = rel_file_opt else {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            };

            if is_non_code_or_doc_path(&rel_file)
                || is_test_file_path(&rel_file)
                || crate::test_graph::is_registered_test_file(repo_path, &rel_file)
            {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let mut state = SessionState::load(repo_path);
            SessionState::push_unique(&mut state.modified_files, &rel_file);
            let target_prefix = format!("{}::", rel_file);
            state
                .verified_targets
                .retain(|k, _| k != &rel_file && !k.starts_with(&target_prefix));
            let old_hashes = state
                .pre_edit_fn_hashes
                .remove(&rel_file)
                .unwrap_or_default();
            if !state.active_read_skills.is_empty()
                && let Some(disk_content) = read_bounded_source_file(&repo_path.join(&rel_file))
            {
                learn_skills_for_edit(
                    repo_path,
                    &rel_file,
                    &old_hashes,
                    &disk_content,
                    &state.active_read_skills,
                    "Auto-learned by hook: post-tool function edit association",
                );
            }
            let _ = state.save(repo_path);

            let captured_spec = if cfg.gate.mode.eq_ignore_ascii_case("gradual")
                && !is_high_risk_configured_path(&cfg, &rel_file)
            {
                auto_capture_gradual_spec(repo_path, &rel_file)
            } else {
                None
            };

            let report = check_code_files(repo_path, std::slice::from_ref(&rel_file));
            let mut context_msg = if report.passed {
                format!(
                    "PROVEN CHECK-CODE PASSED (`{}` | risk={}): 0 violations.",
                    rel_file, report.risk_tier
                )
            } else {
                let items: Vec<String> = report
                    .violations
                    .iter()
                    .map(|v| format!("- [{}] {}: {} ({})", v.rule_id, v.file, v.message, v.remediation))
                    .collect();
                format!(
                    "PROVEN CHECK-CODE VIOLATIONS in `{}` (risk={}):\n{}",
                    rel_file,
                    report.risk_tier,
                    items.join("\n")
                )
            };
            if let Some(ref spec_rel) = captured_spec {
                context_msg.push_str(&format!(
                    "\nPROVEN GRADUAL CAPTURE: Auto-captured draft function contract(s) in `{}`.",
                    spec_rel
                ));
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: Some(json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": context_msg,
                        "check_report": report,
                    }
                })),
                stderr_msg: None,
            }
        }

        "stop" | "pre-commit" | "precommit" => {
            let fields = extract_hook_fields(stdin_payload);
            let agent_role = fields.agent_role;
            let state = SessionState::load(repo_path);
            let test_store = crate::test_graph::load_test_graph_store(repo_path);

            match agent_role.as_deref() {
                Some("architect") | Some("planner") => {
                    let val = crate::spec_manager::validate_specs_in_repo(repo_path, None);
                    let has_errors = !val["passed"].as_bool().unwrap_or(false)
                        || val["errors"]
                            .as_array()
                            .is_some_and(|arr| !arr.is_empty());
                    if has_errors {
                        let msg = format!(
                            "PROVEN {} GATE BLOCKED (SPEC_VALIDATION_FAILED): 8-field spec validation errors detected:\n{}",
                            ev_lower.to_uppercase(),
                            serde_json::to_string_pretty(&val["errors"]).unwrap_or_default()
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "SPEC_VALIDATION_FAILED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "SPEC_VALIDATION_FAILED",
                                "reason": msg,
                                "validation": val,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("coder") | Some("worker") => {
                    let candidates = gather_modified_source_files(repo_path, &state);
                    if !candidates.is_empty() {
                        let report = check_code_files(repo_path, &candidates);
                        if !report.passed {
                            let items: Vec<String> = report
                                .violations
                                .iter()
                                .filter(|v| v.severity == "error")
                                .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                                .collect();
                            let msg = format!(
                                "PROVEN {} GATE BLOCKED (CODE_GUARD_CATCH: {} violation(s)):\n{}",
                                ev_lower.to_uppercase(),
                                items.len().max(report.unverified_business_rules.len()),
                                items.join("\n")
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({
                                    "decision": "block",
                                    "code": "CODE_GUARD_CATCH",
                                    "reason": msg,
                                    "check_report": report,
                                })),
                                stderr_msg: Some(msg),
                            };
                        }
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("verifier_blind") => {
                    let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                        repo_path,
                        &state.breaking_approved_targets,
                    );
                    if !reg_issues.is_empty() {
                        let items: Vec<String> = reg_issues
                            .iter()
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "PROVEN {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                            ev_lower.to_uppercase(),
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "REGRESSION_TEST_DROPPED",
                                "reason": msg,
                                "issues": reg_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    let test_files = gather_test_files_for_blind_stop(repo_path, &state, &test_store);
                    let mut missing_assertion_issues = Vec::new();
                    for tf in test_files {
                        let Some(content) = read_bounded_source_file(&repo_path.join(&tf)) else {
                            continue;
                        };
                        let test_fns =
                            crate::test_graph::extract_verified_test_functions(&content, &tf);
                        if test_fns.is_empty() {
                            if !crate::test_graph::body_contains_assertions(&content) {
                                missing_assertion_issues.push(format!(
                                    "- `{}` contains 0 test functions and no assertions",
                                    tf
                                ));
                            }
                        } else {
                            for vf in test_fns {
                                if !vf.has_assertions {
                                    missing_assertion_issues.push(format!(
                                        "- `{}::{}` has zero assertions",
                                        tf, vf.name
                                    ));
                                }
                            }
                        }
                    }
                    if !missing_assertion_issues.is_empty() {
                        let msg = format!(
                            "PROVEN {} GATE BLOCKED (TEST_MISSING_ASSERTIONS):\n{}",
                            ev_lower.to_uppercase(),
                            missing_assertion_issues.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "TEST_MISSING_ASSERTIONS", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "TEST_MISSING_ASSERTIONS",
                                "reason": msg,
                                "missing_assertions": missing_assertion_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("verifier") => {
                    let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                        repo_path,
                        &state.breaking_approved_targets,
                    );
                    if !reg_issues.is_empty() {
                        let items: Vec<String> = reg_issues
                            .iter()
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "PROVEN {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                            ev_lower.to_uppercase(),
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "REGRESSION_TEST_DROPPED",
                                "reason": msg,
                                "issues": reg_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    let candidates = gather_modified_source_files(repo_path, &state);
                    if !candidates.is_empty() {
                        let report = check_code_files(repo_path, &candidates);
                        if !report.passed {
                            let items: Vec<String> = report
                                .violations
                                .iter()
                                .filter(|v| v.severity == "error")
                                .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                                .collect();
                            let msg = format!(
                                "PROVEN {} GATE BLOCKED (CODE_GUARD_CATCH: {} violation(s)):\n{}",
                                ev_lower.to_uppercase(),
                                items.len().max(report.unverified_business_rules.len()),
                                items.join("\n")
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({
                                    "decision": "block",
                                    "code": "CODE_GUARD_CATCH",
                                    "reason": msg,
                                    "check_report": report,
                                })),
                                stderr_msg: Some(msg),
                            };
                        }

                        if cfg.gate.enforce_on_stop {
                            let missing_verify_cmds = collect_unverified_modified_function_cmds(
                                repo_path,
                                &state,
                                &test_store,
                                &candidates,
                            );
                            if !missing_verify_cmds.is_empty() {
                                let msg = format!(
                                    "PROVEN {} GATE BLOCKED (MUTATION_PROOF_REQUIRED): Modified production function(s) require runtime + AST mutation proof before completion:\n- {}",
                                    ev_lower.to_uppercase(),
                                    missing_verify_cmds.join("\n- ")
                                );
                                crate::audit::record_audit_event_with_role(
                                    repo_path,
                                    "HOOK_BLOCKED",
                                    agent_role.as_deref(),
                                    None,
                                    None,
                                    &msg,
                                    Some(json!({ "code": "MUTATION_PROOF_REQUIRED", "hook_event": ev_lower })),
                                );
                                return HookOutcome {
                                    exit_code: 2,
                                    stdout_json: Some(json!({
                                        "decision": "block",
                                        "code": "MUTATION_PROOF_REQUIRED",
                                        "reason": msg,
                                        "required_verifications": missing_verify_cmds,
                                    })),
                                    stderr_msg: Some(msg),
                                };
                            }
                        }
                    }

                    let doc_report = crate::doctor::run_doctor(repo_path, false);
                    if doc_report.error_count > 0 {
                        let items: Vec<String> = doc_report
                            .issues
                            .iter()
                            .filter(|i| i.severity == "error")
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "PROVEN {} GATE BLOCKED (DOCTOR_UNHEALTHY: {} error(s)):\n{}",
                            ev_lower.to_uppercase(),
                            doc_report.error_count,
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "DOCTOR_UNHEALTHY", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "DOCTOR_UNHEALTHY",
                                "reason": msg,
                                "doctor_report": doc_report,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                _ => {}
            }

            let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                repo_path,
                &state.breaking_approved_targets,
            );
            if !reg_issues.is_empty() {
                let items: Vec<String> = reg_issues
                    .iter()
                    .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                    .collect();
                let msg = format!(
                    "PROVEN {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                    ev_lower.to_uppercase(),
                    items.join("\n")
                );
                crate::audit::record_audit_event_with_role(
                    repo_path,
                    "HOOK_BLOCKED",
                    agent_role.as_deref(),
                    None,
                    None,
                    &msg,
                    Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "code": "REGRESSION_TEST_DROPPED",
                        "reason": msg,
                        "issues": reg_issues,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            let candidates = gather_modified_source_files(repo_path, &state);
            if candidates.is_empty() {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let report = check_code_files(repo_path, &candidates);
            if !report.passed {
                let items: Vec<String> = report
                    .violations
                    .iter()
                    .filter(|v| v.severity == "error")
                    .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                    .collect();
                let msg = format!(
                    "PROVEN {} GATE BLOCKED ({} static violation(s) / unverified business rules):\n{}",
                    ev_lower.to_uppercase(),
                    items.len().max(report.unverified_business_rules.len()),
                    items.join("\n")
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "code": "CODE_GUARD_CATCH",
                        "reason": msg,
                        "check_report": report,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            if cfg.gate.enforce_on_stop && matches!(report.risk_tier.as_str(), "MEDIUM" | "HIGH") {
                let missing_verify_cmds = collect_unverified_modified_function_cmds(
                    repo_path,
                    &state,
                    &test_store,
                    &candidates,
                );

                if !missing_verify_cmds.is_empty() {
                    let msg = format!(
                        "PROVEN {} GATE BLOCKED (risk={}): Modified production function(s) require runtime + AST mutation proof before completion:\n- {}",
                        ev_lower.to_uppercase(),
                        report.risk_tier,
                        missing_verify_cmds.join("\n- ")
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        None,
                        None,
                        &msg,
                        Some(json!({ "code": "MUTATION_PROOF_REQUIRED", "hook_event": ev_lower })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({
                            "decision": "block",
                            "code": "MUTATION_PROOF_REQUIRED",
                            "reason": msg,
                            "required_verifications": missing_verify_cmds,
                        })),
                        stderr_msg: Some(msg),
                    };
                }
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            }
        }

        _ => HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        },
    }
}

fn ensure_hook_array(hooks_obj: &mut serde_json::Map<String, Value>, key: &str, entry: Value) {
    let arr = hooks_obj
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(list) = arr.as_array_mut() {
        let mut updated = false;
        for existing in list.iter_mut() {
            if existing.to_string().contains("proven hook run") {
                if let (Some(ex_obj), Some(new_matcher)) =
                    (existing.as_object_mut(), entry.get("matcher").and_then(|v| v.as_str()))
                    && matches!(
                        ex_obj.get("matcher").and_then(|v| v.as_str()),
                        Some("Write|Edit|MultiEdit" | "Read|Write|Edit|MultiEdit")
                    )
                {
                    ex_obj.insert("matcher".to_string(), json!(new_matcher));
                }
                updated = true;
                break;
            }
        }
        if !updated {
            list.push(entry);
        }
    }
}

pub fn install_hooks(repo_path: &Path, target: &str) -> serde_json::Value {
    let t = target.trim().to_lowercase();
    let do_claude = t == "all" || t == "claude";
    let do_cursor = t == "all" || t == "cursor";
    let do_git = t == "all" || t == "git";

    let mut installed = Vec::new();
    let mut warnings = Vec::new();

    if do_claude {
        let claude_dir = repo_path.join(".claude");
        let settings_p = claude_dir.join("settings.json");
        let mut root = fs::read_to_string(&settings_p)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .unwrap_or_else(|| json!({}));
        if !root.is_object() {
            root = json!({});
        }
        if let Some(obj) = root.as_object_mut() {
            let hooks_val = obj.entry("hooks").or_insert_with(|| json!({}));
            if let Some(hmap) = hooks_val.as_object_mut() {
                ensure_hook_array(
                    hmap,
                    "PreToolUse",
                    json!({
                        "matcher": "Read|Write|Edit|MultiEdit|Bash",
                        "hooks": [{ "type": "command", "command": "proven hook run --event pre-tool --path ." }]
                    }),
                );
                ensure_hook_array(
                    hmap,
                    "PostToolUse",
                    json!({
                        "matcher": "Write|Edit|MultiEdit|Bash",
                        "hooks": [{ "type": "command", "command": "proven hook run --event post-tool --path ." }]
                    }),
                );
                ensure_hook_array(
                    hmap,
                    "Stop",
                    json!({
                        "hooks": [{ "type": "command", "command": "proven hook run --event stop --path ." }]
                    }),
                );
            }
        }
        if fs::create_dir_all(&claude_dir).is_ok()
            && let Ok(pretty) = serde_json::to_string_pretty(&root)
            && fs::write(&settings_p, pretty).is_ok()
        {
            installed.push(".claude/settings.json".to_string());
        } else {
            warnings.push("Failed to write .claude/settings.json".to_string());
        }
    }

    if do_cursor {
        let cursor_dir = repo_path.join(".cursor");
        let hooks_p = cursor_dir.join("hooks.json");
        let mut root = fs::read_to_string(&hooks_p)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .unwrap_or_else(|| json!({ "version": 1, "hooks": {} }));
        if !root.is_object() {
            root = json!({ "version": 1, "hooks": {} });
        }
        if let Some(obj) = root.as_object_mut() {
            obj.entry("version").or_insert_with(|| json!(1));
            let hooks_val = obj.entry("hooks").or_insert_with(|| json!({}));
            if let Some(hmap) = hooks_val.as_object_mut() {
                ensure_hook_array(
                    hmap,
                    "beforeReadFile",
                    json!({ "command": "proven hook run --event pre-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "afterFileEdit",
                    json!({ "command": "proven hook run --event post-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "afterShellExecution",
                    json!({ "command": "proven hook run --event post-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "stop",
                    json!({ "command": "proven hook run --event stop --path ." }),
                );
            }
        }
        if fs::create_dir_all(&cursor_dir).is_ok()
            && let Ok(pretty) = serde_json::to_string_pretty(&root)
            && fs::write(&hooks_p, pretty).is_ok()
        {
            installed.push(".cursor/hooks.json".to_string());
        } else {
            warnings.push("Failed to write .cursor/hooks.json".to_string());
        }
    }

    if do_git {
        let git_dir = repo_path.join(".git");
        if git_dir.is_dir() {
            let hooks_dir = git_dir.join("hooks");
            let pre_commit = hooks_dir.join("pre-commit");
            let script = "#!/bin/sh\nproven hook run --event pre-commit --path .\n";
            if fs::create_dir_all(&hooks_dir).is_ok() && fs::write(&pre_commit, script).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&pre_commit) {
                        let mut perms = meta.permissions();
                        perms.set_mode(perms.mode() | 0o111);
                        let _ = fs::set_permissions(&pre_commit, perms);
                    }
                }
                installed.push(".git/hooks/pre-commit".to_string());
            } else {
                warnings.push("Failed to write .git/hooks/pre-commit".to_string());
            }
        } else {
            warnings.push("Skipped .git/hooks/pre-commit (not a git repository)".to_string());
        }
    }

    json!({
        "status": "success",
        "installed_hooks": installed,
        "warnings": warnings,
    })
}

pub fn install_ci_workflow(repo_path: &Path) -> serde_json::Value {
    let wf_dir = repo_path.join(".github").join("workflows");
    if let Err(e) = fs::create_dir_all(&wf_dir) {
        return json!({
            "status": "error",
            "message": format!("Failed to create .github/workflows: {}", e),
        });
    }
    let wf_rel = ".github/workflows/proven-gate.yml";
    let wf_path = repo_path.join(wf_rel);
    let content = r#"name: Proven Graph Gate

on:
  pull_request:
    branches: [ main, master ]
  push:
    branches: [ main, master ]

permissions:
  contents: read

jobs:
  proven-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Rust Toolchain
        uses: dtolnay/rust-toolchain@stable

      - name: Build Proven CLI
        run: cargo build --release

      - name: Validate 8-Field Specs
        run: ./target/release/proven spec validate --path . --json

      - name: Run Static Code Guard on Changed Files
        shell: bash
        run: |
          CHANGED=$(git diff --name-only HEAD~1 HEAD -- || true)
          if [ -n "$CHANGED" ]; then
            FILES_CSV=$(echo "$CHANGED" | tr '\n' ',' | sed 's/,$//')
            ./target/release/proven check-code --files "$FILES_CSV" --path . --json
          else
            echo "No changed files in diff; skipping check-code."
          fi

      - name: Run Proven Graph Doctor
        run: ./target/release/proven doctor --path . --json
"#;
    if let Err(e) = fs::write(&wf_path, content) {
        return json!({
            "status": "error",
            "workflow_file": wf_rel,
            "message": format!("Failed to write {}: {}", wf_rel, e),
        });
    }
    json!({
        "status": "success",
        "workflow_file": wf_rel,
        "checks": ["proven spec validate", "proven check-code", "proven doctor"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_install_hooks_bash_matcher_and_architect_allowlist_and_bash_firewall() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();

        let res = install_hooks(repo, "claude");
        assert_eq!(res["status"], "success");
        let settings_raw = fs::read_to_string(repo.join(".claude/settings.json")).expect("read settings");
        assert!(settings_raw.contains("Read|Write|Edit|MultiEdit|Bash"));

        // Architect allowlist
        for allowed in [
            "docs/specs/src/app.py.spec.md",
            "docs/design.md",
            "proven.toml",
            ".env.example",
            "services/api/.env.example",
            ".agents/skills/my-skill/SKILL.md",
            "FACTORY.md",
            "README.md",
        ] {
            let p = json!({
                "agent_role": "architect",
                "tool_name": "Write",
                "tool_input": { "file_path": allowed, "content": "# ok\n" }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                0,
                "architect must be allowed to write {}",
                allowed
            );
        }

        for blocked in ["src/app.py", "tests/test_app.py", ".env"] {
            let p = json!({
                "agent_role": "architect",
                "tool_name": "Write",
                "tool_input": { "file_path": blocked, "content": "x=1\n" }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &p);
            assert_eq!(out.exit_code, 2, "architect must be blocked on {}", blocked);
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("ROLE_FIREWALL_VIOLATION")
            );
        }

        // Bash firewall for verifier_blind (including flag/pipe bypass vectors)
        for bad_cmd in [
            "cat src/app.py",
            "Get-Content src/app.py",
            "rg def_calc src/",
            "git show HEAD:src/app.py",
            "python -c \"print(open('src/app.py').read())\"",
            "Select-String -Path src/app.py -Pattern SECRET",
            "Get-Content -Path src/app.py",
            "cat -n src/app.py",
            "echo x | rg -f src/app.py",
            "echo x | grep -n SECRET src/app.py",
            "Select-String -Path:src/app.py -Pattern:SECRET",
            "echo x | rg --file=src/app.py",
            "echo x | rg -fsrc/app.py",
            "sed -n '1,5p' src/app.py",
        ] {
            let p = json!({
                "agent_role": "verifier_blind",
                "tool_name": "Bash",
                "tool_input": { "command": bad_cmd }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &p);
            assert_eq!(out.exit_code, 2, "verifier_blind must block `{}`", bad_cmd);
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("ROLE_FIREWALL_VIOLATION"),
                "verifier_blind block code mismatch for `{}`",
                bad_cmd
            );
        }

        for ok_cmd in [
            "pytest tests/test_app.py",
            "cat tests/test_app.py",
            "Get-Content -Path tests/test_app.py",
            "Select-String -Path tests/test_app.py -Pattern assert",
            "pytest -q | tail -n 5",
            "pytest -q | grep -n FAILED",
        ] {
            let p = json!({
                "agent_role": "verifier_blind",
                "tool_name": "Bash",
                "tool_input": { "command": ok_cmd }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                0,
                "verifier_blind must allow `{}`",
                ok_cmd
            );
        }

        // Bash firewall for coder
        for bad_coder in [
            "proven spec upsert --file src/app.py --symbol f",
            "proven test unbind --target FUNC:f --test tests/test_a.py",
            "echo assert True > tests/test_a.py",
        ] {
            let p = json!({
                "agent_role": "coder",
                "tool_name": "Bash",
                "tool_input": { "command": bad_coder }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                2,
                "coder must block `{}`",
                bad_coder
            );
        }
    }

    #[test]
    fn test_direct_spec_post_tool_breaking_change_and_stop_gates() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("docs/specs/src")).expect("mkdir specs");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

        fs::write(
            repo.join("src/calc.py"),
            "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2\n",
        )
        .expect("write src");

        let spec_v1 = r#"# Module Spec: `src/calc.py`
- **Domain**: Calc

## FUNC:calc
- **Signature**: `def calc(x: int) -> int`
- **Intent**: Double positive x
- **Inputs**:
  - `x: int`
- **Output & Errors**:
  - **Returns**: `int`
- **Guards**: `x < 0 -> 0`
- **Constants**: `2`
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `calc(5) == 10`
"#;
        let spec_path = repo.join("docs/specs/src/calc.py.spec.md");
        fs::write(&spec_path, spec_v1).expect("write spec v1");
        let post_v1 = json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": "docs/specs/src/calc.py.spec.md", "content": spec_v1 }
        })
        .to_string();
        assert_eq!(run_hook_event(repo, "post-tool", &post_v1).exit_code, 0);

        // Dropping canonical case without Breaking Reason must block BREAKING_SPEC_CHANGE
        let spec_bad_break = spec_v1.replace("calc(5) == 10", "calc(3) == 6");
        fs::write(&spec_path, &spec_bad_break).expect("write bad break");
        let post_bad = json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": "docs/specs/src/calc.py.spec.md", "content": spec_bad_break }
        })
        .to_string();
        let out_bad = run_hook_event(repo, "post-tool", &post_bad);
        assert_eq!(out_bad.exit_code, 2);
        assert_eq!(
            out_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("BREAKING_SPEC_CHANGE")
        );

        // Adding Breaking Reason must approve BREAKING_DRAFT + audit BREAKING_SPEC_APPROVED
        let spec_good_break = format!("{}- **Breaking Reason**: New pricing multiplier\n", spec_bad_break);
        fs::write(&spec_path, &spec_good_break).expect("write good break");
        let out_good = run_hook_event(repo, "post-tool", &post_bad);
        assert_eq!(out_good.exit_code, 0);
        assert!(crate::spec_manager::is_symbol_breaking_draft_on_disk(
            repo,
            "src/calc.py",
            "FUNC:calc"
        ));

        // verifier_blind Stop gate blocks test file without assertions
        fs::write(repo.join("tests/test_calc.py"), "def test_empty():\n    x = 1\n").expect("write weak test");
        let mut st = SessionState::load(repo);
        SessionState::push_unique(&mut st.modified_files, "tests/test_calc.py");
        SessionState::push_unique(&mut st.modified_files, "src/calc.py");
        st.save(repo).expect("save state");

        let blind_stop = json!({ "agent_role": "verifier_blind" }).to_string();
        let out_blind_stop = run_hook_event(repo, "stop", &blind_stop);
        assert_eq!(out_blind_stop.exit_code, 2);
        assert_eq!(
            out_blind_stop.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("TEST_MISSING_ASSERTIONS")
        );

        // Sub-threshold SILVER must block Stop, whereas qualifying SILVER passes
        let lang = "python";
        let fn_src = "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2";
        let ast_hash = normalized_ast_sha256(fn_src, lang);
        let mut store = crate::test_graph::TestGraphStore::default();
        store.bindings.push(crate::models::TestProofBinding {
            target_id: "src/calc.py::FUNC:calc".to_string(),
            source_file: "src/calc.py".to_string(),
            symbol_id: "FUNC:calc".to_string(),
            test_file: "tests/test_calc.py".to_string(),
            verified_test_functions: Vec::new(),
            proof_grade: "SILVER".to_string(),
            mutants_killed: 1,
            mutants_total: 3,
            mutation_score: 0.33,
            ast_sha256: ast_hash.clone(),
            test_file_sha256: "abc".to_string(),
            verified_at_utc: now_utc_iso8601(),
            lineage_note: None,
            run_count: 1,
        });
        crate::test_graph::save_test_graph_store(repo, &store).expect("save store");
        let missing_sub = collect_unverified_modified_function_cmds(
            repo,
            &st,
            &store,
            &["src/calc.py".to_string()],
        );
        assert_eq!(missing_sub.len(), 1, "sub-threshold SILVER must fail stop");

        store.bindings[0].mutants_killed = 2;
        store.bindings[0].mutation_score = 0.67;
        store.bindings[0].run_count = 2;
        let missing_qual = collect_unverified_modified_function_cmds(
            repo,
            &st,
            &store,
            &["src/calc.py".to_string()],
        );
        assert!(missing_qual.is_empty(), "SILVER with <=1 survivor and >=2 runs must pass");
    }
}
