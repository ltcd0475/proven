use crate::ast_graph::{
    detect_language_for_ext, is_test_file_path, parse_source_content, read_bounded_source_file,
    sanitize_repo_relative_path, suggest_test_file,
};
use crate::blueprint::{assess_file_risk_tier, generate_blueprint, is_non_code_or_doc_path};
use crate::code_guard::check_code_files;
use crate::config::{
    ProvenConfig, SessionState, glob_matches, normalize_rel_path, now_utc_iso8601, sha256_hex,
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
use std::path::Path;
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
        agent_role: payload_role.or(env_role),
    }
}

#[allow(clippy::too_many_arguments)]
fn enforce_agent_role_firewall(
    role: &str,
    rel_file: &str,
    is_read: bool,
    is_write: bool,
    is_spec_doc: bool,
    is_test_doc: bool,
    is_skill_doc: bool,
    is_non_code_doc: bool,
) -> Option<HookOutcome> {
    let block = |reason: String| -> HookOutcome {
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
            if is_write && !is_spec_doc {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Architect/Planner may only write `docs/specs/**` contracts; blocked write to `{}`.",
                    role, rel_file
                )));
            }
        }
        "coder" | "worker" => {
            if is_write && (is_spec_doc || is_test_doc) {
                return Some(block(format!(
                    "PROVEN ROLE FIREWALL (`{}`): Coder/Worker may not tamper with specs or tests (`{}`); hand off spec/test changes to Architect or Verifier.",
                    role, rel_file
                )));
            }
        }
        "verifier_blind" => {
            if is_read && !is_spec_doc && !is_test_doc && !is_skill_doc && !is_non_code_doc {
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
        let ast_hash = sha256_hex(fn_span.source.as_bytes());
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
            let ast_hash = sha256_hex(fn_span.source.as_bytes());
            let in_session = state
                .verified_targets
                .get(&format!("{}::{}", rel_file, short))
                .or_else(|| {
                    state
                        .verified_targets
                        .get(&format!("{}::{}", rel_file, fn_span.name))
                })
                .or_else(|| state.verified_targets.get(rel_file))
                .is_some_and(|g| matches!(g.as_str(), "TITANIUM" | "SILVER"));

            let in_snapshot = snaps.iter().rev().any(|s| {
                let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
                (c == short || c == fn_span.name)
                    && matches!(
                        s.verification_state.as_str(),
                        "TITANIUM_VERIFIED" | "SILVER_VERIFIED"
                    )
                    && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
            });

            let in_test_graph = test_store.bindings.iter().any(|tb| {
                normalize_rel_path(&tb.source_file) == normalize_rel_path(rel_file)
                    && crate::skill_graph::symbols_match(&tb.symbol_id, &fn_span.name)
                    && matches!(tb.proof_grade.as_str(), "TITANIUM" | "SILVER")
                    && tb.ast_sha256 == ast_hash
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

            let Some(rel_file) = resolve_hook_rel_path(repo_path, &raw_file) else {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            };

            let mut state = SessionState::load(repo_path);

            // Track SKILL.md / rule reads so subsequent code edits learn Skill -> File edges automatically
            let tool_l = tool_name.to_lowercase();
            let is_read = tool_l.contains("read") || tool_l.contains("view") || ev_lower.contains("read");
            let is_write = tool_l.contains("write") || tool_l.contains("edit");

            let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
            let is_spec_doc = rel_file.starts_with(&specs_prefix) && rel_file.ends_with(".spec.md");
            let is_skill_doc = is_skill_or_rule_file(&rel_file).is_some();
            let is_test_doc = is_test_file_path(&rel_file)
                || crate::test_graph::is_registered_test_file(repo_path, &rel_file);
            let is_non_code_doc = is_non_code_or_doc_path(&rel_file);

            if let Some(ref role) = agent_role
                && let Some(blocked) = enforce_agent_role_firewall(
                    role,
                    &rel_file,
                    is_read,
                    is_write,
                    is_spec_doc,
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
            let Some(rel_file) = resolve_hook_rel_path(repo_path, &raw_file) else {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            };

            let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
            if rel_file.starts_with(&specs_prefix) && rel_file.ends_with(".spec.md") {
                if let Some(spec_txt) = read_bounded_source_file(&repo_path.join(&rel_file)) {
                    let src_rel = source_file_from_spec(&cfg.project.specs_dir, &rel_file)
                        .unwrap_or_else(|| rel_file.clone());
                    let parsed = parse_spec_markdown(&spec_txt, &rel_file, &src_rel);
                    if !parsed.validation_errors.is_empty() {
                        let msg = format!(
                            "PROVEN SPEC VALIDATION FAILED in `{}`: {:?}",
                            rel_file, parsed.validation_errors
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

                    let mut state = SessionState::load(repo_path);
                    SessionState::push_unique(&mut state.updated_spec_files, &parsed.source_file);
                    SessionState::push_unique(&mut state.blueprinted_files, &parsed.source_file);
                    let mut snapped = 0usize;
                    for fc in &parsed.functions {
                        if !fc.is_legacy_unverified {
                            if let Ok(Some(_)) = record_spec_snapshot(
                                repo_path,
                                &parsed.source_file,
                                fc,
                                None,
                                "DRAFT",
                                "Spec updated via editor tool",
                            ) {
                                snapped += 1;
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
                        rel_file,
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
            let state = SessionState::load(repo_path);
            let test_store = crate::test_graph::load_test_graph_store(repo_path);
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
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({
                            "decision": "block",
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
                    && ex_obj.get("matcher").and_then(|v| v.as_str()) == Some("Write|Edit|MultiEdit")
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
                        "matcher": "Read|Write|Edit|MultiEdit",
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
