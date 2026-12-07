use crate::ast_graph::{
    build_repo_graph_parallel, detect_language_for_ext, find_matching_function,
    module_path_from_rel, parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::config::{
    FileLockGuard, ProvenConfig, SessionState, atomic_write_locked, current_agent_role,
    normalize_rel_path, normalized_ast_sha256, now_utc_iso8601, proven_specs_dir,
    read_specs_roots, sha256_hex,
};
use crate::models::{
    FunctionSpecContract, GraphEdge, GraphNode, ModuleSpecHeader, ParsedModuleSpec, RepoGraph,
    SpecLockEntry, SpecSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertSpecRequest {
    pub source_file: String,
    pub symbol: String,
    pub domain: Option<String>,
    pub types_and_imports: Option<String>,
    pub module_invariants: Option<String>,
    pub env_keys: Vec<String>,
    pub signature: String,
    pub intent: String,
    pub inputs: Vec<String>,
    pub returns: String,
    pub raises: Option<String>,
    pub guards: Vec<String>,
    pub constants: Vec<String>,
    pub side_effects_and_invariants: String,
    pub canonical_cases: Vec<String>,
    pub reason: Option<String>,
    #[serde(default)]
    pub allow_breaking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecFieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecSearchHit {
    pub spec_file: String,
    pub source_file: String,
    pub symbol: String,
    pub signature: String,
    pub intent: String,
    pub latest_state: String,
    pub matched_fields: Vec<String>,
}

pub fn spec_file_for_source(specs_dir: &str, src_rel: &str) -> String {
    let dir = normalize_rel_path(specs_dir);
    let src = normalize_rel_path(src_rel);
    if dir.is_empty() {
        format!("{}.spec.md", src)
    } else {
        format!("{}/{}.spec.md", dir.trim_end_matches('/'), src)
    }
}

pub fn source_file_from_spec(specs_dir: &str, spec_rel: &str) -> Option<String> {
    let dir = normalize_rel_path(specs_dir);
    let norm = normalize_rel_path(spec_rel);
    let prefix = format!("{}/", dir.trim_end_matches('/'));
    let stripped = norm.strip_prefix(&prefix)?;
    let src = stripped.strip_suffix(".spec.md")?;
    if src.is_empty() {
        None
    } else {
        Some(src.to_string())
    }
}

pub fn snapshot_ledger_for_source(specs_dir: &str, src_rel: &str) -> String {
    let dir = normalize_rel_path(specs_dir);
    let src = normalize_rel_path(src_rel);
    format!("{}/.snapshots/{}.jsonl", dir.trim_end_matches('/'), src)
}

fn validate_src_rel(repo_path: &Path, src_rel: &str) -> Option<String> {
    if let Some(safe) = sanitize_repo_relative_path(repo_path, src_rel) {
        return Some(safe);
    }
    let trimmed = src_rel.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        if let Ok(stripped) = p.strip_prefix(repo_path) {
            let rel = stripped.to_string_lossy().replace('\\', "/");
            return sanitize_repo_relative_path(repo_path, &rel);
        }
        if let (Ok(canon_repo), Ok(canon_p)) = (repo_path.canonicalize(), p.canonicalize())
            && let Ok(stripped) = canon_p.strip_prefix(&canon_repo)
        {
            let rel = stripped.to_string_lossy().replace('\\', "/");
            return sanitize_repo_relative_path(repo_path, &rel);
        }
    }
    None
}

fn abs_spec_path_in_root(specs_root: &Path, safe_src: &str) -> PathBuf {
    specs_root.join(format!("{}.spec.md", safe_src))
}

fn abs_snapshot_path_in_root(specs_root: &Path, safe_src: &str) -> PathBuf {
    specs_root
        .join(".snapshots")
        .join(format!("{}.jsonl", safe_src))
}

fn display_spec_path(repo_path: &Path, abs_path: &Path) -> String {
    if let Ok(rel) = abs_path.strip_prefix(repo_path) {
        return normalize_rel_path(&rel.to_string_lossy());
    }
    abs_path.to_string_lossy().replace('\\', "/")
}

fn clean_backticks_outer(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('`') && t.ends_with('`') {
        let inner = &t[1..t.len() - 1];
        if !inner.contains('`') {
            return inner.trim().to_string();
        }
    }
    t.to_string()
}

fn split_list_preserving_parens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut in_bt = false;
    for ch in raw.chars() {
        if ch == '`' {
            in_bt = !in_bt;
            cur.push(ch);
            continue;
        }
        if !in_bt {
            match ch {
                '(' => paren += 1,
                ')' => paren = (paren - 1).max(0),
                '[' => bracket += 1,
                ']' => bracket = (bracket - 1).max(0),
                ',' | ';' if paren == 0 && bracket == 0 => {
                    let trimmed = clean_backticks_outer(&cur);
                    if !trimmed.is_empty() && !is_none_placeholder(&trimmed) {
                        out.push(trimmed);
                    }
                    cur.clear();
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    let tail = clean_backticks_outer(&cur);
    if !tail.is_empty() && !is_none_placeholder(&tail) {
        out.push(tail);
    }
    out
}

fn is_none_placeholder(raw: &str) -> bool {
    matches!(
        raw.trim().to_lowercase().as_str(),
        "" | "none" | "n/a" | "-" | "[]"
    )
}

fn parse_field_heading(trimmed_line: &str) -> Option<(&str, &str)> {
    let rest = trimmed_line
        .strip_prefix("- **")
        .or_else(|| trimmed_line.strip_prefix("* **"))?;
    let end_bold = rest.find("**:")?;
    let key = rest[..end_bold].trim();
    let val = rest[end_bold + 3..].trim();
    Some((key, val))
}

/// Strips bold labels and backticks cleanly around list values.
fn normalize_bullet_item(line: &str) -> String {
    let t = line.trim();
    t.strip_prefix("- ")
        .or_else(|| t.strip_prefix("* "))
        .unwrap_or(t)
        .trim()
        .to_string()
}

pub fn parse_spec_markdown(
    content: &str,
    spec_rel_path: &str,
    default_source_file: &str,
) -> ParsedModuleSpec {
    let mut header = ModuleSpecHeader {
        module_path: normalize_rel_path(default_source_file),
        domain: String::new(),
        types_and_imports: String::new(),
        module_invariants: String::new(),
        env_keys: Vec::new(),
    };

    let mut functions: Vec<FunctionSpecContract> = Vec::new();
    let mut current_fn: Option<FunctionSpecContract> = None;
    let mut active_field: String = String::new();

    let flush_fn = |cur: &mut Option<FunctionSpecContract>, out: &mut Vec<FunctionSpecContract>| {
        if let Some(fc) = cur.take()
            && !fc.symbol.is_empty()
        {
            out.push(fc);
        }
    };

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        let leading_spaces = raw_line.len() - raw_line.trim_start().len();

        if trimmed.starts_with("# Module Spec:") {
            let mod_part = trimmed.trim_start_matches("# Module Spec:").trim();
            let cleaned = clean_backticks_outer(mod_part);
            if !cleaned.is_empty() {
                header.module_path = normalize_rel_path(&cleaned);
            }
            continue;
        }

        if let Some(heading) = trimmed.strip_prefix("## ") {
            let h = heading.trim();
            if h.starts_with("FUNC:") {
                flush_fn(&mut current_fn, &mut functions);
                active_field.clear();
                let mut sym_part = h.strip_prefix("FUNC:").unwrap_or(h).trim().to_string();
                let mut is_legacy = false;
                if sym_part.contains("[LEGACY_UNVERIFIED]") {
                    is_legacy = true;
                    sym_part = sym_part.replace("[LEGACY_UNVERIFIED]", "").trim().to_string();
                }
                current_fn = Some(FunctionSpecContract {
                    symbol: clean_backticks_outer(&sym_part),
                    is_legacy_unverified: is_legacy,
                    ..FunctionSpecContract::default()
                });
                continue;
            }
        }

        if current_fn.is_none() {
            if trimmed.contains("[LEGACY_UNVERIFIED]") {
                // Header legacy marker will apply to parsed legacy functions unless updated
            }
            if let Some((key, val)) = parse_field_heading(trimmed) {
                match key.to_lowercase().as_str() {
                    "domain" => header.domain = val.to_string(),
                    "types & imports" | "types" | "imports" => {
                        header.types_and_imports = val.to_string()
                    }
                    "module invariants" | "invariants" => header.module_invariants = val.to_string(),
                    "env keys" | "env" => {
                        header.env_keys = split_list_preserving_parens(val);
                    }
                    _ => {}
                }
            }
            continue;
        }

        let Some(fc) = current_fn.as_mut() else {
            continue;
        };

        if trimmed.contains("[LEGACY_UNVERIFIED]") {
            fc.is_legacy_unverified = true;
        }

        if leading_spaces < 2
            && let Some((key, val)) = parse_field_heading(trimmed)
        {
            let norm_key = key.to_lowercase();
            active_field = norm_key.clone();
            match norm_key.as_str() {
                "status" => {
                    if val.contains("LEGACY_UNVERIFIED") {
                        fc.is_legacy_unverified = true;
                    }
                }
                "signature" => fc.signature = clean_backticks_outer(val),
                "intent" => fc.intent = val.to_string(),
                "inputs" | "input" => {
                    if !val.is_empty() {
                        if is_none_placeholder(val) {
                            fc.inputs.push("none".to_string());
                        } else {
                            fc.inputs.push(val.to_string());
                        }
                    }
                }
                "output & errors" | "outputs & errors" | "output" => {
                    if !val.is_empty() {
                        if let Some((ret_part, raise_part)) = val.split_once("; Raises:") {
                            fc.returns = ret_part.trim().to_string();
                            fc.raises = raise_part.trim().to_string();
                        } else {
                            fc.returns = val.to_string();
                        }
                    }
                }
                "returns" => fc.returns = val.to_string(),
                "raises" | "errors" => fc.raises = val.to_string(),
                "guards" | "guard" => {
                    fc.guards.extend(split_list_preserving_parens(val));
                }
                "constants" | "constant" => {
                    fc.constants.extend(split_list_preserving_parens(val));
                }
                "side effects & invariants" | "side effects" | "invariants" => {
                    fc.side_effects_and_invariants = val.to_string();
                }
                "canonical cases" | "cases" | "examples"
                    if !val.is_empty() && !is_none_placeholder(val) =>
                {
                    fc.canonical_cases.push(clean_backticks_outer(val));
                }
                _ => {}
            }
            continue;
        }

        if trimmed.is_empty() {
            continue;
        }

        // Sub-bullets or continuation lines inside the active field
        if let Some((sub_k, sub_v)) = parse_field_heading(trimmed)
            && active_field.contains("output")
        {
            match sub_k.to_lowercase().as_str() {
                "returns" | "return" => {
                    if fc.returns.is_empty() {
                        fc.returns = sub_v.to_string();
                    } else {
                        fc.returns.push_str("; ");
                        fc.returns.push_str(sub_v);
                    }
                }
                "raises" | "errors" | "error" => {
                    if fc.raises.is_empty() {
                        fc.raises = sub_v.to_string();
                    } else {
                        fc.raises.push_str("; ");
                        fc.raises.push_str(sub_v);
                    }
                }
                _ => {}
            }
            continue;
        }

        if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
            let item = normalize_bullet_item(trimmed);
            if item.is_empty() {
                continue;
            }
            match active_field.as_str() {
                "inputs" | "input" => fc.inputs.push(item),
                "guards" | "guard" => fc
                    .guards
                    .push(clean_backticks_outer(&item)),
                "constants" | "constant" => fc
                    .constants
                    .push(clean_backticks_outer(&item)),
                "canonical cases" | "cases" | "examples" => {
                    fc.canonical_cases.push(clean_backticks_outer(&item))
                }
                "output & errors" | "outputs & errors" | "output" => {
                    if fc.returns.is_empty() {
                        fc.returns = item;
                    } else {
                        fc.returns.push_str("; ");
                        fc.returns.push_str(&item);
                    }
                }
                "side effects & invariants" | "side effects" | "invariants" => {
                    if fc.side_effects_and_invariants.is_empty() {
                        fc.side_effects_and_invariants = item;
                    } else {
                        fc.side_effects_and_invariants.push_str("; ");
                        fc.side_effects_and_invariants.push_str(&item);
                    }
                }
                _ => {}
            }
        } else if active_field == "intent" {
            if !fc.intent.is_empty() {
                fc.intent.push(' ');
            }
            fc.intent.push_str(trimmed);
        } else if active_field == "side effects & invariants"
            || active_field == "side effects"
            || active_field == "invariants"
        {
            if !fc.side_effects_and_invariants.is_empty() {
                fc.side_effects_and_invariants.push(' ');
            }
            fc.side_effects_and_invariants.push_str(trimmed);
        }
    }

    flush_fn(&mut current_fn, &mut functions);

    let mut validation_errors = Vec::new();
    if functions.is_empty() {
        validation_errors.push(format!(
            "Spec file '{}' contains zero `## FUNC:<symbol>` contract blocks.",
            spec_rel_path
        ));
    }
    for fc in &functions {
        validation_errors.extend(validate_function_contract(fc));
    }

    let source_file = if !header.module_path.is_empty() {
        header.module_path.clone()
    } else {
        normalize_rel_path(default_source_file)
    };

    ParsedModuleSpec {
        spec_file: normalize_rel_path(spec_rel_path),
        source_file,
        header,
        functions,
        validation_errors,
    }
}

pub fn validate_function_contract(c: &FunctionSpecContract) -> Vec<String> {
    let mut errs = Vec::new();
    if c.symbol.trim().is_empty() {
        errs.push("Empty symbol name in `## FUNC:` block.".to_string());
        return errs;
    }
    let label = format!("FUNC:{}", c.symbol);
    if c.signature.trim().is_empty() {
        errs.push(format!("{} is missing `- **Signature**: ...`", label));
    }
    if c.intent.trim().is_empty() {
        errs.push(format!("{} is missing `- **Intent**: ...`", label));
    }
    if c.inputs.is_empty() {
        errs.push(format!(
            "{} is missing `- **Inputs**: ...` (specify parameters or `none`)",
            label
        ));
    }
    if c.returns.trim().is_empty() && c.raises.trim().is_empty() {
        errs.push(format!("{} is missing `- **Output & Errors**: ...`", label));
    }
    if c.is_legacy_unverified {
        errs.push(format!(
            "{} is marked [LEGACY_UNVERIFIED]; review and fill Intent/Output/Cases before modifying code.",
            label
        ));
    } else if c.canonical_cases.is_empty() {
        errs.push(format!(
            "{} must include at least one bullet under `- **Canonical Cases**:`",
            label
        ));
    }
    errs
}

pub fn render_module_spec_markdown(parsed: &ParsedModuleSpec) -> String {
    let mut out = String::new();
    let mod_p = if parsed.header.module_path.is_empty() {
        &parsed.source_file
    } else {
        &parsed.header.module_path
    };
    out.push_str(&format!("# Module Spec: `{}`\n", mod_p));
    out.push_str(&format!(
        "- **Domain**: {}\n",
        if parsed.header.domain.trim().is_empty() {
            "Core module specification"
        } else {
            parsed.header.domain.trim()
        }
    ));
    if !parsed.header.types_and_imports.trim().is_empty() {
        out.push_str(&format!(
            "- **Types & Imports**: {}\n",
            parsed.header.types_and_imports.trim()
        ));
    }
    if !parsed.header.module_invariants.trim().is_empty() {
        out.push_str(&format!(
            "- **Module Invariants**: {}\n",
            parsed.header.module_invariants.trim()
        ));
    }
    if !parsed.header.env_keys.is_empty() {
        let keys: Vec<String> = parsed
            .header
            .env_keys
            .iter()
            .map(|k| format!("`{}`", clean_backticks_outer(k)))
            .collect();
        out.push_str(&format!("- **Env Keys**: {}\n", keys.join(", ")));
    }

    for fc in &parsed.functions {
        out.push('\n');
        if fc.is_legacy_unverified {
            out.push_str(&format!("## FUNC:{} [LEGACY_UNVERIFIED]\n", fc.symbol));
        } else {
            out.push_str(&format!("## FUNC:{}\n", fc.symbol));
        }
        out.push_str(&format!("- **Signature**: `{}`\n", fc.signature.trim()));
        out.push_str(&format!("- **Intent**: {}\n", fc.intent.trim()));
        if fc.inputs.len() <= 1 && fc.inputs.first().map(|s| s == "none").unwrap_or(false) {
            out.push_str("- **Inputs**: none\n");
        } else {
            out.push_str("- **Inputs**:\n");
            if fc.inputs.is_empty() {
                out.push_str("  - none\n");
            } else {
                for inp in &fc.inputs {
                    out.push_str(&format!("  - {}\n", inp.trim()));
                }
            }
        }
        out.push_str("- **Output & Errors**:\n");
        out.push_str(&format!(
            "  - **Returns**: {}\n",
            if fc.returns.trim().is_empty() {
                "None / void"
            } else {
                fc.returns.trim()
            }
        ));
        if !fc.raises.trim().is_empty() {
            out.push_str(&format!("  - **Raises**: {}\n", fc.raises.trim()));
        }
        if fc.guards.is_empty() {
            out.push_str("- **Guards**: none\n");
        } else {
            let gs: Vec<String> = fc
                .guards
                .iter()
                .map(|g| format!("`{}`", clean_backticks_outer(g)))
                .collect();
            out.push_str(&format!("- **Guards**: {}\n", gs.join(", ")));
        }
        if fc.constants.is_empty() {
            out.push_str("- **Constants**: none\n");
        } else {
            let cs: Vec<String> = fc
                .constants
                .iter()
                .map(|c| {
                    let trimmed = c.trim();
                    if trimmed.contains('`') || trimmed.contains('(') {
                        trimmed.to_string()
                    } else {
                        format!("`{}`", trimmed)
                    }
                })
                .collect();
            out.push_str(&format!("- **Constants**: {}\n", cs.join(", ")));
        }
        out.push_str(&format!(
            "- **Side Effects & Invariants**: {}\n",
            if fc.side_effects_and_invariants.trim().is_empty() {
                "pure (no external side effects)"
            } else {
                fc.side_effects_and_invariants.trim()
            }
        ));
        out.push_str("- **Canonical Cases**:\n");
        if fc.canonical_cases.is_empty() {
            out.push_str("  - Pending human specification review\n");
        } else {
            for case in &fc.canonical_cases {
                out.push_str(&format!("  - `{}`\n", clean_backticks_outer(case)));
            }
        }
    }

    out
}

pub fn format_contract_for_oracle(c: &FunctionSpecContract) -> String {
    let mut parts = Vec::new();
    parts.push(format!("FUNC:{} | Signature: {}", c.symbol, c.signature));
    parts.push(format!("Intent: {}", c.intent));
    if !c.inputs.is_empty() {
        parts.push(format!("Inputs: {}", c.inputs.join("; ")));
    }
    if !c.returns.is_empty() {
        parts.push(format!("Returns: {}", c.returns));
    }
    if !c.raises.is_empty() {
        parts.push(format!("Raises: {}", c.raises));
    }
    if !c.guards.is_empty() {
        parts.push(format!("Guards: {}", c.guards.join(", ")));
    }
    if !c.constants.is_empty() {
        parts.push(format!("Constants: {}", c.constants.join(", ")));
    }
    if !c.side_effects_and_invariants.is_empty() {
        parts.push(format!(
            "Side Effects & Invariants: {}",
            c.side_effects_and_invariants
        ));
    }
    if !c.canonical_cases.is_empty() {
        parts.push(format!("Canonical Cases: {}", c.canonical_cases.join(" | ")));
    }
    parts.join("\n")
}

pub fn compute_contract_sha256(c: &FunctionSpecContract) -> String {
    let serialized = serde_json::to_string(c).unwrap_or_default();
    sha256_hex(serialized.as_bytes())
}

fn git_head_short(repo_path: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(repo_path)
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

pub fn load_snapshots_for_source(repo_path: &Path, src_rel: &str) -> Vec<SpecSnapshot> {
    let Some(safe_src) = validate_src_rel(repo_path, src_rel) else {
        return Vec::new();
    };
    let cfg = ProvenConfig::load(repo_path);
    for root in read_specs_roots(repo_path, &cfg) {
        let abs_p = abs_snapshot_path_in_root(&root, &safe_src);
        if abs_p.is_file()
            && let Ok(raw) = fs::read_to_string(&abs_p)
        {
            let mut out = Vec::new();
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(snap) = serde_json::from_str::<SpecSnapshot>(t) {
                    out.push(snap);
                }
            }
            return out;
        }
    }
    Vec::new()
}

pub fn is_symbol_breaking_draft_on_disk(
    repo_path: &Path,
    source_file: &str,
    symbol_id: &str,
) -> bool {
    let snaps = load_snapshots_for_source(repo_path, source_file);
    snaps
        .iter()
        .rfind(|s| crate::skill_graph::symbols_match(&s.symbol_id, symbol_id))
        .is_some_and(|last| last.verification_state == "BREAKING_DRAFT")
}

pub fn record_spec_snapshot(
    repo_path: &Path,
    src_rel: &str,
    contract: &FunctionSpecContract,
    ast_sha256: Option<String>,
    verification_state: &str,
    reason: &str,
) -> Result<Option<SpecSnapshot>, String> {
    record_spec_snapshot_with_lineage(
        repo_path,
        src_rel,
        contract,
        ast_sha256,
        verification_state,
        reason,
        None,
    )
}

pub fn record_spec_snapshot_with_lineage(
    repo_path: &Path,
    src_rel: &str,
    contract: &FunctionSpecContract,
    ast_sha256: Option<String>,
    verification_state: &str,
    reason: &str,
    superseded_from: Option<String>,
) -> Result<Option<SpecSnapshot>, String> {
    let cfg = ProvenConfig::load(repo_path);
    let safe_src = validate_src_rel(repo_path, src_rel)
        .ok_or_else(|| format!("Unsafe snapshot source path: {}", src_rel))?;
    let abs_ledger = abs_snapshot_path_in_root(&proven_specs_dir(repo_path, &cfg), &safe_src);

    let _lock = FileLockGuard::acquire(repo_path, ".spec_snapshots.lock");
    let existing = load_snapshots_for_source(repo_path, &safe_src);
    let symbol_id = if contract.symbol.starts_with("FUNC:") {
        contract.symbol.clone()
    } else {
        format!("FUNC:{}", contract.symbol)
    };
    let for_sym: Vec<&SpecSnapshot> = existing
        .iter()
        .filter(|s| s.symbol_id == symbol_id)
        .collect();

    let spec_sha = compute_contract_sha256(contract);
    if superseded_from.is_none()
        && let Some(last) = for_sym.last()
        && last.spec_sha256 == spec_sha
        && last.verification_state == verification_state
        && last.ast_sha256 == ast_sha256
    {
        return Ok(None);
    }

    let rev = for_sym.last().map(|s| s.rev + 1).unwrap_or(1);
    let short_hash = &spec_sha[..spec_sha.len().min(8)];
    let snap = SpecSnapshot {
        snapshot_id: format!("v{}-{}", rev, short_hash),
        rev,
        symbol_id,
        source_file: safe_src,
        spec_sha256: spec_sha,
        ast_sha256,
        timestamp_utc: now_utc_iso8601(),
        git_head: git_head_short(repo_path),
        verification_state: verification_state.to_string(),
        reason: reason.to_string(),
        superseded_from,
        contract: contract.clone(),
    };

    let line = serde_json::to_string(&snap)
        .map_err(|e| format!("Failed to serialize snapshot JSONL: {}", e))?;
    let mut content = if abs_ledger.is_file() {
        fs::read_to_string(&abs_ledger).unwrap_or_default()
    } else {
        let mut seeded = String::new();
        for old in &existing {
            if let Ok(old_line) = serde_json::to_string(old) {
                seeded.push_str(&old_line);
                seeded.push('\n');
            }
        }
        seeded
    };
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&line);
    content.push('\n');
    atomic_write_locked(repo_path, ".spec_snapshots.lock", &abs_ledger, &content)?;

    Ok(Some(snap))
}

fn current_ast_sha_for_symbol(repo_path: &Path, src_rel: &str, short_sym: &str) -> Option<String> {
    let safe = validate_src_rel(repo_path, src_rel)?;
    let abs = repo_path.join(&safe);
    let content = read_bounded_source_file(&abs)?;
    let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let lang = detect_language_for_ext(ext)?;
    let parsed = parse_source_content(&content, &safe, lang);
    let target = format!("FUNC:{}", short_sym);
    let matched = find_matching_function(&parsed.functions, &target)?;
    Some(normalized_ast_sha256(&matched.source, lang))
}

/// Seals a verified snapshot after `verify-proof --mutation-check` succeeds.
pub fn seal_verified_snapshot(
    repo_path: &Path,
    source_file: &str,
    short_sym: &str,
    fn_source: &str,
    proof_grade: &str,
) {
    let norm_src = normalize_rel_path(source_file);
    let Some((_parsed, contract)) = find_function_spec(repo_path, &norm_src, short_sym) else {
        return;
    };
    if contract.is_legacy_unverified {
        return;
    }
    let state = if proof_grade == "TITANIUM" {
        "TITANIUM_VERIFIED"
    } else {
        "SILVER_VERIFIED"
    };
    let ext = Path::new(&norm_src)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let ast_hash = normalized_ast_sha256(fn_source, lang);
    let _ = record_spec_snapshot(
        repo_path,
        &norm_src,
        &contract,
        Some(ast_hash),
        state,
        &format!("Sealed by verify-proof ({})", proof_grade),
    );
}

pub fn load_module_spec(repo_path: &Path, src_rel: &str) -> Option<ParsedModuleSpec> {
    let safe_src = validate_src_rel(repo_path, src_rel)?;
    let cfg = ProvenConfig::load(repo_path);
    for root in read_specs_roots(repo_path, &cfg) {
        let abs_spec = abs_spec_path_in_root(&root, &safe_src);
        if let Some(content) = read_bounded_source_file(&abs_spec) {
            let spec_disp = display_spec_path(repo_path, &abs_spec);
            return Some(parse_spec_markdown(&content, &spec_disp, &safe_src));
        }
    }
    None
}

pub fn find_function_spec(
    repo_path: &Path,
    src_rel: &str,
    short_sym: &str,
) -> Option<(ParsedModuleSpec, FunctionSpecContract)> {
    let parsed = load_module_spec(repo_path, src_rel)?;
    let needle = short_sym.strip_prefix("FUNC:").unwrap_or(short_sym);
    let needle_short = needle.split('.').next_back().unwrap_or(needle);
    let matched = parsed
        .functions
        .iter()
        .find(|f| {
            let fs = f.symbol.split('.').next_back().unwrap_or(&f.symbol);
            f.symbol == needle || fs == needle_short
        })
        .cloned()?;
    Some((parsed, matched))
}

pub fn load_all_module_specs(repo_path: &Path) -> Vec<ParsedModuleSpec> {
    let cfg = ProvenConfig::load(repo_path);
    let mut files = Vec::new();
    let mut seen_sources = HashSet::new();

    for abs_root in read_specs_roots(repo_path, &cfg) {
        if !abs_root.is_dir() {
            continue;
        }
        let mut root_files = Vec::new();
        for entry in WalkDir::new(&abs_root)
            .max_depth(12)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let name = entry.file_name().to_string_lossy();
                if name.ends_with(".spec.md") {
                    let rel_from_root = entry
                        .path()
                        .strip_prefix(&abs_root)
                        .unwrap_or(entry.path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    if rel_from_root.starts_with(".snapshots/")
                        || rel_from_root.contains("/.snapshots/")
                    {
                        continue;
                    }
                    let default_src = rel_from_root
                        .strip_suffix(".spec.md")
                        .unwrap_or(&rel_from_root)
                        .to_string();
                    let norm_src = normalize_rel_path(&default_src);
                    if seen_sources.insert(norm_src.clone()) {
                        let spec_disp = display_spec_path(repo_path, entry.path());
                        root_files.push((entry.path().to_path_buf(), spec_disp, norm_src));
                    }
                }
            }
        }
        root_files.sort_by(|a, b| a.1.cmp(&b.1));
        files.extend(root_files);
    }
    files.sort_by(|a, b| a.2.cmp(&b.2));

    let mut out = Vec::new();
    for (abs_p, spec_disp, default_src) in files {
        let Some(raw) = read_bounded_source_file(&abs_p) else {
            continue;
        };
        out.push(parse_spec_markdown(&raw, &spec_disp, &default_src));
    }
    out
}

/// Inserts `SPEC` nodes and `DESCRIBES_SYMBOL` edges into `RepoGraph`.
pub fn inject_spec_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let specs = load_all_module_specs(repo_path);
    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    for spec in specs {
        let src_file = normalize_rel_path(&spec.source_file);
        let file_node_id = format!("FILE:{}", src_file);

        for fc in &spec.functions {
            let spec_id = format!("SPEC:{}::{}", src_file, fc.symbol);
            let kind = if fc.is_legacy_unverified {
                "legacy_spec"
            } else {
                "function_spec"
            };
            graph.nodes.insert(
                spec_id.clone(),
                GraphNode {
                    id: spec_id.clone(),
                    node_type: "SPEC".to_string(),
                    name: fc.symbol.clone(),
                    kind: kind.to_string(),
                    is_project_defined: true,
                    defined_in: Some(spec.spec_file.clone()),
                    module: Some(module_path_from_rel(&src_file)),
                    start_line: None,
                    end_line: None,
                    signature: Some(fc.signature.clone()),
                },
            );

            // Resolve matching target node (Function in matching file -> short FUNC -> FILE fallback)
            let target_short = fc.symbol.split('.').next_back().unwrap_or(&fc.symbol);
            let dst_node = graph
                .nodes
                .values()
                .find(|n| {
                    n.node_type == "Function"
                        && n.defined_in.as_deref() == Some(src_file.as_str())
                        && (n.name == fc.symbol
                            || n.name.split('.').next_back().unwrap_or(&n.name) == target_short)
                })
                .map(|n| n.id.clone())
                .or_else(|| {
                    if graph.nodes.contains_key(&file_node_id) {
                        Some(file_node_id.clone())
                    } else {
                        None
                    }
                });

            if let Some(dst_id) = dst_node
                && existing_edges.insert((
                    spec_id.clone(),
                    dst_id.clone(),
                    "DESCRIBES_SYMBOL".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: spec_id,
                    dst: dst_id,
                    relation: "DESCRIBES_SYMBOL".to_string(),
                });
            }
        }
    }
}

pub fn build_unified_repo_graph(repo_path: &Path) -> RepoGraph {
    let mut graph = build_repo_graph_parallel(repo_path);
    inject_spec_nodes_into_graph(repo_path, &mut graph);
    crate::skill_graph::inject_skill_nodes_into_graph(repo_path, &mut graph);
    crate::test_graph::inject_test_nodes_into_graph(repo_path, &mut graph);
    crate::test_graph::inject_memory_nodes_into_graph(repo_path, &mut graph);
    graph
}

fn normalize_case_str(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn upsert_spec(repo_path: &Path, req: &UpsertSpecRequest) -> serde_json::Value {
    if let Some(role) = current_agent_role()
        && !matches!(role.as_str(), "architect" | "planner")
    {
        let msg = format!(
            "PROVEN ROLE FIREWALL (`{}`): Only `architect` or `planner` may upsert specs (`{}`).",
            role, req.source_file
        );
        crate::audit::record_audit_event(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            Some(&req.source_file),
            Some(&req.symbol),
            &msg,
            Some(json!({ "action": "upsert_spec", "role": role })),
        );
        return json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": msg,
        });
    }

    let cfg = ProvenConfig::load(repo_path);
    let Some(safe_src) = validate_src_rel(repo_path, &req.source_file) else {
        return json!({
            "status": "error",
            "message": format!("Unsafe repository-relative source path: {}", req.source_file),
        });
    };

    let abs_spec = abs_spec_path_in_root(&proven_specs_dir(repo_path, &cfg), &safe_src);
    let spec_disp = display_spec_path(repo_path, &abs_spec);

    let mut parsed = load_module_spec(repo_path, &safe_src).unwrap_or_else(|| ParsedModuleSpec {
        spec_file: spec_disp.clone(),
        source_file: safe_src.clone(),
        header: ModuleSpecHeader {
            module_path: safe_src.clone(),
            domain: req
                .domain
                .clone()
                .unwrap_or_else(|| "Module specification".to_string()),
            types_and_imports: req.types_and_imports.clone().unwrap_or_default(),
            module_invariants: req.module_invariants.clone().unwrap_or_default(),
            env_keys: req.env_keys.clone(),
        },
        functions: Vec::new(),
        validation_errors: Vec::new(),
    });

    if let Some(d) = &req.domain
        && !d.trim().is_empty()
    {
        parsed.header.domain = d.trim().to_string();
    }
    if let Some(t) = &req.types_and_imports
        && !t.trim().is_empty()
    {
        parsed.header.types_and_imports = t.trim().to_string();
    }
    if let Some(m) = &req.module_invariants
        && !m.trim().is_empty()
    {
        parsed.header.module_invariants = m.trim().to_string();
    }
    for ek in &req.env_keys {
        let cleaned = clean_backticks_outer(ek);
        if !cleaned.is_empty() && !parsed.header.env_keys.iter().any(|k| k == &cleaned) {
            parsed.header.env_keys.push(cleaned);
        }
    }

    let short_sym = req
        .symbol
        .trim()
        .strip_prefix("FUNC:")
        .unwrap_or(req.symbol.trim())
        .to_string();

    let contract = FunctionSpecContract {
        symbol: short_sym.clone(),
        signature: clean_backticks_outer(&req.signature),
        intent: req.intent.trim().to_string(),
        inputs: if req.inputs.is_empty() {
            vec!["none".to_string()]
        } else {
            req.inputs.clone()
        },
        returns: req.returns.trim().to_string(),
        raises: req.raises.clone().unwrap_or_default().trim().to_string(),
        guards: req
            .guards
            .iter()
            .map(|g| clean_backticks_outer(g))
            .filter(|g| !g.is_empty() && !is_none_placeholder(g))
            .collect(),
        constants: req
            .constants
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty() && !is_none_placeholder(c))
            .collect(),
        side_effects_and_invariants: req.side_effects_and_invariants.trim().to_string(),
        canonical_cases: req
            .canonical_cases
            .iter()
            .map(|c| clean_backticks_outer(c))
            .filter(|c| !c.is_empty())
            .collect(),
        is_legacy_unverified: false,
    };

    let val_errs = validate_function_contract(&contract);
    if !val_errs.is_empty() {
        return json!({
            "status": "error",
            "message": "Incomplete 8-field function contract.",
            "validation_errors": val_errs,
        });
    }

    if req.allow_breaking && req.reason.as_deref().unwrap_or("").trim().is_empty() {
        return json!({
            "status": "error",
            "code": "MISSING_BREAKING_REASON",
            "message": "Using `--allow-breaking` requires a non-empty `--reason` explaining the intentional spec change.",
        });
    }

    let existing_fn = parsed
        .functions
        .iter()
        .find(|f| f.symbol == short_sym)
        .cloned();
    let mut is_breaking_change = false;
    let mut signature_changed = false;
    let mut dropped_cases: Vec<String> = Vec::new();
    if let Some(ref old_fc) = existing_fn
        && !old_fc.is_legacy_unverified
    {
        if old_fc.signature.trim() != contract.signature.trim() {
            signature_changed = true;
        }
        if !old_fc.canonical_cases.is_empty() {
            let new_norm: HashSet<String> = contract
                .canonical_cases
                .iter()
                .map(|c| normalize_case_str(c))
                .collect();
            dropped_cases = old_fc
                .canonical_cases
                .iter()
                .filter(|c| {
                    let nc = normalize_case_str(c);
                    !nc.is_empty()
                        && nc != "Pending human specification review"
                        && !new_norm.contains(&nc)
                })
                .cloned()
                .collect();
        }
    }
    if signature_changed || !dropped_cases.is_empty() {
        is_breaking_change = true;
        if !req.allow_breaking {
            return json!({
                "status": "error",
                "code": "BREAKING_SPEC_CHANGE",
                "signature_changed": signature_changed,
                "dropped_canonical_cases": dropped_cases,
                "message": "Existing Signature or Canonical Cases cannot be deleted or altered silently. Append new cases additively, or pass `--allow-breaking --reason \"...\"` for intentional business rule changes.",
            });
        }
    }

    if let Some(slot) = parsed.functions.iter_mut().find(|f| f.symbol == short_sym) {
        *slot = contract.clone();
    } else {
        parsed.functions.push(contract.clone());
    }

    let rendered = render_module_spec_markdown(&parsed);
    if let Err(e) = atomic_write_locked(repo_path, ".spec_write.lock", &abs_spec, &rendered) {
        return json!({
            "status": "error",
            "message": format!("Failed to write spec file '{}': {}", spec_disp, e),
        });
    }

    let ast_hash = current_ast_sha_for_symbol(repo_path, &safe_src, &short_sym);
    let reason = req
        .reason
        .clone()
        .unwrap_or_else(|| "Upsert 8-field function spec".to_string());
    let snap_state = if req.allow_breaking || is_breaking_change {
        "BREAKING_DRAFT"
    } else {
        "DRAFT"
    };
    let snap_res = record_spec_snapshot(
        repo_path,
        &safe_src,
        &contract,
        ast_hash,
        snap_state,
        &reason,
    );

    if snap_state == "BREAKING_DRAFT" {
        crate::audit::record_audit_event(
            repo_path,
            "BREAKING_SPEC_APPROVED",
            Some(&safe_src),
            Some(&format!("FUNC:{}", short_sym)),
            &reason,
            Some(json!({
                "signature_changed": signature_changed,
                "dropped_canonical_cases": dropped_cases,
                "verification_state": snap_state,
            })),
        );
    }

    // Update Spec Lock + updated_spec_files in SessionState
    let mut state = SessionState::load(repo_path);
    SessionState::push_unique(&mut state.updated_spec_files, &safe_src);
    if req.allow_breaking || snap_state == "BREAKING_DRAFT" {
        SessionState::push_unique(
            &mut state.breaking_approved_targets,
            &format!("{}::FUNC:{}", safe_src, short_sym),
        );
    }
    let spec_sha = compute_contract_sha256(&contract);
    let lock_key = format!("{}::{}", safe_src, short_sym);
    state.spec_locks.insert(
        lock_key,
        SpecLockEntry {
            source_file: safe_src.clone(),
            symbol: Some(short_sym.clone()),
            locked_signature: Some(contract.signature.clone()),
            locked_constants: contract.constants.clone(),
            locked_guards: contract.guards.clone(),
            spec_sha256: Some(spec_sha),
            locked_at_utc: now_utc_iso8601(),
        },
    );
    let _ = state.save(repo_path);

    match snap_res {
        Ok(Some(snap)) => json!({
            "status": "success",
            "spec_file": spec_disp,
            "source_file": safe_src,
            "symbol": format!("FUNC:{}", short_sym),
            "snapshot": snap,
            "spec_lock_recorded": true,
        }),
        Ok(None) => json!({
            "status": "success",
            "spec_file": spec_disp,
            "source_file": safe_src,
            "symbol": format!("FUNC:{}", short_sym),
            "snapshot": null,
            "note": "Spec unchanged from latest snapshot; Spec Lock refreshed.",
            "spec_lock_recorded": true,
        }),
        Err(e) => json!({
            "status": "error",
            "spec_file": spec_disp,
            "message": e,
        }),
    }
}

pub fn show_spec(repo_path: &Path, query: &str, rev: Option<usize>) -> serde_json::Value {
    let q = query.trim();
    let cfg = ProvenConfig::load(repo_path);

    if let Some((src_part, sym_part)) = q.split_once("::") {
        let src_norm = normalize_rel_path(src_part);
        let short = sym_part.strip_prefix("FUNC:").unwrap_or(sym_part);
        return show_symbol_spec(repo_path, &src_norm, short, rev);
    }

    if let Some(sym_name) = q.strip_prefix("FUNC:") {
        for parsed in load_all_module_specs(repo_path) {
            if parsed.functions.iter().any(|f| {
                f.symbol == sym_name || f.symbol.split('.').next_back() == Some(sym_name)
            }) {
                return show_symbol_spec(repo_path, &parsed.source_file, sym_name, rev);
            }
        }
        return json!({
            "status": "not_found",
            "query": q,
            "message": format!("No SPEC_NODE found matching '{}'.", q),
        });
    }

    let norm = normalize_rel_path(q);
    let specs_root = proven_specs_dir(repo_path, &cfg);
    let src_from_state_specs = Path::new(q)
        .strip_prefix(&specs_root)
        .ok()
        .and_then(|rel| {
            rel.to_string_lossy()
                .replace('\\', "/")
                .strip_suffix(".spec.md")
                .map(ToString::to_string)
        });
    let src_candidate = src_from_state_specs
        .or_else(|| source_file_from_spec(&cfg.project.specs_dir, &norm))
        .unwrap_or(norm.clone());
    if let Some(parsed) = load_module_spec(repo_path, &src_candidate) {
        let snaps = load_snapshots_for_source(repo_path, &parsed.source_file);
        let skills =
            crate::skill_graph::inspect_skills_for_target(repo_path, &parsed.source_file, None);
        let routed_ids: Vec<String> = skills
            .all_skills_summary
            .into_iter()
            .map(|s| s.skill_id)
            .collect();
        return json!({
            "status": "success",
            "mode": "module",
            "spec_file": parsed.spec_file,
            "source_file": parsed.source_file,
            "header": parsed.header,
            "functions": parsed.functions,
            "validation_errors": parsed.validation_errors,
            "snapshot_count": snaps.len(),
            "related_skills": routed_ids,
        });
    }

    // Fallback: match symbol by bare name across all spec files
    for parsed in load_all_module_specs(repo_path) {
        if parsed
            .functions
            .iter()
            .any(|f| f.symbol == q || f.symbol.split('.').next_back() == Some(q))
        {
            return show_symbol_spec(repo_path, &parsed.source_file, q, rev);
        }
    }

    json!({
        "status": "not_found",
        "query": q,
        "message": format!("No spec found for '{}'.", q),
    })
}

fn show_symbol_spec(
    repo_path: &Path,
    src_rel: &str,
    sym_name: &str,
    rev: Option<usize>,
) -> serde_json::Value {
    let sym_short = sym_name.split('.').next_back().unwrap_or(sym_name);
    let snaps = load_snapshots_for_source(repo_path, src_rel);
    let sym_snaps: Vec<&SpecSnapshot> = snaps
        .iter()
        .filter(|s| {
            let clean = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
            clean == sym_name || clean.split('.').next_back() == Some(sym_short)
        })
        .collect();

    if let Some(target_rev) = rev {
        if let Some(snap) = sym_snaps.iter().find(|s| s.rev == target_rev) {
            return json!({
                "status": "success",
                "mode": "snapshot_revision",
                "source_file": src_rel,
                "snapshot": snap,
            });
        }
        return json!({
            "status": "not_found",
            "source_file": src_rel,
            "symbol": sym_name,
            "rev": target_rev,
            "message": format!("Snapshot revision v{} not found for FUNC:{}.", target_rev, sym_name),
        });
    }

    if let Some((parsed, contract)) = find_function_spec(repo_path, src_rel, sym_name) {
        let skills = crate::skill_graph::inspect_skills_for_target(
            repo_path,
            &parsed.source_file,
            Some(&contract.symbol),
        );
        let routed_ids: Vec<String> = skills
            .all_skills_summary
            .into_iter()
            .map(|s| s.skill_id)
            .collect();
        return json!({
            "status": "success",
            "mode": "function",
            "spec_file": parsed.spec_file,
            "source_file": parsed.source_file,
            "header": parsed.header,
            "contract": contract,
            "validation_errors": validate_function_contract(&contract),
            "latest_snapshot": sym_snaps.last().copied(),
            "related_skills": routed_ids,
        });
    }

    json!({
        "status": "not_found",
        "source_file": src_rel,
        "symbol": sym_name,
        "message": format!("FUNC:{} not found in spec for '{}'.", sym_name, src_rel),
    })
}

pub fn search_specs(repo_path: &Path, query: &str) -> serde_json::Value {
    let q = query.trim().to_lowercase();
    let mut hits = Vec::new();
    for parsed in load_all_module_specs(repo_path) {
        let snaps = load_snapshots_for_source(repo_path, &parsed.source_file);
        for fc in &parsed.functions {
            let mut matched_fields = Vec::new();
            let mut check = |name: &str, hay: &str| {
                if q.is_empty() || hay.to_lowercase().contains(&q) {
                    matched_fields.push(name.to_string());
                }
            };
            check("symbol", &fc.symbol);
            check("signature", &fc.signature);
            check("intent", &fc.intent);
            check("inputs", &fc.inputs.join(" "));
            check("returns", &fc.returns);
            check("raises", &fc.raises);
            check("guards", &fc.guards.join(" "));
            check("constants", &fc.constants.join(" "));
            check("side_effects_and_invariants", &fc.side_effects_and_invariants);
            check("canonical_cases", &fc.canonical_cases.join(" "));

            if !matched_fields.is_empty() {
                let sym_id = format!("FUNC:{}", fc.symbol);
                let latest_state = snaps
                    .iter()
                    .rfind(|s| s.symbol_id == sym_id)
                    .map(|s| s.verification_state.clone())
                    .unwrap_or_else(|| {
                        if fc.is_legacy_unverified {
                            "LEGACY_UNVERIFIED".to_string()
                        } else {
                            "UNTRACKED".to_string()
                        }
                    });
                hits.push(SpecSearchHit {
                    spec_file: parsed.spec_file.clone(),
                    source_file: parsed.source_file.clone(),
                    symbol: sym_id,
                    signature: fc.signature.clone(),
                    intent: fc.intent.clone(),
                    latest_state,
                    matched_fields,
                });
            }
        }
    }

    json!({
        "status": "success",
        "query": query,
        "count": hits.len(),
        "hits": hits,
    })
}

pub fn spec_history(repo_path: &Path, query: &str) -> serde_json::Value {
    let q = query.trim();
    if let Some((src_part, sym_part)) = q.split_once("::") {
        let norm_src = normalize_rel_path(src_part);
        let sym_short = sym_part.strip_prefix("FUNC:").unwrap_or(sym_part);
        let snaps: Vec<SpecSnapshot> = load_snapshots_for_source(repo_path, &norm_src)
            .into_iter()
            .filter(|s| {
                let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
                c == sym_short || c.split('.').next_back() == Some(sym_short)
            })
            .collect();
        return json!({
            "status": "success",
            "query": q,
            "count": snaps.len(),
            "snapshots": snaps,
        });
    }

    let sym_needle = q.strip_prefix("FUNC:");
    let cfg = ProvenConfig::load(repo_path);
    let mut collected = Vec::new();
    let mut seen_snaps: HashSet<(String, String, usize, String)> = HashSet::new();
    for root in read_specs_roots(repo_path, &cfg) {
        let snap_root = root.join(".snapshots");
        if snap_root.is_dir() {
            for entry in WalkDir::new(&snap_root)
                .max_depth(12)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file()
                    && entry.file_name().to_string_lossy().ends_with(".jsonl")
                    && let Ok(raw) = fs::read_to_string(entry.path())
                {
                    for line in raw.lines() {
                        if let Ok(snap) = serde_json::from_str::<SpecSnapshot>(line.trim()) {
                            let keep = if let Some(sn) = sym_needle {
                                let c = snap.symbol_id.strip_prefix("FUNC:").unwrap_or(&snap.symbol_id);
                                c == sn || c.split('.').next_back() == Some(sn)
                            } else {
                                let nq = normalize_rel_path(q);
                                let c = snap.symbol_id.strip_prefix("FUNC:").unwrap_or(&snap.symbol_id);
                                snap.source_file == nq
                                    || c == q
                                    || c.split('.').next_back() == Some(q)
                            };
                            if keep
                                && seen_snaps.insert((
                                    snap.source_file.clone(),
                                    snap.symbol_id.clone(),
                                    snap.rev,
                                    snap.snapshot_id.clone(),
                                ))
                            {
                                collected.push(snap);
                            }
                        }
                    }
                }
            }
        }
    }

    collected.sort_by(|a, b| a.rev.cmp(&b.rev).then_with(|| a.timestamp_utc.cmp(&b.timestamp_utc)));
    json!({
        "status": "success",
        "query": q,
        "count": collected.len(),
        "snapshots": collected,
    })
}

pub fn spec_diff(
    repo_path: &Path,
    symbol_query: &str,
    from_rev: usize,
    to_rev: usize,
) -> serde_json::Value {
    let hist = spec_history(repo_path, symbol_query);
    let snaps: Vec<SpecSnapshot> = hist["snapshots"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| serde_json::from_value::<SpecSnapshot>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default();

    let Some(a) = snaps.iter().find(|s| s.rev == from_rev) else {
        return json!({
            "status": "error",
            "message": format!("Snapshot rev v{} not found for '{}'.", from_rev, symbol_query),
        });
    };
    let Some(b) = snaps.iter().find(|s| s.rev == to_rev) else {
        return json!({
            "status": "error",
            "message": format!("Snapshot rev v{} not found for '{}'.", to_rev, symbol_query),
        });
    };

    let ca = &a.contract;
    let cb = &b.contract;
    let mut diffs = Vec::new();
    let mut push_if = |field: &str, va: String, vb: String| {
        if va != vb {
            diffs.push(SpecFieldDiff {
                field: field.to_string(),
                before: va,
                after: vb,
            });
        }
    };
    push_if("Signature", ca.signature.clone(), cb.signature.clone());
    push_if("Intent", ca.intent.clone(), cb.intent.clone());
    push_if("Inputs", ca.inputs.join("; "), cb.inputs.join("; "));
    push_if("Returns", ca.returns.clone(), cb.returns.clone());
    push_if("Raises", ca.raises.clone(), cb.raises.clone());
    push_if("Guards", ca.guards.join(", "), cb.guards.join(", "));
    push_if("Constants", ca.constants.join(", "), cb.constants.join(", "));
    push_if(
        "Side Effects & Invariants",
        ca.side_effects_and_invariants.clone(),
        cb.side_effects_and_invariants.clone(),
    );
    push_if(
        "Canonical Cases",
        ca.canonical_cases.join(" | "),
        cb.canonical_cases.join(" | "),
    );

    json!({
        "status": "success",
        "symbol": b.symbol_id,
        "from_snapshot": a.snapshot_id,
        "to_snapshot": b.snapshot_id,
        "changed_field_count": diffs.len(),
        "diffs": diffs,
    })
}

pub fn bootstrap_spec(repo_path: &Path, src_rel_path: &str) -> serde_json::Value {
    let Some(safe_src) = validate_src_rel(repo_path, src_rel_path) else {
        return json!({
            "status": "error",
            "message": format!("Unsafe repository-relative path: {}", src_rel_path),
        });
    };
    let abs_src = repo_path.join(&safe_src);
    let Some(content) = read_bounded_source_file(&abs_src) else {
        return json!({
            "status": "error",
            "message": format!("Source file '{}' does not exist or exceeds 1MB limit.", safe_src),
        });
    };

    let cfg = ProvenConfig::load(repo_path);
    let abs_spec = abs_spec_path_in_root(&proven_specs_dir(repo_path, &cfg), &safe_src);
    let spec_disp = display_spec_path(repo_path, &abs_spec);
    if abs_spec.exists() || load_module_spec(repo_path, &safe_src).is_some() {
        return json!({
            "status": "success",
            "spec_file": spec_disp,
            "already_exists": true,
            "message": "Spec file already exists; preserving existing contract.",
        });
    }

    let ext = abs_src.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let parsed_src = parse_source_content(&content, &safe_src, lang);

    let mut fn_contracts = Vec::new();
    for fn_span in &parsed_src.functions {
        let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
        if short.starts_with("test_") {
            continue;
        }
        fn_contracts.push(FunctionSpecContract {
            symbol: fn_span.name.clone(),
            signature: fn_span.signature.clone(),
            intent: if fn_span.docstring.trim().is_empty() {
                format!("Legacy function `{}` extracted from AST.", fn_span.name)
            } else {
                fn_span.docstring.lines().next().unwrap_or("").trim().to_string()
            },
            inputs: extract_param_placeholders_from_sig(&fn_span.signature),
            returns: "Document expected return type and value".to_string(),
            raises: String::new(),
            guards: Vec::new(),
            constants: Vec::new(),
            side_effects_and_invariants: "Inspect and document side effects".to_string(),
            canonical_cases: Vec::new(),
            is_legacy_unverified: true,
        });
    }

    let parsed_mod = ParsedModuleSpec {
        spec_file: spec_disp.clone(),
        source_file: safe_src.clone(),
        header: ModuleSpecHeader {
            module_path: safe_src.clone(),
            domain: format!("Bootstrapped legacy specification for `{}`", safe_src),
            types_and_imports: parsed_src.imports.join(", "),
            module_invariants: String::new(),
            env_keys: Vec::new(),
        },
        functions: fn_contracts,
        validation_errors: Vec::new(),
    };

    let md = render_module_spec_markdown(&parsed_mod);
    if let Err(e) = atomic_write_locked(repo_path, ".spec_write.lock", &abs_spec, &md) {
        return json!({
            "status": "error",
            "message": format!("Failed to write bootstrapped spec: {}", e),
        });
    }

    json!({
        "status": "success",
        "spec_file": spec_disp,
        "source_file": safe_src,
        "bootstrapped_functions": parsed_mod.functions.len(),
        "is_legacy_unverified": true,
    })
}

/// Non-intrusive spec capture for `gate.mode = "gradual"`: creates or appends
/// `[LEGACY_UNVERIFIED]` draft contracts only for functions not yet present in `docs/specs/`,
/// strictly preserving any existing hand-written or verified contracts untouched.
pub fn auto_capture_gradual_spec(repo_path: &Path, src_rel_path: &str) -> Option<String> {
    let safe_src = validate_src_rel(repo_path, src_rel_path)?;
    let abs_src = repo_path.join(&safe_src);
    let content = read_bounded_source_file(&abs_src)?;
    let ext = abs_src.extension().and_then(|s| s.to_str())?;
    let lang = detect_language_for_ext(ext)?;
    let parsed_src = parse_source_content(&content, &safe_src, lang);

    let candidate_fns: Vec<_> = parsed_src
        .functions
        .iter()
        .filter(|f| {
            let short = f.name.split('.').next_back().unwrap_or(&f.name);
            !short.starts_with("test_")
                && !matches!(short, "__init__" | "__repr__" | "main" | "fmt")
        })
        .collect();
    if candidate_fns.is_empty() {
        return None;
    }

    let cfg = ProvenConfig::load(repo_path);
    let abs_spec = abs_spec_path_in_root(&proven_specs_dir(repo_path, &cfg), &safe_src);
    let spec_disp = display_spec_path(repo_path, &abs_spec);
    let mut parsed_mod = load_module_spec(repo_path, &safe_src).unwrap_or_else(|| ParsedModuleSpec {
        spec_file: spec_disp.clone(),
        source_file: safe_src.clone(),
        header: ModuleSpecHeader {
            module_path: safe_src.clone(),
            domain: format!("Auto-captured gradual specification for `{}`", safe_src),
            types_and_imports: parsed_src.imports.join(", "),
            module_invariants: String::new(),
            env_keys: Vec::new(),
        },
        functions: Vec::new(),
        validation_errors: Vec::new(),
    });

    if parsed_mod.header.types_and_imports.trim().is_empty() && !parsed_src.imports.is_empty() {
        parsed_mod.header.types_and_imports = parsed_src.imports.join(", ");
    }

    let mut newly_added: Vec<(FunctionSpecContract, String)> = Vec::new();
    for fn_span in candidate_fns {
        let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
        let already_covered = parsed_mod.functions.iter().any(|existing| {
            let ex_short = existing
                .symbol
                .split('.')
                .next_back()
                .unwrap_or(&existing.symbol);
            existing.symbol == fn_span.name || ex_short == short
        });
        if already_covered {
            continue;
        }
        let draft = FunctionSpecContract {
            symbol: fn_span.name.clone(),
            signature: fn_span.signature.clone(),
            intent: if fn_span.docstring.trim().is_empty() {
                format!("Auto-captured draft contract for `{}`.", fn_span.name)
            } else {
                fn_span
                    .docstring
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            },
            inputs: extract_param_placeholders_from_sig(&fn_span.signature),
            returns: "Document expected return value".to_string(),
            raises: String::new(),
            guards: Vec::new(),
            constants: Vec::new(),
            side_effects_and_invariants: "Inspect and document side effects".to_string(),
            canonical_cases: Vec::new(),
            is_legacy_unverified: true,
        };
        let fn_sha = normalized_ast_sha256(&fn_span.source, lang);
        parsed_mod.functions.push(draft.clone());
        newly_added.push((draft, fn_sha));
    }

    if newly_added.is_empty() {
        return None;
    }

    let md = render_module_spec_markdown(&parsed_mod);
    atomic_write_locked(repo_path, ".spec_write.lock", &abs_spec, &md).ok()?;

    for (draft, fn_sha) in &newly_added {
        let _ = record_spec_snapshot(
            repo_path,
            &safe_src,
            draft,
            Some(fn_sha.clone()),
            "GRADUAL_DRAFT",
            "Auto-captured draft spec in gradual mode",
        );
    }

    Some(spec_disp)
}

fn extract_param_placeholders_from_sig(sig: &str) -> Vec<String> {
    let Some(open) = sig.find('(') else {
        return vec!["none".to_string()];
    };
    let Some(close) = sig.rfind(')') else {
        return vec!["none".to_string()];
    };
    if close <= open + 1 {
        return vec!["none".to_string()];
    }
    let inside = &sig[open + 1..close];
    let params = split_list_preserving_parens(inside);
    let cleaned: Vec<String> = params
        .into_iter()
        .filter(|p| {
            let t = p.trim();
            !matches!(t, "" | "self" | "&self" | "&mut self" | "cls")
        })
        .collect();
    if cleaned.is_empty() {
        vec!["none".to_string()]
    } else {
        cleaned
    }
}

pub fn validate_specs_in_repo(repo_path: &Path, target_file: Option<&str>) -> serde_json::Value {
    let mut checked = Vec::new();
    let mut errors: Vec<HashMap<String, Vec<String>>> = Vec::new();

    if let Some(tf) = target_file {
        let cfg = ProvenConfig::load(repo_path);
        let norm = normalize_rel_path(tf);
        let src = source_file_from_spec(&cfg.project.specs_dir, &norm).unwrap_or(norm);
        if let Some(parsed) = load_module_spec(repo_path, &src) {
            checked.push(parsed.spec_file.clone());
            if !parsed.validation_errors.is_empty() {
                let mut m = HashMap::new();
                m.insert(parsed.spec_file.clone(), parsed.validation_errors);
                errors.push(m);
            }
        } else {
            return json!({
                "status": "error",
                "passed": false,
                "message": format!("No structured spec file found for '{}'.", tf),
            });
        }
    } else {
        for parsed in load_all_module_specs(repo_path) {
            checked.push(parsed.spec_file.clone());
            if !parsed.validation_errors.is_empty() {
                let mut m = HashMap::new();
                m.insert(parsed.spec_file.clone(), parsed.validation_errors);
                errors.push(m);
            }
        }
    }

    json!({
        "status": if errors.is_empty() { "success" } else { "error" },
        "passed": errors.is_empty(),
        "checked_spec_files": checked,
        "errors": errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_breaking_signature_change_and_disk_draft_lifecycle() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/calc.py"),
            "def price(amount: int) -> int:\n    return amount * 2\n",
        )
        .expect("write src");

        let base_req = UpsertSpecRequest {
            source_file: "src/calc.py".to_string(),
            symbol: "price".to_string(),
            domain: Some("Pricing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def price(amount: int) -> int".to_string(),
            intent: "Doubles amount".to_string(),
            inputs: vec!["amount: int".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: Vec::new(),
            constants: vec!["2".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["price(5) == 10".to_string()],
            reason: Some("Initial spec".to_string()),
            allow_breaking: false,
        };
        let r1 = upsert_spec(repo, &base_req);
        assert_eq!(r1["status"].as_str(), Some("success"));
        assert!(!is_symbol_breaking_draft_on_disk(repo, "src/calc.py", "FUNC:price"));

        // Signature change without --allow-breaking must fail with BREAKING_SPEC_CHANGE
        let mut sig_change = base_req.clone();
        sig_change.signature = "def price(amount: int, tax: int) -> int".to_string();
        let r2 = upsert_spec(repo, &sig_change);
        assert_eq!(r2["status"].as_str(), Some("error"));
        assert_eq!(r2["code"].as_str(), Some("BREAKING_SPEC_CHANGE"));
        assert_eq!(r2["signature_changed"].as_bool(), Some(true));

        // Signature change WITH --allow-breaking --reason records BREAKING_DRAFT + audit event
        sig_change.allow_breaking = true;
        sig_change.reason = Some("Add tax parameter".to_string());
        let r3 = upsert_spec(repo, &sig_change);
        assert_eq!(r3["status"].as_str(), Some("success"));
        assert!(is_symbol_breaking_draft_on_disk(repo, "src/calc.py", "FUNC:price"));

        let events = crate::audit::read_audit_events(repo, Some("BREAKING_SPEC_APPROVED"), None, None);
        assert_eq!(events.len(), 1);

        // Sealing verified snapshot clears BREAKING_DRAFT on disk
        seal_verified_snapshot(
            repo,
            "src/calc.py",
            "price",
            "def price(amount: int, tax: int) -> int:\n    return amount * 2 + tax",
            "TITANIUM",
        );
        assert!(!is_symbol_breaking_draft_on_disk(repo, "src/calc.py", "FUNC:price"));
    }
}
