use crate::ast_graph::{
    detect_language_for_ext, is_noisy_dir, is_test_file_path, mask_brace_line, mask_python_line,
    parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::config::{
    ProvenConfig, SessionState, glob_matches, normalize_rel_path, now_utc_iso8601, proven_specs_dir,
};
use crate::models::{
    CodeBlueprint, FunctionSpan, FunctionSpecContract, SiblingArchetype, SpecLockEntry, SpecSnippet,
};
use crate::oracle::{
    audit_changed_files_env_keys, detect_concurrency_risk, detect_integration_slice,
    discover_target_specs,
};
use crate::skill_graph::inspect_skills_for_target;
use crate::spec_manager::load_module_spec;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

pub fn is_non_code_or_doc_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    let lower = norm.to_ascii_lowercase();
    if is_test_file_path(&norm) {
        return true;
    }
    let ext = Path::new(&lower)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        ext,
        "md" | "txt"
            | "rst"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "css"
            | "scss"
            | "less"
            | "html"
            | "svg"
            | "png"
            | "jpg"
            | "lock"
    ) || lower.ends_with(".gitignore")
        || lower.starts_with(".proven/")
        || lower.starts_with(".claude/")
        || lower.starts_with(".cursor/")
        || lower.starts_with(".agents/")
}

/// Computes `LOW` | `MEDIUM` | `HIGH` risk tier for a source file (using optional proposed content).
pub fn assess_file_risk_tier(
    repo_path: &Path,
    rel_file: &str,
    content_override: Option<&str>,
    caller_count_hint: usize,
) -> String {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() || is_non_code_or_doc_path(&norm) {
        return "LOW".to_string();
    }

    let cfg = ProvenConfig::load(repo_path);
    for pat in &cfg.gate.high_risk_paths {
        if glob_matches(pat, &norm) {
            return "HIGH".to_string();
        }
    }

    let ext = Path::new(&norm)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let Some(lang) = detect_language_for_ext(ext) else {
        return "LOW".to_string();
    };

    let owned_content;
    let content = if let Some(ov) = content_override {
        ov
    } else if let Some(safe) = sanitize_repo_relative_path(repo_path, &norm)
        && let Some(disk) = read_bounded_source_file(&repo_path.join(safe))
    {
        owned_content = disk;
        &owned_content
    } else {
        // Brand new source file in a non-trivial path defaults to MEDIUM until inspected
        return "MEDIUM".to_string();
    };

    if detect_concurrency_risk("", content, lang).is_some()
        || detect_integration_slice(&norm, content, lang, &[], &[], &HashMap::new()).is_some()
        || caller_count_hint >= 3
    {
        return "HIGH".to_string();
    }

    let parsed = parse_source_content(content, &norm, lang);
    let has_substantial_fn = parsed.functions.iter().any(|f| {
        let len = f.end.saturating_sub(f.start) + 1;
        let has_branch = f.source.contains("if ")
            || f.source.contains("if(")
            || f.source.contains("match ")
            || f.source.contains("switch ")
            || f.source.contains("raise ")
            || f.source.contains("throw ")
            || f.source.contains("return Err");
        len >= 4 && has_branch
    });

    if has_substantial_fn || caller_count_hint >= 1 || !parsed.functions.is_empty() && content.lines().count() >= 10 {
        "MEDIUM".to_string()
    } else {
        "LOW".to_string()
    }
}

fn extract_sibling_archetype(
    repo_path: &Path,
    norm_file: &str,
    local_functions: &[FunctionSpan],
    file_lang: &str,
) -> SiblingArchetype {
    let mut all_fns: Vec<(String, FunctionSpan, String)> = Vec::new();
    for f in local_functions {
        all_fns.push((norm_file.to_string(), f.clone(), file_lang.to_string()));
    }

    // Also inspect sibling source files in the same directory so newly created files inherit module conventions
    if let Some(parent_rel) = Path::new(norm_file).parent() {
        let abs_dir = if parent_rel.as_os_str().is_empty() {
            repo_path.to_path_buf()
        } else {
            repo_path.join(parent_rel)
        };
        if abs_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&abs_dir)
        {
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            let mut visited = 0usize;
            for p in paths {
                if !p.is_file() {
                    continue;
                }
                let rel = p
                    .strip_prefix(repo_path)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == norm_file || is_test_file_path(&rel) || is_noisy_dir(&rel, &rel) {
                    continue;
                }
                let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(lang) = detect_language_for_ext(ext) else {
                    continue;
                };
                let Some(txt) = read_bounded_source_file(&p) else {
                    continue;
                };
                let parsed = parse_source_content(&txt, &rel, lang);
                for f in parsed.functions {
                    all_fns.push((rel.clone(), f, lang.to_string()));
                }
                visited += 1;
                if visited >= 12 {
                    break;
                }
            }
        }
    }

    let mut sample_functions = Vec::new();
    let mut return_styles: HashMap<String, usize> = HashMap::new();
    let mut guard_counts: HashMap<String, usize> = HashMap::new();

    let helper_re = Regex::new(
        r"\b((?:ensure|verify|require|check|validate|assert)_[A-Za-z0-9_]+|(?:is_locked|kyc_verified|has_permission|is_active))\b",
    )
    .ok();

    let mut candidate_fns = 0usize;
    for (_src, f, lang) in &all_fns {
        let short = f.name.split('.').next_back().unwrap_or(&f.name);
        if short.starts_with("test_")
            || matches!(short, "__init__" | "__repr__" | "new" | "default")
        {
            continue;
        }
        candidate_fns += 1;
        if sample_functions.len() < 5 {
            sample_functions.push(format!("{}: {}", f.name, f.signature));
        }
        if let Some((_, ret_part)) = f.signature.split_once("->") {
            let norm_ret = ret_part.trim().trim_end_matches('{').trim().to_string();
            if !norm_ret.is_empty() {
                let bucket = if norm_ret.starts_with("Result<") {
                    "Result<T, E>".to_string()
                } else if norm_ret.starts_with("Option<") {
                    "Option<T>".to_string()
                } else {
                    norm_ret
                };
                *return_styles.entry(bucket).or_insert(0) += 1;
            }
        }

        let is_brace = lang != "python";
        let mut in_bc = false;
        let mut seen_in_fn = HashSet::new();
        for line in f.source.lines().take(25) {
            let masked = if is_brace {
                mask_brace_line(line, &mut in_bc)
            } else {
                mask_python_line(line)
            };
            if let Some(ref re) = helper_re {
                for cap in re.captures_iter(&masked) {
                    if let Some(m) = cap.get(1) {
                        let tok = m.as_str().to_string();
                        if seen_in_fn.insert(tok.clone()) {
                            *guard_counts.entry(tok).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }

    let common_return_style = return_styles
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(k, _)| k);

    let threshold = if candidate_fns <= 2 { 1 } else { 2 };
    let mut guard_list: Vec<(String, usize)> = guard_counts
        .into_iter()
        .filter(|(_, count)| *count >= threshold)
        .collect();
    guard_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let common_guards: Vec<String> = guard_list.into_iter().take(8).map(|(g, _)| g).collect();

    SiblingArchetype {
        sample_functions,
        common_return_style,
        common_guards,
    }
}

fn extract_numbers_for_lock(text: &str) -> Vec<String> {
    let Ok(re) = Regex::new(r"\b(\d+(?:_\d+)*(?:\.\d+)?%?)\b") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cap in re.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let v = m.as_str().to_string();
            if seen.insert(v.clone()) {
                out.push(v);
            }
        }
    }
    out
}

pub fn generate_blueprint(
    repo_path: &Path,
    target_file: &str,
    target_symbol: Option<&str>,
    intent: &str,
    explicit_spec: Option<&str>,
) -> CodeBlueprint {
    let cfg = ProvenConfig::load(repo_path);
    let norm_file = sanitize_repo_relative_path(repo_path, target_file)
        .unwrap_or_else(|| normalize_rel_path(target_file));
    let abs_spec = proven_specs_dir(repo_path, &cfg).join(format!("{}.spec.md", norm_file));
    let spec_file = abs_spec
        .strip_prefix(repo_path)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| abs_spec.to_string_lossy().replace('\\', "/"));

    let abs_target = repo_path.join(&norm_file);
    let ext = abs_target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let local_content = read_bounded_source_file(&abs_target);
    let local_functions = local_content
        .as_deref()
        .map(|c| parse_source_content(c, &norm_file, lang).functions)
        .unwrap_or_default();

    let structured_mod = load_module_spec(repo_path, &norm_file);
    let spec_exists = structured_mod.is_some();
    let mut structured_specs: Vec<FunctionSpecContract> = structured_mod
        .as_ref()
        .map(|m| m.functions.clone())
        .unwrap_or_default();
    if let Some(sym) = target_symbol {
        let short = sym.strip_prefix("FUNC:").unwrap_or(sym);
        let filtered: Vec<FunctionSpecContract> = structured_specs
            .iter()
            .filter(|f| f.symbol == short || f.symbol.split('.').next_back() == Some(short))
            .cloned()
            .collect();
        if !filtered.is_empty() {
            structured_specs = filtered;
        }
    }

    let lookup_sym = target_symbol
        .map(|s| s.strip_prefix("FUNC:").unwrap_or(s))
        .unwrap_or("");
    let discovered_specs: Vec<SpecSnippet> =
        discover_target_specs(repo_path, &norm_file, lookup_sym, "", explicit_spec, &[]);

    let skill_map = inspect_skills_for_target(repo_path, &norm_file, target_symbol);
    let sibling_archetype = extract_sibling_archetype(repo_path, &norm_file, &local_functions, lang);

    let mut applicable_layer_rules = Vec::new();
    for layer in &cfg.architecture_layers {
        if layer.globs.iter().any(|g| glob_matches(g, &norm_file)) {
            applicable_layer_rules.push(format!(
                "[layer:{}] forbid_imports={:?} — {}",
                layer.name, layer.forbid_imports, layer.reason
            ));
        }
    }

    let env_audit = audit_changed_files_env_keys(repo_path, &[]);
    let allowed_env_keys = env_audit.declared_env_example_keys;
    let risk_tier = assess_file_risk_tier(repo_path, &norm_file, local_content.as_deref(), 0);

    // Record blueprint visit + Spec Lock in SessionState
    let mut state = SessionState::load(repo_path);
    SessionState::push_unique(&mut state.blueprinted_files, &norm_file);
    let mut spec_lock_recorded = false;

    for fc in &structured_specs {
        if !fc.is_legacy_unverified {
            let lock_key = format!("{}::{}", norm_file, fc.symbol);
            let sha = crate::spec_manager::compute_contract_sha256(fc);
            state.spec_locks.insert(
                lock_key,
                SpecLockEntry {
                    source_file: norm_file.clone(),
                    symbol: Some(fc.symbol.clone()),
                    locked_signature: Some(fc.signature.clone()),
                    locked_constants: fc.constants.clone(),
                    locked_guards: fc.guards.clone(),
                    spec_sha256: Some(sha),
                    locked_at_utc: now_utc_iso8601(),
                },
            );
            spec_lock_recorded = true;
        }
    }

    if !spec_lock_recorded && !discovered_specs.is_empty() {
        let joined: String = discovered_specs
            .iter()
            .map(|s| s.excerpt.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let consts = extract_numbers_for_lock(&joined);
        let lock_key = format!("{}::__module__", norm_file);
        state.spec_locks.insert(
            lock_key,
            SpecLockEntry {
                source_file: norm_file.clone(),
                symbol: target_symbol.map(|s| s.to_string()),
                locked_signature: None,
                locked_constants: consts,
                locked_guards: sibling_archetype.common_guards.clone(),
                spec_sha256: None,
                locked_at_utc: now_utc_iso8601(),
            },
        );
        spec_lock_recorded = true;
    }

    let _ = state.save(repo_path);

    CodeBlueprint {
        status: "success".to_string(),
        target_file: norm_file,
        target_symbol: target_symbol.map(|s| s.to_string()),
        intent: intent.to_string(),
        risk_tier,
        spec_file,
        spec_exists,
        structured_specs,
        discovered_specs,
        skill_map,
        sibling_archetype,
        applicable_layer_rules,
        allowed_env_keys,
        spec_lock_recorded,
    }
}
