use crate::ast_graph::{
    detect_language_for_ext, is_declaration_file, is_noisy_dir, is_test_file_path,
    parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::config::{
    ProvenConfig, SessionState, atomic_write_locked, current_agent_role, normalize_rel_path,
    normalized_ast_sha256, now_utc_iso8601, proven_specs_dir,
};
use regex::Regex;
use crate::memory_cls::GraphMemoryManager;
use crate::models::{
    DoctorIssue, DoctorReport, FunctionSpecContract, FunctionSpan, LessonEntry, ParsedModuleSpec,
};
use crate::skill_graph::{
    DiscoveredSkill, SkillGraphBinding, discover_skills_with_global_roots, inspect_skills_for_target,
    load_skill_graph_store, save_skill_graph_store, symbols_match,
};
use crate::spec_manager::{
    load_all_module_specs, load_module_spec, load_snapshots_for_source,
    record_spec_snapshot_with_lineage, render_module_spec_markdown, spec_file_for_source,
};
use crate::test_graph::{
    audit_all_registered_tests_on_disk, load_test_graph_store, parse_symbol_ref,
    save_test_graph_store,
};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

struct ScannedFnRecord {
    rel_file: String,
    span: FunctionSpan,
    ast_sha256: String,
}

fn collect_repo_functions(repo_path: &Path) -> (HashSet<String>, Vec<ScannedFnRecord>) {
    let mut existing_files = HashSet::new();
    let mut records = Vec::new();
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
            if !is_test_file_path(&rel) && !is_declaration_file(&rel) {
                existing_files.insert(rel.clone());
                source_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
            }
        }
    }
    source_files.sort_by(|a, b| a.1.cmp(&b.1));

    for (abs_p, rel, lang) in source_files {
        let Some(content) = read_bounded_source_file(&abs_p) else {
            continue;
        };
        let parsed = parse_source_content(&content, &rel, &lang);
        for span in parsed.functions {
            let short = span.name.split('.').next_back().unwrap_or(&span.name);
            if short.starts_with("test_") {
                continue;
            }
            let hash = normalized_ast_sha256(&span.source, &lang);
            records.push(ScannedFnRecord {
                rel_file: rel.clone(),
                span,
                ast_sha256: hash,
            });
        }
    }

    (existing_files, records)
}

fn tokenize_for_similarity(text: &str, exclude_ident: &str) -> HashSet<String> {
    let excl_lower = exclude_ident
        .split('.')
        .next_back()
        .unwrap_or(exclude_ident)
        .to_lowercase();
    let stopwords = [
        "def", "fn", "func", "function", "pub", "async", "export", "default", "const", "let",
        "var", "self", "cls", "mut", "ref", "return", "none",
    ];
    let mut tokens = HashSet::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            let t = cur.trim_matches('.').to_string();
            if !t.is_empty() && t != excl_lower && !stopwords.contains(&t.as_str()) {
                tokens.insert(t);
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let t = cur.trim_matches('.').to_string();
        if !t.is_empty() && t != excl_lower && !stopwords.contains(&t.as_str()) {
            tokens.insert(t);
        }
    }
    tokens
}

fn jaccard_similarity(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

fn compute_orphan_candidate_score(
    old_file: &str,
    old_sym: &str,
    old_contract: Option<&FunctionSpecContract>,
    cand: &ScannedFnRecord,
) -> f64 {
    let sig_a = if let Some(c) = old_contract {
        tokenize_for_similarity(&c.signature, old_sym)
    } else {
        tokenize_for_similarity(&old_sym.replace('_', " "), "")
    };
    let sig_b = tokenize_for_similarity(&cand.span.signature, &cand.span.name);
    let sig_sim = if old_contract.is_some() {
        jaccard_similarity(&sig_a, &sig_b)
    } else {
        let name_b = tokenize_for_similarity(&cand.span.name.replace('_', " "), "");
        jaccard_similarity(&sig_a, &name_b).max(jaccard_similarity(&sig_a, &sig_b))
    };

    let guard_const_ratio = if let Some(c) = old_contract {
        let mut expected_items: Vec<String> = Vec::new();
        for lit in &c.constants {
            let tok = lit.split_whitespace().next().unwrap_or(lit).trim_matches('`');
            if !tok.is_empty() {
                expected_items.push(tok.to_lowercase());
            }
        }
        for g in &c.guards {
            let tok = g.trim_matches('`').to_lowercase();
            if !tok.is_empty() {
                expected_items.push(tok);
            }
        }
        if expected_items.is_empty() {
            sig_sim
        } else {
            let cand_lower = cand.span.source.to_lowercase();
            let hits = expected_items
                .iter()
                .filter(|item| cand_lower.contains(item.as_str()))
                .count();
            hits as f64 / expected_items.len() as f64
        }
    } else {
        sig_sim
    };

    let loc_bonus = if normalize_rel_path(old_file) == normalize_rel_path(&cand.rel_file) {
        0.15
    } else if Path::new(old_file).parent() == Path::new(&cand.rel_file).parent() {
        0.05
    } else {
        0.0
    };

    (sig_sim * 0.50 + guard_const_ratio * 0.35 + loc_bonus).clamp(0.0, 1.0)
}

fn extract_skill_directive_stances(raw_md: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut out = Vec::new();
    for raw_line in raw_md.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("---") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if [
            "always mock",
            "mock all",
            "mock database",
            "use mocks for db",
            "prefer mocking",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            out.push(("mocking", "mock", trimmed.to_string()));
        } else if [
            "never mock",
            "no mock",
            "do not mock",
            "sqlite :memory:",
            "real sqlite",
            "avoid mocking",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            out.push(("mocking", "no_mock", trimmed.to_string()));
        }

        if [
            "sync only",
            "synchronous only",
            "blocking only",
            "forbid async",
            "no async",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            out.push(("execution_model", "sync", trimmed.to_string()));
        } else if [
            "async only",
            "must be async",
            "always async",
            "require tokio",
            "tokio runtime",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            out.push(("execution_model", "async", trimmed.to_string()));
        }

        if ["allow unwrap", "use .unwrap", "panic on error"]
            .iter()
            .any(|p| lower.contains(p))
        {
            out.push(("error_handling", "allow_unwrap", trimmed.to_string()));
        } else if [
            "forbid unwrap",
            "never unwrap",
            "no .unwrap",
            "ban unwrap",
            "never use .unwrap",
        ]
        .iter()
        .any(|p| lower.contains(p))
        {
            out.push(("error_handling", "forbid_unwrap", trimmed.to_string()));
        }
    }
    out
}

fn audit_skill_conflicts_for_group(
    target_label: &str,
    skill_ids: &[String],
    skill_map: &HashMap<String, &DiscoveredSkill>,
    issues: &mut Vec<DoctorIssue>,
    seen_conflicts: &mut HashSet<String>,
) {
    for i in 0..skill_ids.len() {
        for j in (i + 1)..skill_ids.len() {
            let a_id = &skill_ids[i];
            let b_id = &skill_ids[j];
            if a_id == b_id {
                continue;
            }
            let (Some(sk_a), Some(sk_b)) = (skill_map.get(a_id), skill_map.get(b_id)) else {
                continue;
            };
            let pair_key = if a_id < b_id {
                format!("{}|{}|{}", target_label, a_id, b_id)
            } else {
                format!("{}|{}|{}", target_label, b_id, a_id)
            };

            if (sk_a.conflicts_with.iter().any(|c| c == b_id)
                || sk_b.conflicts_with.iter().any(|c| c == a_id))
                && seen_conflicts.insert(format!("fm:{}", pair_key))
            {
                issues.push(DoctorIssue {
                    code: "SKILL_CONFLICT".to_string(),
                    severity: "warning".to_string(),
                    target: format!("{} ({} vs {})", target_label, a_id, b_id),
                    message: format!(
                        "Skills `{}` and `{}` bound to `{}` declare explicit `conflicts_with`.",
                        a_id, b_id, target_label
                    ),
                    excerpt: Some(format!(
                        "[{}] conflicts_with [{}]",
                        a_id, b_id
                    )),
                    suggested_fix: Some(format!(
                        "Unbind one conflicting skill on `{}` using `proven skill unbind`.",
                        target_label
                    )),
                });
            }

            let stances_a = extract_skill_directive_stances(&sk_a.raw_markdown);
            let stances_b = extract_skill_directive_stances(&sk_b.raw_markdown);
            for (dim_a, side_a, line_a) in &stances_a {
                for (dim_b, side_b, line_b) in &stances_b {
                    if dim_a == dim_b
                        && side_a != side_b
                        && seen_conflicts.insert(format!("{}:{}", dim_a, pair_key))
                    {
                        issues.push(DoctorIssue {
                            code: "SKILL_CONFLICT".to_string(),
                            severity: "warning".to_string(),
                            target: format!("{} ({} vs {})", target_label, a_id, b_id),
                            message: format!(
                                "Conflicting `{}` directives between `{}` and `{}` on `{}`.",
                                dim_a, a_id, b_id, target_label
                            ),
                            excerpt: Some(format!(
                                "[{}] \"{}\" <-> [{}] \"{}\"",
                                a_id, line_a, b_id, line_b
                            )),
                            suggested_fix: Some(format!(
                                "Resolve opposing `{}` instructions or unbind one skill from `{}`.",
                                dim_a, target_label
                            )),
                        });
                    }
                }
            }
        }
    }
}

pub fn migrate_symbol_across_graphs(
    repo_path: &Path,
    from_ref: &str,
    to_ref: &str,
    reason: Option<&str>,
) -> serde_json::Value {
    if let Some(role) = current_agent_role()
        && !matches!(role.as_str(), "architect" | "planner")
    {
        let msg = format!(
            "PROVEN ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `doctor migrate` (`{}` -> `{}`).",
            role, from_ref, to_ref
        );
        crate::audit::record_audit_event(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            None,
            Some(from_ref),
            &msg,
            Some(json!({ "action": "doctor_migrate", "role": role, "from": from_ref, "to": to_ref })),
        );
        return json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": msg,
        });
    }

    let Some((old_file, old_sym)) = parse_symbol_ref(from_ref, None) else {
        return json!({
            "status": "error",
            "message": format!("Invalid `--from` reference '{}'. Expected `<file>::FUNC:<symbol>`.", from_ref),
        });
    };
    let Some((new_file, new_sym)) = parse_symbol_ref(to_ref, Some(&old_file)) else {
        return json!({
            "status": "error",
            "message": format!("Invalid `--to` reference '{}'. Expected `<file>::FUNC:<symbol>`.", to_ref),
        });
    };
    let Some(safe_old_file) = sanitize_repo_relative_path(repo_path, &old_file) else {
        return json!({ "status": "error", "message": format!("Unsafe path '{}'", old_file) });
    };
    let Some(safe_new_file) = sanitize_repo_relative_path(repo_path, &new_file) else {
        return json!({ "status": "error", "message": format!("Unsafe path '{}'", new_file) });
    };

    let cfg = ProvenConfig::load(repo_path);
    let specs_root = proven_specs_dir(repo_path, &cfg);
    let rsn = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Migrated {}::FUNC:{} -> {}::FUNC:{}", safe_old_file, old_sym, safe_new_file, new_sym));

    // Check current AST of new_file::new_sym on disk
    let new_fn_source = read_bounded_source_file(&repo_path.join(&safe_new_file)).and_then(|src| {
        let ext = Path::new(&safe_new_file)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("py");
        let lang = detect_language_for_ext(ext)?;
        let parsed = parse_source_content(&src, &safe_new_file, lang);
        parsed
            .functions
            .into_iter()
            .find(|f| symbols_match(&f.name, &new_sym))
            .map(|f| (f.source, lang.to_string()))
    });
    let new_ast_hash = new_fn_source
        .as_ref()
        .map(|(s, lang)| normalized_ast_sha256(s, lang));

    // 1. Migrate Spec & Snapshots
    let mut migrated_spec = false;
    if let Some(mut old_spec) = load_module_spec(repo_path, &safe_old_file)
        && let Some(pos) = old_spec
            .functions
            .iter()
            .position(|f| f.symbol == old_sym || symbols_match(&f.symbol, &old_sym))
    {
        let mut moved = old_spec.functions.remove(pos);
        let old_short = old_sym.split('.').next_back().unwrap_or(&old_sym);
        let new_short = new_sym.split('.').next_back().unwrap_or(&new_sym);
        moved.symbol = new_sym.clone();
        if moved.signature.contains(old_short) {
            moved.signature = moved.signature.replacen(old_short, new_short, 1);
        }

        let old_spec_abs = specs_root.join(format!("{}.spec.md", safe_old_file));
        if safe_old_file == safe_new_file {
            if let Some(slot) = old_spec.functions.iter_mut().find(|f| f.symbol == new_sym) {
                *slot = moved.clone();
            } else {
                old_spec.functions.push(moved.clone());
            }
            let _ = atomic_write_locked(
                repo_path,
                ".spec_write.lock",
                &old_spec_abs,
                &render_module_spec_markdown(&old_spec),
            );
        } else {
            if old_spec.functions.is_empty() {
                let _ = fs::remove_file(&old_spec_abs);
            } else {
                let _ = atomic_write_locked(
                    repo_path,
                    ".spec_write.lock",
                    &old_spec_abs,
                    &render_module_spec_markdown(&old_spec),
                );
            }

            let new_spec_abs = specs_root.join(format!("{}.spec.md", safe_new_file));
            let mut dest_spec =
                load_module_spec(repo_path, &safe_new_file).unwrap_or_else(|| {
                    let mut cloned_header = old_spec.header.clone();
                    cloned_header.module_path = safe_new_file.clone();
                    ParsedModuleSpec {
                        spec_file: spec_file_for_source(&cfg.project.specs_dir, &safe_new_file),
                        source_file: safe_new_file.clone(),
                        header: cloned_header,
                        functions: Vec::new(),
                        validation_errors: Vec::new(),
                    }
                });
            if let Some(slot) = dest_spec.functions.iter_mut().find(|f| f.symbol == new_sym) {
                *slot = moved.clone();
            } else {
                dest_spec.functions.push(moved.clone());
            }
            let _ = atomic_write_locked(
                repo_path,
                ".spec_write.lock",
                &new_spec_abs,
                &render_module_spec_markdown(&dest_spec),
            );
        }

        let _ = record_spec_snapshot_with_lineage(
            repo_path,
            &safe_new_file,
            &moved,
            new_ast_hash.clone(),
            "DRAFT",
            &rsn,
            Some(format!("{}::FUNC:{}", safe_old_file, old_sym)),
        );
        migrated_spec = true;
    }

    // 2. Migrate Skill Graph bindings
    let mut migrated_skills = 0usize;
    let mut skill_store = load_skill_graph_store(repo_path);
    let new_func_sym = format!("FUNC:{}", new_sym);
    for b in &mut skill_store.bindings {
        if normalize_rel_path(&b.target_file) == safe_old_file
            && b.target_symbol
                .as_deref()
                .is_some_and(|s| symbols_match(s, &old_sym))
        {
            b.target_file = safe_new_file.clone();
            b.target_symbol = Some(new_func_sym.clone());
            b.reason = rsn.clone();
            b.updated_at_utc = now_utc_iso8601();
            migrated_skills += 1;
        }
    }
    if migrated_skills > 0 {
        let mut deduped: Vec<SkillGraphBinding> = Vec::new();
        let mut seen_sk = HashSet::new();
        for b in skill_store.bindings {
            let k = (
                b.skill_id.clone(),
                b.target_file.clone(),
                b.target_symbol.clone(),
            );
            if seen_sk.insert(k) {
                deduped.push(b);
            }
        }
        skill_store.bindings = deduped;
        let _ = save_skill_graph_store(repo_path, &skill_store);
    }

    // 3. Migrate Test Graph bindings
    let mut migrated_tests = 0usize;
    let mut test_store = load_test_graph_store(repo_path);
    for b in &mut test_store.bindings {
        if normalize_rel_path(&b.source_file) == safe_old_file
            && symbols_match(&b.symbol_id, &old_sym)
        {
            b.source_file = safe_new_file.clone();
            b.symbol_id = new_func_sym.clone();
            b.target_id = format!("{}::{}", safe_new_file, new_func_sym);
            if let Some(ref nh) = new_ast_hash {
                b.ast_sha256 = nh.clone();
            }
            b.lineage_note = Some(format!(
                "Migrated from {}::FUNC:{} ({})",
                safe_old_file, old_sym, rsn
            ));
            migrated_tests += 1;
        }
    }
    if migrated_tests > 0 {
        let _ = save_test_graph_store(repo_path, &test_store);
    }

    // 4. Migrate Memory lessons (.proven/memory.json)
    let mut migrated_lessons = 0usize;
    let mem_path = GraphMemoryManager::memory_file(repo_path);
    if let Ok(raw_mem) = fs::read_to_string(&mem_path)
        && let Ok(mut map) = serde_json::from_str::<BTreeMap<String, Vec<LessonEntry>>>(&raw_mem)
    {
        let mut moved_entries = Vec::new();
        let mut empty_keys = Vec::new();
        for (k, entries) in &mut map {
            let mut keep = Vec::new();
            for mut item in std::mem::take(entries) {
                let matches_item = if let Some((f, s)) = parse_symbol_ref(&item.target_id, None) {
                    f == safe_old_file && symbols_match(&s, &old_sym)
                } else {
                    !item.target_id.contains("::") && symbols_match(&item.target_id, &old_sym)
                };
                if matches_item {
                    item.target_id = format!("{}::{}", safe_new_file, new_func_sym);
                    moved_entries.push(item);
                    migrated_lessons += 1;
                } else {
                    keep.push(item);
                }
            }
            *entries = keep;
            if entries.is_empty() {
                empty_keys.push(k.clone());
            }
        }
        for ek in empty_keys {
            map.remove(&ek);
        }
        if !moved_entries.is_empty() {
            let new_key = format!("{}::{}", safe_new_file, new_func_sym);
            map.entry(new_key)
                .or_default()
                .extend(moved_entries);
            if let Ok(serialized) = serde_json::to_string_pretty(&map) {
                let _ = atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized);
            }
        }
    }

    json!({
        "status": "success",
        "from": format!("{}::FUNC:{}", safe_old_file, old_sym),
        "to": format!("{}::FUNC:{}", safe_new_file, new_sym),
        "migrated_spec": migrated_spec,
        "migrated_skill_bindings": migrated_skills,
        "migrated_test_bindings": migrated_tests,
        "migrated_lessons": migrated_lessons,
        "reason": rsn,
    })
}

pub fn archive_symbol_across_graphs(
    repo_path: &Path,
    target_ref: &str,
    reason: Option<&str>,
) -> serde_json::Value {
    if let Some(role) = current_agent_role()
        && !matches!(role.as_str(), "architect" | "planner")
    {
        let msg = format!(
            "PROVEN ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `doctor archive` (`{}`).",
            role, target_ref
        );
        crate::audit::record_audit_event(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            None,
            Some(target_ref),
            &msg,
            Some(json!({ "action": "doctor_archive", "role": role, "target": target_ref })),
        );
        return json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": msg,
        });
    }

    let norm_raw = target_ref.trim();
    let (file_part, sym_opt) = if let Some((f, s)) = parse_symbol_ref(norm_raw, None) {
        (f, Some(s))
    } else {
        (
            normalize_rel_path(norm_raw.strip_prefix("FILE:").unwrap_or(norm_raw)),
            None,
        )
    };
    let Some(safe_file) = sanitize_repo_relative_path(repo_path, &file_part) else {
        return json!({
            "status": "error",
            "message": format!("Invalid `--target` reference '{}'.", target_ref),
        });
    };

    let cfg = ProvenConfig::load(repo_path);
    let specs_root = proven_specs_dir(repo_path, &cfg);
    let rsn = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Archived orphan target '{}'", target_ref));

    // 1. Archive Spec contract(s) + record ARCHIVED snapshot
    let mut archived_specs = 0usize;
    if let Some(mut mod_spec) = load_module_spec(repo_path, &safe_file) {
        let mut kept = Vec::new();
        for fc in std::mem::take(&mut mod_spec.functions) {
            let drop_it = match &sym_opt {
                Some(s) => fc.symbol == *s || symbols_match(&fc.symbol, s),
                None => true,
            };
            if drop_it {
                let _ = record_spec_snapshot_with_lineage(
                    repo_path,
                    &safe_file,
                    &fc,
                    None,
                    "ARCHIVED",
                    &rsn,
                    None,
                );
                archived_specs += 1;
            } else {
                kept.push(fc);
            }
        }
        mod_spec.functions = kept;
        let spec_abs = specs_root.join(format!("{}.spec.md", safe_file));
        if mod_spec.functions.is_empty() {
            let _ = fs::remove_file(&spec_abs);
        } else {
            let _ = atomic_write_locked(
                repo_path,
                ".spec_write.lock",
                &spec_abs,
                &render_module_spec_markdown(&mod_spec),
            );
        }
    }

    // 2. Archive Skill bindings
    let mut archived_skills = 0usize;
    let mut skill_store = load_skill_graph_store(repo_path);
    let mut kept_sk = Vec::new();
    for b in std::mem::take(&mut skill_store.bindings) {
        let same_file = normalize_rel_path(&b.target_file) == safe_file;
        let matches_sym = match (&sym_opt, &b.target_symbol) {
            (Some(s), Some(bs)) => symbols_match(bs, s),
            (Some(_), None) => false,
            (None, _) => true,
        };
        if same_file && matches_sym {
            skill_store.archived.push(b);
            archived_skills += 1;
        } else {
            kept_sk.push(b);
        }
    }
    skill_store.bindings = kept_sk;
    if archived_skills > 0 {
        let _ = save_skill_graph_store(repo_path, &skill_store);
    }

    // 3. Archive Test bindings
    let mut archived_tests = 0usize;
    let mut test_store = load_test_graph_store(repo_path);
    let mut kept_tb = Vec::new();
    for b in std::mem::take(&mut test_store.bindings) {
        let same_file = normalize_rel_path(&b.source_file) == safe_file;
        let matches_sym = match &sym_opt {
            Some(s) => symbols_match(&b.symbol_id, s),
            None => true,
        };
        if same_file && matches_sym {
            test_store.archived.push(b);
            archived_tests += 1;
        } else {
            kept_tb.push(b);
        }
    }
    test_store.bindings = kept_tb;
    if archived_tests > 0 {
        let _ = save_test_graph_store(repo_path, &test_store);
    }

    // 4. Archive Memory lessons
    let mut archived_lessons = 0usize;
    let mem_path = GraphMemoryManager::memory_file(repo_path);
    if let Ok(raw_mem) = fs::read_to_string(&mem_path)
        && let Ok(mut map) = serde_json::from_str::<BTreeMap<String, Vec<LessonEntry>>>(&raw_mem)
    {
        for entries in map.values_mut() {
            for item in entries.iter_mut() {
                if item.status == "archived" {
                    continue;
                }
                let is_match = if let Some(ref sym) = sym_opt {
                    if let Some((f, s)) = parse_symbol_ref(&item.target_id, None) {
                        f == safe_file && symbols_match(&s, sym)
                    } else {
                        !item.target_id.contains("::") && symbols_match(&item.target_id, sym)
                    }
                } else {
                    parse_symbol_ref(&item.target_id, None)
                        .map(|(f, _)| f == safe_file)
                        .unwrap_or(false)
                };
                if is_match {
                    item.status = "archived".to_string();
                    archived_lessons += 1;
                }
            }
        }
        if archived_lessons > 0
            && let Ok(serialized) = serde_json::to_string_pretty(&map)
        {
            let _ = atomic_write_locked(repo_path, ".memory.lock", &mem_path, &serialized);
        }
    }

    json!({
        "status": "success",
        "archived_target": target_ref,
        "archived_specs": archived_specs,
        "archived_skill_bindings": archived_skills,
        "archived_test_bindings": archived_tests,
        "archived_lessons": archived_lessons,
        "reason": rsn,
    })
}

pub fn run_doctor(repo_path: &Path, fix: bool) -> DoctorReport {
    run_doctor_with_options(repo_path, fix, false)
}

pub fn run_doctor_with_options(repo_path: &Path, fix: bool, container: bool) -> DoctorReport {
    run_doctor_with_roots_and_options(repo_path, fix, None, container)
}

pub fn run_doctor_with_roots(
    repo_path: &Path,
    fix: bool,
    global_roots: Option<&[PathBuf]>,
) -> DoctorReport {
    run_doctor_with_roots_and_options(repo_path, fix, global_roots, false)
}

pub fn run_doctor_with_roots_and_options(
    repo_path: &Path,
    fix: bool,
    global_roots: Option<&[PathBuf]>,
    container: bool,
) -> DoctorReport {
    let mut issues: Vec<DoctorIssue> = Vec::new();
    let mut fixed_count = 0usize;

    let (_cfg, toml_warn) = ProvenConfig::load_with_warning(repo_path);
    if let Some(warn) = toml_warn {
        issues.push(DoctorIssue {
            code: "INVALID_PROVEN_TOML".to_string(),
            severity: "warning".to_string(),
            target: "proven.toml".to_string(),
            message: warn,
            excerpt: None,
            suggested_fix: Some(
                "Fix TOML syntax errors in `proven.toml` and re-run `proven doctor`.".to_string(),
            ),
        });
    }

    let (mut existing_files, mut scanned_fns) = collect_repo_functions(repo_path);
    let mut specs = load_all_module_specs(repo_path);
    let mut skill_store = load_skill_graph_store(repo_path);
    let mut test_store = load_test_graph_store(repo_path);

    // 1. Collect & optionally auto-fix ORPHAN_SYMBOL across Spec, Skill, and Test graphs
    struct OrphanEntry {
        source_file: String,
        symbol: Option<String>,
        sources: Vec<&'static str>,
        contract: Option<FunctionSpecContract>,
    }

    let mut orphan_map: BTreeMap<(String, Option<String>), OrphanEntry> = BTreeMap::new();
    let mut add_orphan = |src: String,
                          sym: Option<String>,
                          kind_tag: &'static str,
                          contract: Option<FunctionSpecContract>| {
        let entry = orphan_map
            .entry((src.clone(), sym.clone()))
            .or_insert_with(|| OrphanEntry {
                source_file: src,
                symbol: sym,
                sources: Vec::new(),
                contract: None,
            });
        if !entry.sources.contains(&kind_tag) {
            entry.sources.push(kind_tag);
        }
        if entry.contract.is_none() && contract.is_some() {
            entry.contract = contract;
        }
    };

    let has_fn = |fns: &[ScannedFnRecord], rel_f: &str, sym: &str| -> bool {
        let nf = normalize_rel_path(rel_f);
        fns.iter()
            .any(|r| normalize_rel_path(&r.rel_file) == nf && symbols_match(&r.span.name, sym))
    };

    for mod_spec in &specs {
        let nf = normalize_rel_path(&mod_spec.source_file);
        for fc in &mod_spec.functions {
            if !has_fn(&scanned_fns, &nf, &fc.symbol) {
                add_orphan(nf.clone(), Some(fc.symbol.clone()), "spec", Some(fc.clone()));
            }
        }
    }

    for b in &skill_store.bindings {
        if b.target_file.contains('*') || b.target_file.contains('?') {
            continue;
        }
        let nf = normalize_rel_path(&b.target_file);
        if nf.is_empty() {
            continue;
        }
        if let Some(ref sym) = b.target_symbol {
            let clean = sym.strip_prefix("FUNC:").unwrap_or(sym).to_string();
            if !has_fn(&scanned_fns, &nf, &clean) {
                let contract = load_snapshots_for_source(repo_path, &nf)
                    .into_iter()
                    .rfind(|s| symbols_match(&s.symbol_id, &clean))
                    .map(|s| s.contract);
                add_orphan(nf, Some(clean), "skill_graph", contract);
            }
        } else if !repo_path.join(&nf).is_dir() && !existing_files.contains(&nf) {
            add_orphan(nf, None, "skill_graph", None);
        }
    }

    for tb in &test_store.bindings {
        let nf = normalize_rel_path(&tb.source_file);
        if let Some(clean) = tb.symbol_id.strip_prefix("FUNC:") {
            if !has_fn(&scanned_fns, &nf, clean) {
                add_orphan(nf, Some(clean.to_string()), "test_graph", None);
            }
        } else if !existing_files.contains(&nf) {
            add_orphan(nf, None, "test_graph", None);
        }
    }

    let claimed_fns: HashSet<(String, String)> = specs
        .iter()
        .flat_map(|sp| {
            let sf = normalize_rel_path(&sp.source_file);
            sp.functions
                .iter()
                .map(move |fc| (sf.clone(), fc.symbol.clone()))
        })
        .collect();

    for (_k, orphan) in orphan_map {
        if let Some(ref old_sym) = orphan.symbol {
            let mut scored: Vec<(f64, &ScannedFnRecord)> = scanned_fns
                .iter()
                .filter(|cand| !claimed_fns.contains(&(cand.rel_file.clone(), cand.span.name.clone())))
                .map(|cand| {
                    (
                        compute_orphan_candidate_score(
                            &orphan.source_file,
                            old_sym,
                            orphan.contract.as_ref(),
                            cand,
                        ),
                        cand,
                    )
                })
                .collect();
            scored.sort_by(|a, b| b.0.total_cmp(&a.0));

            let high_candidates: Vec<&ScannedFnRecord> = scored
                .iter()
                .filter(|(sc, _)| *sc >= 0.75)
                .map(|(_, c)| *c)
                .collect();
            let top_score = scored.first().map(|(s, _)| *s).unwrap_or(0.0);

            if fix && high_candidates.len() == 1 {
                let target_cand = high_candidates[0];
                let res = migrate_symbol_across_graphs(
                    repo_path,
                    &format!("{}::FUNC:{}", orphan.source_file, old_sym),
                    &format!("{}::FUNC:{}", target_cand.rel_file, target_cand.span.name),
                    Some("Auto-migrated by `proven doctor --fix` (high AST similarity)"),
                );
                if res["status"] == "success" {
                    fixed_count += 1;
                    continue;
                }
            } else if fix && top_score < 0.35 {
                let res = archive_symbol_across_graphs(
                    repo_path,
                    &format!("{}::FUNC:{}", orphan.source_file, old_sym),
                    Some("Auto-archived by `proven doctor --fix` (removed symbol)"),
                );
                if res["status"] == "success" {
                    fixed_count += 1;
                    continue;
                }
            }

            let suggestion = if let Some((_, cand)) = scored.first().filter(|(s, _)| *s >= 0.50) {
                format!(
                    "Proven suggests rename migration: `proven doctor migrate --from \"{}::FUNC:{}\" --to \"{}::FUNC:{}\"`",
                    orphan.source_file, old_sym, cand.rel_file, cand.span.name
                )
            } else {
                format!(
                    "Run `proven doctor archive --target \"{}::FUNC:{}\"` if intentionally deleted, or `proven doctor migrate` if renamed.",
                    orphan.source_file, old_sym
                )
            };

            issues.push(DoctorIssue {
                code: "ORPHAN_SYMBOL".to_string(),
                severity: "error".to_string(),
                target: format!("{}::FUNC:{}", orphan.source_file, old_sym),
                message: format!(
                    "Referenced symbol `{}::FUNC:{}` in [{}] no longer exists in AST.",
                    orphan.source_file,
                    old_sym,
                    orphan.sources.join(", ")
                ),
                excerpt: None,
                suggested_fix: Some(suggestion),
            });
        } else {
            if fix {
                let res = archive_symbol_across_graphs(
                    repo_path,
                    &format!("FILE:{}", orphan.source_file),
                    Some("Auto-archived removed file via `proven doctor --fix`"),
                );
                if res["status"] == "success" {
                    fixed_count += 1;
                    continue;
                }
            }
            issues.push(DoctorIssue {
                code: "ORPHAN_SYMBOL".to_string(),
                severity: "error".to_string(),
                target: orphan.source_file.clone(),
                message: format!(
                    "Referenced file `{}` in [{}] no longer exists in repository.",
                    orphan.source_file,
                    orphan.sources.join(", ")
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Run `proven doctor archive --target \"FILE:{}\"` to archive stale graph links.",
                    orphan.source_file
                )),
            });
        }
    }

    if fixed_count > 0 {
        let refreshed = collect_repo_functions(repo_path);
        existing_files = refreshed.0;
        scanned_fns = refreshed.1;
        specs = load_all_module_specs(repo_path);
        skill_store = load_skill_graph_store(repo_path);
        test_store = load_test_graph_store(repo_path);
    }
    let _ = specs;
    let _ = existing_files;

    // 2. CODE_DRIFT_AFTER_VERIFY
    let mut drift_seen = HashSet::new();
    let mut snaps_by_file: HashMap<String, Vec<crate::models::SpecSnapshot>> = HashMap::new();
    for rec in &scanned_fns {
        let snaps = snaps_by_file
            .entry(rec.rel_file.clone())
            .or_insert_with(|| load_snapshots_for_source(repo_path, &rec.rel_file));
        if let Some(last) = snaps
            .iter()
            .rfind(|s| symbols_match(&s.symbol_id, &rec.span.name))
            && matches!(
                last.verification_state.as_str(),
                "TITANIUM_VERIFIED" | "SILVER_VERIFIED"
            )
            && let Some(ref sealed_hash) = last.ast_sha256
            && sealed_hash != &rec.ast_sha256
        {
            let target_key = format!("{}::FUNC:{}", rec.rel_file, rec.span.name);
            if drift_seen.insert(target_key.clone()) {
                issues.push(DoctorIssue {
                    code: "CODE_DRIFT_AFTER_VERIFY".to_string(),
                    severity: "error".to_string(),
                    target: target_key.clone(),
                    message: format!(
                        "`{}` was modified after `{}` sealing (sealed AST {} != live AST {}).",
                        target_key,
                        last.verification_state,
                        &sealed_hash[..sealed_hash.len().min(8)],
                        &rec.ast_sha256[..rec.ast_sha256.len().min(8)]
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Re-run `proven verify-proof --target \"{}\" --file \"{}\" --mutation-check --json` to re-verify.",
                        rec.span.function_id, rec.rel_file
                    )),
                });
            }
        }
    }

    for tb in &test_store.bindings {
        let nf = normalize_rel_path(&tb.source_file);
        let sym = tb.symbol_id.strip_prefix("FUNC:").unwrap_or(&tb.symbol_id);
        if let Some(rec) = scanned_fns
            .iter()
            .find(|r| normalize_rel_path(&r.rel_file) == nf && symbols_match(&r.span.name, sym))
            && tb.ast_sha256 != rec.ast_sha256
        {
            let target_key = format!("{}::FUNC:{}", rec.rel_file, rec.span.name);
            if drift_seen.insert(target_key.clone()) {
                issues.push(DoctorIssue {
                    code: "CODE_DRIFT_AFTER_VERIFY".to_string(),
                    severity: "error".to_string(),
                    target: target_key.clone(),
                    message: format!(
                        "`{}` body drifted since test verification in `{}` ({} != {}).",
                        target_key,
                        tb.test_file,
                        &tb.ast_sha256[..tb.ast_sha256.len().min(8)],
                        &rec.ast_sha256[..rec.ast_sha256.len().min(8)]
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Re-run `proven verify-proof --target \"{}\" --test \"{}\" --file \"{}\" --mutation-check --json`.",
                        rec.span.function_id, tb.test_file, rec.rel_file
                    )),
                });
            }
        }
    }

    // 3. REGRESSION_TEST_DROPPED
    let session = SessionState::load(repo_path);
    issues.extend(audit_all_registered_tests_on_disk(
        repo_path,
        &session.breaking_approved_targets,
    ));

    // 4. MISSING_REGISTERED_SKILL (warning)
    let discovered = discover_skills_with_global_roots(repo_path, global_roots);
    let discovered_map: HashMap<String, &DiscoveredSkill> = discovered
        .iter()
        .map(|s| (s.info.skill_id.clone(), s))
        .collect();

    for reg in &skill_store.registered_skills {
        let rid = reg.skill_id.trim().to_lowercase();
        if reg.locator.starts_with("global:") {
            let is_missing = discovered_map
                .get(&rid)
                .map(|s| s.info.kind == "missing_global_skill")
                .unwrap_or(true);
            if is_missing {
                issues.push(DoctorIssue {
                    code: "MISSING_REGISTERED_SKILL".to_string(),
                    severity: "warning".to_string(),
                    target: reg.skill_id.clone(),
                    message: format!(
                        "Registered global skill `{}` ({}) is not installed on this machine.",
                        reg.skill_id, reg.locator
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Install `{}` globally or vendor it into the repo with `proven skill add \"{}\" --vendor`.",
                        reg.skill_id, reg.skill_id
                    )),
                });
            }
        } else {
            let p = PathBuf::from(&reg.locator);
            let abs = if p.is_absolute() {
                p
            } else {
                repo_path.join(&reg.locator)
            };
            let exists = if abs.is_dir() {
                abs.join("SKILL.md").is_file()
            } else {
                abs.is_file()
            };
            if !exists {
                issues.push(DoctorIssue {
                    code: "MISSING_REGISTERED_SKILL".to_string(),
                    severity: "warning".to_string(),
                    target: reg.skill_id.clone(),
                    message: format!(
                        "Registered skill `{}` points to missing path `{}`.",
                        reg.skill_id, reg.locator
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Restore `{}` or remove stale entry via `proven skill remove \"{}\"`.",
                        reg.locator, reg.skill_id
                    )),
                });
            }
        }
    }

    // 5. SKILL_CONFLICT (warning with excerpt)
    let mut seen_conflicts = HashSet::new();
    let mut inspected_files: Vec<String> = scanned_fns
        .iter()
        .map(|r| r.rel_file.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    inspected_files.sort();
    for rel_f in inspected_files {
        let insp = inspect_skills_for_target(repo_path, &rel_f, None);
        if insp.file_bound_skills.len() >= 2 {
            let fb_ids: Vec<String> = insp
                .file_bound_skills
                .iter()
                .map(|b| b.skill_id.clone())
                .collect();
            audit_skill_conflicts_for_group(
                &rel_f,
                &fb_ids,
                &discovered_map,
                &mut issues,
                &mut seen_conflicts,
            );
        }
        for fm in &insp.functions {
            if fm.bound_skills.len() >= 2 {
                let ids: Vec<String> = fm.bound_skills.iter().map(|b| b.skill_id.clone()).collect();
                audit_skill_conflicts_for_group(
                    &format!("{}::{}", rel_f, fm.symbol),
                    &ids,
                    &discovered_map,
                    &mut issues,
                    &mut seen_conflicts,
                );
            }
        }
    }

    // 6. Container / Production Health Checks (auto-enabled when Dockerfile exists at depth <= 2 or container=true)
    let dockerfiles = find_dockerfiles(repo_path);
    if container || !dockerfiles.is_empty() {
        audit_container_and_production_health(repo_path, &dockerfiles, &mut issues);
    }

    let error_count = issues.iter().filter(|i| i.severity == "error").count();
    let warning_count = issues.iter().filter(|i| i.severity == "warning").count();

    DoctorReport {
        status: if error_count == 0 {
            "healthy".to_string()
        } else {
            "unhealthy".to_string()
        },
        error_count,
        warning_count,
        fixed_count,
        issues,
    }
}

fn find_dockerfiles(repo_path: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(3)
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
        if entry.file_type().is_file() {
            let fname = entry.file_name().to_string_lossy();
            if fname == "Dockerfile" || fname.starts_with("Dockerfile.") {
                let rel = entry
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                found.push((entry.path().to_path_buf(), rel));
            }
        }
    }
    found.sort_by(|a, b| a.1.cmp(&b.1));
    found
}

fn is_comment_line_for_scan(trimmed: &str, is_python_or_hash: bool) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if is_python_or_hash {
        trimmed.starts_with('#')
    } else {
        trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
    }
}

fn looks_like_placeholder_secret(token: &str, full_line: &str) -> bool {
    let tok_l = token.to_ascii_lowercase();
    let line_l = full_line.to_ascii_lowercase();
    let markers = [
        "placeholder",
        "example",
        "your_",
        "your-",
        "yourkey",
        "dummy",
        "sample",
        "fake",
        "mock",
        "changeme",
        "replace_me",
        "redacted",
        "xxxx",
        "<token>",
        "<api_key>",
        "<secret>",
        "your_api_key",
        "your-api-key",
    ];
    if markers.iter().any(|m| tok_l.contains(m) || line_l.contains(m)) {
        return true;
    }
    let body = tok_l
        .strip_prefix("sk-")
        .or_else(|| tok_l.strip_prefix("ghp_"))
        .or_else(|| tok_l.strip_prefix("akia"))
        .or_else(|| tok_l.strip_prefix("bearer "))
        .unwrap_or(&tok_l)
        .trim();
    if let Some(first) = body.chars().next()
        && body.chars().all(|c| c == first)
    {
        return true;
    }
    false
}

fn redact_secret_excerpt(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(6).collect();
    let suffix: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    format!("{}...{}", prefix, suffix)
}

fn file_looks_up_port_env(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    [
        "os.environ",
        "os.getenv",
        "process.env.port",
        "process.env[\"port\"]",
        "process.env['port']",
        "std::env::var(\"port\")",
        "os.getenv(\"port\")",
        "system.getenv(\"port\")",
        "environment.getenvironmentvariable(\"port\")",
        "env::var(\"port\")",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

fn audit_container_and_production_health(
    repo_path: &Path,
    dockerfiles: &[(PathBuf, String)],
    issues: &mut Vec<DoctorIssue>,
) {
    let mut exposed_ports: HashSet<u16> = HashSet::new();

    let Ok(expose_re) = Regex::new(r"(?i)^\s*EXPOSE\s+(\d+)") else {
        return;
    };
    let Ok(env_port_re) = Regex::new(r"(?i)^\s*ENV\s+PORT\s*[=\s]\s*(\d+)") else {
        return;
    };
    let Ok(cli_port_re) =
        Regex::new(r#"(?i)(?:--port(?:\s+|=|["']\s*,\s*["'])|-p(?:\s+|=|["']\s*,\s*["'])|\bPORT=)(\d{2,5})\b"#)
    else {
        return;
    };
    let Ok(docker_localhost_re) = Regex::new(
        r#"(?i)(?:--host(?:\s+|=|["']\s*,\s*["'])|-b(?:\s+|=|["']\s*,\s*["'])|--bind(?:\s+|=|["']\s*,\s*["'])|\bHOST\s*=\s*)["']?(127\.0\.0\.1|localhost)["']?"#,
    ) else {
        return;
    };

    // 1. Inspect Dockerfiles
    for (df_abs, df_rel) in dockerfiles {
        let Some(raw) = read_bounded_source_file(df_abs) else {
            continue;
        };
        let mut df_exposed = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            for cap in expose_re.captures_iter(trimmed) {
                if let Some(p) = cap.get(1).and_then(|m| m.as_str().parse::<u16>().ok()) {
                    exposed_ports.insert(p);
                    df_exposed.push(p);
                }
            }
        }

        for (idx, line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }

            if let Some(cap) = docker_localhost_re.captures(trimmed) {
                let host = cap.get(1).map(|m| m.as_str()).unwrap_or("localhost");
                issues.push(DoctorIssue {
                    code: "CONTAINER_LOCALHOST_BIND".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}:{}", df_rel, line_no),
                    message: format!(
                        "`{}:{}` binds container server to `{}` instead of `0.0.0.0`, making it unreachable outside the container.",
                        df_rel, line_no, host
                    ),
                    excerpt: Some(trimmed.to_string()),
                    suggested_fix: Some("Bind server host to `0.0.0.0` in Dockerfile.".to_string()),
                });
            }

            if !df_exposed.is_empty() {
                if let Some(cap) = env_port_re.captures(trimmed)
                    && let Some(env_port) = cap.get(1).and_then(|m| m.as_str().parse::<u16>().ok())
                    && !df_exposed.contains(&env_port)
                {
                    issues.push(DoctorIssue {
                        code: "CONTAINER_PORT_MISMATCH".to_string(),
                        severity: "error".to_string(),
                        target: format!("{}:{}", df_rel, line_no),
                        message: format!(
                            "`{}:{}` sets `ENV PORT={}` which conflicts with `EXPOSE {:?}`.",
                            df_rel, line_no, env_port, df_exposed
                        ),
                        excerpt: Some(trimmed.to_string()),
                        suggested_fix: Some(format!(
                            "Align `EXPOSE` and `ENV PORT` to the same port (e.g. {}).",
                            df_exposed[0]
                        )),
                    });
                }

                if (trimmed.to_ascii_uppercase().starts_with("CMD")
                    || trimmed.to_ascii_uppercase().starts_with("ENTRYPOINT")
                    || trimmed.to_ascii_uppercase().starts_with("RUN"))
                    && !trimmed.contains("$PORT")
                    && !trimmed.contains("${PORT")
                {
                    for cap in cli_port_re.captures_iter(trimmed) {
                        if let Some(cmd_port) =
                            cap.get(1).and_then(|m| m.as_str().parse::<u16>().ok())
                            && !df_exposed.contains(&cmd_port)
                        {
                            issues.push(DoctorIssue {
                                code: "CONTAINER_PORT_MISMATCH".to_string(),
                                severity: "error".to_string(),
                                target: format!("{}:{}", df_rel, line_no),
                                message: format!(
                                    "`{}:{}` launches server on port `{}` which conflicts with `EXPOSE {:?}`.",
                                    df_rel, line_no, cmd_port, df_exposed
                                ),
                                excerpt: Some(trimmed.to_string()),
                                suggested_fix: Some(format!(
                                    "Use `--port ${{PORT:-{}}}` or match `EXPOSE {}`.",
                                    df_exposed[0], df_exposed[0]
                                )),
                            });
                        }
                    }
                }
            }
        }
    }

    // 2. Compile regexes for source/template/config scanning
    let (
        Ok(server_call_re),
        Ok(localhost_arg_re),
        Ok(code_port_re),
        Ok(cdn_domain_re),
        Ok(cdn_tag_re),
        Ok(sk_re),
        Ok(ghp_re),
        Ok(akia_re),
        Ok(bearer_re),
    ) = (
        Regex::new(r"(?:uvicorn\.run|app\.run|socketio\.run|waitress\.serve|\.listen|ListenAndServe|net\.Listen|TcpListener::bind)\s*\("),
        Regex::new(r#"(?i)(?:host\s*[:=]\s*["'](127\.0\.0\.1|localhost)["']|["'](127\.0\.0\.1|localhost)(?::\d+)?["'])"#),
        Regex::new(r#"(?i)(?:port\s*=\s*(\d{2,5})\b|\.listen\(\s*(\d{2,5})\b|:\s*(\d{2,5})["'])"#),
        Regex::new(r#"https?://[^\s"'`<>]*(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|stackpath\.bootstrapcdn\.com|ajax\.googleapis\.com|maxcdn\.bootstrapcdn\.com|cdn\.tailwindcss\.com)"#),
        Regex::new(r#"(?i)<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)\s*=\s*["']https?://[^"']+["']"#),
        Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
        Regex::new(r"\bghp_[A-Za-z0-9]{20,}\b"),
        Regex::new(r"\bAKIA[0-9A-Z]{16}\b"),
        Regex::new(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b"),
    )
    else {
        return;
    };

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

    let mut files: Vec<(PathBuf, String)> = Vec::new();
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(repo_path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_file_path(&rel)
            || rel.starts_with(".proven/")
            || rel.starts_with("docs/specs/")
            || rel.ends_with(".spec.md")
        {
            continue;
        }
        files.push((entry.path().to_path_buf(), rel));
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));

    for (abs_p, rel) in files {
        let lower_rel = rel.to_ascii_lowercase();
        let ext = Path::new(&lower_rel)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(
            ext,
            "png" | "jpg" | "jpeg" | "gif" | "svg" | "ico" | "woff" | "woff2" | "ttf" | "eot"
                | "pdf" | "zip" | "tar" | "gz" | "exe" | "dll" | "so" | "dylib" | "bin" | "lock"
        ) || lower_rel.ends_with("package-lock.json")
            || lower_rel.ends_with("cargo.lock")
        {
            continue;
        }

        let Some(content) = read_bounded_source_file(&abs_p) else {
            continue;
        };

        let is_code_file = detect_language_for_ext(ext).is_some();
        let is_template_or_web = matches!(
            ext,
            "html"
                | "htm"
                | "css"
                | "scss"
                | "less"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "mjs"
                | "py"
                | "jinja"
                | "j2"
                | "ejs"
                | "hbs"
                | "svelte"
                | "vue"
        );
        let is_env_template = lower_rel.ends_with(".env.example")
            || lower_rel.ends_with(".env.sample")
            || lower_rel.ends_with(".env.template");
        let is_python_or_hash = matches!(ext, "py" | "toml" | "yaml" | "yml" | "env" | "sh")
            || lower_rel.ends_with("dockerfile")
            || lower_rel.starts_with("dockerfile.");

        let lines: Vec<&str> = content.lines().collect();
        let has_port_env_lookup = file_looks_up_port_env(&content);

        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if is_comment_line_for_scan(trimmed, is_python_or_hash) {
                continue;
            }

            // A. CONTAINER_LOCALHOST_BIND & CONTAINER_PORT_MISMATCH in server code
            if is_code_file && server_call_re.is_match(line) {
                let mut window = String::from(*line);
                let mut parens_bal: i32 = line.chars().map(|c| match c { '(' => 1, ')' => -1, _ => 0 }).sum();
                let mut look = idx + 1;
                while parens_bal > 0 && look < lines.len() && look <= idx + 6 {
                    window.push(' ');
                    window.push_str(lines[look].trim());
                    parens_bal += lines[look]
                        .chars()
                        .map(|c| match c { '(' => 1, ')' => -1, _ => 0 })
                        .sum::<i32>();
                    look += 1;
                }

                if let Some(cap) = localhost_arg_re.captures(&window) {
                    let host = cap
                        .get(1)
                        .or_else(|| cap.get(2))
                        .map(|m| m.as_str())
                        .unwrap_or("localhost");
                    issues.push(DoctorIssue {
                        code: "CONTAINER_LOCALHOST_BIND".to_string(),
                        severity: "error".to_string(),
                        target: format!("{}:{}", rel, line_no),
                        message: format!(
                            "`{}:{}` hardcodes `{}` bind in server startup; containers must bind `0.0.0.0`.",
                            rel, line_no, host
                        ),
                        excerpt: Some(trimmed.to_string()),
                        suggested_fix: Some("Bind server to `0.0.0.0` and read `PORT` from environment.".to_string()),
                    });
                }

                if !exposed_ports.is_empty() && !has_port_env_lookup {
                    for cap in code_port_re.captures_iter(&window) {
                        let port_opt = cap
                            .get(1)
                            .or_else(|| cap.get(2))
                            .or_else(|| cap.get(3))
                            .and_then(|m| m.as_str().parse::<u16>().ok());
                        if let Some(code_port) = port_opt
                            && !exposed_ports.contains(&code_port)
                        {
                            issues.push(DoctorIssue {
                                code: "CONTAINER_PORT_MISMATCH".to_string(),
                                severity: "error".to_string(),
                                target: format!("{}:{}", rel, line_no),
                                message: format!(
                                    "`{}:{}` hardcodes listen port `{}` without `$PORT` env lookup, conflicting with Dockerfile `EXPOSE {:?}`.",
                                    rel, line_no, code_port, exposed_ports
                                ),
                                excerpt: Some(trimmed.to_string()),
                                suggested_fix: Some(
                                    "Read `PORT` from environment or align server listen port with Dockerfile `EXPOSE`."
                                        .to_string(),
                                ),
                            });
                        }
                    }
                }
            }

            // B. EXTERNAL_CDN_ASSET
            if is_template_or_web && (cdn_domain_re.is_match(line) || cdn_tag_re.is_match(line)) {
                issues.push(DoctorIssue {
                    code: "EXTERNAL_CDN_ASSET".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}:{}", rel, line_no),
                    message: format!(
                        "`{}:{}` references an external HTTP/CDN asset, which fails in airgapped/isolated container environments.",
                        rel, line_no
                    ),
                    excerpt: Some(trimmed.to_string()),
                    suggested_fix: Some(
                        "Vendor the asset locally and serve it from static files instead of an external CDN."
                            .to_string(),
                    ),
                });
            }

            // C. HARDCODED_SECRET_LEAK
            if !is_env_template {
                for re in [&sk_re, &ghp_re, &akia_re, &bearer_re] {
                    if let Some(m) = re.find(line) {
                        let tok = m.as_str();
                        if !looks_like_placeholder_secret(tok, line) {
                            issues.push(DoctorIssue {
                                code: "HARDCODED_SECRET_LEAK".to_string(),
                                severity: "error".to_string(),
                                target: format!("{}:{}", rel, line_no),
                                message: format!(
                                    "`{}:{}` contains a hardcoded credential/token pattern.",
                                    rel, line_no
                                ),
                                excerpt: Some(redact_secret_excerpt(tok)),
                                suggested_fix: Some(
                                    "Remove the hardcoded secret and load it from environment variables."
                                        .to_string(),
                                ),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_doctor_container_checks_and_invalid_toml_warning() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("templates")).expect("mkdir templates");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

        fs::write(repo.join("proven.toml"), "[gate\nbad = ").expect("write bad toml");
        fs::write(
            repo.join("Dockerfile"),
            "FROM python:3.12-slim\nEXPOSE 8080\nENV PORT=3000\nCMD [\"uvicorn\", \"src.app:app\", \"--host\", \"127.0.0.1\", \"--port\", \"9000\"]\n",
        )
        .expect("write dockerfile");
        fs::write(
            repo.join("src/server.py"),
            "import uvicorn\nAPI_KEY = \"sk-realProdSecretToken1234567890\"\n\ndef start():\n    uvicorn.run(app, host=\"127.0.0.1\", port=5000)\n",
        )
        .expect("write server");
        fs::write(
            repo.join("templates/index.html"),
            "<script src=\"https://cdn.jsdelivr.net/npm/htmx.org@1.9.10\"></script>\n",
        )
        .expect("write html");
        // Placeholders and test files must NOT trigger HARDCODED_SECRET_LEAK
        fs::write(
            repo.join(".env.example"),
            "OPENAI_API_KEY=sk-test-placeholder-0000000000000000\n",
        )
        .expect("write env example");
        fs::write(
            repo.join("tests/test_server.py"),
            "TOKEN = \"sk-testonlyfixturetoken1234567890\"\n",
        )
        .expect("write test");

        // Auto-detected via Dockerfile even when container=false
        let report = run_doctor(repo, false);
        let codes: HashSet<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains("INVALID_PROVEN_TOML"), "{:?}", report.issues);
        assert!(codes.contains("CONTAINER_LOCALHOST_BIND"), "{:?}", report.issues);
        assert!(codes.contains("CONTAINER_PORT_MISMATCH"), "{:?}", report.issues);
        assert!(codes.contains("EXTERNAL_CDN_ASSET"), "{:?}", report.issues);
        assert!(codes.contains("HARDCODED_SECRET_LEAK"), "{:?}", report.issues);

        let secret_issues: Vec<&DoctorIssue> = report
            .issues
            .iter()
            .filter(|i| i.code == "HARDCODED_SECRET_LEAK")
            .collect();
        assert_eq!(secret_issues.len(), 1);
        assert!(secret_issues[0].target.starts_with("src/server.py:"));
        assert!(!secret_issues[0]
            .excerpt
            .as_deref()
            .unwrap_or("")
            .contains("realProdSecretToken1234567890"));
    }
}
