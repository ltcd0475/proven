use crate::ast_graph::{
    detect_language_for_ext, is_declaration_file, is_noisy_dir, is_test_file_path,
    parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::config::{ProvenConfig, SessionState, normalize_rel_path, now_utc_iso8601, sha256_hex};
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
            let hash = sha256_hex(span.source.as_bytes());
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
            .map(|f| f.source)
    });
    let new_ast_hash = new_fn_source.as_ref().map(|s| sha256_hex(s.as_bytes()));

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

        if safe_old_file == safe_new_file {
            if let Some(slot) = old_spec.functions.iter_mut().find(|f| f.symbol == new_sym) {
                *slot = moved.clone();
            } else {
                old_spec.functions.push(moved.clone());
            }
            let old_spec_abs =
                repo_path.join(spec_file_for_source(&cfg.project.specs_dir, &safe_old_file));
            if let Some(p) = old_spec_abs.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::write(&old_spec_abs, render_module_spec_markdown(&old_spec));
        } else {
            let old_spec_abs =
                repo_path.join(spec_file_for_source(&cfg.project.specs_dir, &safe_old_file));
            if old_spec.functions.is_empty() {
                let _ = fs::remove_file(&old_spec_abs);
            } else {
                let _ = fs::write(&old_spec_abs, render_module_spec_markdown(&old_spec));
            }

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
            let new_spec_abs = repo_path.join(&dest_spec.spec_file);
            if let Some(p) = new_spec_abs.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::write(&new_spec_abs, render_module_spec_markdown(&dest_spec));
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
                let _ = fs::write(&mem_path, serialized);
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
        let spec_abs = repo_path.join(spec_file_for_source(&cfg.project.specs_dir, &safe_file));
        if mod_spec.functions.is_empty() {
            let _ = fs::remove_file(&spec_abs);
        } else {
            let _ = fs::write(&spec_abs, render_module_spec_markdown(&mod_spec));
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
            let _ = fs::write(&mem_path, serialized);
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
    run_doctor_with_roots(repo_path, fix, None)
}

pub fn run_doctor_with_roots(
    repo_path: &Path,
    fix: bool,
    global_roots: Option<&[PathBuf]>,
) -> DoctorReport {
    let mut issues: Vec<DoctorIssue> = Vec::new();
    let mut fixed_count = 0usize;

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
