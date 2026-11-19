use crate::ast_graph::{
    detect_language_for_ext, find_matching_function, module_path_from_rel, parse_source_content,
    read_bounded_source_file,
};
use crate::config::{ProvenConfig, normalize_rel_path, now_utc_iso8601, sha256_hex};
use crate::memory_cls::GraphMemoryManager;
use crate::models::{
    AxiomEntry, DoctorIssue, GraphEdge, GraphNode, LessonEntry, MetaAxiomEntry, RepoGraph,
    TestProofBinding, VerifiedTestFn,
};
use crate::skill_graph::symbols_match;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TestGraphStore {
    pub schema_version: String,
    #[serde(default)]
    pub bindings: Vec<TestProofBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived: Vec<TestProofBinding>,
}

impl Default for TestGraphStore {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            bindings: Vec::new(),
            archived: Vec::new(),
        }
    }
}

pub fn test_graph_store_path(repo_path: &Path) -> PathBuf {
    let cfg = ProvenConfig::load(repo_path);
    let specs_rel = normalize_rel_path(&cfg.project.specs_dir);
    let base = if specs_rel.is_empty() {
        "docs/specs".to_string()
    } else {
        specs_rel.trim_end_matches('/').to_string()
    };
    repo_path.join(base).join("test_graph.json")
}

pub fn load_test_graph_store(repo_path: &Path) -> TestGraphStore {
    let p = test_graph_store_path(repo_path);
    let Ok(raw) = fs::read_to_string(&p) else {
        return TestGraphStore::default();
    };
    serde_json::from_str::<TestGraphStore>(&raw).unwrap_or_default()
}

pub fn save_test_graph_store(repo_path: &Path, store: &TestGraphStore) -> Result<(), String> {
    let p = test_graph_store_path(repo_path);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create specs directory for test_graph.json: {}", e))?;
    }
    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| format!("Failed to serialize test_graph.json: {}", e))?;
    let tmp_p = p.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
    if fs::write(&tmp_p, &body).is_ok() && fs::rename(&tmp_p, &p).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(&tmp_p);
    fs::write(&p, body).map_err(|e| format!("Failed to write test_graph.json: {}", e))
}

fn body_contains_assertions(fn_source: &str) -> bool {
    let lower = fn_source.to_ascii_lowercase();
    [
        "assert",
        "raises(",
        "expect(",
        ".tobe",
        ".toequal",
        ".should",
        "t.error",
        "t.fatal",
        "require.",
        "panic!",
        "assert.",
        "assertions.",
        "should_panic",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn has_preceding_test_attribute(lines: &[&str], fn_start_1based: usize) -> bool {
    if fn_start_1based <= 1 {
        return false;
    }
    let start_idx = fn_start_1based.saturating_sub(1);
    let lookback_start = start_idx.saturating_sub(3);
    for line in &lines[lookback_start..start_idx] {
        let trimmed = line.trim();
        if trimmed.contains("#[test]")
            || trimmed.contains("::test]")
            || trimmed.eq_ignore_ascii_case("@Test")
            || trimmed.starts_with("@Test(")
            || trimmed.starts_with("[Fact")
            || trimmed.starts_with("[Theory")
            || trimmed.starts_with("[Test")
        {
            return true;
        }
    }
    false
}

/// Extracts named test functions/cases from a test file along with normalized SHA-256 hashes.
pub fn extract_verified_test_functions(
    test_content: &str,
    rel_test_file: &str,
) -> Vec<VerifiedTestFn> {
    let norm_rel = normalize_rel_path(rel_test_file);
    let ext = Path::new(&norm_rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let parsed = parse_source_content(test_content, &norm_rel, lang);
    let lines: Vec<&str> = test_content.lines().collect();

    let mut out = Vec::new();
    let mut seen_names = HashSet::new();

    for span in &parsed.functions {
        let short = span.name.split('.').next_back().unwrap_or(&span.name);
        let lower = short.to_ascii_lowercase();
        let is_test = lower.starts_with("test_")
            || short.starts_with("Test")
            || lower.starts_with("test")
            || has_preceding_test_attribute(&lines, span.start);
        if is_test && seen_names.insert(span.name.clone()) {
            out.push(VerifiedTestFn {
                name: span.name.clone(),
                test_fn_sha256: sha256_hex(span.source.trim().as_bytes()),
                line_start: span.start,
                line_end: span.end,
                has_assertions: body_contains_assertions(&span.source),
            });
        }
    }

    if matches!(lang, "javascript" | "typescript")
        && let Ok(js_case_re) = Regex::new(
            r#"^\s*(?:test|it)(?:\.(?:only|skip))?\s*\(\s*["'`]([^"'`]+)["'`]"#,
        )
    {
        for (idx, line) in lines.iter().enumerate() {
            if let Some(caps) = js_case_re.captures(line)
                && let Some(title) = caps.get(1)
            {
                let case_name = format!("case:{}", title.as_str().trim());
                if seen_names.insert(case_name.clone()) {
                    let mut depth = 0i32;
                    let mut end_idx = idx;
                    for (j, l) in lines.iter().enumerate().skip(idx) {
                        for ch in l.chars() {
                            if ch == '{' {
                                depth += 1;
                            } else if ch == '}' {
                                depth -= 1;
                            }
                        }
                        end_idx = j;
                        if j > idx && depth <= 0 {
                            break;
                        }
                    }
                    let slice = lines[idx..=end_idx.min(lines.len().saturating_sub(1))].join("\n");
                    out.push(VerifiedTestFn {
                        name: case_name,
                        test_fn_sha256: sha256_hex(slice.trim().as_bytes()),
                        line_start: idx + 1,
                        line_end: end_idx + 1,
                        has_assertions: body_contains_assertions(&slice),
                    });
                }
            }
        }
    }

    out
}

pub(crate) fn parse_symbol_ref(raw: &str, default_file: Option<&str>) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((f_part, s_part)) = trimmed.split_once("::") {
        let file = normalize_rel_path(f_part.strip_prefix("FILE:").unwrap_or(f_part));
        let sym = s_part
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| s_part.trim().strip_prefix("CLASS:"))
            .unwrap_or(s_part.trim())
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else if let Some(df) = default_file {
        let file = normalize_rel_path(df);
        let sym = trimmed
            .strip_prefix("FUNC:")
            .or_else(|| trimmed.strip_prefix("CLASS:"))
            .unwrap_or(trimmed)
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else {
        None
    }
}

/// Records or updates a verified test binding in `docs/specs/test_graph.json` ONLY after passing verification.
#[allow(clippy::too_many_arguments)]
pub fn record_verified_test_binding(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    short_sym: &str,
    test_file: &str,
    fn_source: &str,
    test_content: &str,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: f64,
) -> Result<(), String> {
    if !matches!(proof_grade, "TITANIUM" | "SILVER") {
        return Ok(());
    }
    let norm_src = normalize_rel_path(source_file);
    let norm_test = normalize_rel_path(test_file);
    if norm_src.is_empty() || norm_test.is_empty() {
        return Ok(());
    }

    let is_file_target = target_id.trim().starts_with("FILE:");
    let sym_clean = short_sym.trim().strip_prefix("FUNC:").unwrap_or(short_sym.trim());
    let symbol_id = if is_file_target || sym_clean.is_empty() {
        format!("FILE:{}", norm_src)
    } else {
        format!("FUNC:{}", sym_clean)
    };
    let canonical_target_id = format!("{}::{}", norm_src, symbol_id);

    let verified_fns = extract_verified_test_functions(test_content, &norm_test);
    let ast_sha256 = sha256_hex(fn_source.as_bytes());
    let test_file_sha256 = sha256_hex(test_content.as_bytes());
    let now = now_utc_iso8601();

    let mut store = load_test_graph_store(repo_path);
    store.archived.retain(|a| {
        !(normalize_rel_path(&a.source_file) == norm_src
            && normalize_rel_path(&a.test_file) == norm_test
            && symbols_match(&a.symbol_id, &symbol_id))
    });

    if let Some(existing) = store.bindings.iter_mut().find(|b| {
        normalize_rel_path(&b.source_file) == norm_src
            && normalize_rel_path(&b.test_file) == norm_test
            && (b.symbol_id == symbol_id || symbols_match(&b.symbol_id, &symbol_id))
    }) {
        existing.target_id = canonical_target_id;
        existing.symbol_id = symbol_id;
        existing.verified_test_functions = verified_fns;
        existing.proof_grade = proof_grade.to_string();
        existing.mutants_killed = mutants_killed;
        existing.mutants_total = mutants_total;
        existing.mutation_score = mutation_score;
        existing.ast_sha256 = ast_sha256;
        existing.test_file_sha256 = test_file_sha256;
        existing.verified_at_utc = now;
    } else {
        store.bindings.push(TestProofBinding {
            target_id: canonical_target_id,
            source_file: norm_src,
            symbol_id,
            test_file: norm_test,
            verified_test_functions: verified_fns,
            proof_grade: proof_grade.to_string(),
            mutants_killed,
            mutants_total,
            mutation_score,
            ast_sha256,
            test_file_sha256,
            verified_at_utc: now,
            lineage_note: None,
        });
    }

    save_test_graph_store(repo_path, &store)
}

pub fn get_registered_test_files(
    repo_path: &Path,
    source_file: &str,
    short_sym: Option<&str>,
) -> Vec<String> {
    let norm_src = normalize_rel_path(source_file);
    if norm_src.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for b in &store.bindings {
        if normalize_rel_path(&b.source_file) != norm_src {
            continue;
        }
        let sym_ok = match short_sym {
            Some(s) if !s.trim().is_empty() => {
                symbols_match(&b.symbol_id, s) || b.symbol_id == format!("FILE:{}", norm_src)
            }
            _ => true,
        };
        if sym_ok {
            let tf = normalize_rel_path(&b.test_file);
            if !tf.is_empty() && seen.insert(tf.clone()) {
                out.push(tf);
            }
        }
    }
    out
}

pub fn is_registered_test_file(repo_path: &Path, rel_file: &str) -> bool {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() {
        return false;
    }
    let store = load_test_graph_store(repo_path);
    store
        .bindings
        .iter()
        .any(|b| normalize_rel_path(&b.test_file) == norm)
}

pub fn is_target_breaking_approved(
    approved: &[String],
    source_file: &str,
    symbol_id: &str,
    target_id: &str,
) -> bool {
    let norm_src = normalize_rel_path(source_file);
    let clean_sym = symbol_id.strip_prefix("FUNC:").unwrap_or(symbol_id);
    let short_sym = clean_sym.split('.').next_back().unwrap_or(clean_sym);
    approved.iter().any(|entry| {
        let e = entry.trim();
        e == target_id
            || e == symbol_id
            || e == format!("{}::FUNC:{}", norm_src, clean_sym)
            || e == format!("{}::FUNC:{}", norm_src, short_sym)
            || e == format!("{}::{}", norm_src, clean_sym)
            || e == format!("{}::{}", norm_src, short_sym)
    })
}

/// Checks whether a proposed edit to a registered test file drops or hollows out previously certified `test_*` functions.
pub fn audit_test_file_regression(
    repo_path: &Path,
    rel_test_file: &str,
    proposed_content: &str,
    breaking_approved_targets: &[String],
) -> Vec<DoctorIssue> {
    let norm_test = normalize_rel_path(rel_test_file);
    if norm_test.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let matching: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| normalize_rel_path(&b.test_file) == norm_test)
        .collect();
    if matching.is_empty() {
        return Vec::new();
    }

    let proposed_fns = extract_verified_test_functions(proposed_content, &norm_test);
    let mut issues = Vec::new();
    let mut seen_keys = HashSet::new();

    for b in matching {
        if is_target_breaking_approved(
            breaking_approved_targets,
            &b.source_file,
            &b.symbol_id,
            &b.target_id,
        ) {
            continue;
        }
        for vf in &b.verified_test_functions {
            let matching_new = proposed_fns.iter().find(|pf| pf.name == vf.name);
            let problem = match matching_new {
                None => Some(format!(
                    "Certified test function `{}` protecting `{}` was removed from `{}` without `--allow-breaking --reason`.",
                    vf.name, b.target_id, norm_test
                )),
                Some(pf) if vf.has_assertions && !pf.has_assertions => Some(format!(
                    "Certified test function `{}` protecting `{}` in `{}` had all assertions removed without `--allow-breaking --reason`.",
                    vf.name, b.target_id, norm_test
                )),
                _ => None,
            };
            if let Some(msg) = problem {
                let key = format!("{}::{}", b.target_id, vf.name);
                if seen_keys.insert(key) {
                    issues.push(DoctorIssue {
                        code: "REGRESSION_TEST_DROPPED".to_string(),
                        severity: "error".to_string(),
                        target: format!("{}::{}", norm_test, vf.name),
                        message: msg,
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore `{}` in `{}` or explicitly update the spec first with `proven spec upsert --allow-breaking --reason \"...\"`.",
                            vf.name, norm_test
                        )),
                    });
                }
            }
        }
    }

    issues
}

/// Audits all active bindings in `docs/specs/test_graph.json` against the current files on disk.
pub fn audit_all_registered_tests_on_disk(
    repo_path: &Path,
    breaking_approved_targets: &[String],
) -> Vec<DoctorIssue> {
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return Vec::new();
    }
    let mut issues = Vec::new();
    let mut seen_files_or_missing = HashSet::new();
    for tb in &store.bindings {
        if is_target_breaking_approved(
            breaking_approved_targets,
            &tb.source_file,
            &tb.symbol_id,
            &tb.target_id,
        ) {
            continue;
        }
        let abs_t = repo_path.join(&tb.test_file);
        if !abs_t.is_file() {
            if seen_files_or_missing.insert(format!("missing:{}", tb.target_id)) {
                issues.push(DoctorIssue {
                    code: "REGRESSION_TEST_DROPPED".to_string(),
                    severity: "error".to_string(),
                    target: tb.test_file.clone(),
                    message: format!(
                        "Certified test file `{}` protecting `{}` was deleted without `--allow-breaking`.",
                        tb.test_file, tb.target_id
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Restore `{}` or archive the target via `proven doctor archive --target \"{}\"`.",
                        tb.test_file, tb.target_id
                    )),
                });
            }
            continue;
        }
        if seen_files_or_missing.insert(tb.test_file.clone())
            && let Some(content) = read_bounded_source_file(&abs_t)
        {
            issues.extend(audit_test_file_regression(
                repo_path,
                &tb.test_file,
                &content,
                breaking_approved_targets,
            ));
        }
    }
    issues
}

pub fn list_test_graph_json(repo_path: &Path) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    json!({
        "status": "success",
        "store_file": test_graph_store_path(repo_path)
            .strip_prefix(repo_path)
            .unwrap_or(&test_graph_store_path(repo_path))
            .to_string_lossy()
            .replace('\\', "/"),
        "binding_count": store.bindings.len(),
        "archived_count": store.archived.len(),
        "bindings": store.bindings,
        "archived": store.archived,
    })
}

pub fn show_test_bindings_json(repo_path: &Path, query: &str) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    let q = query.trim();
    let q_norm = normalize_rel_path(q);
    let q_sym = q
        .rsplit("::")
        .next()
        .unwrap_or(q)
        .strip_prefix("FUNC:")
        .unwrap_or(q.rsplit("::").next().unwrap_or(q));

    let matched: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| {
            q.is_empty()
                || b.target_id == q
                || normalize_rel_path(&b.source_file) == q_norm
                || normalize_rel_path(&b.test_file) == q_norm
                || symbols_match(&b.symbol_id, q_sym)
        })
        .collect();

    json!({
        "status": if matched.is_empty() { "not_found" } else { "success" },
        "query": query,
        "count": matched.len(),
        "bindings": matched,
    })
}

pub fn unbind_test_json(
    repo_path: &Path,
    target: &str,
    test_file: &str,
    source_file: Option<&str>,
) -> serde_json::Value {
    let mut store = load_test_graph_store(repo_path);
    let norm_test = normalize_rel_path(test_file);
    let norm_src_opt = source_file.map(normalize_rel_path).filter(|s| !s.is_empty());
    let parsed_ref = parse_symbol_ref(target, norm_src_opt.as_deref());

    let before = store.bindings.len();
    store.bindings.retain(|b| {
        let same_test = norm_test.is_empty() || normalize_rel_path(&b.test_file) == norm_test;
        let same_target = match &parsed_ref {
            Some((src, sym)) => {
                normalize_rel_path(&b.source_file) == *src && symbols_match(&b.symbol_id, sym)
            }
            None => {
                b.target_id == target
                    || symbols_match(&b.symbol_id, target)
                    || normalize_rel_path(&b.source_file) == normalize_rel_path(target)
            }
        };
        !(same_test && same_target)
    });
    let removed = before.saturating_sub(store.bindings.len());
    if removed > 0
        && let Err(e) = save_test_graph_store(repo_path, &store)
    {
        return json!({ "status": "error", "message": e });
    }
    json!({
        "status": "success",
        "removed_count": removed,
        "target": target,
        "test_file": norm_test,
    })
}

pub(crate) fn resolve_graph_target_node(
    graph: &RepoGraph,
    src_file: Option<&str>,
    sym_or_target: &str,
) -> Option<String> {
    let clean = sym_or_target.trim();
    if let Some((parsed_file, parsed_sym)) = parse_symbol_ref(clean, src_file) {
        let sym_short = parsed_sym.split('.').next_back().unwrap_or(&parsed_sym);
        if let Some(found) = graph.nodes.values().find(|n| {
            n.node_type == "Function"
                && n.defined_in.as_deref().map(normalize_rel_path).as_deref()
                    == Some(parsed_file.as_str())
                && (n.name == parsed_sym
                    || n.name.split('.').next_back().unwrap_or(&n.name) == sym_short)
        }) {
            return Some(found.id.clone());
        }
        let file_id = format!("FILE:{}", parsed_file);
        if graph.nodes.contains_key(&file_id) {
            return Some(file_id);
        }
    }

    let bare = clean
        .rsplit("::")
        .next()
        .unwrap_or(clean)
        .strip_prefix("FUNC:")
        .unwrap_or(clean.rsplit("::").next().unwrap_or(clean));
    let bare_short = bare.split('.').next_back().unwrap_or(bare);
    if let Some(found) = graph.nodes.values().find(|n| {
        n.node_type == "Function"
            && (n.name == bare || n.name.split('.').next_back().unwrap_or(&n.name) == bare_short)
    }) {
        return Some(found.id.clone());
    }

    let file_norm = normalize_rel_path(clean.strip_prefix("FILE:").unwrap_or(clean));
    let file_id = format!("FILE:{}", file_norm);
    if graph.nodes.contains_key(&file_id) {
        return Some(file_id);
    }
    None
}

/// Injects verified `TEST` nodes and `VERIFIES_SYMBOL` edges from `docs/specs/test_graph.json`.
pub fn inject_test_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return;
    }

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    for b in &store.bindings {
        let tf = normalize_rel_path(&b.test_file);
        if tf.is_empty() {
            continue;
        }
        let test_node_id = format!("TEST:{}", tf);
        let fn_list: Vec<String> = b
            .verified_test_functions
            .iter()
            .map(|f| f.name.clone())
            .collect();
        graph.nodes.insert(
            test_node_id.clone(),
            GraphNode {
                id: test_node_id.clone(),
                node_type: "TEST".to_string(),
                name: tf.clone(),
                kind: b.proof_grade.to_lowercase(),
                is_project_defined: true,
                defined_in: Some(tf.clone()),
                module: Some(module_path_from_rel(&tf)),
                start_line: b.verified_test_functions.first().map(|f| f.line_start),
                end_line: b.verified_test_functions.last().map(|f| f.line_end),
                signature: if fn_list.is_empty() {
                    Some(format!(
                        "{} ({}/{})",
                        b.proof_grade, b.mutants_killed, b.mutants_total
                    ))
                } else {
                    Some(fn_list.join(", "))
                },
            },
        );

        if let Some(dst_id) = resolve_graph_target_node(graph, Some(&b.source_file), &b.symbol_id)
            && existing_edges.insert((
                test_node_id.clone(),
                dst_id.clone(),
                "VERIFIES_SYMBOL".to_string(),
            ))
        {
            graph.edges.push(GraphEdge {
                src: test_node_id,
                dst: dst_id,
                relation: "VERIFIES_SYMBOL".to_string(),
            });
        }
    }
}

fn failure_mode_matches_archetype(mode: &str, archetype: &str) -> bool {
    match mode {
        "WEAK_ASSERTION" | "DIV_ZERO_OR_BOUNDARY" => archetype == "DIV_ZERO_OR_BOUNDARY",
        "UNCHECKED_SIDE_EFFECT" | "STATE_SIDE_EFFECT" => archetype == "STATE_SIDE_EFFECT",
        "MISSING_EXCEPTION_CONTRACT" | "EXCEPTION_CONTRACT" => archetype == "EXCEPTION_CONTRACT",
        "NULL_GUARD" => archetype == "NULL_GUARD",
        _ => mode == archetype,
    }
}

/// Injects `LESSON` and `AXIOM` nodes plus `EXPOSED_LESSON`, `WARNED_BY_LESSON`, `CONSOLIDATED_INTO`, `GUIDES_TEST`, and `EVOLVES_SKILL` edges.
pub fn inject_memory_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let mem_path = GraphMemoryManager::memory_file(repo_path);
    let raw_lessons: BTreeMap<String, Vec<LessonEntry>> = fs::read_to_string(&mem_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let ax_path = GraphMemoryManager::axioms_json_file(repo_path);
    let axioms: Vec<AxiomEntry> = fs::read_to_string(&ax_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let meta_path = GraphMemoryManager::meta_axioms_file(repo_path);
    let meta_axioms: Vec<MetaAxiomEntry> = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|val| {
            if val.is_array() {
                serde_json::from_value::<Vec<MetaAxiomEntry>>(val).ok()
            } else {
                val.get("meta_axioms")
                    .and_then(|arr| serde_json::from_value::<Vec<MetaAxiomEntry>>(arr.clone()).ok())
            }
        })
        .unwrap_or_default();

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    let mut lesson_to_tests: HashMap<String, Vec<String>> = HashMap::new();

    for lessons in raw_lessons.values() {
        for entry in lessons {
            if entry.status == "archived" {
                continue;
            }
            graph.nodes.insert(
                entry.id.clone(),
                GraphNode {
                    id: entry.id.clone(),
                    node_type: "LESSON".to_string(),
                    name: entry.failure_mode.clone(),
                    kind: entry.status.clone(),
                    is_project_defined: true,
                    defined_in: entry.test_file.clone(),
                    module: None,
                    start_line: None,
                    end_line: None,
                    signature: Some(entry.lesson.clone()),
                },
            );

            if let Some(ref raw_tf) = entry.test_file {
                let tf = normalize_rel_path(raw_tf);
                if !tf.is_empty() {
                    let test_node_id = format!("TEST:{}", tf);
                    graph.nodes.entry(test_node_id.clone()).or_insert_with(|| {
                        GraphNode {
                            id: test_node_id.clone(),
                            node_type: "TEST".to_string(),
                            name: tf.clone(),
                            kind: "unverified_suite".to_string(),
                            is_project_defined: true,
                            defined_in: Some(tf.clone()),
                            module: Some(module_path_from_rel(&tf)),
                            start_line: None,
                            end_line: None,
                            signature: None,
                        }
                    });
                    if existing_edges.insert((
                        test_node_id.clone(),
                        entry.id.clone(),
                        "EXPOSED_LESSON".to_string(),
                    )) {
                        graph.edges.push(GraphEdge {
                            src: test_node_id.clone(),
                            dst: entry.id.clone(),
                            relation: "EXPOSED_LESSON".to_string(),
                        });
                    }
                    lesson_to_tests
                        .entry(entry.id.clone())
                        .or_default()
                        .push(test_node_id);
                }
            }

            if entry.status == "active"
                && entry.mutant_desc != "JIT_META_AXIOM_BINDING"
                && let Some(fn_node_id) = resolve_graph_target_node(graph, None, &entry.target_id)
                && existing_edges.insert((
                    entry.id.clone(),
                    fn_node_id.clone(),
                    "WARNED_BY_LESSON".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: entry.id.clone(),
                    dst: fn_node_id,
                    relation: "WARNED_BY_LESSON".to_string(),
                });
            }
        }
    }

    if axioms.is_empty() && meta_axioms.is_empty() {
        return;
    }

    // Precompute AST archetypes for verified Function nodes to wire AXIOM --[GUIDES_TEST]--> TEST
    let mut file_cache: HashMap<String, String> = HashMap::new();
    let mut fn_archetypes: HashMap<String, Vec<String>> = HashMap::new();
    for (nid, node) in &graph.nodes {
        if node.node_type == "Function"
            && let Some(ref rel_f) = node.defined_in
        {
            if !file_cache.contains_key(rel_f)
                && let Some(content) = read_bounded_source_file(&repo_path.join(rel_f))
            {
                file_cache.insert(rel_f.clone(), content);
            }
            if let Some(src_content) = file_cache.get(rel_f) {
                let ext = Path::new(rel_f)
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("py");
                let lang = detect_language_for_ext(ext).unwrap_or("python");
                let parsed = parse_source_content(src_content, rel_f, lang);
                if let Some(span) = find_matching_function(&parsed.functions, &node.name) {
                    fn_archetypes.insert(
                        nid.clone(),
                        GraphMemoryManager::detect_ast_archetypes(&span.source),
                    );
                }
            }
        }
    }

    let verifies_pairs: Vec<(String, String)> = graph
        .edges
        .iter()
        .filter(|e| e.relation == "VERIFIES_SYMBOL")
        .map(|e| (e.src.clone(), e.dst.clone()))
        .collect();

    for ax in &axioms {
        let ax_node_id = if ax.id.starts_with("AXIOM:") {
            ax.id.clone()
        } else {
            format!("AXIOM:{}", ax.id)
        };
        graph.nodes.insert(
            ax_node_id.clone(),
            GraphNode {
                id: ax_node_id.clone(),
                node_type: "AXIOM".to_string(),
                name: ax.failure_mode.clone(),
                kind: "axiom".to_string(),
                is_project_defined: true,
                defined_in: Some(".proven/axioms.json".to_string()),
                module: None,
                start_line: None,
                end_line: None,
                signature: Some(ax.axiom.clone()),
            },
        );

        let mut guided_tests: HashSet<String> = HashSet::new();
        for lid in &ax.lesson_ids {
            if graph.nodes.contains_key(lid)
                && existing_edges.insert((
                    lid.clone(),
                    ax_node_id.clone(),
                    "CONSOLIDATED_INTO".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: lid.clone(),
                    dst: ax_node_id.clone(),
                    relation: "CONSOLIDATED_INTO".to_string(),
                });
            }
            if let Some(tests) = lesson_to_tests.get(lid) {
                for t in tests {
                    guided_tests.insert(t.clone());
                }
            }
        }

        for (test_id, fn_id) in &verifies_pairs {
            if let Some(archs) = fn_archetypes.get(fn_id)
                && archs
                    .iter()
                    .any(|a| failure_mode_matches_archetype(&ax.failure_mode, a))
            {
                guided_tests.insert(test_id.clone());
            }
        }

        for test_id in guided_tests {
            if graph.nodes.contains_key(&test_id)
                && existing_edges.insert((
                    ax_node_id.clone(),
                    test_id.clone(),
                    "GUIDES_TEST".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: ax_node_id.clone(),
                    dst: test_id,
                    relation: "GUIDES_TEST".to_string(),
                });
            }
        }

        for sid in &ax.evolved_skill_ids {
            let sk_node_id = if sid.starts_with("SKILL:") {
                sid.clone()
            } else {
                format!("SKILL:{}", sid)
            };
            if graph.nodes.contains_key(&sk_node_id)
                && existing_edges.insert((
                    ax_node_id.clone(),
                    sk_node_id.clone(),
                    "EVOLVES_SKILL".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: ax_node_id.clone(),
                    dst: sk_node_id,
                    relation: "EVOLVES_SKILL".to_string(),
                });
            }
        }
    }

    for meta in &meta_axioms {
        let meta_id = if meta.id.starts_with("META_AXIOM:") {
            meta.id.clone()
        } else {
            format!("META_AXIOM:{}", meta.archetype)
        };
        graph.nodes.insert(
            meta_id.clone(),
            GraphNode {
                id: meta_id.clone(),
                node_type: "AXIOM".to_string(),
                name: meta.archetype.clone(),
                kind: "meta_axiom".to_string(),
                is_project_defined: true,
                defined_in: Some(".proven/meta_axioms.json".to_string()),
                module: None,
                start_line: None,
                end_line: None,
                signature: Some(meta.rule.clone()),
            },
        );
        for (test_id, fn_id) in &verifies_pairs {
            if let Some(archs) = fn_archetypes.get(fn_id)
                && archs.iter().any(|a| a == &meta.archetype)
                && existing_edges.insert((
                    meta_id.clone(),
                    test_id.clone(),
                    "GUIDES_TEST".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: meta_id.clone(),
                    dst: test_id.clone(),
                    relation: "GUIDES_TEST".to_string(),
                });
            }
        }
    }
}
