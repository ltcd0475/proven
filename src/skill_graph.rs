use crate::ast_graph::{
    build_repo_graph_parallel, detect_language_for_ext, parse_source_content,
    read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::config::{
    ProvenConfig, SessionState, estimate_tokens, glob_matches, normalize_rel_path,
    now_utc_iso8601,
};
use crate::models::{
    FileSkillInspection, FunctionSkillMap, FunctionSpan, GraphEdge, GraphNode, RepoGraph,
    SkillMatchEntry, SkillNodeInfo, SkillShowResult,
};
use crate::oracle::{detect_concurrency_risk, detect_integration_slice};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredSkillRef {
    pub skill_id: String,
    pub locator: String,
    #[serde(default)]
    pub description_hint: String,
    pub added_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillGraphBinding {
    pub skill_id: String,
    pub target_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_symbol: Option<String>,
    pub source: String,
    pub reason: String,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillGraphStore {
    pub version: u32,
    #[serde(default)]
    pub registered_skills: Vec<RegisteredSkillRef>,
    #[serde(default)]
    pub bindings: Vec<SkillGraphBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived: Vec<SkillGraphBinding>,
}

impl Default for SkillGraphStore {
    fn default() -> Self {
        Self {
            version: 1,
            registered_skills: Vec::new(),
            bindings: Vec::new(),
            archived: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredSkill {
    pub info: SkillNodeInfo,
    pub explicit_globs: Vec<String>,
    pub languages: Vec<String>,
    pub tags: Vec<String>,
    pub conflicts_with: Vec<String>,
    pub raw_markdown: String,
    pub abs_path: Option<PathBuf>,
}

const KNOWN_PACKAGES: &[&str] = &[
    "stripe",
    "sqlx",
    "rusqlite",
    "sqlite3",
    "sqlalchemy",
    "bigquery",
    "tokio",
    "rayon",
    "react",
    "nextjs",
    "next",
    "express",
    "fastapi",
    "flask",
    "django",
    "redis",
    "grpc",
    "protobuf",
    "jwt",
    "postgres",
    "psycopg",
    "pg",
    "mysql",
    "serde",
    "pydantic",
    "axum",
    "actix",
    "gin",
    "gorm",
    "prisma",
    "drizzle",
    "zod",
    "pytest",
    "clap",
];

const IMPORT_SYNTAX_STOPWORDS: &[&str] = &[
    "import", "from", "as", "use", "pub", "crate", "super", "self", "mod", "const", "static",
    "type", "include", "require", "using", "var", "let", "package", "default",
];

const COMPANION_SUBDIRS: &[&str] = &["scripts", "references", "examples", "resources"];

pub fn contains_word_ci(hay_lower: &str, word_lower: &str) -> bool {
    if word_lower.is_empty() {
        return false;
    }
    let bytes = hay_lower.as_bytes();
    let mut offset = 0;
    while let Some(rel) = hay_lower[offset..].find(word_lower) {
        let start = offset + rel;
        let end = start + word_lower.len();
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next_ok = end >= bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if prev_ok && next_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn extract_frontmatter(raw: &str) -> (HashMap<String, Vec<String>>, String) {
    let norm = raw.replace("\r\n", "\n");
    let mut meta: HashMap<String, Vec<String>> = HashMap::new();
    let Some(after_open) = norm.strip_prefix("---\n") else {
        return (meta, norm);
    };
    let Some(end_idx) = after_open.find("\n---") else {
        return (meta, norm);
    };
    let yaml = &after_open[..end_idx];
    let body = after_open[end_idx + 4..].trim_start_matches('\n').to_string();

    let mut cur_key: Option<String> = None;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.contains(':') {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().to_lowercase();
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                let entry = meta.entry(key.clone()).or_default();
                if !val.is_empty() && val != "|" && val != ">" {
                    if val.starts_with('[') && val.ends_with(']') {
                        for item in val[1..val.len() - 1].split(',') {
                            let clean = item.trim().trim_matches('"').trim_matches('\'').to_string();
                            if !clean.is_empty() {
                                entry.push(clean);
                            }
                        }
                    } else {
                        entry.push(val);
                    }
                }
                cur_key = Some(key);
            }
        } else if let Some(ref key) = cur_key {
            let item = trimmed
                .strip_prefix("- ")
                .unwrap_or(trimmed)
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_string();
            if !item.is_empty() {
                meta.entry(key.clone()).or_default().push(item);
            }
        }
    }
    (meta, body)
}

fn infer_skill_metadata(
    skill_id: &str,
    description: &str,
    body: &str,
    tags: &[String],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let combined = format!(
        "{} {} {} {}",
        skill_id,
        description,
        tags.join(" "),
        body.chars().take(4000).collect::<String>()
    )
    .to_lowercase();

    let mut imports = Vec::new();
    for &pkg in KNOWN_PACKAGES {
        if contains_word_ci(&combined, pkg) {
            imports.push(pkg.to_string());
        }
    }
    imports.sort();
    imports.dedup();

    let mut signals = Vec::new();
    let has_any = |keys: &[&str]| keys.iter().any(|k| contains_word_ci(&combined, k));
    if has_any(&[
        "sql",
        "sqlite",
        "postgres",
        "mysql",
        "bigquery",
        "database",
        "transaction",
        "migration",
        "query",
    ]) {
        signals.push("sql_query".to_string());
    }
    if has_any(&["json", "serde", "serialize", "deserialize", "payload", "schema"]) {
        signals.push("json_serde".to_string());
    }
    if has_any(&[
        "concurrency",
        "concurrent",
        "mutex",
        "atomic",
        "async",
        "tokio",
        "goroutine",
        "barrier",
        "race condition",
        "thread",
    ]) {
        signals.push("concurrency".to_string());
    }
    if has_any(&["react", "css", "html", "frontend", "tailwind", "accessibility", "a11y", "ui"]) {
        signals.push("frontend_ui".to_string());
    }
    if has_any(&[
        "auth",
        "jwt",
        "oauth",
        "permission",
        "rbac",
        "hmac",
        "password",
        "kyc",
        "security",
        "locked",
    ]) {
        signals.push("auth_security".to_string());
    }
    if has_any(&["drop table", "truncate", "delete", "backup"]) {
        signals.push("data_loss_risk".to_string());
    }

    let mut langs = Vec::new();
    for &(lang, keys) in &[
        ("python", &["python", "pytest", "fastapi", "django", "flask"][..]),
        ("rust", &["rust", "cargo", "tokio", "clippy", "axum", "sqlx"][..]),
        ("go", &["golang", "goroutine", "gin", "gorm"][..]),
        ("typescript", &["typescript", "tsx", "nextjs", "zod"][..]),
        ("javascript", &["javascript", "nodejs", "express"][..]),
    ] {
        if keys.iter().any(|k| contains_word_ci(&combined, k)) {
            langs.push(lang.to_string());
        }
    }

    (imports, signals, langs)
}

fn parse_skill_file(abs_path: &Path, display_path: String, kind: &str) -> Option<DiscoveredSkill> {
    let raw = read_bounded_source_file(abs_path)?;
    let (meta, body) = extract_frontmatter(&raw);
    let default_id = if kind == "cursor_rule" {
        Path::new(&display_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_string()
    } else if kind == "repo_instruction" {
        display_path.trim_end_matches(".md").to_lowercase()
    } else {
        abs_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("skill")
            .to_string()
    };

    let name = meta
        .get("name")
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_else(|| default_id.clone());
    let skill_id = name.trim().to_lowercase();
    if skill_id.is_empty() {
        return None;
    }

    let mut description = meta
        .get("description")
        .map(|v| v.join(" "))
        .unwrap_or_default()
        .trim()
        .to_string();
    if description.is_empty() {
        // Fallback: use first meaningful non-heading line of body as description
        for line in body.lines() {
            let t = line.trim().trim_start_matches('#').trim();
            if !t.is_empty() {
                description = t.chars().take(180).collect();
                break;
            }
        }
    }

    let tags = meta.get("tags").cloned().unwrap_or_default();
    let explicit_globs = meta.get("globs").cloned().unwrap_or_default();
    let mut conflicts_with: Vec<String> = meta
        .get("conflicts_with")
        .into_iter()
        .flatten()
        .chain(meta.get("conflicts-with").into_iter().flatten())
        .map(|s| s.trim().strip_prefix("SKILL:").unwrap_or(s.trim()).to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    conflicts_with.sort();
    conflicts_with.dedup();
    let (inferred_imports, inferred_signals, languages) =
        infer_skill_metadata(&skill_id, &description, &body, &tags);
    let token_estimate = estimate_tokens(&body);

    Some(DiscoveredSkill {
        info: SkillNodeInfo {
            skill_id,
            name,
            description,
            source_path: display_path,
            kind: kind.to_string(),
            inferred_imports,
            inferred_signals,
            token_estimate,
            applies_to: Vec::new(),
        },
        explicit_globs,
        languages,
        tags,
        conflicts_with,
        raw_markdown: raw,
        abs_path: Some(abs_path.to_path_buf()),
    })
}

pub fn skill_graph_store_path(repo_path: &Path) -> PathBuf {
    let cfg = ProvenConfig::load(repo_path);
    let specs_rel = normalize_rel_path(&cfg.project.specs_dir);
    let base = if specs_rel.is_empty() {
        "docs/specs".to_string()
    } else {
        specs_rel.trim_end_matches('/').to_string()
    };
    repo_path.join(base).join("skill_graph.json")
}

pub fn load_skill_graph_store(repo_path: &Path) -> SkillGraphStore {
    let p = skill_graph_store_path(repo_path);
    let Ok(raw) = fs::read_to_string(&p) else {
        return SkillGraphStore::default();
    };
    serde_json::from_str::<SkillGraphStore>(&raw).unwrap_or_default()
}

pub fn save_skill_graph_store(repo_path: &Path, store: &SkillGraphStore) -> Result<(), String> {
    let p = skill_graph_store_path(repo_path);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create specs directory for skill_graph.json: {}", e))?;
    }
    static STORE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = STORE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| format!("Failed to serialize skill_graph.json: {}", e))?;
    let tmp_p = p.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
    if fs::write(&tmp_p, &body).is_ok() && fs::rename(&tmp_p, &p).is_ok() {
        return Ok(());
    }
    let _ = fs::remove_file(&tmp_p);
    fs::write(&p, body).map_err(|e| format!("Failed to write skill_graph.json: {}", e))
}

fn collect_repo_skill_files(repo_path: &Path) -> Vec<(PathBuf, String, &'static str)> {
    let mut found: Vec<(PathBuf, String, &'static str)> = Vec::new();
    let mut seen_rel: HashSet<String> = HashSet::new();

    for (dir_rel, kind) in [
        (".agents/skills", "agent_skill"),
        (".claude/skills", "claude_skill"),
        (".windsurf/skills", "windsurf_skill"),
        ("skills", "repo_skill"),
    ] {
        let abs_dir = repo_path.join(dir_rel);
        if !abs_dir.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for sub in children {
            let skill_md = sub.join("SKILL.md");
            if !skill_md.is_file() {
                continue;
            }
            let dir_name = sub.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if dir_name.eq_ignore_ascii_case("proven") {
                continue;
            }
            let rel = skill_md
                .strip_prefix(repo_path)
                .unwrap_or(&skill_md)
                .to_string_lossy()
                .replace('\\', "/");
            if seen_rel.insert(rel.clone()) {
                found.push((skill_md, rel, kind));
            }
        }
    }

    let cursor_rules = repo_path.join(".cursor").join("rules");
    if cursor_rules.is_dir() {
        for entry in WalkDir::new(&cursor_rules)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let name = entry.file_name().to_string_lossy();
                if name.ends_with(".mdc") || name.ends_with(".md") {
                    let rel = entry
                        .path()
                        .strip_prefix(repo_path)
                        .unwrap_or(entry.path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    if seen_rel.insert(rel.clone()) {
                        found.push((entry.path().to_path_buf(), rel, "cursor_rule"));
                    }
                }
            }
        }
    }

    for root_doc in ["CLAUDE.md", "AGENTS.md"] {
        let abs_p = repo_path.join(root_doc);
        if abs_p.is_file() && seen_rel.insert(root_doc.to_string()) {
            found.push((abs_p, root_doc.to_string(), "repo_instruction"));
        }
    }

    found
}

fn default_global_skill_roots() -> Vec<PathBuf> {
    if let Ok(override_dir) = std::env::var("PROVEN_GLOBAL_SKILLS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let mut roots = vec![p.clone()];
            let sub = p.join("skills");
            if sub.is_dir() {
                roots.push(sub);
            }
            return roots;
        }
    }

    let home = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()));
    let Some(home_dir) = home else {
        return Vec::new();
    };
    let h = PathBuf::from(home_dir);
    let mut roots = vec![
        h.join(".agents").join("skills"),
        h.join(".claude").join("skills"),
        h.join(".windsurf").join("skills"),
        h.join(".codex").join("skills"),
        h.join(".gemini").join("config").join("skills"),
    ];

    let plugins_dir = h.join(".gemini").join("config").join("plugins");
    if plugins_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&plugins_dir)
    {
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for plug in children {
            let p_skills = plug.join("skills");
            if p_skills.is_dir() {
                roots.push(p_skills);
            }
        }
    }

    roots
}

pub fn discover_global_skills_from_roots(roots: &[PathBuf]) -> Vec<DiscoveredSkill> {
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for sub in children {
            if !sub.is_dir() {
                continue;
            }
            let dir_name = sub.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if dir_name.eq_ignore_ascii_case("proven") {
                continue;
            }
            let skill_md = sub.join("SKILL.md");
            if !skill_md.is_file() {
                continue;
            }
            let display = skill_md.to_string_lossy().replace('\\', "/");
            if let Some(parsed) = parse_skill_file(&skill_md, display, "global_skill")
                && seen_ids.insert(parsed.info.skill_id.clone())
            {
                out.push(parsed);
            }
        }
    }

    out
}

pub fn discover_global_skills() -> Vec<DiscoveredSkill> {
    let roots = default_global_skill_roots();
    discover_global_skills_from_roots(&roots)
}

pub fn discover_skills_with_global_roots(
    repo_path: &Path,
    global_roots: Option<&[PathBuf]>,
) -> Vec<DiscoveredSkill> {
    let mut skills = Vec::new();
    let mut seen_ids = HashSet::new();

    for (abs_p, rel_p, kind) in collect_repo_skill_files(repo_path) {
        if let Some(parsed) = parse_skill_file(&abs_p, rel_p, kind)
            && seen_ids.insert(parsed.info.skill_id.clone())
        {
            skills.push(parsed);
        }
    }

    let store = load_skill_graph_store(repo_path);
    let needs_global = store
        .registered_skills
        .iter()
        .any(|r| r.locator.starts_with("global:"));
    let global_skills = if needs_global {
        match global_roots {
            Some(roots) => discover_global_skills_from_roots(roots),
            None => discover_global_skills(),
        }
    } else {
        Vec::new()
    };

    for reg in &store.registered_skills {
        let reg_id = reg.skill_id.trim().to_lowercase();
        if reg_id.is_empty() || seen_ids.contains(&reg_id) {
            continue;
        }
        if let Some(global_name) = reg.locator.strip_prefix("global:") {
            let gid = global_name.trim().to_lowercase();
            if let Some(mut g) = global_skills
                .iter()
                .find(|s| s.info.skill_id == gid || s.info.skill_id == reg_id)
                .cloned()
            {
                g.info.kind = "global_registered".to_string();
                seen_ids.insert(g.info.skill_id.clone());
                skills.push(g);
            } else {
                let (inferred_imports, inferred_signals, languages) =
                    infer_skill_metadata(&reg_id, &reg.description_hint, "", &[]);
                seen_ids.insert(reg_id.clone());
                skills.push(DiscoveredSkill {
                    info: SkillNodeInfo {
                        skill_id: reg_id.clone(),
                        name: reg.skill_id.clone(),
                        description: format!(
                            "[Missing global skill — install or run proven skill add --vendor] {}",
                            reg.description_hint
                        )
                        .trim()
                        .to_string(),
                        source_path: reg.locator.clone(),
                        kind: "missing_global_skill".to_string(),
                        inferred_imports,
                        inferred_signals,
                        token_estimate: 0,
                        applies_to: Vec::new(),
                    },
                    explicit_globs: Vec::new(),
                    languages,
                    tags: Vec::new(),
                    conflicts_with: Vec::new(),
                    raw_markdown: String::new(),
                    abs_path: None,
                });
            }
        } else {
            let raw_loc = PathBuf::from(&reg.locator);
            let resolved = if raw_loc.is_absolute() {
                raw_loc
            } else {
                repo_path.join(&reg.locator)
            };
            let target_file = if resolved.is_dir() {
                resolved.join("SKILL.md")
            } else {
                resolved
            };
            if target_file.is_file()
                && let Some(parsed) =
                    parse_skill_file(&target_file, reg.locator.clone(), "registered_skill")
                && seen_ids.insert(parsed.info.skill_id.clone())
            {
                skills.push(parsed);
            }
        }
    }

    skills
}

pub fn discover_skills(repo_path: &Path) -> Vec<DiscoveredSkill> {
    discover_skills_with_global_roots(repo_path, None)
}

pub fn catalog_global_skills_with_roots(
    repo_path: &Path,
    query: Option<&str>,
    roots: &[PathBuf],
) -> serde_json::Value {
    let globals = discover_global_skills_from_roots(roots);
    let repo_skills = discover_skills_with_global_roots(repo_path, Some(roots));
    let store = load_skill_graph_store(repo_path);

    let registered_ids: HashSet<String> = repo_skills
        .iter()
        .map(|s| s.info.skill_id.clone())
        .chain(store.registered_skills.iter().map(|r| r.skill_id.clone()))
        .collect();

    let q_lower = query.unwrap_or("").trim().to_lowercase();
    let mut matches = Vec::new();
    for g in globals {
        let matched = q_lower.is_empty()
            || g.info.skill_id.contains(&q_lower)
            || g.info.name.to_lowercase().contains(&q_lower)
            || g.info.description.to_lowercase().contains(&q_lower)
            || g.info.inferred_imports.iter().any(|i| i.contains(&q_lower))
            || g.info.inferred_signals.iter().any(|s| s.contains(&q_lower));
        if matched {
            let already_in_graph = registered_ids.contains(&g.info.skill_id);
            matches.push(json!({
                "skill_id": g.info.skill_id,
                "name": g.info.name,
                "description": g.info.description,
                "source_path": g.info.source_path,
                "inferred_imports": g.info.inferred_imports,
                "inferred_signals": g.info.inferred_signals,
                "token_estimate": g.info.token_estimate,
                "already_in_graph": already_in_graph,
            }));
        }
    }

    json!({
        "status": "success",
        "query": query,
        "count": matches.len(),
        "skills": matches,
    })
}

pub fn catalog_global_skills(repo_path: &Path, query: Option<&str>) -> serde_json::Value {
    let roots = default_global_skill_roots();
    catalog_global_skills_with_roots(repo_path, query, &roots)
}

fn copy_companion_subdirs(src_dir: &Path, dst_dir: &Path) {
    if src_dir == dst_dir {
        return;
    }
    for sub in COMPANION_SUBDIRS {
        let src_sub = src_dir.join(sub);
        if !src_sub.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&src_sub)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path_str = entry.path().to_string_lossy();
            if path_str.contains(".git")
                || path_str.contains("__pycache__")
                || path_str.contains("node_modules")
            {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(src_dir) {
                let dst_file = dst_dir.join(rel);
                if let Some(parent) = dst_file.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::copy(entry.path(), &dst_file);
            }
        }
    }
}

pub fn add_skill_to_graph_with_roots(
    repo_path: &Path,
    id_or_path: &str,
    vendor: bool,
    bind_file: Option<&str>,
    bind_symbol: Option<&str>,
    reason: Option<&str>,
    global_roots: &[PathBuf],
) -> serde_json::Value {
    let q = id_or_path.trim();
    if q.is_empty() {
        return json!({
            "status": "error",
            "message": "Skill identifier or path cannot be empty.",
        });
    }

    // 1. Try disk path first (absolute or repo-relative)
    let raw_p = PathBuf::from(q);
    let cand_p = if raw_p.is_absolute() {
        raw_p
    } else if repo_path.join(q).exists() {
        repo_path.join(q)
    } else {
        raw_p
    };
    let disk_skill_file = if cand_p.is_dir() {
        cand_p.join("SKILL.md")
    } else {
        cand_p.clone()
    };

    let (resolved_skill, is_from_global, is_inside_repo) = if disk_skill_file.is_file() {
        let norm_disp = if let Ok(rel) = disk_skill_file.strip_prefix(repo_path) {
            rel.to_string_lossy().replace('\\', "/")
        } else {
            disk_skill_file.to_string_lossy().replace('\\', "/")
        };
        let inside = disk_skill_file.strip_prefix(repo_path).is_ok();
        let Some(parsed) = parse_skill_file(&disk_skill_file, norm_disp, "registered_skill") else {
            return json!({
                "status": "error",
                "message": format!("Failed to parse skill markdown at '{}'.", disk_skill_file.display()),
            });
        };
        (parsed, false, inside)
    } else {
        let q_lower = q.to_lowercase();
        let globals = discover_global_skills_from_roots(global_roots);
        if let Some(g) = globals
            .into_iter()
            .find(|s| s.info.skill_id == q_lower || s.info.name.eq_ignore_ascii_case(q))
        {
            (g, true, false)
        } else {
            let repo_locals = discover_skills_with_global_roots(repo_path, Some(global_roots));
            if let Some(r) = repo_locals
                .into_iter()
                .find(|s| s.info.skill_id == q_lower || s.info.name.eq_ignore_ascii_case(q))
            {
                (r, false, true)
            } else {
                return json!({
                    "status": "error",
                    "message": format!("Skill '{}' not found in global skill catalogs, repo skills, or path.", q),
                });
            }
        }
    };

    let skill_id = resolved_skill.info.skill_id.clone();
    if skill_id == "proven"
        || !skill_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return json!({
            "status": "error",
            "message": format!("Invalid skill_id '{}': must match [a-zA-Z0-9_-]+ and cannot be 'proven'.", skill_id),
        });
    }

    let locator = if vendor {
        let rel_dest = format!(".agents/skills/{}/SKILL.md", skill_id);
        let dest_dir = repo_path.join(".agents").join("skills").join(&skill_id);
        if let Err(e) = fs::create_dir_all(&dest_dir) {
            return json!({
                "status": "error",
                "message": format!("Failed to create vendor directory '{}': {}", dest_dir.display(), e),
            });
        }
        let dest_skill_md = dest_dir.join("SKILL.md");
        if let Err(e) = fs::write(&dest_skill_md, &resolved_skill.raw_markdown) {
            return json!({
                "status": "error",
                "message": format!("Failed to write vendored SKILL.md: {}", e),
            });
        }
        if let Some(ref abs_src) = resolved_skill.abs_path
            && let Some(src_dir) = abs_src.parent()
            && abs_src.file_name().and_then(|n| n.to_str()) == Some("SKILL.md")
        {
            copy_companion_subdirs(src_dir, &dest_dir);
        }
        rel_dest
    } else if is_from_global {
        format!("global:{}", skill_id)
    } else if is_inside_repo {
        normalize_rel_path(&resolved_skill.info.source_path)
    } else {
        resolved_skill.info.source_path.clone()
    };

    let mut store = load_skill_graph_store(repo_path);
    if let Some(existing) = store
        .registered_skills
        .iter_mut()
        .find(|r| r.skill_id == skill_id)
    {
        existing.locator = locator.clone();
        existing.description_hint = resolved_skill.info.description.clone();
        existing.added_at_utc = now_utc_iso8601();
    } else {
        store.registered_skills.push(RegisteredSkillRef {
            skill_id: skill_id.clone(),
            locator: locator.clone(),
            description_hint: resolved_skill.info.description.clone(),
            added_at_utc: now_utc_iso8601(),
        });
    }
    if let Err(e) = save_skill_graph_store(repo_path, &store) {
        return json!({ "status": "error", "message": e });
    }

    let binding_res = if let Some(bf) = bind_file
        && !bf.trim().is_empty()
    {
        Some(bind_skill_with_symbol(
            repo_path,
            &skill_id,
            bf,
            bind_symbol,
            false,
            reason.or(Some("Registered and bound via proven skill add")),
        ))
    } else {
        None
    };

    let graph_file = skill_graph_store_path(repo_path)
        .strip_prefix(repo_path)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| "docs/specs/skill_graph.json".to_string());

    json!({
        "status": "success",
        "skill_id": skill_id,
        "name": resolved_skill.info.name,
        "description": resolved_skill.info.description,
        "locator": locator,
        "vendored": vendor,
        "graph_file": graph_file,
        "binding": binding_res,
    })
}

pub fn add_skill_to_graph(
    repo_path: &Path,
    id_or_path: &str,
    vendor: bool,
    bind_file: Option<&str>,
    bind_symbol: Option<&str>,
    reason: Option<&str>,
) -> serde_json::Value {
    let roots = default_global_skill_roots();
    add_skill_to_graph_with_roots(
        repo_path,
        id_or_path,
        vendor,
        bind_file,
        bind_symbol,
        reason,
        &roots,
    )
}

pub fn remove_skill_from_graph(repo_path: &Path, skill_id: &str) -> serde_json::Value {
    let norm_id = skill_id
        .trim()
        .strip_prefix("SKILL:")
        .unwrap_or(skill_id.trim())
        .to_lowercase();
    let mut store = load_skill_graph_store(repo_path);
    let reg_before = store.registered_skills.len();
    store.registered_skills.retain(|r| r.skill_id != norm_id);
    let removed_reg = reg_before.saturating_sub(store.registered_skills.len());

    let bind_before = store.bindings.len();
    store.bindings.retain(|b| b.skill_id != norm_id);
    let removed_binds = bind_before.saturating_sub(store.bindings.len());

    if let Err(e) = save_skill_graph_store(repo_path, &store) {
        return json!({ "status": "error", "message": e });
    }

    json!({
        "status": "success",
        "skill_id": norm_id,
        "removed_registered_count": removed_reg,
        "removed_bindings_count": removed_binds,
    })
}

pub(crate) fn split_target_and_symbol(
    target: &str,
    explicit_symbol: Option<&str>,
) -> (String, Option<String>) {
    let (file_part, embedded_sym) = match target.split_once("::") {
        Some((f, sym)) => (f, Some(sym)),
        None => (target, None),
    };
    let norm_file = normalize_rel_path(file_part);
    let chosen_sym = explicit_symbol
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(embedded_sym.map(str::trim).filter(|s| !s.is_empty()))
        .map(|s| {
            let clean = s.strip_prefix("FUNC:").unwrap_or(s).trim();
            format!("FUNC:{}", clean)
        });
    (norm_file, chosen_sym)
}

pub(crate) fn symbols_match(bound_sym: &str, fn_name: &str) -> bool {
    let b_clean = bound_sym.strip_prefix("FUNC:").unwrap_or(bound_sym);
    let f_clean = fn_name.strip_prefix("FUNC:").unwrap_or(fn_name);
    if b_clean == f_clean {
        return true;
    }
    if !b_clean.contains('.') {
        let f_short = f_clean.split('.').next_back().unwrap_or(f_clean);
        return b_clean == f_short;
    }
    false
}

pub fn bind_skill_with_symbol(
    repo_path: &Path,
    skill_id: &str,
    target_pattern: &str,
    target_symbol: Option<&str>,
    persist_to_toml: bool,
    reason: Option<&str>,
) -> serde_json::Value {
    let norm_skill = skill_id
        .trim()
        .strip_prefix("SKILL:")
        .unwrap_or(skill_id.trim())
        .to_lowercase();
    let (norm_pat, norm_sym) = split_target_and_symbol(target_pattern, target_symbol);

    if norm_skill.is_empty() || norm_pat.is_empty() || norm_pat.contains("..") {
        return json!({
            "status": "error",
            "message": "Invalid skill_id or target pattern.",
        });
    }

    let rsn = reason.unwrap_or("Explicit agent/developer binding");
    let mut store = load_skill_graph_store(repo_path);
    if let Some(existing) = store.bindings.iter_mut().find(|b| {
        b.skill_id == norm_skill && b.target_file == norm_pat && b.target_symbol == norm_sym
    }) {
        existing.source = "explicit".to_string();
        existing.reason = rsn.to_string();
        existing.updated_at_utc = now_utc_iso8601();
    } else {
        store.bindings.push(SkillGraphBinding {
            skill_id: norm_skill.clone(),
            target_file: norm_pat.clone(),
            target_symbol: norm_sym.clone(),
            source: "explicit".to_string(),
            reason: rsn.to_string(),
            updated_at_utc: now_utc_iso8601(),
        });
    }
    if let Err(e) = save_skill_graph_store(repo_path, &store) {
        return json!({ "status": "error", "message": e });
    }

    let mut wrote_toml = false;
    if persist_to_toml && norm_sym.is_none() {
        let mut cfg = ProvenConfig::load(repo_path);
        let entry = cfg.skill_bindings.entry(norm_pat.clone()).or_default();
        if !entry.iter().any(|s| s.eq_ignore_ascii_case(&norm_skill)) {
            entry.push(norm_skill.clone());
        }
        if let Err(e) = cfg.save(repo_path) {
            return json!({ "status": "error", "message": e });
        }
        wrote_toml = true;
    }

    json!({
        "status": "success",
        "skill_id": norm_skill,
        "target_file": norm_pat,
        "target_symbol": norm_sym,
        "persisted_to_toml": wrote_toml,
        "reason": rsn,
    })
}

pub fn bind_skill(
    repo_path: &Path,
    skill_id: &str,
    target_pattern: &str,
    persist_to_toml: bool,
    reason: Option<&str>,
) -> serde_json::Value {
    bind_skill_with_symbol(
        repo_path,
        skill_id,
        target_pattern,
        None,
        persist_to_toml,
        reason,
    )
}

pub fn record_learned_skill_binding(
    repo_path: &Path,
    skill_id: &str,
    target_file: &str,
    target_symbol: Option<&str>,
    reason: &str,
) -> Result<(), String> {
    let norm_skill = skill_id
        .trim()
        .strip_prefix("SKILL:")
        .unwrap_or(skill_id.trim())
        .to_lowercase();
    let (norm_file, norm_sym) = split_target_and_symbol(target_file, target_symbol);
    if norm_skill.is_empty() || norm_file.is_empty() || norm_file.contains("..") {
        return Ok(());
    }

    let mut store = load_skill_graph_store(repo_path);
    if let Some(existing) = store.bindings.iter_mut().find(|b| {
        b.skill_id == norm_skill && b.target_file == norm_file && b.target_symbol == norm_sym
    }) {
        // Never downgrade an explicit agent/developer binding to auto_learned
        if existing.source == "explicit" {
            return Ok(());
        }
        existing.reason = reason.to_string();
        existing.updated_at_utc = now_utc_iso8601();
    } else {
        store.bindings.push(SkillGraphBinding {
            skill_id: norm_skill,
            target_file: norm_file,
            target_symbol: norm_sym,
            source: "auto_learned".to_string(),
            reason: reason.to_string(),
            updated_at_utc: now_utc_iso8601(),
        });
    }
    save_skill_graph_store(repo_path, &store)
}

pub fn unbind_skill_with_symbol(
    repo_path: &Path,
    skill_id: &str,
    target_pattern: &str,
    target_symbol: Option<&str>,
) -> serde_json::Value {
    let norm_skill = skill_id
        .trim()
        .strip_prefix("SKILL:")
        .unwrap_or(skill_id.trim())
        .to_lowercase();
    let (norm_pat, norm_sym) = split_target_and_symbol(target_pattern, target_symbol);

    let mut store = load_skill_graph_store(repo_path);
    let before = store.bindings.len();
    store.bindings.retain(|b| {
        let same_skill = b.skill_id == norm_skill;
        let same_file = b.target_file == norm_pat;
        let same_sym = match (&norm_sym, &b.target_symbol) {
            (Some(s), Some(bs)) => symbols_match(s, bs),
            (Some(_), None) => false,
            (None, _) => true,
        };
        !(same_skill && same_file && same_sym)
    });
    let removed_graph = before.saturating_sub(store.bindings.len());
    let _ = save_skill_graph_store(repo_path, &store);

    let mut removed_toml = false;
    if norm_sym.is_none() {
        let toml_p = repo_path.join("proven.toml");
        if toml_p.exists() {
            let mut cfg = ProvenConfig::load(repo_path);
            if let Some(list) = cfg.skill_bindings.get_mut(&norm_pat) {
                let b = list.len();
                list.retain(|s| !s.eq_ignore_ascii_case(&norm_skill));
                if list.len() != b {
                    removed_toml = true;
                }
                if list.is_empty() {
                    cfg.skill_bindings.remove(&norm_pat);
                }
            }
            if removed_toml {
                let _ = cfg.save(repo_path);
            }
        }
    }

    json!({
        "status": "success",
        "skill_id": norm_skill,
        "target_file": norm_pat,
        "target_symbol": norm_sym,
        "removed_graph_bindings": removed_graph,
        "removed_from_toml": removed_toml,
    })
}

pub fn unbind_skill(
    repo_path: &Path,
    skill_id: &str,
    target_pattern: &str,
) -> serde_json::Value {
    unbind_skill_with_symbol(repo_path, skill_id, target_pattern, None)
}

pub fn create_micro_skill_with_symbol(
    repo_path: &Path,
    slug: &str,
    description: &str,
    target_glob: &str,
    target_symbol: Option<&str>,
    rules_markdown: &str,
) -> serde_json::Value {
    let clean_slug = slug.trim().to_lowercase();
    if clean_slug.is_empty()
        || clean_slug == "proven"
        || !clean_slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return json!({
            "status": "error",
            "message": format!("Invalid micro-skill slug '{}': must match [a-z0-9-]+ and cannot overwrite 'proven'.", slug),
        });
    }

    let rel_skill = format!(".agents/skills/{}/SKILL.md", clean_slug);
    let Some(safe_rel) = sanitize_repo_relative_path(repo_path, &rel_skill) else {
        return json!({
            "status": "error",
            "message": format!("Unsafe skill path '{}'", rel_skill),
        });
    };

    let abs_skill = repo_path.join(&safe_rel);
    if let Some(parent) = abs_skill.parent()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return json!({ "status": "error", "message": format!("Failed to create skill dir: {}", e) });
    }

    let (norm_pat, norm_sym) = split_target_and_symbol(target_glob, target_symbol);
    let desc = if description.trim().is_empty() {
        match &norm_sym {
            Some(s) => format!("Project micro-skill for `{}::{}`", norm_pat, s),
            None => format!("Project micro-skill for `{}`", norm_pat),
        }
    } else {
        description.trim().to_string()
    };

    let md = format!(
        "---\nname: {}\ndescription: {}\ntags:\n  - micro-skill\n---\n\n# {}\n\n## Rules & Constraints\n{}\n",
        clean_slug,
        desc,
        clean_slug,
        rules_markdown.trim()
    );
    if let Err(e) = fs::write(&abs_skill, md) {
        return json!({ "status": "error", "message": format!("Failed to write SKILL.md: {}", e) });
    }

    let bind_res = bind_skill_with_symbol(
        repo_path,
        &clean_slug,
        target_glob,
        target_symbol,
        norm_sym.is_none(),
        Some("Created Local Micro-Skill via proven skill create"),
    );

    json!({
        "status": "success",
        "skill_id": clean_slug,
        "skill_file": safe_rel,
        "binding": bind_res,
    })
}

pub fn create_micro_skill(
    repo_path: &Path,
    slug: &str,
    description: &str,
    target_glob: &str,
    rules_markdown: &str,
) -> serde_json::Value {
    create_micro_skill_with_symbol(repo_path, slug, description, target_glob, None, rules_markdown)
}

/// Filters file-level imports down to ONLY the import lines referenced inside a specific function body.
pub fn filter_imports_used_in_span(file_imports: &[String], fn_source: &str) -> Vec<String> {
    if file_imports.is_empty() || fn_source.trim().is_empty() {
        return Vec::new();
    }
    let fn_lower = fn_source.to_lowercase();
    let mut kept = Vec::new();

    for imp in file_imports {
        let imp_lower = imp.to_lowercase();
        let tokens: Vec<&str> = imp_lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|tok| !tok.is_empty() && !IMPORT_SYNTAX_STOPWORDS.contains(tok))
            .collect();

        let used = tokens.iter().any(|tok| {
            if tok.len() >= 2 {
                contains_word_ci(&fn_lower, tok)
            } else {
                // Single-char module aliases like `z` in `import { z } from 'zod'`
                fn_lower.contains(&format!("{}.", tok))
            }
        });
        if used {
            kept.push(imp.clone());
        }
    }

    kept
}

fn is_import_declaration_line(trimmed: &str, import_set: &HashSet<&str>) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if import_set.contains(trimmed) {
        return true;
    }
    trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("#include ")
        || trimmed.starts_with("using ")
        || trimmed.starts_with("package ")
        || trimmed.contains("= require(")
}

/// Extracts module-level code lines outside all function spans, excluding raw import statements.
pub fn extract_module_outside_functions_source(
    content: &str,
    functions: &[FunctionSpan],
    file_imports: &[String],
) -> String {
    let import_set: HashSet<&str> = file_imports.iter().map(|s| s.trim()).collect();
    let mut outside = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let in_fn = functions
            .iter()
            .any(|f| line_no >= f.start && line_no <= f.end);
        if in_fn {
            continue;
        }
        if is_import_declaration_line(line.trim(), &import_set) {
            continue;
        }
        outside.push(line);
    }
    outside.join("\n")
}

fn collect_module_outside_fn_suggested_skills(
    skills: &[DiscoveredSkill],
    norm_file: &str,
    content: &str,
    file_lang: &str,
    file_imports: &[String],
    functions: &[FunctionSpan],
    file_bound_ids: &HashSet<String>,
) -> Vec<SkillMatchEntry> {
    let mut suggested = Vec::new();
    let module_non_fn_body =
        extract_module_outside_functions_source(content, functions, file_imports);

    let (imps_lower, sigs, scope_label): (Vec<String>, HashSet<String>, &str) =
        if !module_non_fn_body.trim().is_empty() {
            let mod_imps = filter_imports_used_in_span(file_imports, &module_non_fn_body)
                .into_iter()
                .map(|i| i.to_lowercase())
                .collect();
            let mod_sigs =
                extract_ast_signals_for_content(norm_file, &module_non_fn_body, file_lang);
            (mod_imps, mod_sigs, "module")
        } else if functions.is_empty() {
            let fallback_imps = file_imports.iter().map(|i| i.to_lowercase()).collect();
            let fallback_sigs = extract_ast_signals_for_content(norm_file, content, file_lang);
            (fallback_imps, fallback_sigs, "file")
        } else {
            return suggested;
        };

    for sk in skills {
        if file_bound_ids.contains(&sk.info.skill_id) || sk.info.kind == "repo_instruction" {
            continue;
        }
        let (sc, reasons) = score_ast_skill_affinity(sk, &imps_lower, file_lang, &sigs);
        if sc >= 3.0 {
            push_dedup_match(
                &mut suggested,
                make_match_entry(sk, "suggested", scope_label, reasons),
            );
        }
    }

    suggested
}

fn extract_ast_signals_for_content(
    target_id: &str,
    content: &str,
    lang: &str,
) -> HashSet<String> {
    let mut signals = HashSet::new();
    let slice_hint = detect_integration_slice(target_id, content, lang, &[], &[], &HashMap::new());
    if let Some(sh) = slice_hint {
        for io in sh.io_boundaries_detected {
            signals.insert(io);
        }
    }
    if detect_concurrency_risk("", content, lang).is_some() {
        signals.insert("concurrency".to_string());
    }
    let lower = content.to_lowercase();
    if [
        "select ",
        "insert ",
        "update ",
        "delete ",
        "create table",
        "execute(",
        "query(",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        signals.insert("sql_query".to_string());
    }
    if [
        "is_locked",
        "kyc",
        "jwt",
        "hmac",
        "password",
        "permission",
        "authorize",
    ]
    .iter()
    .any(|k| contains_word_ci(&lower, k))
    {
        signals.insert("auth_security".to_string());
    }
    if ["drop table", "truncate ", "rm_rf", "remove_dir_all"]
        .iter()
        .any(|k| lower.contains(k))
    {
        signals.insert("data_loss_risk".to_string());
    }
    signals
}

fn score_ast_skill_affinity(
    skill: &DiscoveredSkill,
    imports_lower: &[String],
    file_lang: &str,
    ast_signals: &HashSet<String>,
) -> (f64, Vec<String>) {
    let mut score = 0.0f64;
    let mut reasons = Vec::new();

    for pkg in &skill.info.inferred_imports {
        let matched_import = imports_lower.iter().any(|imp| contains_word_ci(imp, pkg));
        if matched_import {
            score += 5.0;
            reasons.push(format!("import:{}", pkg));
        }
    }

    for sig in &skill.info.inferred_signals {
        if ast_signals.contains(sig) {
            if sig == "frontend_ui" && !matches!(file_lang, "javascript" | "typescript") {
                continue;
            }
            score += 3.5;
            reasons.push(format!("ast_signal:{}", sig));
        }
    }

    if score > 0.0 && skill.languages.iter().any(|l| l == file_lang) {
        score += 0.5;
    }

    (score, reasons)
}

fn is_file_binding_match(binding: &SkillGraphBinding, norm_file: &str) -> bool {
    binding.target_symbol.is_none()
        && (normalize_rel_path(&binding.target_file) == norm_file
            || glob_matches(&binding.target_file, norm_file))
}

fn is_fn_binding_match(binding: &SkillGraphBinding, norm_file: &str, fn_name: &str) -> bool {
    let Some(ref sym) = binding.target_symbol else {
        return false;
    };
    (normalize_rel_path(&binding.target_file) == norm_file
        || glob_matches(&binding.target_file, norm_file))
        && symbols_match(sym, fn_name)
}

fn make_match_entry(
    sk: &DiscoveredSkill,
    binding_state: &str,
    scope: &str,
    matched_reasons: Vec<String>,
) -> SkillMatchEntry {
    SkillMatchEntry {
        skill_id: sk.info.skill_id.clone(),
        name: sk.info.name.clone(),
        description: sk.info.description.clone(),
        source_path: sk.info.source_path.clone(),
        binding_state: binding_state.to_string(),
        scope: scope.to_string(),
        matched_reasons,
    }
}

fn push_dedup_match(list: &mut Vec<SkillMatchEntry>, entry: SkillMatchEntry) {
    if let Some(existing) = list.iter_mut().find(|e| e.skill_id == entry.skill_id) {
        for r in entry.matched_reasons {
            if !existing.matched_reasons.contains(&r) {
                existing.matched_reasons.push(r);
            }
        }
    } else {
        list.push(entry);
    }
}

fn collect_file_level_bound_skills(
    skills: &[DiscoveredSkill],
    norm_file: &str,
    config: &ProvenConfig,
    store: &SkillGraphStore,
) -> Vec<SkillMatchEntry> {
    let mut bound = Vec::new();
    for sk in skills {
        let sid = &sk.info.skill_id;
        let mut reasons = Vec::new();
        for b in &store.bindings {
            if b.skill_id == *sid && is_file_binding_match(b, norm_file) {
                reasons.push(format!("skill_graph:{}:{}", b.source, b.reason));
            }
        }
        for (pat, bound_skills) in &config.skill_bindings {
            if bound_skills.iter().any(|s| s.eq_ignore_ascii_case(sid))
                && glob_matches(pat, norm_file)
            {
                reasons.push(format!("binding:proven.toml({})", pat));
            }
        }
        for g in &sk.explicit_globs {
            if glob_matches(g, norm_file) {
                reasons.push(format!("binding:frontmatter({})", g));
            }
        }
        if !reasons.is_empty() {
            push_dedup_match(&mut bound, make_match_entry(sk, "bound", "file", reasons));
        }
    }
    bound
}

fn collect_fn_direct_skills(
    skills: &[DiscoveredSkill],
    norm_file: &str,
    fn_name: &str,
    fn_source: &str,
    file_imports: &[String],
    file_lang: &str,
    store: &SkillGraphStore,
) -> (Vec<SkillMatchEntry>, Vec<SkillMatchEntry>) {
    let fn_imports: Vec<String> = filter_imports_used_in_span(file_imports, fn_source)
        .into_iter()
        .map(|s| s.to_lowercase())
        .collect();
    let fn_signals = extract_ast_signals_for_content(fn_name, fn_source, file_lang);

    let mut bound = Vec::new();
    let mut suggested = Vec::new();

    for sk in skills {
        let sid = &sk.info.skill_id;
        let mut explicit_reasons = Vec::new();
        for b in &store.bindings {
            if b.skill_id == *sid && is_fn_binding_match(b, norm_file, fn_name) {
                let tag = if b.source == "auto_learned" {
                    format!("auto-learned:{}::{}", b.target_file, fn_name)
                } else {
                    format!("bound:{}({})", fn_name, b.reason)
                };
                explicit_reasons.push(tag);
            }
        }
        if !explicit_reasons.is_empty() {
            push_dedup_match(
                &mut bound,
                make_match_entry(sk, "bound", "function", explicit_reasons),
            );
            continue;
        }

        if sk.info.kind == "repo_instruction" {
            continue;
        }

        let (sc, reasons) = score_ast_skill_affinity(sk, &fn_imports, file_lang, &fn_signals);
        if sc >= 3.0 {
            push_dedup_match(
                &mut suggested,
                make_match_entry(sk, "suggested", "function", reasons),
            );
        }
    }

    (bound, suggested)
}

/// Inserts `SKILL` nodes and `GOVERNED_BY_SKILL` / `SUGGESTS_SKILL` edges into `RepoGraph`.
pub fn inject_skill_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let skills = discover_skills(repo_path);
    if skills.is_empty() {
        return;
    }
    let config = ProvenConfig::load(repo_path);
    let store = load_skill_graph_store(repo_path);

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    for sk in &skills {
        let node_id = format!("SKILL:{}", sk.info.skill_id);
        graph.nodes.insert(
            node_id.clone(),
            GraphNode {
                id: node_id.clone(),
                node_type: "SKILL".to_string(),
                name: sk.info.name.clone(),
                kind: sk.info.kind.clone(),
                is_project_defined: true,
                defined_in: Some(sk.info.source_path.clone()),
                module: None,
                start_line: None,
                end_line: None,
                signature: Some(sk.info.description.clone()),
            },
        );
    }

    let file_nodes: Vec<(String, String)> = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "File")
        .filter_map(|n| Some((n.id.clone(), n.defined_in.clone()?)))
        .collect();

    let mut parsed_file_cache: HashMap<String, (String, String, Vec<String>, Vec<FunctionSpan>)> =
        HashMap::new();
    for (_file_id, rel_file) in &file_nodes {
        let Some(content) = read_bounded_source_file(&repo_path.join(rel_file)) else {
            continue;
        };
        let ext = Path::new(rel_file)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("py");
        let lang = detect_language_for_ext(ext).unwrap_or("python");
        let parsed = parse_source_content(&content, rel_file, lang);
        parsed_file_cache.insert(
            rel_file.clone(),
            (
                content,
                lang.to_string(),
                parsed.imports,
                parsed.functions,
            ),
        );
    }

    let mut file_id_by_rel: HashMap<String, String> = HashMap::new();
    let mut file_bounds_by_rel: HashMap<String, Vec<SkillMatchEntry>> = HashMap::new();
    let mut file_direct_skill_ids: HashMap<String, HashSet<String>> = HashMap::new();

    for (file_id, rel_file) in &file_nodes {
        file_id_by_rel.insert(rel_file.clone(), file_id.clone());
        let file_bounds = collect_file_level_bound_skills(&skills, rel_file, &config, &store);
        let fb_ids: HashSet<String> = file_bounds.iter().map(|b| b.skill_id.clone()).collect();
        let direct_set = file_direct_skill_ids.entry(rel_file.clone()).or_default();

        for fb in &file_bounds {
            direct_set.insert(fb.skill_id.clone());
            let sk_node = format!("SKILL:{}", fb.skill_id);
            if existing_edges.insert((
                file_id.clone(),
                sk_node.clone(),
                "GOVERNED_BY_SKILL".to_string(),
            )) {
                graph.edges.push(GraphEdge {
                    src: file_id.clone(),
                    dst: sk_node,
                    relation: "GOVERNED_BY_SKILL".to_string(),
                });
            }
        }
        file_bounds_by_rel.insert(rel_file.clone(), file_bounds);

        if let Some((content, lang, file_imports, spans)) = parsed_file_cache.get(rel_file) {
            let mod_suggested = collect_module_outside_fn_suggested_skills(
                &skills,
                rel_file,
                content,
                lang,
                file_imports,
                spans,
                &fb_ids,
            );
            for ms in mod_suggested {
                direct_set.insert(ms.skill_id.clone());
                let sk_node = format!("SKILL:{}", ms.skill_id);
                if existing_edges.insert((
                    file_id.clone(),
                    sk_node.clone(),
                    "SUGGESTS_SKILL".to_string(),
                )) {
                    graph.edges.push(GraphEdge {
                        src: file_id.clone(),
                        dst: sk_node,
                        relation: "SUGGESTS_SKILL".to_string(),
                    });
                }
            }
        }
    }

    let fn_nodes: Vec<(String, String, String)> = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "Function")
        .filter_map(|n| Some((n.id.clone(), n.name.clone(), n.defined_in.clone()?)))
        .collect();

    for (fn_id, fn_name, rel_file) in fn_nodes {
        let Some((_content, lang, file_imports, spans)) = parsed_file_cache.get(&rel_file) else {
            continue;
        };
        let fn_source = spans
            .iter()
            .find(|s| s.function_id == fn_id || s.name == fn_name)
            .map(|s| s.source.as_str())
            .unwrap_or("");
        let (fn_bound, fn_suggested) = collect_fn_direct_skills(
            &skills,
            &rel_file,
            &fn_name,
            fn_source,
            file_imports,
            lang,
            &store,
        );

        let file_bounds_ref = file_bounds_by_rel
            .get(&rel_file)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let direct_on_file = file_direct_skill_ids.get(&rel_file);
        let parent_file_id = file_id_by_rel.get(&rel_file);

        // Downward inheritance: File-bound skills govern every Function inside the file
        for fb in file_bounds_ref {
            let sk_node = format!("SKILL:{}", fb.skill_id);
            if existing_edges.insert((
                fn_id.clone(),
                sk_node.clone(),
                "GOVERNED_BY_SKILL".to_string(),
            )) {
                graph.edges.push(GraphEdge {
                    src: fn_id.clone(),
                    dst: sk_node,
                    relation: "GOVERNED_BY_SKILL".to_string(),
                });
            }
        }

        for b in fn_bound {
            let sk_node = format!("SKILL:{}", b.skill_id);
            if existing_edges.insert((
                fn_id.clone(),
                sk_node.clone(),
                "GOVERNED_BY_SKILL".to_string(),
            )) {
                graph.edges.push(GraphEdge {
                    src: fn_id.clone(),
                    dst: sk_node.clone(),
                    relation: "GOVERNED_BY_SKILL".to_string(),
                });
            }
            // Upward roll-up: File contains skills of its child functions
            if let Some(fid) = parent_file_id
                && !direct_on_file.is_some_and(|s| s.contains(&b.skill_id))
                && existing_edges.insert((
                    fid.clone(),
                    sk_node.clone(),
                    "CONTAINS_SKILL".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: fid.clone(),
                    dst: sk_node,
                    relation: "CONTAINS_SKILL".to_string(),
                });
            }
        }
        for s in fn_suggested {
            let sk_node = format!("SKILL:{}", s.skill_id);
            if existing_edges.insert((
                fn_id.clone(),
                sk_node.clone(),
                "SUGGESTS_SKILL".to_string(),
            )) {
                graph.edges.push(GraphEdge {
                    src: fn_id.clone(),
                    dst: sk_node.clone(),
                    relation: "SUGGESTS_SKILL".to_string(),
                });
            }
            // Upward roll-up: File contains skills of its child functions
            if let Some(fid) = parent_file_id
                && !direct_on_file.is_some_and(|set| set.contains(&s.skill_id))
                && existing_edges.insert((
                    fid.clone(),
                    sk_node.clone(),
                    "CONTAINS_SKILL".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: fid.clone(),
                    dst: sk_node,
                    relation: "CONTAINS_SKILL".to_string(),
                });
            }
        }
    }
}

/// Pure read-only skill inspector returning complete function-level & file-level menus + descriptions.
/// Zero slicing, zero Top-K truncation, and zero SessionState disk writes.
pub fn inspect_skills_for_target(
    repo_path: &Path,
    target_file: &str,
    target_symbol: Option<&str>,
) -> FileSkillInspection {
    let norm_file = sanitize_repo_relative_path(repo_path, target_file)
        .unwrap_or_else(|| normalize_rel_path(target_file));
    let target_sym_clean = target_symbol
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix("FUNC:").unwrap_or(s).to_string());

    let skills = discover_skills(repo_path);
    if skills.is_empty() || norm_file.is_empty() {
        return FileSkillInspection {
            status: "success".to_string(),
            target_file: norm_file,
            target_symbol: target_sym_clean.map(|s| format!("FUNC:{}", s)),
            file_bound_skills: Vec::new(),
            file_suggested_skills: Vec::new(),
            functions: Vec::new(),
            all_skills_summary: Vec::new(),
        };
    }

    let cfg = ProvenConfig::load(repo_path);
    let store = load_skill_graph_store(repo_path);
    let skill_info_by_id: HashMap<String, &SkillNodeInfo> = skills
        .iter()
        .map(|s| (s.info.skill_id.clone(), &s.info))
        .collect();

    let file_bound_skills = collect_file_level_bound_skills(&skills, &norm_file, &cfg, &store);
    let file_bound_ids: HashSet<String> = file_bound_skills
        .iter()
        .map(|s| s.skill_id.clone())
        .collect();

    let mut file_suggested_skills = Vec::new();
    for sk in &skills {
        if sk.info.kind == "repo_instruction" && !file_bound_ids.contains(&sk.info.skill_id) {
            push_dedup_match(
                &mut file_suggested_skills,
                make_match_entry(sk, "suggested", "file", vec!["repo_instruction".to_string()]),
            );
        }
    }

    let abs_file = repo_path.join(&norm_file);
    let file_ext = abs_file.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let file_lang = detect_language_for_ext(file_ext).unwrap_or("python");
    let target_content = read_bounded_source_file(&abs_file);
    let target_parsed = target_content
        .as_deref()
        .map(|c| parse_source_content(c, &norm_file, file_lang));

    if let Some(ref c) = target_content {
        let f_imps = target_parsed
            .as_ref()
            .map(|p| p.imports.as_slice())
            .unwrap_or(&[]);
        let f_fns = target_parsed
            .as_ref()
            .map(|p| p.functions.as_slice())
            .unwrap_or(&[]);
        let mod_suggested = collect_module_outside_fn_suggested_skills(
            &skills,
            &norm_file,
            c,
            file_lang,
            f_imps,
            f_fns,
            &file_bound_ids,
        );
        for ms in mod_suggested {
            push_dedup_match(&mut file_suggested_skills, ms);
        }
    }

    struct CachedParsedFile {
        lang: String,
        imports: Vec<String>,
        functions: Vec<FunctionSpan>,
    }
    let mut parsed_cache: HashMap<String, CachedParsedFile> = HashMap::new();
    if let Some(ref tp) = target_parsed {
        parsed_cache.insert(
            norm_file.clone(),
            CachedParsedFile {
                lang: file_lang.to_string(),
                imports: tp.imports.clone(),
                functions: tp.functions.clone(),
            },
        );
    }

    let graph = build_repo_graph_parallel(repo_path);

    let local_spans: Vec<FunctionSpan> = target_parsed
        .as_ref()
        .map(|p| p.functions.clone())
        .unwrap_or_default();
    let local_imports: Vec<String> = target_parsed
        .as_ref()
        .map(|p| p.imports.clone())
        .unwrap_or_default();

    let selected_spans: Vec<FunctionSpan> = if let Some(ref clean_sym) = target_sym_clean {
        local_spans
            .into_iter()
            .filter(|f| symbols_match(clean_sym, &f.name))
            .collect()
    } else {
        local_spans
    };

    let mut functions_out: Vec<FunctionSkillMap> = Vec::new();
    for fn_span in &selected_spans {
        let (mut bound_skills, mut suggested_skills) = collect_fn_direct_skills(
            &skills,
            &norm_file,
            &fn_span.name,
            &fn_span.source,
            &local_imports,
            file_lang,
            &store,
        );

        // Inherit file-level bound skills into the function map
        for fb in &file_bound_skills {
            push_dedup_match(&mut bound_skills, fb.clone());
        }

        // BFS 1-2 hops strictly along outgoing Function -> Function edges
        let seed_id = if graph.nodes.contains_key(&fn_span.function_id) {
            Some(fn_span.function_id.clone())
        } else {
            graph
                .nodes
                .values()
                .find(|n| {
                    n.node_type == "Function"
                        && n.defined_in.as_deref() == Some(norm_file.as_str())
                        && symbols_match(&fn_span.name, &n.name)
                })
                .map(|n| n.id.clone())
        };

        if let Some(start_node_id) = seed_id {
            let mut visited: HashSet<String> = HashSet::from([start_node_id.clone()]);
            let mut queue: VecDeque<(String, usize)> = VecDeque::from([(start_node_id, 0)]);
            let mut callee_nodes: Vec<(String, String, String, usize)> = Vec::new();

            while let Some((curr_id, hop)) = queue.pop_front() {
                if hop >= 2 {
                    continue;
                }
                for edge in &graph.edges {
                    if edge.src == curr_id
                        && matches!(edge.relation.as_str(), "calls" | "uses" | "instantiates")
                        && let Some(dst_node) = graph.nodes.get(&edge.dst)
                    {
                        let next_hop = hop + 1;
                        if visited.insert(edge.dst.clone()) {
                            if dst_node.node_type == "Function"
                                && let Some(ref callee_file) = dst_node.defined_in
                            {
                                callee_nodes.push((
                                    dst_node.id.clone(),
                                    dst_node.name.clone(),
                                    callee_file.clone(),
                                    next_hop,
                                ));
                            }
                            queue.push_back((edge.dst.clone(), next_hop));
                        }
                    }
                }
            }

            for (callee_id, callee_name, callee_file, hop) in callee_nodes {
                let scope_label = if hop == 1 {
                    "callee_hop1"
                } else {
                    "callee_hop2"
                };

                // File-bound skills on callee's file propagate cleanly
                for mut entry in collect_file_level_bound_skills(&skills, &callee_file, &cfg, &store) {
                    let mut reasons = vec![format!(
                        "callee_hop{}:{}::{}",
                        hop, callee_file, callee_name
                    )];
                    reasons.extend(entry.matched_reasons);
                    entry.scope = scope_label.to_string();
                    entry.matched_reasons = reasons;
                    push_dedup_match(&mut bound_skills, entry);
                }

                // Load & cache callee file AST to isolate strictly `callee_id` / `callee_name`
                if !parsed_cache.contains_key(&callee_file)
                    && let Some(c_src) = read_bounded_source_file(&repo_path.join(&callee_file))
                {
                    let c_ext = Path::new(&callee_file)
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("py");
                    let c_lang = detect_language_for_ext(c_ext).unwrap_or("python");
                    let c_parsed = parse_source_content(&c_src, &callee_file, c_lang);
                    parsed_cache.insert(
                        callee_file.clone(),
                        CachedParsedFile {
                            lang: c_lang.to_string(),
                            imports: c_parsed.imports,
                            functions: c_parsed.functions,
                        },
                    );
                }

                if let Some(c_cached) = parsed_cache.get(&callee_file) {
                    let c_span_src = c_cached
                        .functions
                        .iter()
                        .find(|s| s.function_id == callee_id || symbols_match(&callee_name, &s.name))
                        .map(|s| s.source.as_str())
                        .unwrap_or("");
                    let (c_bound, c_suggested) = collect_fn_direct_skills(
                        &skills,
                        &callee_file,
                        &callee_name,
                        c_span_src,
                        &c_cached.imports,
                        &c_cached.lang,
                        &store,
                    );
                    for mut b in c_bound {
                        let mut reasons = vec![format!(
                            "callee_hop{}:{}::{}",
                            hop, callee_file, callee_name
                        )];
                        reasons.extend(b.matched_reasons);
                        b.scope = scope_label.to_string();
                        b.matched_reasons = reasons;
                        push_dedup_match(&mut bound_skills, b);
                    }
                    for mut s in c_suggested {
                        let mut reasons = vec![format!(
                            "callee_hop{}:{}::{}",
                            hop, callee_file, callee_name
                        )];
                        reasons.extend(s.matched_reasons);
                        s.scope = scope_label.to_string();
                        s.matched_reasons = reasons;
                        push_dedup_match(&mut suggested_skills, s);
                    }
                }
            }
        }

        // Surface repo_instruction (`CLAUDE.md`/`AGENTS.md`) as `scope: "file"` suggestion when not bound
        for fsug in &file_suggested_skills {
            if fsug.matched_reasons.iter().any(|r| r == "repo_instruction") {
                push_dedup_match(&mut suggested_skills, fsug.clone());
            }
        }

        // Ensure suggested_skills excludes any skill already present in bound_skills
        let fn_bound_ids: HashSet<String> =
            bound_skills.iter().map(|b| b.skill_id.clone()).collect();
        suggested_skills.retain(|s| !fn_bound_ids.contains(&s.skill_id));

        functions_out.push(FunctionSkillMap {
            symbol: format!("FUNC:{}", fn_span.name),
            signature: fn_span.signature.clone(),
            start_line: fn_span.start,
            end_line: fn_span.end,
            bound_skills,
            suggested_skills,
        });
    }

    // If `--symbol FUNC:<name>` was requested before that function exists in source code yet,
    // still surface any explicit pre-written function binding + inherited file_bound_skills.
    if let Some(ref clean_sym) = target_sym_clean
        && functions_out.is_empty()
    {
        let mut synthetic_bound = Vec::new();
        for sk in &skills {
            for b in &store.bindings {
                if b.skill_id == sk.info.skill_id && is_fn_binding_match(b, &norm_file, clean_sym) {
                    push_dedup_match(
                        &mut synthetic_bound,
                        make_match_entry(
                            sk,
                            "bound",
                            "function",
                            vec![format!("bound:{}({})", clean_sym, b.reason)],
                        ),
                    );
                }
            }
        }
        for fb in &file_bound_skills {
            push_dedup_match(&mut synthetic_bound, fb.clone());
        }
        if !synthetic_bound.is_empty() {
            functions_out.push(FunctionSkillMap {
                symbol: format!("FUNC:{}", clean_sym),
                signature: String::new(),
                start_line: 0,
                end_line: 0,
                bound_skills: synthetic_bound,
                suggested_skills: file_suggested_skills
                    .iter()
                    .filter(|s| s.matched_reasons.iter().any(|r| r == "repo_instruction"))
                    .cloned()
                    .collect(),
            });
        }
    }

    // Build `applies_to` union scopes and populate deduplicated all_skills_summary
    let mut applies_map: HashMap<String, Vec<String>> = HashMap::new();
    let add_scope = |map: &mut HashMap<String, Vec<String>>, sid: &str, scope_tag: &str| {
        let entry = map.entry(sid.to_string()).or_default();
        if scope_tag == "*" {
            *entry = vec!["*".to_string()];
            return;
        }
        if entry.iter().any(|x| x == "*") {
            return;
        }
        if !entry.iter().any(|x| x == scope_tag) {
            entry.push(scope_tag.to_string());
        }
    };

    for fb in &file_bound_skills {
        add_scope(&mut applies_map, &fb.skill_id, "*");
    }
    for fs in &file_suggested_skills {
        if fs.matched_reasons.iter().any(|r| r == "repo_instruction") || fs.scope == "file" {
            add_scope(&mut applies_map, &fs.skill_id, "*");
        } else {
            add_scope(&mut applies_map, &fs.skill_id, "module");
        }
    }
    for fn_map in &functions_out {
        for b in &fn_map.bound_skills {
            add_scope(&mut applies_map, &b.skill_id, &fn_map.symbol);
        }
        for s in &fn_map.suggested_skills {
            add_scope(&mut applies_map, &s.skill_id, &fn_map.symbol);
        }
    }

    let mut summary_seen = HashSet::new();
    let mut all_skills_summary = Vec::new();
    let mut push_summary = |sid: &str| {
        if summary_seen.insert(sid.to_string())
            && let Some(info) = skill_info_by_id.get(sid)
        {
            let mut cloned = (*info).clone();
            cloned.applies_to = applies_map.get(sid).cloned().unwrap_or_default();
            all_skills_summary.push(cloned);
        }
    };

    if target_sym_clean.is_some() && !functions_out.is_empty() {
        for fn_map in &functions_out {
            for b in &fn_map.bound_skills {
                push_summary(&b.skill_id);
            }
            for s in &fn_map.suggested_skills {
                push_summary(&s.skill_id);
            }
        }
    } else {
        for b in &file_bound_skills {
            push_summary(&b.skill_id);
        }
        for s in &file_suggested_skills {
            push_summary(&s.skill_id);
        }
        for fn_map in &functions_out {
            for b in &fn_map.bound_skills {
                push_summary(&b.skill_id);
            }
            for s in &fn_map.suggested_skills {
                push_summary(&s.skill_id);
            }
        }
    }

    FileSkillInspection {
        status: "success".to_string(),
        target_file: norm_file,
        target_symbol: target_sym_clean.map(|s| format!("FUNC:{}", s)),
        file_bound_skills,
        file_suggested_skills,
        functions: functions_out,
        all_skills_summary,
    }
}

/// Returns 100% untruncated `SKILL.md` markdown + companion files and records `skill_id` in SessionState.
pub fn show_skill_full_with_roots(
    repo_path: &Path,
    skill_id: &str,
    global_roots: Option<&[PathBuf]>,
) -> serde_json::Value {
    let clean_id = skill_id
        .trim()
        .strip_prefix("SKILL:")
        .unwrap_or(skill_id.trim())
        .to_lowercase();
    if clean_id.is_empty() {
        return json!({
            "status": "error",
            "message": "Skill ID cannot be empty.",
        });
    }

    let repo_skills = discover_skills_with_global_roots(repo_path, global_roots);
    let found = repo_skills
        .into_iter()
        .find(|s| s.info.skill_id == clean_id || s.info.name.eq_ignore_ascii_case(&clean_id))
        .or_else(|| {
            let globals = match global_roots {
                Some(roots) => discover_global_skills_from_roots(roots),
                None => discover_global_skills(),
            };
            globals
                .into_iter()
                .find(|s| s.info.skill_id == clean_id || s.info.name.eq_ignore_ascii_case(&clean_id))
        });

    let Some(sk) = found else {
        return json!({
            "status": "error",
            "skill_id": clean_id,
            "message": format!("Skill '{}' not found in repo or global skill catalogs.", clean_id),
        });
    };

    if sk.info.kind == "missing_global_skill" && sk.raw_markdown.is_empty() {
        return json!({
            "status": "error",
            "skill_id": clean_id,
            "message": format!("Global skill '{}' is referenced in docs/specs/skill_graph.json but is not installed locally. Install it globally or vendor it with `proven skill add --vendor`.", clean_id),
        });
    }

    let mut companion_files = Vec::new();
    if let Some(ref abs_md) = sk.abs_path
        && let Some(skill_dir) = abs_md.parent()
        && abs_md.file_name().and_then(|n| n.to_str()) == Some("SKILL.md")
    {
        for sub in COMPANION_SUBDIRS {
            let sub_dir = skill_dir.join(sub);
            if !sub_dir.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&sub_dir)
                .max_depth(4)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if entry.file_type().is_file()
                    && let Ok(rel) = entry.path().strip_prefix(skill_dir)
                {
                    companion_files.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        companion_files.sort();
    }

    let mut state = SessionState::load(repo_path);
    SessionState::push_unique(&mut state.active_read_skills, &sk.info.skill_id);
    let _ = state.save(repo_path);

    let res = SkillShowResult {
        status: "success".to_string(),
        skill_id: sk.info.skill_id,
        name: sk.info.name,
        description: sk.info.description,
        source_path: sk.info.source_path,
        kind: sk.info.kind,
        full_markdown: sk.raw_markdown,
        companion_files,
    };
    json!(res)
}

pub fn show_skill_full(repo_path: &Path, skill_id: &str) -> serde_json::Value {
    show_skill_full_with_roots(repo_path, skill_id, None)
}

pub fn list_all_skills_json(repo_path: &Path) -> serde_json::Value {
    let skills = discover_skills(repo_path);
    let store = load_skill_graph_store(repo_path);
    let cfg = ProvenConfig::load(repo_path);
    let infos: Vec<&SkillNodeInfo> = skills.iter().map(|s| &s.info).collect();
    json!({
        "status": "success",
        "skill_count": infos.len(),
        "skills": infos,
        "toml_bindings": cfg.skill_bindings,
        "skill_graph": store,
    })
}

pub fn sync_skill_graph(repo_path: &Path) -> serde_json::Value {
    let graph = crate::spec_manager::build_unified_repo_graph(repo_path);
    let skill_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "SKILL")
        .count();
    let spec_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "SPEC")
        .count();
    let governed_edges = graph
        .edges
        .iter()
        .filter(|e| e.relation == "GOVERNED_BY_SKILL")
        .count();
    let suggested_edges = graph
        .edges
        .iter()
        .filter(|e| e.relation == "SUGGESTS_SKILL")
        .count();
    let contains_edges = graph
        .edges
        .iter()
        .filter(|e| e.relation == "CONTAINS_SKILL")
        .count();
    let skill_edges = governed_edges + suggested_edges + contains_edges;
    let spec_edges = graph
        .edges
        .iter()
        .filter(|e| e.relation == "DESCRIBES_SYMBOL")
        .count();
    let test_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "TEST")
        .count();
    let test_edges = graph
        .edges
        .iter()
        .filter(|e| e.relation == "VERIFIES_SYMBOL")
        .count();
    let lesson_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "LESSON")
        .count();
    let axiom_nodes = graph
        .nodes
        .values()
        .filter(|n| n.node_type == "AXIOM")
        .count();
    let memory_edges = graph
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.relation.as_str(),
                "EXPOSED_LESSON"
                    | "WARNED_BY_LESSON"
                    | "CONSOLIDATED_INTO"
                    | "GUIDES_TEST"
                    | "EVOLVES_SKILL"
            )
        })
        .count();

    json!({
        "status": "success",
        "total_nodes": graph.nodes.len(),
        "total_edges": graph.edges.len(),
        "skill_nodes": skill_nodes,
        "skill_edges": skill_edges,
        "governed_edges": governed_edges,
        "suggested_edges": suggested_edges,
        "contains_edges": contains_edges,
        "spec_nodes": spec_nodes,
        "spec_edges": spec_edges,
        "test_nodes": test_nodes,
        "test_edges": test_edges,
        "lesson_nodes": lesson_nodes,
        "axiom_nodes": axiom_nodes,
        "memory_edges": memory_edges,
    })
}
