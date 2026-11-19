use crate::models::SpecLockEntry;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerRule {
    pub name: String,
    #[serde(default)]
    pub globs: Vec<String>,
    #[serde(default)]
    pub forbid_imports: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectConfig {
    pub max_skill_tokens: usize,
    pub top_k_skills: usize,
    pub cold_write_bounce: bool,
    pub specs_dir: String,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            max_skill_tokens: 800,
            top_k_skills: 3,
            cold_write_bounce: true,
            specs_dir: "docs/specs".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateConfig {
    pub enforce_on_stop: bool,
    pub spec_before_code: bool,
    pub forbid_ai_shortcuts: bool,
    #[serde(default)]
    pub high_risk_paths: Vec<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            enforce_on_stop: true,
            spec_before_code: true,
            forbid_ai_shortcuts: true,
            high_risk_paths: vec![
                "src/auth/**".to_string(),
                "src/billing/**".to_string(),
                "src/payment/**".to_string(),
                "src/ledger/**".to_string(),
                "src/security/**".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenConfig {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub gate: GateConfig,
    #[serde(default)]
    pub architecture_layers: Vec<LayerRule>,
    #[serde(default)]
    pub skill_bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default)]
    pub active_read_skills: Vec<String>,
    #[serde(default)]
    pub blueprinted_files: Vec<String>,
    #[serde(default)]
    pub bounced_files: Vec<String>,
    #[serde(default)]
    pub modified_files: Vec<String>,
    #[serde(default)]
    pub updated_spec_files: Vec<String>,
    #[serde(default)]
    pub verified_targets: HashMap<String, String>,
    #[serde(default)]
    pub spec_locks: HashMap<String, SpecLockEntry>,
    #[serde(default)]
    pub pre_edit_fn_hashes: HashMap<String, HashMap<String, String>>,
    #[serde(default)]
    pub breaking_approved_targets: Vec<String>,
}

/// Computes lowercase hex SHA-256 digest (FIPS 180-4) using safe Rust.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(bytes.len() + 72);
    padded.extend_from_slice(bytes);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let base = i * 4;
            *slot = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

/// Returns current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Civil date from Unix days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, m, d, hour, min, sec)
}

/// Estimates LLM token count using `bytes / 4` ceiling.
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// Normalizes a repo-relative path to forward slashes without leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    replaced
        .strip_prefix("./")
        .unwrap_or(&replaced)
        .trim_start_matches('/')
        .to_string()
}

/// Checks if a normalized repo-relative path matches a glob pattern (`**`, `*`, `?`, or folder prefix).
pub fn glob_matches(pattern: &str, candidate_rel_path: &str) -> bool {
    let pat = normalize_rel_path(pattern);
    let cand = normalize_rel_path(candidate_rel_path);
    if pat.is_empty() || cand.is_empty() {
        return false;
    }

    if !pat.contains('*') && !pat.contains('?') {
        let dir_pat = pat.trim_end_matches('/');
        if cand == dir_pat || cand.starts_with(&format!("{}/", dir_pat)) {
            return true;
        }
        return false;
    }

    let chars: Vec<char> = pat.chars().collect();
    let mut rx = String::from("^");
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' && chars[i + 2] == '/' {
            rx.push_str("(?:.+/)?");
            i += 3;
            continue;
        }
        if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            rx.push_str(".*");
            i += 2;
            continue;
        }
        match chars[i] {
            '*' => rx.push_str("[^/]*"),
            '?' => rx.push_str("[^/]"),
            other => rx.push_str(&regex::escape(&other.to_string())),
        }
        i += 1;
    }
    rx.push('$');

    Regex::new(&rx).map(|re| re.is_match(&cand)).unwrap_or(false)
}

pub fn ensure_proven_gitignore(repo_path: &Path) {
    let proven_dir = repo_path.join(".proven");
    if fs::create_dir_all(&proven_dir).is_err() {
        return;
    }
    let gi_path = proven_dir.join(".gitignore");
    if !gi_path.exists() {
        let content = concat!(
            "# Ephemeral local caches and session state (never commit)\n",
            "ast_index.json\n",
            "session_state.json\n",
            "agent_skill_edges_ephemeral.json\n",
            "memory.json\n",
            "memory_cls.json\n",
            "graph.cache\n",
            "repo_mutation.lock\n",
            "benchmark_arena/\n",
            "\n",
            "# Shared team knowledge (safe to track if desired)\n",
            "!axioms.md\n",
            "!agent_skill_edges.json\n",
        );
        let _ = fs::write(&gi_path, content);
    }
}

fn strip_toml_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            continue;
        }
        if ch == '#' && !in_double && !in_single {
            break;
        }
        out.push(ch);
    }
    out
}

fn unquote_toml_str(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let t = raw.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(t)
        .trim();
    if inner.is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == ',' && !in_double && !in_single {
            let val = unquote_toml_str(&cur);
            if !val.is_empty() {
                items.push(val);
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    let tail = unquote_toml_str(&cur);
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

fn split_toml_kv(stmt: &str) -> Option<(String, String)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in stmt.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '=' && !in_double && !in_single {
            let k = unquote_toml_str(&stmt[..idx]);
            let v = stmt[idx + 1..].trim().to_string();
            if !k.is_empty() {
                return Some((k, v));
            }
            return None;
        }
    }
    None
}

fn bracket_balance(s: &str) -> i32 {
    let mut bal = 0i32;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if !in_double && !in_single {
            if ch == '[' {
                bal += 1;
            } else if ch == ']' {
                bal -= 1;
            }
        }
    }
    bal
}

fn format_toml_str(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{}\"", escaped)
}

fn format_toml_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format_toml_str(s)).collect();
    format!("[{}]", parts.join(", "))
}

impl ProvenConfig {
    pub fn parse_toml(raw: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut cur_layer: Option<LayerRule> = None;

        // Collect logical statements (supporting multiline arrays)
        let mut stmts: Vec<String> = Vec::new();
        let mut buf = String::new();
        let mut depth = 0i32;
        for raw_line in raw.lines() {
            let cleaned = strip_toml_comment(raw_line);
            let trimmed = cleaned.trim();
            if trimmed.is_empty() && depth <= 0 {
                continue;
            }
            if buf.is_empty() {
                buf.push_str(trimmed);
            } else {
                buf.push(' ');
                buf.push_str(trimmed);
            }
            depth += bracket_balance(trimmed);
            if depth <= 0 {
                let s = buf.trim().to_string();
                if !s.is_empty() {
                    stmts.push(s);
                }
                buf.clear();
                depth = 0;
            }
        }
        if !buf.trim().is_empty() {
            stmts.push(buf.trim().to_string());
        }

        for stmt in stmts {
            if stmt.starts_with("[[") && stmt.ends_with("]]") {
                if let Some(layer) = cur_layer.take() {
                    cfg.architecture_layers.push(layer);
                }
                let sec = stmt[2..stmt.len() - 2].trim().to_string();
                section = sec.clone();
                if sec == "architecture.layers" {
                    cur_layer = Some(LayerRule {
                        name: "layer".to_string(),
                        globs: Vec::new(),
                        forbid_imports: Vec::new(),
                        reason: String::new(),
                    });
                }
                continue;
            }
            if stmt.starts_with('[') && stmt.ends_with(']') {
                if let Some(layer) = cur_layer.take() {
                    cfg.architecture_layers.push(layer);
                }
                section = stmt[1..stmt.len() - 1].trim().to_string();
                continue;
            }

            let Some((key, val)) = split_toml_kv(&stmt) else {
                continue;
            };
            match section.as_str() {
                "project" => match key.as_str() {
                    "max_skill_tokens" => {
                        if let Ok(v) = val.trim().parse::<usize>() {
                            cfg.project.max_skill_tokens = v.max(100);
                        }
                    }
                    "top_k_skills" => {
                        if let Ok(v) = val.trim().parse::<usize>() {
                            cfg.project.top_k_skills = v.max(1);
                        }
                    }
                    "cold_write_bounce" | "ColdWriteBounce" => {
                        if let Ok(v) = val.trim().parse::<bool>() {
                            cfg.project.cold_write_bounce = v;
                        }
                    }
                    "specs_dir" => {
                        let s = unquote_toml_str(&val);
                        if !s.is_empty() {
                            cfg.project.specs_dir = normalize_rel_path(&s);
                        }
                    }
                    _ => {}
                },
                "gate" => match key.as_str() {
                    "enforce_on_stop" => {
                        if let Ok(v) = val.trim().parse::<bool>() {
                            cfg.gate.enforce_on_stop = v;
                        }
                    }
                    "spec_before_code" => {
                        if let Ok(v) = val.trim().parse::<bool>() {
                            cfg.gate.spec_before_code = v;
                        }
                    }
                    "forbid_ai_shortcuts" => {
                        if let Ok(v) = val.trim().parse::<bool>() {
                            cfg.gate.forbid_ai_shortcuts = v;
                        }
                    }
                    "high_risk_paths" => {
                        cfg.gate.high_risk_paths = parse_toml_string_array(&val);
                    }
                    _ => {}
                },
                "architecture.layers" => {
                    if let Some(layer) = cur_layer.as_mut() {
                        match key.as_str() {
                            "name" => layer.name = unquote_toml_str(&val),
                            "globs" => layer.globs = parse_toml_string_array(&val),
                            "forbid_imports" => {
                                layer.forbid_imports = parse_toml_string_array(&val)
                            }
                            "reason" => layer.reason = unquote_toml_str(&val),
                            _ => {}
                        }
                    }
                }
                "skills.bindings" => {
                    let skills = parse_toml_string_array(&val);
                    if !key.is_empty() && !skills.is_empty() {
                        cfg.skill_bindings.insert(normalize_rel_path(&key), skills);
                    }
                }
                _ => {}
            }
        }

        if let Some(layer) = cur_layer.take() {
            cfg.architecture_layers.push(layer);
        }
        cfg
    }

    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("# Proven Agent Control Kit Configuration\n\n");
        out.push_str("[project]\n");
        out.push_str(&format!(
            "max_skill_tokens = {}\n",
            self.project.max_skill_tokens
        ));
        out.push_str(&format!("top_k_skills = {}\n", self.project.top_k_skills));
        out.push_str(&format!(
            "cold_write_bounce = {}\n",
            self.project.cold_write_bounce
        ));
        out.push_str(&format!(
            "specs_dir = {}\n\n",
            format_toml_str(&self.project.specs_dir)
        ));

        out.push_str("[gate]\n");
        out.push_str(&format!(
            "enforce_on_stop = {}\n",
            self.gate.enforce_on_stop
        ));
        out.push_str(&format!(
            "spec_before_code = {}\n",
            self.gate.spec_before_code
        ));
        out.push_str(&format!(
            "forbid_ai_shortcuts = {}\n",
            self.gate.forbid_ai_shortcuts
        ));
        out.push_str(&format!(
            "high_risk_paths = {}\n",
            format_toml_array(&self.gate.high_risk_paths)
        ));

        for layer in &self.architecture_layers {
            out.push_str("\n[[architecture.layers]]\n");
            out.push_str(&format!("name = {}\n", format_toml_str(&layer.name)));
            out.push_str(&format!("globs = {}\n", format_toml_array(&layer.globs)));
            out.push_str(&format!(
                "forbid_imports = {}\n",
                format_toml_array(&layer.forbid_imports)
            ));
            out.push_str(&format!("reason = {}\n", format_toml_str(&layer.reason)));
        }

        out.push_str("\n[skills.bindings]\n");
        for (glob_pat, skills) in &self.skill_bindings {
            out.push_str(&format!(
                "{} = {}\n",
                format_toml_str(glob_pat),
                format_toml_array(skills)
            ));
        }
        out
    }

    pub fn load(repo_path: &Path) -> Self {
        let path = repo_path.join("proven.toml");
        if let Ok(raw) = fs::read_to_string(&path) {
            Self::parse_toml(&raw)
        } else {
            Self::default()
        }
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        let path = repo_path.join("proven.toml");
        fs::write(&path, self.to_toml()).map_err(|e| format!("Failed to write proven.toml: {}", e))
    }
}

impl SessionState {
    fn state_path(repo_path: &Path) -> std::path::PathBuf {
        repo_path.join(".proven").join("session_state.json")
    }

    pub fn load(repo_path: &Path) -> Self {
        let p = Self::state_path(repo_path);
        if let Ok(raw) = fs::read_to_string(&p)
            && let Ok(parsed) = serde_json::from_str::<Self>(&raw)
        {
            return parsed;
        }
        Self::default()
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        ensure_proven_gitignore(repo_path);
        let p = Self::state_path(repo_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create .proven directory: {}", e))?;
        }
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize session_state.json: {}", e))?;
        let tmp_p = p.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
        if fs::write(&tmp_p, &body).is_ok() && fs::rename(&tmp_p, &p).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&tmp_p);
        fs::write(&p, body).map_err(|e| format!("Failed to write session_state.json: {}", e))
    }

    pub fn reset(repo_path: &Path) -> Result<(), String> {
        let p = Self::state_path(repo_path);
        if p.exists() {
            fs::remove_file(&p)
                .map_err(|e| format!("Failed to reset session_state.json: {}", e))?;
        }
        Ok(())
    }

    pub fn push_unique(vec: &mut Vec<String>, item: &str) {
        if !item.is_empty() && !vec.iter().any(|x| x == item) {
            vec.push(item.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_fips_180_4_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_glob_matches_and_toml_roundtrip() {
        assert!(glob_matches("src/billing/**", "src/billing/rebate.py"));
        assert!(glob_matches("src/**/*.py", "src/rebate.py"));
        assert!(glob_matches("src/billing", "src/billing/rebate.py"));
        assert!(!glob_matches("src/billing/**", "src/api/routes.py"));

        let sample = r#"
[project]
max_skill_tokens = 600
ColdWriteBounce = false

[gate]
high_risk_paths = ["src/core/**"]

[[architecture.layers]]
name = "api"
globs = ["src/api/**"]
forbid_imports = ["sqlx", "rusqlite"]
reason = "API must call repository layer"

[skills.bindings]
"src/billing/**" = ["stripe-rules", "decimal-math"]
"#;
        let parsed = ProvenConfig::parse_toml(sample);
        assert_eq!(parsed.project.max_skill_tokens, 600);
        assert!(!parsed.project.cold_write_bounce);
        assert_eq!(parsed.architecture_layers.len(), 1);
        assert_eq!(
            parsed.skill_bindings.get("src/billing/**").map(|v| v.len()),
            Some(2)
        );
        let serialized = parsed.to_toml();
        let reparsed = ProvenConfig::parse_toml(&serialized);
        assert_eq!(parsed, reparsed);
    }
}
