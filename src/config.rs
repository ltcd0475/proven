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

fn default_gate_mode() -> String {
    "gradual".to_string()
}

fn default_true() -> bool {
    true
}

fn default_timeout_multiplier() -> u64 {
    4
}

fn default_min_timeout_ms() -> u64 {
    10_000
}

fn default_max_timeout_ms() -> u64 {
    120_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateConfig {
    #[serde(default = "default_gate_mode")]
    pub mode: String,
    pub enforce_on_stop: bool,
    pub spec_before_code: bool,
    pub forbid_ai_shortcuts: bool,
    #[serde(default)]
    pub high_risk_paths: Vec<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            mode: default_gate_mode(),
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnersConfig {
    #[serde(default = "default_true")]
    pub sandbox: bool,
    #[serde(default = "default_timeout_multiplier")]
    pub timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    pub min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl Default for RunnersConfig {
    fn default() -> Self {
        Self {
            sandbox: true,
            timeout_multiplier: default_timeout_multiplier(),
            min_timeout_ms: default_min_timeout_ms(),
            max_timeout_ms: default_max_timeout_ms(),
            custom: BTreeMap::new(),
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
    pub runners: RunnersConfig,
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
            "mut_target/\n",
            "benchmark_arena/\n",
            "\n",
            "# Shared team knowledge (safe to track if desired)\n",
            "!axioms.md\n",
            "!agent_skill_edges.json\n",
        );
        let _ = fs::write(&gi_path, content);
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawProjectToml {
    #[serde(default = "default_max_skill_tokens")]
    max_skill_tokens: usize,
    #[serde(default = "default_top_k_skills")]
    top_k_skills: usize,
    #[serde(default = "default_true", alias = "ColdWriteBounce")]
    cold_write_bounce: bool,
    #[serde(default = "default_specs_dir")]
    specs_dir: String,
}

fn default_max_skill_tokens() -> usize {
    800
}

fn default_top_k_skills() -> usize {
    3
}

fn default_specs_dir() -> String {
    "docs/specs".to_string()
}

impl Default for RawProjectToml {
    fn default() -> Self {
        Self {
            max_skill_tokens: default_max_skill_tokens(),
            top_k_skills: default_top_k_skills(),
            cold_write_bounce: true,
            specs_dir: default_specs_dir(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawGateToml {
    #[serde(default = "default_gate_mode")]
    mode: String,
    #[serde(default = "default_true")]
    enforce_on_stop: bool,
    #[serde(default = "default_true")]
    spec_before_code: bool,
    #[serde(default = "default_true")]
    forbid_ai_shortcuts: bool,
    #[serde(default = "default_high_risk_paths")]
    high_risk_paths: Vec<String>,
}

fn default_high_risk_paths() -> Vec<String> {
    GateConfig::default().high_risk_paths
}

impl Default for RawGateToml {
    fn default() -> Self {
        let d = GateConfig::default();
        Self {
            mode: d.mode,
            enforce_on_stop: d.enforce_on_stop,
            spec_before_code: d.spec_before_code,
            forbid_ai_shortcuts: d.forbid_ai_shortcuts,
            high_risk_paths: d.high_risk_paths,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawRunnersToml {
    #[serde(default = "default_true")]
    sandbox: bool,
    #[serde(default = "default_timeout_multiplier")]
    timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    max_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    custom: BTreeMap<String, String>,
}

impl Default for RawRunnersToml {
    fn default() -> Self {
        let d = RunnersConfig::default();
        Self {
            sandbox: d.sandbox,
            timeout_multiplier: d.timeout_multiplier,
            min_timeout_ms: d.min_timeout_ms,
            max_timeout_ms: d.max_timeout_ms,
            custom: d.custom,
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawArchitectureToml {
    #[serde(default)]
    layers: Vec<LayerRule>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawSkillsToml {
    #[serde(default)]
    bindings: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct RawProvenToml {
    #[serde(default)]
    project: RawProjectToml,
    #[serde(default)]
    gate: RawGateToml,
    #[serde(default)]
    runners: RawRunnersToml,
    #[serde(default)]
    architecture: RawArchitectureToml,
    #[serde(default)]
    skills: RawSkillsToml,
}

impl ProvenConfig {
    pub fn parse_toml(raw: &str) -> Self {
        let Ok(parsed) = toml::from_str::<RawProvenToml>(raw) else {
            return Self::default();
        };

        let specs_dir = normalize_rel_path(&parsed.project.specs_dir);
        let project = ProjectConfig {
            max_skill_tokens: parsed.project.max_skill_tokens.max(100),
            top_k_skills: parsed.project.top_k_skills.max(1),
            cold_write_bounce: parsed.project.cold_write_bounce,
            specs_dir: if specs_dir.is_empty() {
                default_specs_dir()
            } else {
                specs_dir
            },
        };

        let mode_norm = parsed.gate.mode.trim().to_ascii_lowercase();
        let mode = if mode_norm == "strict" {
            "strict".to_string()
        } else {
            "gradual".to_string()
        };
        let gate = GateConfig {
            mode,
            enforce_on_stop: parsed.gate.enforce_on_stop,
            spec_before_code: parsed.gate.spec_before_code,
            forbid_ai_shortcuts: parsed.gate.forbid_ai_shortcuts,
            high_risk_paths: parsed.gate.high_risk_paths,
        };

        let min_t = parsed.runners.min_timeout_ms.max(1_000);
        let max_t = parsed.runners.max_timeout_ms.max(min_t);
        let runners = RunnersConfig {
            sandbox: parsed.runners.sandbox,
            timeout_multiplier: parsed.runners.timeout_multiplier.max(1),
            min_timeout_ms: min_t,
            max_timeout_ms: max_t,
            custom: parsed.runners.custom,
        };

        let mut skill_bindings = BTreeMap::new();
        for (glob_pat, skills) in parsed.skills.bindings {
            let norm_k = normalize_rel_path(&glob_pat);
            if !norm_k.is_empty() && !skills.is_empty() {
                skill_bindings.insert(norm_k, skills);
            }
        }

        Self {
            project,
            gate,
            runners,
            architecture_layers: parsed.architecture.layers,
            skill_bindings,
        }
    }

    pub fn to_toml(&self) -> String {
        let raw = RawProvenToml {
            project: RawProjectToml {
                max_skill_tokens: self.project.max_skill_tokens,
                top_k_skills: self.project.top_k_skills,
                cold_write_bounce: self.project.cold_write_bounce,
                specs_dir: self.project.specs_dir.clone(),
            },
            gate: RawGateToml {
                mode: self.gate.mode.clone(),
                enforce_on_stop: self.gate.enforce_on_stop,
                spec_before_code: self.gate.spec_before_code,
                forbid_ai_shortcuts: self.gate.forbid_ai_shortcuts,
                high_risk_paths: self.gate.high_risk_paths.clone(),
            },
            runners: RawRunnersToml {
                sandbox: self.runners.sandbox,
                timeout_multiplier: self.runners.timeout_multiplier,
                min_timeout_ms: self.runners.min_timeout_ms,
                max_timeout_ms: self.runners.max_timeout_ms,
                custom: self.runners.custom.clone(),
            },
            architecture: RawArchitectureToml {
                layers: self.architecture_layers.clone(),
            },
            skills: RawSkillsToml {
                bindings: self.skill_bindings.clone(),
            },
        };
        let body = toml::to_string_pretty(&raw).unwrap_or_default();
        format!("# Proven Agent Control Kit Configuration\n\n{}", body)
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
