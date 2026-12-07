use crate::config::{
    FileLockGuard, current_agent_role, current_seat_id, normalize_agent_role, normalize_rel_path,
    now_utc_iso8601, proven_dot_dir,
};
pub use crate::models::AuditEvent;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn audit_log_path(repo_path: &Path) -> PathBuf {
    proven_dot_dir(repo_path).join("audit_events.jsonl")
}

pub fn append_audit_event(repo_path: &Path, event: AuditEvent) -> Result<(), String> {
    let _guard = FileLockGuard::acquire(repo_path, ".audit.lock");
    let log_path = audit_log_path(repo_path);
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create audit directory {}: {}",
                parent.display(),
                e
            )
        })?;
    }
    let line = serde_json::to_string(&event)
        .map_err(|e| format!("Failed to serialize AuditEvent: {}", e))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("Failed to open {}: {}", log_path.display(), e))?;
    writeln!(file, "{}", line)
        .map_err(|e| format!("Failed to append to {}: {}", log_path.display(), e))
}

pub fn record_audit_event(
    repo_path: &Path,
    event_type: &str,
    file: Option<&str>,
    symbol: Option<&str>,
    detail: impl Into<String>,
    metadata: Option<Value>,
) {
    record_audit_event_with_role(repo_path, event_type, None, file, symbol, detail, metadata);
}

pub fn record_audit_event_with_role(
    repo_path: &Path,
    event_type: &str,
    role: Option<&str>,
    file: Option<&str>,
    symbol: Option<&str>,
    detail: impl Into<String>,
    metadata: Option<Value>,
) {
    let eff_role = role
        .and_then(normalize_agent_role)
        .or_else(current_agent_role);
    let eff_seat = current_seat_id().or_else(|| eff_role.clone());
    let event = AuditEvent {
        timestamp_utc: now_utc_iso8601(),
        event_type: event_type.to_string(),
        role: eff_role,
        seat_id: eff_seat,
        file: file.map(normalize_rel_path).filter(|s| !s.is_empty()),
        symbol: symbol
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        detail: detail.into(),
        metadata,
    };
    let _ = append_audit_event(repo_path, event);
}

pub fn read_audit_events(
    repo_path: &Path,
    event_type_filter: Option<&str>,
    role_filter: Option<&str>,
    limit: Option<usize>,
) -> Vec<AuditEvent> {
    let log_path = audit_log_path(repo_path);
    if !log_path.is_file() {
        return Vec::new();
    }
    let _guard = FileLockGuard::acquire(repo_path, ".audit.lock");
    let Ok(raw) = fs::read_to_string(&log_path) else {
        return Vec::new();
    };

    let type_needle = event_type_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());
    let role_needle = role_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut events = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) else {
            continue;
        };
        if let Some(ref tn) = type_needle
            && ev.event_type.trim().to_ascii_uppercase() != *tn
        {
            continue;
        }
        if let Some(ref rn) = role_needle {
            let ev_role = ev
                .role
                .as_deref()
                .map(|r| r.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if ev_role != *rn {
                continue;
            }
        }
        events.push(ev);
    }

    if let Some(lim) = limit {
        if lim == 0 {
            events.clear();
        } else if events.len() > lim {
            let start = events.len() - lim;
            events.drain(..start);
        }
    }

    events
}

fn escape_md_cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

pub fn build_audit_report_summary(events: &[AuditEvent]) -> Value {
    let mut event_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut role_seat_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut proof_grades: BTreeMap<String, usize> = BTreeMap::new();
    let mut catches_blocks: Vec<&AuditEvent> = Vec::new();

    for grade in ["TITANIUM", "SILVER", "BRONZE", "NONE", "FAILED"] {
        proof_grades.insert(grade.to_string(), 0);
    }

    for ev in events {
        *event_counts.entry(ev.event_type.clone()).or_insert(0) += 1;
        let role_label = ev
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("single/unset")
            .to_string();
        let seat_label = ev
            .seat_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        *role_seat_counts.entry((role_label, seat_label)).or_insert(0) += 1;

        if ev.event_type == "MUTATION_PROOF_RECORDED" {
            let grade = ev
                .metadata
                .as_ref()
                .and_then(|m| m.get("proof_grade"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "NONE".to_string());
            *proof_grades.entry(grade).or_insert(0) += 1;
        } else if ev.event_type == "BASELINE_BUG_CAUGHT" {
            *proof_grades.entry("FAILED".to_string()).or_insert(0) += 1;
        }

        if matches!(
            ev.event_type.as_str(),
            "HOOK_BLOCKED"
                | "ROLE_FIREWALL_VIOLATION"
                | "COLD_WRITE_BOUNCE"
                | "CODE_GUARD_CATCH"
                | "BASELINE_BUG_CAUGHT"
                | "BREAKING_SPEC_APPROVED"
        ) {
            catches_blocks.push(ev);
        }
    }

    let role_breakdown: Vec<Value> = role_seat_counts
        .into_iter()
        .map(|((role, seat), count)| json!({ "role": role, "seat_id": seat, "count": count }))
        .collect();

    json!({
        "total_events": events.len(),
        "event_counts": event_counts,
        "role_seat_breakdown": role_breakdown,
        "proof_grade_distribution": proof_grades,
        "catches_and_blocks_count": catches_blocks.len(),
    })
}

pub fn format_audit_report_markdown(repo_path: &Path, events: &[AuditEvent]) -> String {
    let mut event_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut role_seat_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut proof_grades: BTreeMap<String, usize> = BTreeMap::new();
    for grade in ["TITANIUM", "SILVER", "BRONZE", "NONE", "FAILED"] {
        proof_grades.insert(grade.to_string(), 0);
    }

    let mut catches_blocks: Vec<&AuditEvent> = Vec::new();
    for ev in events {
        *event_counts.entry(ev.event_type.clone()).or_insert(0) += 1;
        let role_label = ev
            .role
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("single/unset")
            .to_string();
        let seat_label = ev
            .seat_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string();
        *role_seat_counts.entry((role_label, seat_label)).or_insert(0) += 1;

        if ev.event_type == "MUTATION_PROOF_RECORDED" {
            let grade = ev
                .metadata
                .as_ref()
                .and_then(|m| m.get("proof_grade"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "NONE".to_string());
            *proof_grades.entry(grade).or_insert(0) += 1;
        } else if ev.event_type == "BASELINE_BUG_CAUGHT" {
            *proof_grades.entry("FAILED".to_string()).or_insert(0) += 1;
        }

        if matches!(
            ev.event_type.as_str(),
            "HOOK_BLOCKED"
                | "ROLE_FIREWALL_VIOLATION"
                | "COLD_WRITE_BOUNCE"
                | "CODE_GUARD_CATCH"
                | "BASELINE_BUG_CAUGHT"
                | "BREAKING_SPEC_APPROVED"
        ) {
            catches_blocks.push(ev);
        }
    }

    let mut out = String::new();
    out.push_str("# Governance & Mutation Proof Summary\n\n");
    out.push_str(&format!(
        "- **Ledger**: `{}`\n",
        escape_md_cell(&audit_log_path(repo_path).to_string_lossy())
    ));
    out.push_str(&format!("- **Total Events**: {}\n\n", events.len()));

    out.push_str("## Event Counts\n\n");
    if event_counts.is_empty() {
        out.push_str("_No governance audit events recorded yet._\n\n");
    } else {
        out.push_str("| Event Type | Count |\n| :--- | ---: |\n");
        for (ev_type, count) in &event_counts {
            out.push_str(&format!("| `{}` | {} |\n", escape_md_cell(ev_type), count));
        }
        out.push('\n');
    }

    out.push_str("## Role & Seat Breakdown\n\n");
    if role_seat_counts.is_empty() {
        out.push_str("_No role/seat activity recorded._\n\n");
    } else {
        out.push_str("| Role | Seat ID | Events |\n| :--- | :--- | ---: |\n");
        for ((role, seat), count) in &role_seat_counts {
            out.push_str(&format!(
                "| `{}` | `{}` | {} |\n",
                escape_md_cell(role),
                escape_md_cell(seat),
                count
            ));
        }
        out.push('\n');
    }

    out.push_str("## Proof Grade Distribution\n\n");
    out.push_str("| Proof Grade | Count |\n| :--- | ---: |\n");
    for grade in ["TITANIUM", "SILVER", "BRONZE", "NONE", "FAILED"] {
        let count = proof_grades.get(grade).copied().unwrap_or(0);
        out.push_str(&format!("| `{}` | {} |\n", grade, count));
    }
    for (grade, count) in &proof_grades {
        if !matches!(
            grade.as_str(),
            "TITANIUM" | "SILVER" | "BRONZE" | "NONE" | "FAILED"
        ) {
            out.push_str(&format!("| `{}` | {} |\n", escape_md_cell(grade), count));
        }
    }
    out.push('\n');

    out.push_str("## Catches & Blocks\n\n");
    if catches_blocks.is_empty() {
        out.push_str("_No catches or blocks recorded._\n");
    } else {
        out.push_str("| Timestamp | Event | Role | Target | Detail |\n| :--- | :--- | :--- | :--- | :--- |\n");
        for ev in catches_blocks {
            let role = ev.role.as_deref().unwrap_or("single");
            let target = match (ev.file.as_deref(), ev.symbol.as_deref()) {
                (Some(f), Some(s)) => format!("{}::{}", f, s),
                (Some(f), None) => f.to_string(),
                (None, Some(s)) => s.to_string(),
                (None, None) => "-".to_string(),
            };
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |\n",
                escape_md_cell(&ev.timestamp_utc),
                escape_md_cell(&ev.event_type),
                escape_md_cell(role),
                escape_md_cell(&target),
                escape_md_cell(&ev.detail),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_audit_append_filter_and_markdown_report() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        let ev1 = AuditEvent {
            timestamp_utc: "2026-12-07T00:00:01Z".to_string(),
            event_type: "ROLE_FIREWALL_VIOLATION".to_string(),
            role: Some("coder".to_string()),
            seat_id: Some("implementer".to_string()),
            file: Some("docs/specs/app.py.spec.md".to_string()),
            symbol: None,
            detail: "Blocked spec edit by coder".to_string(),
            metadata: None,
        };
        let ev2 = AuditEvent {
            timestamp_utc: "2026-12-07T00:00:02Z".to_string(),
            event_type: "MUTATION_PROOF_RECORDED".to_string(),
            role: Some("verifier".to_string()),
            seat_id: Some("release-gate".to_string()),
            file: Some("src/app.py".to_string()),
            symbol: Some("FUNC:calc".to_string()),
            detail: "TITANIUM 3/3 mutants killed".to_string(),
            metadata: Some(json!({
                "proof_grade": "TITANIUM",
                "mutants_killed": 3,
                "mutants_total": 3,
                "mutation_score": 1.0
            })),
        };
        let ev3 = AuditEvent {
            timestamp_utc: "2026-12-07T00:00:03Z".to_string(),
            event_type: "HOOK_BLOCKED".to_string(),
            role: Some("coder".to_string()),
            seat_id: Some("implementer".to_string()),
            file: Some("src/app.py".to_string()),
            symbol: Some("FUNC:calc".to_string()),
            detail: "Spec-Before-Code blocked | pipe test".to_string(),
            metadata: None,
        };

        append_audit_event(repo, ev1).expect("append 1");
        append_audit_event(repo, ev2).expect("append 2");
        append_audit_event(repo, ev3).expect("append 3");

        let all = read_audit_events(repo, None, None, None);
        assert_eq!(all.len(), 3);

        let coder_only = read_audit_events(repo, None, Some("CODER"), None);
        assert_eq!(coder_only.len(), 2);

        let limited = read_audit_events(repo, None, None, Some(2));
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].event_type, "MUTATION_PROOF_RECORDED");
        assert_eq!(limited[1].event_type, "HOOK_BLOCKED");

        let md = format_audit_report_markdown(repo, &all);
        assert!(md.starts_with("# Governance & Mutation Proof Summary"));
        assert!(md.contains("ROLE_FIREWALL_VIOLATION"));
        assert!(md.contains("`TITANIUM` | 1"));
        assert!(md.contains("implementer"));
        assert!(md.contains("blocked \\| pipe test"));
    }
}
