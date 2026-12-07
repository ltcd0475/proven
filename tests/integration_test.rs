use proven::arena::{CausalReflexionEngine, TriAgentArena};
use proven::ast_graph::{
    build_repo_graph_parallel, extract_scoped_context, extract_scoped_context_with_options,
    is_noisy_dir, is_safe_git_ref, parse_source_content, read_bounded_source_file,
    sanitize_repo_relative_path, scan_repository_changes, scan_repository_changes_with_options,
};
use proven::benchmark::BenchmarkEngine;
use proven::blueprint::generate_blueprint;
use proven::code_guard::check_code_files;
use proven::config::{ProvenConfig, SessionState, sha256_hex};
use proven::doctor::{archive_symbol_across_graphs, run_doctor, run_doctor_with_roots};
use proven::graph_rag::CodeGraphRAG;
use proven::hooks::{install_ci_workflow, install_hooks, run_hook_event};
use proven::mcp::{dispatch_mcp_tool, serve_mcp_streams};
use proven::memory_cls::GraphMemoryManager;
use proven::models::MutantEvalDetail;
use proven::mutation_gate::{
    sanitize_pytest_extra_args, FileRestoreGuard, MicroMutationGate,
};
use proven::oracle::{
    audit_changed_files_env_keys, infer_signature_invariants, is_secret_env_file,
};
use proven::skill_graph::{
    add_skill_to_graph_with_roots, bind_skill_with_symbol, catalog_global_skills_with_roots,
    create_micro_skill_with_symbol, inspect_skills_for_target, load_skill_graph_store,
    show_skill_full, sync_skill_graph, unbind_skill_with_symbol,
};
use proven::spec_manager::{
    UpsertSpecRequest, bootstrap_spec, build_unified_repo_graph, load_snapshots_for_source,
    search_specs, show_spec, spec_diff, spec_history, upsert_spec, validate_specs_in_repo,
};
use proven::test_graph::load_test_graph_store;
use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::panic;
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
fn test_noisy_dir_hardware_filter() {
    assert!(is_noisy_dir(".git", ".git"));
    assert!(is_noisy_dir("node_modules", "frontend/node_modules"));
    assert!(is_noisy_dir("target", "rust/target"));
    assert!(is_noisy_dir(".venv", ".venv"));
    assert!(is_noisy_dir("venv_test", "venv_test"));
    assert!(is_noisy_dir("temp_dirty_data", "temp_dirty_data"));
    assert!(is_noisy_dir("mypkg.egg-info", "mypkg.egg-info"));
    assert!(!is_noisy_dir("src", "src"));
    assert!(!is_noisy_dir("payment", "src/payment"));
}

#[test]
fn test_polyglot_ast_parser_and_scoped_context() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let src_dir = repo_root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let py_file = src_dir.join("billing.py");
    let source = r#"def compute_tax(amount: int) -> int:
    if amount <= 0:
        return 0
    return amount // 10

def settle_invoice(subtotal: int, fee: int) -> int:
    if subtotal < 0 or fee < 0:
        raise ValueError("Invalid negative input")
    tax = compute_tax(subtotal)
    return subtotal + tax + fee
"#;
    fs::write(&py_file, source).unwrap();

    let parsed = parse_source_content(source, "src/billing.py", "python");
    assert_eq!(parsed.functions.len(), 2);
    assert!(parsed
        .functions
        .iter()
        .any(|f| f.name == "settle_invoice" && f.calls.contains(&"compute_tax".to_string())));

    let scoped = extract_scoped_context(
        repo_root,
        Some("FUNC:settle_invoice"),
        Some("src/billing.py"),
        true,
    );
    assert_eq!(scoped.status, "success");
    assert_eq!(scoped.track, "rust_native");
    assert!(scoped.target_id.contains("settle_invoice"));
    assert!(scoped.callees.iter().any(|c| c.contains("compute_tax")));
    if let Some(mem) = &scoped.repo_memory {
        assert!(mem.split_whitespace().count() < 80);
    }
}

#[test]
fn test_multiline_python_and_polyglot_brace_languages() {
    // 1. Multiline Python class method + async def
    let py_multiline = r#"class OrderProcessor:
    async def process_order(
        self,
        order_id: str,
        amount: float = 0.0,
        is_vip: bool = True,
    ) -> bool:
        """Process a customer order."""
        if amount <= 0:
            raise ValueError("Amount must be positive")
        self.total_processed += amount
        return True
"#;
    let parsed_py = parse_source_content(py_multiline, "orders.py", "python");
    assert_eq!(parsed_py.classes, vec!["OrderProcessor".to_string()]);
    assert_eq!(parsed_py.functions.len(), 1);
    let fn_span = &parsed_py.functions[0];
    assert_eq!(fn_span.function_id, "FUNC:OrderProcessor.process_order");
    assert_eq!(fn_span.docstring, "Process a customer order.");
    assert!(fn_span.signature.contains("order_id: str"));
    assert!(fn_span.signature.contains("is_vip: bool = True"));

    // Ensure MicroMutationGate skips the multiline signature (`is_vip: bool = True`)
    // and only mutates the body (`amount <= 0`, `self.total_processed += amount`, `return True`)
    let mutants =
        MicroMutationGate::collect_mutants_for_target(py_multiline, fn_span.start, fn_span.end, 10);
    assert!(!mutants.is_empty());
    assert!(
        !mutants.iter().any(|m| m.line <= 7),
        "Mutator must never mutate lines inside a multiline function signature"
    );
    assert!(mutants.iter().any(|m| m.persona == "Red1_BoundaryHunter"));
    assert!(mutants
        .iter()
        .any(|m| m.persona == "Red2_SideEffectNullifier" && m.mutation.contains("AugAdd")));

    // 2. Rust source
    let rs_src = r#"use std::collections::HashMap;
pub async fn verify_signature(payload: &str, key: &str) -> bool {
    if payload.is_empty() {
        return false;
    }
    compute_digest(payload, key)
}
"#;
    let parsed_rs = parse_source_content(rs_src, "src/auth.rs", "rust");
    assert_eq!(parsed_rs.functions.len(), 1);
    assert_eq!(parsed_rs.functions[0].function_id, "FUNC:verify_signature");
    assert!(parsed_rs.functions[0]
        .calls
        .contains(&"compute_digest".to_string()));

    // 3. Go source with pointer receiver method
    let go_src = r#"package billing
func (s *LedgerService) ReconcileAccount(balance int, delta int) int {
    return applyDelta(balance, delta)
}
"#;
    let parsed_go = parse_source_content(go_src, "ledger.go", "go");
    assert_eq!(parsed_go.functions.len(), 1);
    assert_eq!(
        parsed_go.functions[0].function_id,
        "FUNC:LedgerService.ReconcileAccount"
    );
    assert!(parsed_go.functions[0]
        .calls
        .contains(&"applyDelta".to_string()));

    // 4. TypeScript source
    let ts_src = r#"import { hash } from './crypto';
export async function issueToken<T>(userId: string): Promise<string> {
    return hash(userId);
}
"#;
    let parsed_ts = parse_source_content(ts_src, "auth.ts", "typescript");
    assert_eq!(parsed_ts.functions.len(), 1);
    assert_eq!(parsed_ts.functions[0].function_id, "FUNC:issueToken");
    assert!(parsed_ts.functions[0].calls.contains(&"hash".to_string()));

    // 5. Java source
    let java_src = r#"import java.util.List;
public class TaxCalculator {
    public static int calculateVat(int netAmount) {
        return adjustRate(netAmount);
    }
}
"#;
    let parsed_java = parse_source_content(java_src, "TaxCalculator.java", "java");
    assert_eq!(parsed_java.functions.len(), 1);
    assert_eq!(
        parsed_java.functions[0].function_id,
        "FUNC:TaxCalculator.calculateVat"
    );
}

#[test]
fn test_dirty_repo_noise_immunity() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();

    let clean_dir = repo_root.join("core");
    fs::create_dir_all(&clean_dir).unwrap();
    fs::write(
        clean_dir.join("engine.py"),
        "def run_engine(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();

    // Inject noisy directories
    let noisy_venv = repo_root.join(".venv").join("lib");
    let noisy_nm = repo_root.join("node_modules").join("pkg");
    let noisy_tmp = repo_root.join("temp_dirty");
    fs::create_dir_all(&noisy_venv).unwrap();
    fs::create_dir_all(&noisy_nm).unwrap();
    fs::create_dir_all(&noisy_tmp).unwrap();

    fs::write(noisy_venv.join("junk.py"), "def junk(:\n    return 0\n").unwrap();
    fs::write(noisy_nm.join("index.js"), "function junkJs() { return 0; }\n").unwrap();
    fs::write(noisy_tmp.join("dirty.py"), "def dirty():\n    return 0\n").unwrap();

    let graph = build_repo_graph_parallel(repo_root);
    assert!(graph.nodes.contains_key("FUNC:run_engine"));
    assert!(!graph.nodes.keys().any(|k| k.contains("junk")));
    assert!(!graph.nodes.keys().any(|k| k.contains("dirty")));
}

#[test]
fn test_topological_graph_rag_cyclic_and_missing_targets() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let src_dir = repo_root.join("pkg");
    fs::create_dir_all(&src_dir).unwrap();

    // Create a cyclic call graph: alpha -> beta -> gamma -> alpha
    fs::write(
        src_dir.join("service.py"),
        r#"def alpha(x: int) -> int:
    if x <= 0:
        return 0
    return beta(x - 1)

def beta(y: int) -> int:
    return gamma(y)

def gamma(z: int) -> int:
    if z > 10:
        return alpha(z - 2)
    return z
"#,
    )
    .unwrap();

    let attn = CodeGraphRAG::extract_subgraph_attention(
        repo_root,
        "FUNC:alpha",
        3,
        6,
        "topological",
    );
    assert_eq!(attn.engine, "topological_ppr");
    assert!(attn.prompt_block.split_whitespace().count() <= 130);
    assert!(attn
        .attended_nodes
        .iter()
        .any(|n| n.symbol.contains("beta") || n.symbol.contains("gamma")));

    // Non-existent target should not panic
    let missing = CodeGraphRAG::extract_subgraph_attention(
        repo_root,
        "FUNC:non_existent_symbol",
        2,
        5,
        "topological",
    );
    assert_eq!(missing.total_subgraph_nodes, 0);

    let impact = CodeGraphRAG::predict_impact(repo_root, "FUNC:beta", "deterministic");
    assert_eq!(impact.status, "success");
    assert!(!impact.direct_dependents.is_empty());

    let triage = CodeGraphRAG::triage_bug(repo_root, "Bug in alpha and beta recursion", 3, 5);
    assert_eq!(triage.status, "success");
    assert!(!triage.related_files.is_empty());
}

#[test]
fn test_mutation_gate_all_3_red_personas_and_panic_restore_guard() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let file_path = repo_root.join("vault.py");
    let original_code = r#"def withdraw(balance: int, amount: int, token=None) -> int:
    if token is None:
        raise ValueError("missing token")
    if amount <= 0 or amount > balance:
        return balance
    approved = True
    balance -= amount
    return balance if approved else 0
"#;
    fs::write(&file_path, original_code).unwrap();

    let mutants = MicroMutationGate::collect_mutants_for_target(original_code, 1, 9, 10);
    assert!(mutants.len() >= 3);
    assert!(mutants.iter().any(|m| m.persona == "Red3_ChaosPoisoner"));
    assert!(mutants.iter().any(|m| m.persona == "Red1_BoundaryHunter"));
    assert!(mutants
        .iter()
        .any(|m| m.persona == "Red2_SideEffectNullifier"));

    // Verify FileRestoreGuard restores modified file even if a panic occurs mid-flight!
    let path_clone = file_path.clone();
    let orig_clone = original_code.to_string();
    let res = panic::catch_unwind(move || {
        let _guard = FileRestoreGuard::new(path_clone.clone(), orig_clone);
        fs::write(&path_clone, "PANIC CORRUPTED FILE").unwrap();
        panic!("Simulated mid-mutation crash");
    });
    assert!(res.is_err());
    assert_eq!(
        fs::read_to_string(&file_path).unwrap(),
        original_code,
        "FileRestoreGuard MUST restore original source even on thread panic"
    );
}

#[test]
fn test_verify_proof_grades_and_tri_agent_arena_stop_conditions() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/Transfer.py"),
        r#"def execute_transfer(balance: int, amount: int) -> int:
    if balance is None or amount is None:
        raise ValueError("Missing args")
    if amount <= 0:
        raise ValueError("Amount must be positive")
    if amount > balance:
        return -1
    return balance - amount
"#,
    )
    .unwrap();

    let test_file = repo_root.join("tests/test_transfer.py");

    // Case 1: FAILED (test fails at runtime)
    fs::write(
        &test_file,
        "def test_broken():\n    assert 1 == 2\n",
    )
    .unwrap();
    let res_failed = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_failed.proof_grade, "FAILED");
    assert_eq!(res_failed.proof_status, "fail");

    // Case 2: NONE (test passes, but never calls execute_transfer -> mock/noop escape)
    fs::write(
        &test_file,
        "def test_unrelated():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    let res_none = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_none.proof_grade, "NONE");
    assert_eq!(res_none.proof_status, "fail");

    // Case 3: SILVER (test calls execute_transfer, but weak assertion lets mutants survive)
    fs::write(
        &test_file,
        r#"from src.Transfer import execute_transfer
def test_weak_smoke():
    res = execute_transfer(100, 20)
    assert res is not None
"#,
    )
    .unwrap();
    let res_silver = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        Some("src/Transfer.py"),
        true,
        6,
        None,
    );
    assert_eq!(res_silver.proof_grade, "SILVER");
    assert!(res_silver.mutation_proof.as_ref().unwrap().mutants_survived > 0);

    // Arena Round 1 with weak test -> CONTINUE_NEXT_ROUND
    let r1 = TriAgentArena::referee_round(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        1,
        None,
    );
    assert!(!r1.is_titanium);
    assert_eq!(r1.stop_condition, "CONTINUE_NEXT_ROUND");
    assert!(r1.reflexion_prompt.is_some());

    // Arena Round 3 (MAX_ROUNDS) with weak test -> MAX_ROUNDS_EXCEEDED_VULNERABILITY
    let r3 = TriAgentArena::referee_round(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        3,
        None,
    );
    assert!(!r3.is_titanium);
    assert_eq!(r3.stop_condition, "MAX_ROUNDS_EXCEEDED_VULNERABILITY");

    // Case 4: TITANIUM (strong assertions kill all mutants)
    fs::write(
        &test_file,
        r#"import pytest
from src.Transfer import execute_transfer

def test_titanium_transfer():
    assert execute_transfer(100, 30) == 70
    assert execute_transfer(50, 50) == 0
    assert execute_transfer(50, 51) == -1
    with pytest.raises(ValueError):
        execute_transfer(None, 10)
    with pytest.raises(ValueError):
        execute_transfer(100, None)
    with pytest.raises(ValueError):
        execute_transfer(100, 0)
    with pytest.raises(ValueError):
        execute_transfer(100, -5)
"#,
    )
    .unwrap();
    let r2 = TriAgentArena::referee_round(
        repo_root,
        "FUNC:execute_transfer",
        "tests/test_transfer.py",
        2,
        None,
    );
    assert!(r2.is_titanium);
    assert_eq!(r2.proof_grade, "TITANIUM");
    assert_eq!(r2.stop_condition, "TITANIUM_VICTORY");
}

#[test]
fn test_cls_memory_and_cross_repo_meta_axiom_transfer() {
    let dir = tempdir().unwrap();
    let repo_a = dir.path().join("repo_a");
    let repo_b = dir.path().join("repo_b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    for i in 0..2 {
        GraphMemoryManager::pin_lesson(
            &repo_a,
            "FUNC:calc",
            "Assert exact boundary equality (x == limit and x == 0)",
            "WEAK_ASSERTION",
            &format!("LtE -> Gt on line {}", i + 2),
        );
    }

    let sleep_res = GraphMemoryManager::consolidate_axioms(&repo_a, 1, true, true);
    assert_eq!(sleep_res.status, "success");
    assert!(sleep_res.axioms_count >= 1);
    assert!(sleep_res.promoted_meta_axioms >= 1);

    let reserve_code = r#"def reserve_stock(qty: int, available: int) -> int:
    if qty <= 0 or available < 0:
        raise ValueError("Invalid quantity")
    if qty > available:
        return 0
    return available - qty
"#;
    fs::write(repo_b.join("inventory.py"), reserve_code).unwrap();

    let bound = GraphMemoryManager::bind_meta_axioms_to_target(
        &repo_b,
        "FUNC:reserve_stock",
        reserve_code,
    );
    assert!(!bound.is_empty());

    let prompt = GraphMemoryManager::get_scoped_memory_prompt(&repo_b, "FUNC:reserve_stock")
        .expect("Expected scoped memory prompt");
    assert!(!prompt.is_empty());
    assert!(prompt.split_whitespace().count() < 80);
}

#[test]
fn test_full_4_regime_arena_init_solve_and_grade_100_percent() {
    let dummy_mut = MutantEvalDetail {
        mutant_id: 1,
        persona: "Red1_BoundaryHunter".to_string(),
        line: 5,
        mutation: "Lt -> GtE".to_string(),
        original_code: "if amount < 0:".to_string(),
        mutated_code: "if amount >= 0:".to_string(),
        status: "SURVIVED".to_string(),
        verdict: "SURVIVED".to_string(),
    };
    let report = CausalReflexionEngine::diagnose("FUNC:compute_final_price", &dummy_mut);
    assert_eq!(report.failure_mode, "WEAK_ASSERTION");
    assert!(report.reflexion_prompt.contains("CAUSAL REFLEXION"));

    let dir = tempdir().unwrap();
    let arena_ws = dir.path().join("arena_ws");
    let init_res = BenchmarkEngine::init_arena(&arena_ws);
    assert_eq!(init_res["status"], "success");

    // Initial grade before agent writes Titanium tests: 0/4 passed
    let initial_grade = BenchmarkEngine::grade_arena(&arena_ws, None);
    assert_eq!(initial_grade["scenarios_passed"], 0);

    // 1. Solve 01_small_slop_repo
    fs::write(
        arena_ws.join("01_small_slop_repo/tests/test_pricing_engine.py"),
        r#"import pytest
from src.pricing_engine import compute_final_price

def test_compute_final_price_titanium():
    assert compute_final_price(100.0, None, False) == 100.0
    assert compute_final_price(100.0, None, True) == 90.0
    assert compute_final_price(100.0, "FLAT20", False) == 80.0
    assert compute_final_price(99.0, "FLAT20", False) == 99.0
    assert compute_final_price(100.0, "HALF", False) == 50.0
    assert compute_final_price(0, None, False) == 0.0
    with pytest.raises(ValueError):
        compute_final_price(None)
    with pytest.raises(ValueError):
        compute_final_price(-1.0)
"#,
    )
    .unwrap();

    // 2. Solve 02_large_monorepo
    fs::write(
        arena_ws.join("02_large_monorepo/tests/test_quota_guard.py"),
        r#"import pytest
from packages.core_billing.quota_guard import enforce_quota

def test_enforce_quota_titanium():
    assert enforce_quota(50, 100, False) == "WITHIN_QUOTA"
    assert enforce_quota(0, 100, False) == "WITHIN_QUOTA"
    assert enforce_quota(100, 100, False) == "QUOTA_EXCEEDED"
    assert enforce_quota(100, 100, True) == "OVERAGE_ALLOWED"
    with pytest.raises(ValueError):
        enforce_quota(None, 100)
    with pytest.raises(ValueError):
        enforce_quota(10, None)
    with pytest.raises(ValueError):
        enforce_quota(10, 0)
    with pytest.raises(ValueError):
        enforce_quota(-1, 100)
"#,
    )
    .unwrap();

    // 3. Solve 03_dirty_zero_test
    fs::create_dir_all(arena_ws.join("03_dirty_zero_test/tests")).unwrap();
    fs::write(
        arena_ws.join("03_dirty_zero_test/tests/test_legacy_inventory.py"),
        r#"import pytest
from src.legacy_inventory import reserve_inventory

def test_reserve_inventory_titanium():
    assert reserve_inventory(10, 5, 5) is True
    assert reserve_inventory(9, 5, 5) is False
    assert reserve_inventory(5, 1, 5) is False
    with pytest.raises(ValueError):
        reserve_inventory(None, 5)
    with pytest.raises(ValueError):
        reserve_inventory(10, None)
    with pytest.raises(ValueError):
        reserve_inventory(10, 0)
    with pytest.raises(ValueError):
        reserve_inventory(-1, 5)
"#,
    )
    .unwrap();

    // 4. Solve 04_cross_repo_iot
    fs::write(
        arena_ws.join("04_cross_repo_iot/tests/test_patient_monitor.py"),
        r#"import pytest
from src.patient_monitor import PatientVitalsMonitor

def test_evaluate_heart_rate_titanium():
    mon = PatientVitalsMonitor()
    assert mon.evaluate_heart_rate("P1", 80, 140, 45) == "NORMAL"
    assert len(mon.alarms) == 0
    assert mon.evaluate_heart_rate("P1", 140, 140, 45) == "CRITICAL_ALARM"
    assert mon.alarms[-1] == ("P1", 140)
    assert mon.evaluate_heart_rate("P1", 45, 140, 45) == "CRITICAL_ALARM"
    assert len(mon.alarms) == 2
    with pytest.raises(ValueError):
        mon.evaluate_heart_rate(None, 80)
    with pytest.raises(ValueError):
        mon.evaluate_heart_rate("   ", 80)
    with pytest.raises(ValueError):
        mon.evaluate_heart_rate("P1", None)
    with pytest.raises(ValueError):
        mon.evaluate_heart_rate("P1", 0)
"#,
    )
    .unwrap();

    let report_md = arena_ws.join("SCORECARD.md");
    let final_grade = BenchmarkEngine::grade_arena(&arena_ws, report_md.to_str());
    assert_eq!(final_grade["scenarios_passed"], 4);
    assert_eq!(final_grade["scenarios_total"], 4);
    assert_eq!(final_grade["overall_verdict"], "TITANIUM_CERTIFIED");
    assert!(report_md.exists());
    let md_text = fs::read_to_string(&report_md).unwrap();
    assert!(md_text.contains("TITANIUM_CERTIFIED"));
}

#[test]
fn test_cli_skill_wrappers_end_to_end() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::write(
        repo_root.join("src/calc.py"),
        "def add_positive(a: int, b: int) -> int:\n    if a < 0 or b < 0:\n        raise ValueError('neg')\n    return a + b\n",
    )
    .unwrap();

    let out = Command::new("python")
        .args([
            "skills/proven/scripts/get_target_context.py",
            "--target",
            "FUNC:add_positive",
            "--file",
            "src/calc.py",
            "--path",
            &repo_root.to_string_lossy(),
        ])
        .output()
        .expect("Failed to run get_target_context.py wrapper");

    assert!(out.status.success());
    let json_val: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("Wrapper must emit valid JSON");
    assert_eq!(json_val["status"], "success");
    assert_eq!(json_val["target_id"], "FUNC:add_positive");
}

#[test]
fn test_security_path_traversal_and_escape_blocked() {
    let dir = tempdir().unwrap();
    let outer_dir = dir.path();
    let repo_root = outer_dir.join("repo");
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let secret_file = outer_dir.join("secret_outside.py");
    let secret_content = "def secret_fn(x: int) -> int:\n    if x >= 0:\n        return x\n    return 0\n";
    fs::write(&secret_file, secret_content).unwrap();

    // Rejects parent traversal, absolute paths, drive letters, and null bytes
    assert!(sanitize_repo_relative_path(&repo_root, "../secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "..\\secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "src/../../secret_outside.py").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "/etc/passwd").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "C:\\Windows\\System32\\cmd.exe").is_none());
    assert!(sanitize_repo_relative_path(&repo_root, "src/file.py\0.txt").is_none());

    // Scoped context must reject path traversal
    let ctx = extract_scoped_context(
        &repo_root,
        Some("FUNC:secret_fn"),
        Some("../secret_outside.py"),
        false,
    );
    assert_eq!(ctx.status, "error");
    assert!(ctx.source_code.is_empty());

    // Mutation gate must reject path traversal and never modify files outside repo_root
    let mut_res = MicroMutationGate::evaluate_mutations(
        &repo_root,
        "FUNC:secret_fn",
        "../secret_outside.py",
        "tests/test_secret.py",
        5,
        None,
    );
    assert_eq!(mut_res.status, "error");
    assert_eq!(mut_res.mutation_gate_status, "rejected");
    assert_eq!(fs::read_to_string(&secret_file).unwrap(), secret_content);
}

#[test]
fn test_security_git_and_pytest_argument_injection_blocked() {
    // Git ref flag injection checks
    assert!(is_safe_git_ref("main"));
    assert!(is_safe_git_ref("HEAD~1"));
    assert!(is_safe_git_ref("feature/auth-v2"));
    assert!(!is_safe_git_ref("--output=/tmp/pwned"));
    assert!(!is_safe_git_ref("--ext-diff=sh"));
    assert!(!is_safe_git_ref("-o"));
    assert!(!is_safe_git_ref("main..HEAD"));
    assert!(!is_safe_git_ref(""));

    // Pytest extra_args sanitization checks
    let sanitized = sanitize_pytest_extra_args(Some(
        "-v -k test_valid -o cache_dir=/tmp -c evil.ini -p evil_plugin --rootdir=/ --maxfail=1",
    ));
    assert_eq!(
        sanitized,
        vec![
            "-v".to_string(),
            "-k".to_string(),
            "test_valid".to_string(),
            "--maxfail=1".to_string()
        ]
    );

    // verify_proof rejects test_target starting with `-` or containing `..`
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    let proof_flag = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:foo",
        "--version",
        None,
        false,
        1,
        None,
    );
    assert_eq!(proof_flag.proof_grade, "FAILED");
    assert!(proof_flag.message.contains("Security boundary violation"));
}

#[test]
fn test_utf8_multibyte_memory_truncation_no_panic() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();

    // Pin multi-byte UTF-8 lessons (Vietnamese + mathematical symbols) exceeding 260 bytes/chars
    let long_vn_lesson = "Kiểm tra biên nghiêm ngặt cho hàm thanh toán: số tiền >= 0, không vượt quá hạn mức tín dụng tối đa (x ≤ limit → trả về kết quả chính xác tuyệt đối), đồng thời kiểm tra ngoại lệ ValueError khi tham số đầu vào âm hoặc rỗng.";
    GraphMemoryManager::pin_lesson(
        repo_root,
        "FUNC:thanh_toan",
        long_vn_lesson,
        "WEAK_ASSERTION",
        "LtE -> Gt",
    );
    GraphMemoryManager::pin_lesson(
        repo_root,
        "FUNC:thanh_toan",
        "Đảm bảo trạng thái tài khoản được cập nhật chính xác sau giao dịch (self.balance -= amount).",
        "UNCHECKED_SIDE_EFFECT",
        "AugSub -> AugAdd",
    );

    // Must not panic on UTF-8 char boundary!
    let prompt = GraphMemoryManager::get_scoped_memory_prompt(repo_root, "FUNC:thanh_toan")
        .expect("Expected UTF-8 scoped memory prompt");
    assert!(prompt.ends_with("..."));
    assert!(prompt.chars().count() <= 260);
}

#[test]
fn test_dos_oversized_file_and_comment_string_mutation_immunity() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // 1. Oversized file (> 1 MB) must be skipped by read_bounded_source_file
    let giant_file = repo_root.join("src/giant_bundle.py");
    let giant_content = format!("def giant_fn():\n    x = '{}'\n", "a".repeat(1_200_000));
    fs::write(&giant_file, giant_content).unwrap();
    assert!(read_bounded_source_file(&giant_file).is_none());

    // 2. Operators inside string literals or inline comments must NOT be mutated
    let tricky_code = r#"def check_status(code: int) -> str:
    msg = "status >= 0 and code == 1 is True"  # comment with x >= 0 and y <= 1
    if code == 200:
        return msg
    return "ERR"
"#;
    let mutants = MicroMutationGate::collect_mutants_for_target(tricky_code, 1, 6, 10);
    assert_eq!(
        mutants.len(),
        1,
        "Only the real `if code == 200:` line should be mutated, never string literals or comments"
    );
    assert_eq!(mutants[0].line, 3);

    // 3. Test file that only mentions target inside a comment or in `def test_<target>` must get grade NONE
    fs::write(repo_root.join("src/status.py"), tricky_code).unwrap();
    fs::write(
        repo_root.join("tests/test_status.py"),
        r#"# TODO: call check_status(200) later
def test_check_status():
    msg = "check_status fake string"
    assert True
"#,
    )
    .unwrap();

    let fake_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:check_status",
        "tests/test_status.py",
        Some("src/status.py"),
        true,
        5,
        None,
    );
    assert_eq!(
        fake_proof.proof_grade, "NONE",
        "Comments, string literals, and `def test_<target>` headers must not count as invoking the target"
    );
}

#[test]
fn test_multiline_docstring_trailing_comment_sig_and_ident_boundary() {
    let py_code = r#"class BillingEngine:
    def evaluate_credit(self, score: int) -> bool:  # entry signature comment
        """
        Multi-line docstring mentioning score >= 700 and True or False.
        Unindented line inside docstring:
score <= 0
        """
        isTrueCandidate = assertTrueHelper(score)
        if score >= 700:
            return isTrueCandidate
        return False

    def secondary_method(self, x: int) -> int:
        return x + 1
"#;

    let parsed = parse_source_content(py_code, "src/billing.py", "python");
    assert_eq!(parsed.functions.len(), 2);
    assert_eq!(
        parsed.functions[0].function_id,
        "FUNC:BillingEngine.evaluate_credit"
    );
    assert!(parsed.functions[0]
        .docstring
        .contains("Multi-line docstring mentioning score >= 700"));
    // Unindented line inside multiline triple-quoted docstring must not break class context!
    assert_eq!(
        parsed.functions[1].function_id,
        "FUNC:BillingEngine.secondary_method"
    );

    let mutants = MicroMutationGate::collect_mutants_for_target(
        py_code,
        parsed.functions[0].start,
        parsed.functions[0].end,
        10,
    );
    assert!(
        !mutants.is_empty(),
        "Trailing comment after `def ...:` must not prevent body mutant collection"
    );
    assert!(
        !mutants.iter().any(|m| m.line <= 7),
        "Multi-line docstring lines must never be mutated"
    );
    assert!(
        !mutants.iter().any(|m| m.line == 8),
        "`True` inside identifier `isTrueCandidate` or `assertTrueHelper` must never be mutated"
    );
    assert!(mutants.iter().any(|m| m.line == 9 && m.mutation.contains("GtE -> Lt")));
    assert!(mutants.iter().any(|m| m.line == 11 && m.mutation.contains("False -> True")));
}

#[test]
fn test_symbol_suffix_collision_and_intra_file_callers() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let code = r#"def pre_calculate_tax(amount: int) -> int:
    return amount + 100

def calculate_tax(amount: int) -> int:
    if amount <= 0:
        return 0
    return amount // 10

def settle_order(total: int) -> int:
    return total + calculate_tax(total)
"#;
    fs::write(repo_root.join("src/tax.py"), code).unwrap();

    let ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:calculate_tax"),
        Some("src/tax.py"),
        true,
    );
    assert_eq!(ctx.status, "success");
    assert_eq!(ctx.signature, "def calculate_tax(amount: int) -> int");
    assert!(
        !ctx.source_code.contains("pre_calculate_tax"),
        "FUNC:calculate_tax must never suffix-match pre_calculate_tax"
    );
    assert!(
        ctx.callers.contains(&"FUNC:settle_order".to_string()),
        "Intra-file caller FUNC:settle_order must be populated in callers"
    );
}

#[test]
fn test_brace_parser_unmatched_braces_in_strings_and_comments() {
    let rs_code = r#"pub fn parse_payload(input: &str) -> bool {
    let closing_brace_in_str = "}"; // trailing comment with } and fake_comment_call()
    /* block comment with } and fake_block_call() */
    if input.is_empty() {
        return false;
    }
    real_validator(input)
}
"#;
    let parsed = parse_source_content(rs_code, "src/parser.rs", "rust");
    assert_eq!(parsed.functions.len(), 1);
    let fn_span = &parsed.functions[0];
    assert_eq!(fn_span.start, 1);
    assert_eq!(
        fn_span.end, 8,
        "Braces inside string literals or comments must not truncate function end line"
    );
    assert_eq!(
        fn_span.calls,
        vec!["is_empty".to_string(), "real_validator".to_string()]
    );
    assert!(!fn_span.calls.contains(&"fake_comment_call".to_string()));
    assert!(!fn_span.calls.contains(&"fake_block_call".to_string()));
}

#[test]
fn test_multiline_import_and_docstring_spoofing_blocked() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let src_code = r#"def verify_token(token: str) -> bool:
    """Do not pass empty token."""
    return len(token) == 32
"#;
    // Docstring contains "not ", but executable code does not -> NULL_GUARD must not be falsely triggered
    let archetypes = GraphMemoryManager::detect_ast_archetypes(src_code);
    assert!(
        !archetypes.contains(&"NULL_GUARD".to_string()),
        "Docstring words must not trigger false AST archetypes"
    );

    fs::write(repo_root.join("src/token.py"), src_code).unwrap();

    // Test file imports verify_token in a multi-line import and mentions it in a multi-line docstring,
    // but never actually calls verify_token in executable code!
    let spoof_test = r#"from src.token import (
    verify_token,
)

def test_spoofed():
    """
    This docstring pretends to call verify_token("abcd")
    """
    assert 1 == 1
"#;
    fs::write(repo_root.join("tests/test_token.py"), spoof_test).unwrap();

    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:verify_token",
        "tests/test_token.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(proof.proof_status, "fail");
    assert_eq!(
        proof.proof_grade, "NONE",
        "Multi-line imports and multi-line docstrings must not spoof target invocation"
    );
}

#[test]
fn test_multiline_block_comments_and_fn_in_strings_immunity() {
    let rs_code = r#"pub struct PaymentGateway;

pub fn authorize_charge(amount: i32) -> bool {
    /* Multi-line block comment start:
     * Unmatched closing brace } inside multi-line comment!
     * fn fake_commented_fn(x: i32) {
     * fake_multiline_comment_call(amount);
     * if amount >= 0 { return True; }
     */
    let literal = "fn fake_string_fn(a: i32) { fake_str_call(a); }";
    if amount <= 0 {
        return false;
    }
    execute_gateway_charge(amount)
}
"#;
    let parsed = parse_source_content(rs_code, "src/gateway.rs", "rust");
    assert_eq!(parsed.classes, vec!["PaymentGateway".to_string()]);
    assert_eq!(
        parsed.functions.len(),
        1,
        "Functions inside multi-line block comments or string literals must never be parsed"
    );
    let fn_span = &parsed.functions[0];
    assert_eq!(fn_span.name, "authorize_charge");
    assert_eq!(fn_span.start, 3);
    assert_eq!(
        fn_span.end, 15,
        "Unmatched `}}` inside multi-line `/* ... */` comment must not truncate function end line"
    );
    assert_eq!(fn_span.calls, vec!["execute_gateway_charge".to_string()]);

    let mutants =
        MicroMutationGate::collect_mutants_for_target(rs_code, fn_span.start, fn_span.end, 10);
    assert_eq!(
        mutants.len(),
        2,
        "Operators inside multi-line `/* ... */` comments must never be mutated (only executable lines 11 and 12)"
    );
    assert_eq!(mutants[0].line, 11);
    assert_eq!(mutants[1].line, 12);
}

#[test]
fn test_csharp_region_directive_and_multiline_c_signature_support() {
    let cs_code = r#"namespace Demo {
    public class Hub {
        #region Message Types / Interfaces
        public bool Check(int x) {
            return x >= 10;
        }
        #endregion
    }
}
"#;
    let cs_muts = MicroMutationGate::collect_mutants_for_target(cs_code, 1, 9, 10);
    assert_eq!(
        cs_muts.len(),
        1,
        "C# `#region Message Types / Interfaces` directive must never be mutated"
    );
    assert_eq!(cs_muts[0].line, 5);

    let c_code = r#"unsigned char *
b64_decode (const char *src, size_t len) {
    if (len == 0) {
        return 0;
    }
    return 0;
}
"#;
    let parsed_c = parse_source_content(c_code, "decode.c", "c");
    assert_eq!(parsed_c.functions.len(), 1);
    assert_eq!(parsed_c.functions[0].name, "b64_decode");
}

#[test]
fn test_python_dedented_triple_quote_hash_default_arg_and_oneliner() {
    let py_code = r##"def parse_tag(tag: str, sep: str = "#", close: str = ")") -> str:
    r"""Raw docstring mentioning "tag >= 0" and fake_doc_call()."""
    def inner_identity(v: str) -> str: return v
    banner = """Triple-quoted single-line with "tag <= 0" and fake_banner_call()"""
    if len(tag) >= 3:
        return inner_identity(tag)
    return banner

QUERY_SQL = """
SELECT * FROM tags WHERE id >= 100 AND active = True
"""

def clamp_positive(x: int) -> int: return max_val(x)

def after_oneliner(y: int) -> int:
    if y > 0:
        return y
    return 0
"##;
    let parsed = parse_source_content(py_code, "src/tags.py", "python");
    assert_eq!(parsed.functions.len(), 4);

    let parse_tag_fn = &parsed.functions[0];
    assert_eq!(parse_tag_fn.name, "parse_tag");
    assert_eq!(
        parse_tag_fn.signature,
        "def parse_tag(tag: str, sep: str = \"#\", close: str = \")\") -> str"
    );
    assert!(parse_tag_fn.docstring.contains("Raw docstring mentioning"));
    assert_eq!(
        parse_tag_fn.end, 7,
        "Module-level `QUERY_SQL = \"\"\"...\"\"\"` after function must not be swallowed into function span"
    );
    assert!(
        !parse_tag_fn.calls.contains(&"fake_doc_call".to_string())
            && !parse_tag_fn.calls.contains(&"fake_banner_call".to_string()),
        "Calls inside raw docstrings or single-line triple-quoted strings with inner quotes must be masked"
    );

    let mutants = MicroMutationGate::collect_mutants_for_target(
        py_code,
        parse_tag_fn.start,
        parse_tag_fn.end,
        10,
    );
    assert_eq!(
        mutants.len(),
        1,
        "Inner one-liner `def inner_identity` must not block mutation of subsequent lines, and triple-quoted strings with inner quotes must not be mutated"
    );
    assert_eq!(mutants[0].line, 5);

    let clamp_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "clamp_positive")
        .unwrap();
    assert_eq!(clamp_fn.signature, "def clamp_positive(x: int) -> int");
    assert_eq!(clamp_fn.start, 13);
    assert_eq!(clamp_fn.end, 13);
    assert!(clamp_fn.calls.contains(&"max_val".to_string()));

    let after_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "after_oneliner")
        .unwrap();
    assert_eq!(after_fn.signature, "def after_oneliner(y: int) -> int");
    assert_eq!(after_fn.start, 15);
    assert_eq!(after_fn.end, 18);
}

#[test]
fn test_backslash_import_spoofing_and_verify_proof_missing_target_rejected() {
    let dir = tempdir().unwrap();
    let outer = dir.path();
    let repo_root = outer.join("repo");
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();
    fs::write(outer.join("outside.py"), "def secret(): return 1\n").unwrap();

    fs::write(
        repo_root.join("src/token.py"),
        "unrelated_symbol = 1\ndef verify_token(token: str) -> bool:\n    if len(token) >= 8:\n        return True\n    return False\n",
    )
    .unwrap();

    // 3-line backslash import must not spoof invocation on line 3
    let py_spoof_test = "from src.token import \\\n    unrelated_symbol, \\\n    verify_token\n\ndef test_noop():\n    assert 1 == 1\n";
    let valid_test = r#"from src.token import verify_token
ghost_non_existent = lambda: True
def test_real():
    assert verify_token("12345678") is True
    assert ghost_non_existent() is True
"#;
    fs::write(repo_root.join("tests/test_spoof.py"), py_spoof_test).unwrap();
    fs::write(repo_root.join("tests/test_real.py"), valid_test).unwrap();

    let spoof_res = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:verify_token",
        "tests/test_spoof.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(spoof_res.proof_status, "fail");
    assert_eq!(spoof_res.proof_grade, "NONE");

    // Unsafe source_file path traversal in verify_proof must be rejected immediately
    let unsafe_src = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:verify_token",
        "tests/test_real.py",
        Some("../outside.py"),
        true,
        5,
        None,
    );
    assert_eq!(unsafe_src.proof_status, "fail");
    assert_eq!(unsafe_src.proof_grade, "FAILED");
    assert!(unsafe_src.message.contains("Security boundary violation"));

    // Non-existent function target in existing source file (even when invoked locally in test) must fail
    let ghost_fn = MicroMutationGate::verify_proof(
        &repo_root,
        "FUNC:ghost_non_existent",
        "tests/test_real.py",
        Some("src/token.py"),
        true,
        5,
        None,
    );
    assert_eq!(ghost_fn.proof_status, "fail");
    assert_eq!(ghost_fn.proof_grade, "FAILED");
    assert!(ghost_fn.message.contains("not found in source file"));
}

#[test]
fn test_cls_empirical_lesson_priority_and_scan_test_filter() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let code = r#"class QuotaService:
    def check_quota(self, used: int, limit: int) -> bool:
        if used is None or limit <= 0:
            raise ValueError("invalid")
        if used >= limit:
            self.rejected += 1
            return False
        return True
"#;
    fs::write(repo_root.join("src/quota.py"), code).unwrap();
    fs::write(
        repo_root.join("test_root_level.py"),
        "def test_root_helper():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_quota.py"),
        "def test_quota_smoke():\n    assert True\n",
    )
    .unwrap();

    // 1. Extract context -> binds 4 generic JIT_META_AXIOM_BINDING lessons
    let _ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:QuotaService.check_quota"),
        Some("src/quota.py"),
        false,
    );
    // 2. Pin a specific empirical surviving-mutant lesson
    GraphMemoryManager::pin_lesson(
        repo_root,
        "FUNC:QuotaService.check_quota",
        "Assert exact boundary used == limit at line 5.",
        "WEAK_ASSERTION",
        "GtE -> Lt",
    );

    let prompt =
        GraphMemoryManager::get_scoped_memory_prompt(repo_root, "FUNC:QuotaService.check_quota")
            .unwrap();
    assert!(
        prompt.contains("[WEAK_ASSERTION] Assert exact boundary used == limit"),
        "Empirical surviving-mutant lessons must take priority over generic JIT meta-axioms in <80 token prompt"
    );

    // 3. scan_repository_changes must exclude root-level test_*.py and tests/* from missing_coverage
    let scan = scan_repository_changes(repo_root, "main", "HEAD");
    let changed_files = scan["changed_files"].as_array().unwrap();
    assert_eq!(changed_files.len(), 1);
    assert_eq!(changed_files[0].as_str().unwrap(), "src/quota.py");
    let missing = scan["missing_coverage"].as_array().unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(
        missing[0]["target_id"].as_str().unwrap(),
        "FUNC:QuotaService.check_quota"
    );
}

#[test]
fn test_empty_target_and_max_mutants_zero_and_file_target_verification() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let src_code = r#"def apply_fee(amount: int) -> int:
    if amount >= 100:
        return amount
    if amount <= 0:
        raise ValueError("invalid")
    return amount + 5
"#;
    fs::write(repo_root.join("src/fee.py"), src_code).unwrap();

    let weak_test = r#"from src.fee import apply_fee

def test_weak_fee():
    res = apply_fee(50)
    assert res > 0
"#;
    let titanium_test = r#"import pytest
from src.fee import apply_fee

def test_titanium_fee():
    with pytest.raises(ValueError):
        apply_fee(0)
    with pytest.raises(ValueError):
        apply_fee(-5)
    assert apply_fee(100) == 100
    assert apply_fee(99) == 104
"#;
    fs::write(repo_root.join("tests/test_weak.py"), weak_test).unwrap();
    fs::write(repo_root.join("tests/test_titanium.py"), titanium_test).unwrap();

    // 1. Empty target strings ("", "FUNC:") must never match \b\b or falsely pass
    let empty_ctx = extract_scoped_context(repo_root, Some("FUNC:"), Some("src/fee.py"), false);
    assert_eq!(empty_ctx.status, "error");

    let empty_attn =
        CodeGraphRAG::extract_subgraph_attention(repo_root, "FUNC:", 3, 5, "topological");
    assert!(empty_attn.attended_nodes.is_empty());

    let empty_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:",
        "tests/test_titanium.py",
        Some("src/fee.py"),
        true,
        3,
        None,
    );
    assert_eq!(empty_proof.proof_status, "fail");
    assert_ne!(empty_proof.proof_grade, "TITANIUM");

    // 2. max_mutants = 0 must be clamped to >= 1 so weak tests cannot bypass the mutation gate
    let zero_mut_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:apply_fee",
        "tests/test_weak.py",
        Some("src/fee.py"),
        true,
        0,
        None,
    );
    assert_eq!(
        zero_mut_proof.mutation_proof.as_ref().unwrap().mutants_total,
        1
    );
    assert_eq!(
        zero_mut_proof.proof_grade, "BRONZE",
        "max_mutants=0 must not allow a weak test to bypass the mutation gate"
    );

    // 3. FILE: target must verify that a function defined in src/fee.py is invoked in the test
    let file_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FILE:src/fee.py",
        "tests/test_titanium.py",
        Some("src/fee.py"),
        true,
        5,
        None,
    );
    assert_eq!(file_proof.proof_status, "pass");
    assert_eq!(file_proof.proof_grade, "TITANIUM");
}

#[test]
fn test_scan_fan_out_and_corrupted_memory_recovery_and_all_wrapper_schemas() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join(".proven")).unwrap();

    fs::write(
        repo_root.join("src/discount.py"),
        "def compute_discount(price: int) -> int:\n    if price >= 50:\n        return price - 10\n    return price\n",
    )
    .unwrap();

    // 1. Corrupted .proven/memory.json and .proven/meta_axioms.json must recover gracefully without panic
    fs::write(repo_root.join(".proven/memory.json"), "{corrupted json!!!").unwrap();
    fs::write(
        repo_root.join(".proven/meta_axioms.json"),
        "[not valid json",
    )
    .unwrap();

    let lessons = GraphMemoryManager::get_pinned_lessons(repo_root, None);
    assert!(lessons.is_empty());
    let meta = GraphMemoryManager::load_meta_axioms(repo_root);
    assert!(!meta.is_empty());

    // 2. scan_repository_changes_with_options(..., true) must populate fan_out_tasks
    let scan_fan = scan_repository_changes_with_options(repo_root, "main", "HEAD", true);
    let fan_tasks = scan_fan["fan_out_tasks"]
        .as_array()
        .expect("fan_out_tasks must be present when fan_out=true");
    assert_eq!(fan_tasks.len(), 1);
    assert_eq!(fan_tasks[0]["target_id"], "FUNC:compute_discount");

    // 3. All 17 Python wrapper scripts must support --schema and return valid JSON with exit code 0
    let scripts = [
        "scan_impact.py",
        "get_target_context.py",
        "verify_runtime_proof.py",
        "explain_attention.py",
        "query_impact.py",
        "triage_expert.py",
        "run_arena.py",
        "refresh_runtime_map.py",
        "consolidate_memory.py",
        "commit_axiom.py",
        "run_benchmark.py",
        "manage_spec.py",
        "route_skills.py",
        "blueprint.py",
        "check_code.py",
        "doctor.py",
        "install_skill.py",
    ];
    for script in scripts {
        let out = Command::new("python")
            .args([&format!("skills/proven/scripts/{}", script), "--schema"])
            .output()
            .unwrap_or_else(|_| panic!("Failed to run {} --schema", script));
        assert!(
            out.status.success(),
            "Wrapper {} --schema failed with stderr: {}",
            script,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("Wrapper {} --schema did not emit valid JSON", script));
        assert_eq!(parsed["engine"], "proven");
    }
}

#[test]
fn test_python_module_dict_and_multiline_bracket_ast_not_misclassified_as_brace() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // Starts with a module-level dict `CONFIG = {` and semicolon statement before `class` / `def`,
    // plus an unindented multi-line list inside the method body.
    let py_src = r#"CONFIG = {
    "tax_rate": 2,
    "enabled": True,
}
SEED_A = 1; SEED_B = 2

class BillingEngine:
    def compute_tax(self, amount: int) -> int:
        tiers = [
0,
50,
100
        ]
        if amount >= 100:
            return amount * 2
        return amount + 1
"#;
    fs::write(repo_root.join("src/billing.py"), py_src.trim_start()).unwrap();

    assert!(
        !proven::ast_graph::is_brace_language_source(py_src.trim_start()),
        "Python file with module-level dict `CONFIG = {{` must not be misclassified as a brace language"
    );

    let parsed = parse_source_content(py_src.trim_start(), "src/billing.py", "python");
    assert_eq!(parsed.classes, vec!["BillingEngine".to_string()]);
    assert_eq!(parsed.functions.len(), 1);
    assert_eq!(parsed.functions[0].name, "BillingEngine.compute_tax");
    assert!(
        parsed.functions[0].end >= 15,
        "Unindented lines inside multi-line `[...]` must not prematurely truncate Python function span"
    );

    // Weak test that only checks `is not None` must NOT get TITANIUM
    let weak_test = r#"from src.billing import BillingEngine

def test_weak_billing():
    eng = BillingEngine()
    assert eng.compute_tax(120) is not None
"#;
    fs::write(repo_root.join("tests/test_billing.py"), weak_test).unwrap();

    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:BillingEngine.compute_tax",
        "tests/test_billing.py",
        Some("src/billing.py"),
        true,
        6,
        None,
    );
    let m_proof = proof
        .mutation_proof
        .expect("mutation_proof must be present");
    assert!(
        m_proof.mutants_total >= 2,
        "Mutants must be generated for Python function even when file starts with `CONFIG = {{`"
    );
    assert_eq!(
        proof.proof_grade, "BRONZE",
        "Weak test with 0 mutants killed must be graded BRONZE, never falsely certified as TITANIUM or SILVER"
    );
}

#[test]
fn test_ts_arrow_functions_methods_and_brace_mutation_operators() {
    let ts_src = r#"export const calcTotal = (price: number, qty: number): number => {
    let valid = true;
    if (price === 0) {
        return 0;
    }
    return price * qty;
};

export class CartService {
    validateItem(count: number): boolean {
        if (count >= 1) {
            return true;
        }
        return false;
    }
}
"#;
    let parsed = parse_source_content(ts_src, "src/cart.ts", "typescript");
    let fn_names: Vec<&str> = parsed.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(
        fn_names.contains(&"calcTotal"),
        "TS arrow function `export const calcTotal = (...) => {{` must be indexed: got {:?}",
        fn_names
    );
    assert!(
        fn_names.contains(&"CartService.validateItem"),
        "TS class method `CartService.validateItem(count: number): boolean {{` must be indexed: got {:?}",
        fn_names
    );

    let calc_fn = parsed
        .functions
        .iter()
        .find(|f| f.name == "calcTotal")
        .unwrap();
    let mutants =
        MicroMutationGate::collect_mutants_for_target(ts_src, calc_fn.start, calc_fn.end, 10);
    assert!(
        !mutants.is_empty(),
        "Mutants must be collected for TS arrow function"
    );
    for m in &mutants {
        assert!(
            !m.mutated_line.contains(" // "),
            "Brace language mutator must swap ` * ` to ` / `, never ` // ` line comment: got `{}`",
            m.mutated_line
        );
    }
    assert!(
        mutants.iter().any(|m| m.mutation.contains("bool: true -> false")),
        "Brace language mutator must mutate lowercase `= true` -> `= false`"
    );
    assert!(
        mutants.iter().any(|m| m.mutation.contains("StrictEq -> StrictNotEq")),
        "Brace language mutator must mutate `===` -> `!==`"
    );
    assert!(
        mutants.iter().any(|m| m.mutation.contains("Mult -> Div")),
        "Brace language mutator must mutate `*` -> `/`"
    );
}

#[test]
fn test_concurrent_mutation_gate_lock_prevents_race_and_corrupted_source() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    let shared_src = r#"def calc_alpha(x: int) -> int:
    if x >= 10:
        return x + 5
    return x - 1

def calc_beta(y: int) -> int:
    if y >= 20:
        return y + 10
    return y - 2
"#;
    let test_src = r#"from src.shared import calc_alpha, calc_beta

def test_shared_both():
    assert calc_alpha(10) == 15
    assert calc_alpha(9) == 8
    assert calc_beta(20) == 30
    assert calc_beta(19) == 17
"#;
    fs::write(repo_root.join("src/shared.py"), shared_src).unwrap();
    fs::write(repo_root.join("tests/test_shared.py"), test_src).unwrap();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for i in 0..4 {
            let target = if i % 2 == 0 {
                "FUNC:calc_alpha"
            } else {
                "FUNC:calc_beta"
            };
            handles.push(s.spawn(move || {
                MicroMutationGate::verify_proof(
                    repo_root,
                    target,
                    "tests/test_shared.py",
                    Some("src/shared.py"),
                    true,
                    6,
                    None,
                )
            }));
        }
        for h in handles {
            let res = h.join().expect("Worker thread panicked");
            assert_eq!(
                res.proof_grade, "TITANIUM",
                "Concurrent verify_proof failed due to mutation race: {}",
                res.message
            );
        }
    });

    let after_src = fs::read_to_string(repo_root.join("src/shared.py")).unwrap();
    assert_eq!(
        after_src, shared_src,
        "Source file must be identically restored after concurrent mutation gates"
    );
}

#[test]
fn test_nonexistent_target_in_scoped_context_and_verify_proof_rejected() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/real.py"),
        "def real_fn(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_real.py"),
        "from src.real import real_fn\n\ndef test_real():\n    assert real_fn(1) == 2\n",
    )
    .unwrap();

    let ghost_ctx =
        extract_scoped_context(repo_root, Some("FUNC:ghost_fn"), Some("src/real.py"), true);
    assert_eq!(
        ghost_ctx.status, "error",
        "Requesting a non-existent FUNC: target with --file must return status='error'"
    );
    assert!(
        !repo_root.join(".proven/memory.json").exists(),
        "Failed context lookup must not pollute .proven/memory.json"
    );

    let ghost_unprefixed_proof = MicroMutationGate::verify_proof(
        repo_root,
        "ghost_fn",
        "tests/test_real.py",
        Some("src/real.py"),
        true,
        4,
        None,
    );
    assert_eq!(ghost_unprefixed_proof.proof_status, "fail");
    assert_eq!(ghost_unprefixed_proof.proof_grade, "NONE");

    let ghost_class_proof = MicroMutationGate::verify_proof(
        repo_root,
        "CLASS:GhostClass",
        "tests/test_real.py",
        Some("src/real.py"),
        true,
        4,
        None,
    );
    assert_eq!(ghost_class_proof.proof_status, "fail");
    assert_eq!(ghost_class_proof.proof_grade, "NONE");
}

#[test]
fn test_nested_python_classes_and_exact_method_disambiguation() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let py_code = r#"class URL:
    class RegexMemoizer:
        def __init__(self):
            self._memoized = {}

    _regex = RegexMemoizer()

    def __call__(self, value: str) -> str:
        return value.strip()

class Range:
    def __init__(self, min_val: int, max_val: int):
        self.min = min_val
        self.max = max_val

    def __call__(self, value: int) -> int:
        if value < self.min or value > self.max:
            raise ValueError("Out of bounds")
        return value
"#;
    fs::write(repo_root.join("src/validate.py"), py_code).unwrap();

    let ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:Range.__call__"),
        Some("src/validate.py"),
        true,
    );
    assert_eq!(ctx.status, "success");
    assert!(
        ctx.source_code.contains("Out of bounds"),
        "FUNC:Range.__call__ must match Range.__call__, not URL.__call__"
    );
    assert!(!ctx.source_code.contains("value.strip()"));
}

#[test]
fn test_brace_parser_skips_trait_prototypes_and_dts_declarations() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    let rs_code = r#"pub trait Sealed {
    fn write(self, buf: &mut [u8]) -> &str;
}

impl Sealed for i32 {
    fn write(self, buf: &mut [u8]) -> &str {
        if self < 0 {
            buf[0] = b'-';
        }
        "ok"
    }
}
"#;
    fs::write(repo_root.join("src/lib.rs"), rs_code).unwrap();
    fs::write(
        repo_root.join("index.d.ts"),
        "export function parse(str: string): number;\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/index.js"),
        "function parse(str) {\n  if (!str) return 0;\n  return str.length;\n}\n",
    )
    .unwrap();

    let ctx_rs = extract_scoped_context(repo_root, Some("FUNC:write"), Some("src/lib.rs"), false);
    assert_eq!(ctx_rs.status, "success");
    assert!(
        ctx_rs.source_code.contains("if self < 0"),
        "Rust parser must skip trait method prototype ending with ';' and extract the impl body"
    );

    let ctx_js = extract_scoped_context(repo_root, Some("FUNC:parse"), None, false);
    assert_eq!(ctx_js.status, "success");
    assert_eq!(
        ctx_js.source_file, "src/index.js",
        "TypeScript .d.ts declaration files must be skipped in favor of real implementation"
    );
    assert!(repo_root.join(".proven/ast_index.json").exists());
}

#[test]
fn test_oversized_file_excluded_from_changed_files_and_dead_branch_spoof_rejected() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/calc.py"),
        "def compute_fee(x: int) -> int:\n    if x <= 0:\n        return 0\n    return x + 5\n",
    )
    .unwrap();

    // Create > 1.5 MB oversized file
    let huge = "x = 1\n".repeat(300_000);
    fs::write(repo_root.join("legacy_dump.py"), huge).unwrap();

    let scan = scan_repository_changes(repo_root, "main", "HEAD");
    let changed_files = scan["changed_files"].as_array().unwrap();
    assert!(
        !changed_files.iter().any(|f| f.as_str() == Some("legacy_dump.py")),
        "Oversized >1MB file must be excluded from changed_files"
    );

    // Dead-branch spoofing test (`if False`)
    fs::write(
        repo_root.join("tests/test_spoof.py"),
        "def test_spoof():\n    res = compute_fee(10) if False else 15\n    assert res == 15\n",
    )
    .unwrap();
    let proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:compute_fee",
        "tests/test_spoof.py",
        Some("src/calc.py"),
        true,
        3,
        None,
    );
    assert_eq!(proof.proof_status, "fail");
    assert_eq!(
        proof.proof_grade, "NONE",
        "Dead conditional branch `if False` must be rejected as target invocation spoofing"
    );
}

#[test]
fn test_memory_record_success_and_cross_repo_cls_transfer() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    fs::create_dir_all(dir_a.path().join("src")).unwrap();
    fs::create_dir_all(dir_b.path().join("src")).unwrap();

    fs::write(
        dir_a.path().join("src/source.py"),
        "def validate_range(x: int, low: int, high: int) -> bool:\n    if x is None:\n        raise ValueError('null')\n    return x >= low and x <= high\n",
    )
    .unwrap();
    fs::write(
        dir_b.path().join("src/target.py"),
        "def check_bounds(v: int, a: int, b: int) -> bool:\n    if v is None:\n        raise ValueError('empty')\n    return v >= a and v <= b\n",
    )
    .unwrap();

    let rec = GraphMemoryManager::record_success(dir_a.path(), "FUNC:validate_range", 4, 4);
    assert_eq!(rec["status"], "success");
    let cls_path_a = dir_a.path().join(".proven/memory_cls.json");
    assert!(cls_path_a.exists());

    fs::create_dir_all(dir_b.path().join(".proven")).unwrap();
    fs::copy(&cls_path_a, dir_b.path().join(".proven/memory_cls.json")).unwrap();

    let ctx_b = extract_scoped_context(dir_b.path(), Some("FUNC:check_bounds"), None, true);
    assert_eq!(ctx_b.status, "success");
    assert!(!ctx_b.pinned_lessons.is_empty());
    assert!(ctx_b.repo_memory.is_some());
}

#[test]
fn test_logical_bitwise_membership_operators_and_compile_safety_guards() {
    // 1. Python logical connectors (`and`/`or`), membership (`in`), bitwise shifts & compound assignments,
    //    while skipping `for x in items`, comprehensions, DSL `task_a >> task_b`, and `* 1` / `* 0` / `<< 0`.
    let py_code = r#"def check_permissions(role: str, roles: set, flags: int, items: list) -> int:
    for item in items:
        pass
    filtered = [x for x in items if x in roles]
    pipeline_left >> pipeline_right
    noop_scale = flags * 1
    noop_zero = flags * 0
    noop_shift = flags << 0
    if role in roles and has_mfa:
        flags |= 4
        flags <<= 2
        return flags >> 1
    if is_guest or is_trial:
        flags &= 3
    return flags
"#;
    let py_muts = MicroMutationGate::collect_mutants_for_target(py_code, 1, 16, 25);
    assert!(
        !py_muts.iter().any(|m| m.line == 2 || m.line == 4),
        "`for item in items` and list comprehensions must never mutate `in` to `not in`: {:?}",
        py_muts
    );
    assert!(
        !py_muts.iter().any(|m| (5..=8).contains(&m.line)),
        "Standalone `a >> b` DSL statements and `* 1`, `* 0`, `<< 0` identities must be skipped: {:?}",
        py_muts
    );
    assert!(py_muts.iter().any(|m| m.line == 9 && m.mutation == "In -> NotIn"));
    assert!(py_muts.iter().any(|m| m.line == 9 && m.mutation == "And -> Or"));
    assert!(py_muts.iter().any(|m| m.line == 10 && m.mutation == "AugBitOr -> AugBitAnd"));
    assert!(py_muts.iter().any(|m| m.line == 11 && m.mutation == "AugShl -> AugShr"));
    assert!(py_muts.iter().any(|m| m.line == 12 && m.mutation == "Shr -> Shl"));
    assert!(py_muts.iter().any(|m| m.line == 13 && m.mutation == "Or -> And"));
    assert!(py_muts.iter().any(|m| m.line == 14 && m.mutation == "AugBitAnd -> AugBitOr"));

    // 2. Rust & C++ brace languages: `|| -> &&`, `*=/ /=`, `|=/ &=`, `<<=/ >>=`, `<< / >>`,
    //    while skipping Rust zero-arg closures (`|| 42`, `move || 42`) and C++ stream I/O (`cout <<`, `out <<`, `in >>`).
    let brace_code = r#"pub fn MixBits(mut acc: u32, ok_a: bool, ok_b: bool) -> u32 {
    let c1 = || 42;
    let c2 = move || 99;
    std::cout << acc << std::endl;
    out << acc;
    input_stream >> acc;
    let id1 = acc * 1;
    let id0 = acc / 1;
    let sh0 = acc << 0;
    if ok_a || ok_b {
        acc |= 8;
        acc <<= 2;
        acc *= 3;
        return acc << 1;
    }
    return acc;
}
"#;
    let brace_muts = MicroMutationGate::collect_mutants_for_target(brace_code, 1, 18, 25);
    assert!(
        !brace_muts.iter().any(|m| (2..=9).contains(&m.line)),
        "Rust closures, C++ streams, and `* 1` / `/ 1` / `<< 0` identities must never be mutated: {:?}",
        brace_muts
    );
    assert!(brace_muts.iter().any(|m| m.line == 10 && m.mutation == "Or -> And"));
    assert!(brace_muts.iter().any(|m| m.line == 11 && m.mutation == "AugBitOr -> AugBitAnd"));
    assert!(brace_muts.iter().any(|m| m.line == 12 && m.mutation == "AugShl -> AugShr"));
    assert!(brace_muts.iter().any(|m| m.line == 13 && m.mutation == "AugMult -> AugDiv"));
    assert!(brace_muts.iter().any(|m| m.line == 14 && m.mutation == "Shl -> Shr"));

    // 3. CausalReflexionEngine produces specific directives for logical connectors & membership checks
    let logic_detail = MutantEvalDetail {
        mutant_id: 1,
        persona: "Red3_ChaosPoisoner".to_string(),
        line: 9,
        mutation: "And -> Or".to_string(),
        original_code: "if is_admin and is_active:".to_string(),
        mutated_code: "if is_admin or is_active:".to_string(),
        status: "survived".to_string(),
        verdict: "SURVIVED".to_string(),
    };
    let diag = CausalReflexionEngine::diagnose("FUNC:check_permissions", &logic_detail);
    assert_eq!(diag.failure_mode, "WEAK_ASSERTION");
    assert!(diag.actionable_directive.contains("one sub-condition is true and the other is false"));
}

#[test]
fn test_whole_function_stratified_sampling_and_compound_line_verification() {
    // 1. Stratified even-stride sampling across a 15-branch function when max_mutants = 5
    let mut long_fn = String::from("def classify_code(x: int) -> int:\n");
    for i in 1..=15 {
        long_fn.push_str(&format!("    if x == {}:\n        return {}\n", i * 10, i));
    }
    long_fn.push_str("    return 0\n");
    let total_lines = long_fn.lines().count();

    let sampled = MicroMutationGate::collect_mutants_for_target(&long_fn, 1, total_lines, 5);
    assert_eq!(sampled.len(), 5);
    // First mutable `if x == 10:` is line 2; 15th mutable `if x == 150:` is line 30; `return 0` is line 32.
    assert_eq!(
        sampled.first().unwrap().line,
        2,
        "Stratified sampling must include the top guard of the function"
    );
    assert!(
        sampled.last().unwrap().line >= 30,
        "Stratified sampling must reach the bottom of long functions instead of truncating at line 10: got {:?}",
        sampled.iter().map(|m| m.line).collect::<Vec<_>>()
    );
    for w in sampled.windows(2) {
        assert!(w[0].line < w[1].line && w[0].mutant_id + 1 == w[1].mutant_id);
    }

    // 2. End-to-end runtime verification on a compound `>= ... or ...` condition: a partial test
    //    that only tests `(True, True)` and `(False, False)` kills the primary `GtE -> Lt` mutant
    //    but leaves the secondary `Or -> And` mutant alive (`SILVER`), while mixed truth-table
    //    assertions kill all primary and secondary mutants (`TITANIUM`).
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join("src/gate.py"),
        "def has_access(score: int, is_override: bool) -> bool:\n    if score >= 100 or is_override:\n        return True\n    return False\n",
    )
    .unwrap();

    fs::write(
        repo_root.join("tests/test_partial.py"),
        "from src.gate import has_access\n\ndef test_partial():\n    assert has_access(100, True) is True\n    assert has_access(50, False) is False\n",
    )
    .unwrap();
    let partial_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:has_access",
        "tests/test_partial.py",
        Some("src/gate.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        partial_proof.proof_grade, "SILVER",
        "Compound condition `score >= 100 or is_override` must leave secondary `Or -> And` alive when mixed truth-table cases are untested"
    );

    fs::write(
        repo_root.join("tests/test_full.py"),
        "from src.gate import has_access\n\ndef test_full():\n    assert has_access(100, False) is True\n    assert has_access(99, True) is True\n    assert has_access(99, False) is False\n",
    )
    .unwrap();
    let full_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:has_access",
        "tests/test_full.py",
        Some("src/gate.py"),
        true,
        6,
        None,
    );
    assert_eq!(full_proof.proof_grade, "TITANIUM");
}

#[test]
fn test_pillar1_blind_spec_discovery_brace_docstrings_and_unverified_literals() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("pkg")).unwrap();
    fs::create_dir_all(repo_root.join("docs")).unwrap();

    fs::write(
        repo_root.join("README.md"),
        "# Billing Rules\n- `apply_vip_discount` grants a 15% maximum VIP discount on positive subtotals.\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("docs/pricing_spec.md"),
        "Contract: apply_vip_discount must subtract exactly 15% from subtotal.\n",
    )
    .unwrap();
    fs::write(
        repo_root.join(".env"),
        "TOP_SECRET_API_KEY=DO_NOT_LEAK_THIS_SECRET_98765\n",
    )
    .unwrap();

    // Production implementation intentionally has an unverified/buggy 0.20 literal instead of 0.15
    fs::write(
        repo_root.join("src/pricing.py"),
        r#"def apply_vip_discount(subtotal: float) -> float:
    """Apply the 15% VIP loyalty discount to subtotal."""
    if subtotal <= 0.0:
        return 0.0
    return subtotal * (1.0 - 0.20)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("src/checkout.py"),
        "from src.pricing import apply_vip_discount\n\ndef finalize_cart(subtotal: float) -> float:\n    return apply_vip_discount(subtotal)\n",
    )
    .unwrap();

    // Initialize git repository so git_commit spec discovery is exercised end-to-end
    let _ = Command::new("git")
        .args(["init"])
        .current_dir(repo_root)
        .output();
    let _ = Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(repo_root)
        .output();
    let _ = Command::new("git")
        .args(["config", "user.name", "Proven Test"])
        .current_dir(repo_root)
        .output();
    let _ = Command::new("git")
        .args(["add", "README.md", "docs/pricing_spec.md", "src/pricing.py", "src/checkout.py"])
        .current_dir(repo_root)
        .output();
    let _ = Command::new("git")
        .args([
            "commit",
            "-m",
            "feat(pricing): cap apply_vip_discount at 15% for VIP orders",
        ])
        .current_dir(repo_root)
        .output();

    // 1. Blind mode hides source_code, callees, graph_rag_prompt, unverified_literals,
    //    integration_slice, and concurrency_risk while discovering external specs and callers.
    let blind_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        true,
        true,
        Some("docs/pricing_spec.md"),
    );
    assert_eq!(blind_ctx.status, "success");
    assert!(blind_ctx.blind_mode);
    assert!(
        blind_ctx.source_code.is_empty(),
        "--blind must never expose implementation source_code"
    );
    assert!(blind_ctx.callees.is_empty());
    assert!(blind_ctx.graph_rag_prompt.is_none());
    assert!(blind_ctx.unverified_literals.is_empty());
    assert!(blind_ctx.integration_slice.is_none());
    assert!(blind_ctx.concurrency_risk.is_none());
    assert!(
        blind_ctx.callers.iter().any(|c| c == "FUNC:finalize_cart"),
        "Cross-file production caller must be discovered in --blind mode: {:?}",
        blind_ctx.callers
    );
    assert!(blind_ctx.discovered_specs.len() <= 6);
    for s in &blind_ctx.discovered_specs {
        assert!(s.excerpt.chars().count() <= 240);
    }
    let kinds: Vec<&str> = blind_ctx
        .discovered_specs
        .iter()
        .map(|s| s.source.as_str())
        .collect();
    assert!(kinds.contains(&"explicit_spec"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(kinds.contains(&"docstring"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(kinds.contains(&"repo_doc"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(kinds.contains(&"git_commit"), "got specs: {:?}", blind_ctx.discovered_specs);
    assert!(kinds.contains(&"caller_usage"), "got specs: {:?}", blind_ctx.discovered_specs);

    // 2. Passing `--spec .env` must never read secret `.env` contents
    assert!(is_secret_env_file(".env"));
    assert!(is_secret_env_file(".env.production"));
    assert!(!is_secret_env_file(".env.example"));
    let secret_attempt = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        false,
        true,
        Some(".env"),
    );
    let serialized_attempt = serde_json::to_string(&secret_attempt).unwrap();
    assert!(
        !serialized_attempt.contains("DO_NOT_LEAK_THIS_SECRET_98765"),
        "--spec .env must never read or leak secret .env values"
    );

    // 3. Full mode flags 0.20 as an unverified business literal (contradicts 15% spec)
    let full_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        true,
        false,
        None,
    );
    assert!(!full_ctx.blind_mode);
    assert!(full_ctx.source_code.contains("0.20"));
    assert!(
        full_ctx
            .unverified_literals
            .iter()
            .any(|u| u.literal == "0.20"),
        "0.20 contradicts the 15% external spec and must be flagged in unverified_literals: {:?}",
        full_ctx.unverified_literals
    );

    // 4. Negative check: 0.15 backed by `15%` spec, module-level UPPER_SNAKE_CASE constants,
    //    structural -1/0/1/2, and bitshift widths (8/16/32/64) must produce 0 false positives.
    fs::write(
        repo_root.join("src/pricing.py"),
        r#"FALLBACK_CAP = 250.0

def apply_vip_discount(subtotal: float) -> float:
    """Apply the 15% VIP loyalty discount to subtotal."""
    flags = (1 << 16) >> 8
    if subtotal <= 0.0 or flags == -1:
        return 0.0
    discounted = subtotal * (1.0 - 0.15)
    return min(discounted, FALLBACK_CAP)
"#,
    )
    .unwrap();
    let clean_ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:apply_vip_discount"),
        Some("src/pricing.py"),
        false,
    );
    assert!(
        clean_ctx.unverified_literals.is_empty(),
        "Spec-backed 0.15 (15%), UPPER_SNAKE_CASE constants, structural values, and bitshift widths must not trigger false positives: {:?}",
        clean_ctx.unverified_literals
    );

    // 5. Polyglot brace docstring extraction across Rust (`///` above `#[inline]`), TS (`/** */`), and Go (`//`)
    fs::write(
        repo_root.join("src/discounts.rs"),
        "/// Applies 15% tier discount to amount.\n/// Clamps negative values to zero.\n#[inline]\npub fn calc_rust_discount(amount: i64) -> i64 {\n    if amount <= 0 { return 0; }\n    amount * 85 / 100\n}\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/discounts.ts"),
        "/**\n * Computes JSDoc 15% rebate for positive totals.\n */\nexport function calcTsRebate(amount: number): number {\n    return amount > 0 ? amount * 0.15 : 0;\n}\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("pkg/discounts.go"),
        "package pkg\n\n// CalcGoFee charges a 15% platform fee.\nfunc CalcGoFee(amount int) int {\n    if amount <= 0 {\n        return 0\n    }\n    return amount * 15 / 100\n}\n",
    )
    .unwrap();

    let rs_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:calc_rust_discount"),
        Some("src/discounts.rs"),
        false,
        true,
        None,
    );
    assert!(
        rs_ctx.docstring.contains("Applies 15% tier discount"),
        "Rust /// doc comment above #[inline] must be extracted: {:?}",
        rs_ctx.docstring
    );
    let ts_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:calcTsRebate"),
        Some("src/discounts.ts"),
        false,
        true,
        None,
    );
    assert!(
        ts_ctx.docstring.contains("Computes JSDoc 15% rebate"),
        "TypeScript JSDoc must be extracted: {:?}",
        ts_ctx.docstring
    );
    let go_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:CalcGoFee"),
        Some("pkg/discounts.go"),
        false,
        true,
        None,
    );
    assert!(
        go_ctx.docstring.contains("CalcGoFee charges a 15% platform fee"),
        "Go doc comment must be extracted: {:?}",
        go_ctx.docstring
    );
}

#[test]
fn test_pillar2_sibling_guard_omission_and_signature_domain_probing() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    // Python payment module: withdraw and transfer enforce `user is None`, `user.is_locked`,
    // and `ensure_kyc_verified(user)`, whereas `pay_invoice` omits `user.is_locked` and `ensure_kyc_verified`.
    fs::write(
        repo_root.join("src/payments.py"),
        r#"def ensure_kyc_verified(user) -> None:
    if not getattr(user, "kyc_ok", False):
        raise PermissionError("KYC required")

def withdraw(user, amount: float) -> float:
    if user is None:
        raise ValueError("user required")
    if user.is_locked:
        raise PermissionError("locked account")
    ensure_kyc_verified(user)
    if amount <= 0:
        raise ValueError("amount must be positive")
    return user.balance - amount

def transfer(user, amount: float, recipient) -> float:
    if user is None:
        raise ValueError("user required")
    if user.is_locked:
        raise PermissionError("locked account")
    ensure_kyc_verified(user)
    if amount <= 0:
        raise ValueError("amount must be positive")
    return user.balance - amount

def pay_invoice(user, amount: float) -> float:
    if user is None:
        raise ValueError("user required")
    if amount <= 0:
        raise ValueError("amount must be positive")
    return user.balance - amount
"#,
    )
    .unwrap();

    let py_blind = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:pay_invoice"),
        Some("src/payments.py"),
        false,
        true,
        None,
    );
    assert_eq!(py_blind.status, "success");
    assert!(
        py_blind
            .missing_sibling_guards
            .iter()
            .any(|g| g.guard_pattern.contains("is_locked")
                && g.observed_in_siblings.contains(&"FUNC:withdraw".to_string())
                && g.observed_in_siblings.contains(&"FUNC:transfer".to_string())),
        "Missing user.is_locked sibling guard must be detected: {:?}",
        py_blind.missing_sibling_guards
    );
    assert!(
        py_blind
            .missing_sibling_guards
            .iter()
            .any(|g| g.guard_pattern.contains("ensure_kyc_verified")),
        "Missing ensure_kyc_verified sibling helper call must be detected: {:?}",
        py_blind.missing_sibling_guards
    );
    assert!(
        !py_blind
            .missing_sibling_guards
            .iter()
            .any(|g| g.guard_pattern == "user is None"),
        "Guards already present in pay_invoice (`user is None`) must not be flagged as missing: {:?}",
        py_blind.missing_sibling_guards
    );
    assert!(
        py_blind
            .inferred_invariants
            .iter()
            .any(|inv| inv.contains("'user'") && inv.contains("locked")),
        "Entity domain param `user` must generate locked/restricted state probes: {:?}",
        py_blind.inferred_invariants
    );
    assert!(
        py_blind
            .inferred_invariants
            .iter()
            .any(|inv| inv.contains("'amount'") && inv.contains("0") && inv.contains("-1")),
        "Numeric param `amount` must generate 0 and -1 boundary probes: {:?}",
        py_blind.inferred_invariants
    );

    // Brace-language (Rust) sibling guard omission (1 sibling sharing first param `account`)
    // plus zero-arg function edge case (`ping()`).
    fs::write(
        repo_root.join("src/vault.rs"),
        r#"pub struct Account {
    pub is_frozen: bool,
    pub cents: i64,
}

pub fn authorize_account(account: &Account) -> Result<(), String> {
    if account.is_frozen {
        return Err("frozen".to_string());
    }
    Ok(())
}

pub fn close_account(account: &Account) -> Result<(), String> {
    authorize_account(account)?;
    if account.is_frozen {
        return Err("frozen".to_string());
    }
    Ok(())
}

pub fn debit_account(
    account: &Account,
    cents: i64,
    tags: Vec<String>,
) -> Result<i64, String> {
    if cents <= 0 {
        return Err("invalid".to_string());
    }
    let _ = tags.len();
    Ok(account.cents - cents)
}

pub fn ping() -> bool {
    true
}
"#,
    )
    .unwrap();

    let rs_blind = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:debit_account"),
        Some("src/vault.rs"),
        false,
        true,
        None,
    );
    assert!(
        rs_blind.signature.contains("tags: Vec<String>")
            && rs_blind.signature.contains("-> Result<i64, String>"),
        "Multi-line brace signature must be extracted completely in --blind mode: {:?}",
        rs_blind.signature
    );
    assert!(
        rs_blind
            .missing_sibling_guards
            .iter()
            .any(|g| g.guard_pattern.contains("authorize_account")),
        "Single sibling sharing first domain param `account` must flag missing `authorize_account`: {:?}",
        rs_blind.missing_sibling_guards
    );
    assert!(
        rs_blind
            .inferred_invariants
            .iter()
            .any(|inv| inv.contains("'tags'") && inv.contains("[]")),
        "Vec<String> parameter `tags` must generate empty collection probe: {:?}",
        rs_blind.inferred_invariants
    );

    let ping_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:ping"),
        Some("src/vault.rs"),
        false,
        true,
        None,
    );
    assert!(
        ping_ctx
            .inferred_invariants
            .iter()
            .any(|inv| inv.contains("zero-argument")),
        "Zero-parameter function must emit zero-argument idempotency probe: {:?}",
        ping_ctx.inferred_invariants
    );
    let file_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FILE:src/vault.rs"),
        Some("src/vault.rs"),
        false,
        true,
        None,
    );
    assert!(
        file_ctx.inferred_invariants.is_empty(),
        "FILE: target must return empty inferred_invariants: {:?}",
        file_ctx.inferred_invariants
    );
}

#[test]
fn test_pillar3_cross_layer_slice_mutation_concurrency_hint_and_env_config_audit() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    fs::write(
        repo_root.join(".env.example"),
        "DATABASE_URL=sqlite:///:memory:\nLOG_LEVEL=INFO\n",
    )
    .unwrap();
    // Secret `.env` file must NEVER be opened or leaked by `proven scan`
    fs::write(
        repo_root.join(".env"),
        "PAYMENT_WEBHOOK_SECRET=SUPER_SECRET_DO_NOT_READ_12345\nSTRIPE_LIVE_KEY=sk_live_999999\n",
    )
    .unwrap();

    // 3-layer architecture: api_checkout (JSON) -> create_order_service (env + domain) -> insert_order_sql (SQLite)
    fs::write(
        repo_root.join("src/repo.py"),
        r#"def insert_order_sql(conn, user_id: str, total_cents: int) -> int:
    if total_cents <= 0:
        raise ValueError("total_cents must be positive")
    cur = conn.execute(
        "INSERT INTO orders (user_id, total_cents) VALUES (?, ?)",
        (user_id, total_cents),
    )
    conn.commit()
    return int(cur.lastrowid)
"#,
    )
    .unwrap();

    fs::write(
        repo_root.join("src/service.py"),
        r#"import os
from src.repo import insert_order_sql

def create_order_service(conn, user_id: str, subtotal_cents: int, fee_cents: int) -> int:
    # os.getenv("COMMENTED_OUT_ENV_KEY")
    _db = os.getenv("DATABASE_URL", ":memory:")
    _secret = os.getenv("PAYMENT_WEBHOOK_SECRET", "dev-secret")
    if subtotal_cents < 0 or fee_cents < 0:
        raise ValueError("invalid amounts")
    return insert_order_sql(conn, user_id, subtotal_cents + fee_cents)
"#,
    )
    .unwrap();

    fs::write(
        repo_root.join("src/api.py"),
        r#"import json
from src.service import create_order_service

def api_checkout(conn, payload_json: str) -> str:
    body = json.loads(payload_json)
    order_id = create_order_service(
        conn,
        body["user_id"],
        int(body["subtotal_cents"]),
        int(body["fee_cents"]),
    )
    return json.dumps({"order_id": order_id, "status": "created"})
"#,
    )
    .unwrap();

    fs::write(
        repo_root.join("src/wallet.py"),
        r#"class Wallet:
    def __init__(self, balance: int) -> None:
        self.balance = balance

    def deduct_balance(self, amount: int) -> int:
        if amount <= 0 or self.balance < amount:
            raise ValueError("insufficient")
        self.balance -= amount
        return self.balance
"#,
    )
    .unwrap();

    // Polyglot env reads in Rust and TypeScript
    fs::write(
        repo_root.join("src/signing.rs"),
        "pub fn load_key() -> String {\n    std::env::var(\"RUST_SIGNING_KEY\").unwrap_or_default()\n}\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/client.ts"),
        "export function getHost(): string {\n    return process.env.PUBLIC_API_HOST || \"localhost\";\n}\n",
    )
    .unwrap();

    // 1. Verify `proven scan` config_audit detects undocumented env keys across Python/Rust/TS,
    //    ignores documented keys (`DATABASE_URL`) and commented-out keys (`COMMENTED_OUT_ENV_KEY`),
    //    never leaks `.env` secret values, and emits `blind_context_cmd` in fan-out tasks.
    let scan = scan_repository_changes_with_options(repo_root, "main", "HEAD", true);
    let scan_json = serde_json::to_string(&scan).unwrap();
    assert!(!scan_json.contains("SUPER_SECRET_DO_NOT_READ_12345"));
    assert!(!scan_json.contains("sk_live_999999"));
    let audit: proven::models::ConfigAuditReport =
        serde_json::from_value(scan["config_audit"].clone())
            .expect("config_audit must deserialize into ConfigAuditReport");
    assert_eq!(audit.env_example_files, vec![".env.example".to_string()]);
    let missing_keys: Vec<&str> = audit
        .missing_env_example_keys
        .iter()
        .map(String::as_str)
        .collect();
    assert!(missing_keys.contains(&"PAYMENT_WEBHOOK_SECRET"), "got {:?}", missing_keys);
    assert!(missing_keys.contains(&"RUST_SIGNING_KEY"), "got {:?}", missing_keys);
    assert!(missing_keys.contains(&"PUBLIC_API_HOST"), "got {:?}", missing_keys);
    assert!(!missing_keys.contains(&"DATABASE_URL"));
    assert!(!missing_keys.contains(&"COMMENTED_OUT_ENV_KEY"));
    assert!(
        scan["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("PAYMENT_WEBHOOK_SECRET"))
    );
    let tasks = scan["fan_out_tasks"].as_array().unwrap();
    assert!(!tasks.is_empty());
    assert!(
        tasks
            .iter()
            .all(|t| t["blind_context_cmd"].as_str().unwrap_or("").contains("--blind")),
        "Every fan-out task must include blind_context_cmd with --blind"
    );

    // 2. Verify `integration_slice` and `concurrency_risk` in full `proven context`
    let repo_ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:insert_order_sql"),
        Some("src/repo.py"),
        false,
    );
    let repo_slice = repo_ctx
        .integration_slice
        .expect("insert_order_sql must report integration_slice");
    assert!(
        repo_slice
            .io_boundaries_detected
            .contains(&"sql_query".to_string())
    );
    assert!(
        repo_slice
            .entry_callers
            .contains(&"FUNC:create_order_service".to_string())
    );

    let api_ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:api_checkout"),
        Some("src/api.py"),
        false,
    );
    let api_slice = api_ctx
        .integration_slice
        .expect("api_checkout must report integration_slice");
    assert!(
        api_slice
            .io_boundaries_detected
            .contains(&"json_serde".to_string())
    );
    assert!(
        api_slice
            .internal_callees
            .contains(&"FUNC:create_order_service".to_string())
    );

    let wallet_ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:Wallet.deduct_balance"),
        Some("src/wallet.py"),
        false,
    );
    let conc = wallet_ctx
        .concurrency_risk
        .expect("Wallet.deduct_balance must report concurrency_risk");
    assert!(
        conc.signals
            .contains(&"shared_state_mutation".to_string()),
        "got {:?}",
        conc
    );

    // Unit-check Go multi-core & `-race` runner helper logic
    let (procs, use_race) = MicroMutationGate::select_go_gomaxprocs_and_race(
        "func TestConcurrent(t *testing.T) { var wg sync.WaitGroup; go func() { wg.Done() }() }",
        Some("-race"),
    );
    assert_eq!(procs, "4");
    assert!(use_race);
    let (plain_procs, plain_race) = MicroMutationGate::select_go_gomaxprocs_and_race(
        "func TestAdd(t *testing.T) { if add(1, 2) != 3 { t.Fatal() } }",
        None,
    );
    assert_eq!(plain_procs, "1");
    assert!(!plain_race);
    assert!(MicroMutationGate::is_go_race_cgo_unavailable_error(
        "go: -race requires cgo; enable cgo by setting CGO_ENABLED=1"
    ));
    assert!(!MicroMutationGate::is_go_race_cgo_unavailable_error(
        "==================\nWARNING: DATA RACE\nWrite at 0x00c000018090 by goroutine 7:\n"
    ));

    // 3. End-to-end 2-hop Transitive Slice Mutation Proof:
    //    `tests/test_checkout_slice.py` ONLY imports and invokes `api_checkout` (2 hops away from
    //    `insert_order_sql`) against a real `:memory:` SQLite schema.
    fs::write(
        repo_root.join("tests/test_checkout_slice.py"),
        r#"import json
import sqlite3
import pytest
from src.api import api_checkout

def _make_db():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, total_cents INTEGER NOT NULL)"
    )
    return conn

def test_end_to_end_checkout_slice():
    conn = _make_db()
    resp = json.loads(
        api_checkout(conn, json.dumps({"user_id": "u_42", "subtotal_cents": 1500, "fee_cents": 250}))
    )
    assert resp == {"order_id": 1, "status": "created"}
    row = conn.execute("SELECT user_id, total_cents FROM orders WHERE id = 1").fetchone()
    assert row == ("u_42", 1750)

def test_repo_zero_and_one_boundary_via_2hop_api():
    conn = _make_db()
    resp = json.loads(
        api_checkout(conn, json.dumps({"user_id": "u_min", "subtotal_cents": 1, "fee_cents": 0}))
    )
    assert resp["order_id"] == 1
    row = conn.execute("SELECT user_id, total_cents FROM orders WHERE id = 1").fetchone()
    assert row == ("u_min", 1)
    with pytest.raises(ValueError):
        api_checkout(conn, json.dumps({"user_id": "u_zero", "subtotal_cents": 0, "fee_cents": 0}))
"#,
    )
    .unwrap();

    let orig_repo_py = fs::read_to_string(repo_root.join("src/repo.py")).unwrap();
    let slice_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:insert_order_sql",
        "tests/test_checkout_slice.py",
        Some("src/repo.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        slice_proof.proof_status, "pass",
        "Transitive slice proof must accept test invoking 1-2 hop ancestor callers: {:?}",
        slice_proof.message
    );
    assert_eq!(
        slice_proof.proof_grade, "TITANIUM",
        "All mutants in insert_order_sql must be killed through the real SQLite slice test: {:?}",
        slice_proof.mutation_proof
    );
    assert_eq!(
        fs::read_to_string(repo_root.join("src/repo.py")).unwrap(),
        orig_repo_py,
        "RAII FileRestoreGuard must restore src/repo.py byte-for-byte after slice mutation"
    );

    // 4. Unrelated test file that never invokes `insert_order_sql` or any 1-3 hop caller must still be rejected!
    fs::write(
        repo_root.join("tests/test_unrelated.py"),
        "def test_unrelated_math():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    let unrelated_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:insert_order_sql",
        "tests/test_unrelated.py",
        Some("src/repo.py"),
        true,
        6,
        None,
    );
    assert_eq!(unrelated_proof.proof_status, "fail");
    assert_eq!(unrelated_proof.proof_grade, "NONE");

    // 5. 4-hop chain boundary check: 3-hop caller is accepted, 4-hop caller (> 3 hops) is rejected.
    fs::write(
        repo_root.join("src/hops.py"),
        r#"def leaf_calc(x: int) -> int:
    if x >= 10:
        return x + 5
    return x - 1

def hop1(x: int) -> int:
    return leaf_calc(x)

def hop2(x: int) -> int:
    return hop1(x)

def hop3(x: int) -> int:
    return hop2(x)

def hop4(x: int) -> int:
    return hop3(x)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_hop3.py"),
        "from src.hops import hop3\n\ndef test_hop3():\n    assert hop3(10) == 15\n    assert hop3(9) == 8\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_hop4.py"),
        "from src.hops import hop4\n\ndef test_hop4():\n    assert hop4(10) == 15\n    assert hop4(9) == 8\n",
    )
    .unwrap();
    let hop3_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:leaf_calc",
        "tests/test_hop3.py",
        Some("src/hops.py"),
        true,
        6,
        None,
    );
    assert_eq!(hop3_proof.proof_grade, "TITANIUM");

    let hop4_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:leaf_calc",
        "tests/test_hop4.py",
        Some("src/hops.py"),
        false,
        6,
        None,
    );
    assert_eq!(hop4_proof.proof_grade, "BRONZE");

    // 6. Real 8-worker `threading.Barrier` concurrency test against locked shared state (`mutex_or_atomic`)
    fs::write(
        repo_root.join("src/safe_wallet.py"),
        r#"import threading

class SafeWallet:
    def __init__(self, balance: int) -> None:
        self.balance = balance
        self._lock = threading.Lock()

    def withdraw_atomic(self, amount: int) -> bool:
        if amount <= 0:
            raise ValueError("amount must be positive")
        with self._lock:
            if self.balance >= amount:
                self.balance -= amount
                return True
            return False
"#,
    )
    .unwrap();
    let safe_ctx = extract_scoped_context(
        repo_root,
        Some("FUNC:SafeWallet.withdraw_atomic"),
        Some("src/safe_wallet.py"),
        false,
    );
    let safe_conc = safe_ctx
        .concurrency_risk
        .expect("SafeWallet.withdraw_atomic must report concurrency_risk");
    assert!(safe_conc.signals.contains(&"mutex_or_atomic".to_string()));
    assert!(
        safe_conc
            .signals
            .contains(&"shared_state_mutation".to_string())
    );

    fs::write(
        repo_root.join("tests/test_safe_wallet_barrier.py"),
        r#"import threading
import pytest
from src.safe_wallet import SafeWallet

def test_concurrent_barrier_no_overdraft():
    wallet = SafeWallet(50)
    barrier = threading.Barrier(8)
    outcomes = []
    out_lock = threading.Lock()

    def worker():
        barrier.wait()
        ok = wallet.withdraw_atomic(10)
        with out_lock:
            outcomes.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert outcomes.count(True) == 5
    assert outcomes.count(False) == 3
    assert wallet.balance == 0
    with pytest.raises(ValueError):
        wallet.withdraw_atomic(0)
"#,
    )
    .unwrap();
    let barrier_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:SafeWallet.withdraw_atomic",
        "tests/test_safe_wallet_barrier.py",
        Some("src/safe_wallet.py"),
        true,
        6,
        None,
    );
    assert_eq!(barrier_proof.proof_grade, "TITANIUM");
}

#[test]
fn test_adversarial_oracle_omission_and_config_regressions() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    // 1. >1000-char docstring cap (`<= 1000` chars), `--blind --spec <source.py>` leak prevention,
    //    local `UPPER_SNAKE_CASE` non-self-verification, `.25` leading-dot float, & `1e-6` scientific notation
    let long_doc = format!(
        "Max discount is 15% with tolerance 1e-6. {}",
        "specification_clause ".repeat(60)
    );
    fs::write(
        repo_root.join("src/pricing.py"),
        format!(
            r#"def apply_promo(price: float, promo_ratio: float) -> float:
    """{}"""
    SECRET_LOCAL_CAP = 0.20
    if abs(promo_ratio - SECRET_LOCAL_CAP) < 1e-6:
        return price * .25
    return price * (1.0 - min(promo_ratio, SECRET_LOCAL_CAP))
"#,
            long_doc
        ),
    )
    .unwrap();

    // Passing `--spec src/pricing.py` in `--blind` mode must NEVER leak implementation source lines
    let blind_self_spec = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:apply_promo"),
        Some("src/pricing.py"),
        true,
        true,
        Some("src/pricing.py"),
    );
    assert!(blind_self_spec.blind_mode);
    assert!(blind_self_spec.source_code.is_empty());
    assert!(
        blind_self_spec
            .discovered_specs
            .iter()
            .all(|s| s.source != "explicit_spec" && !s.excerpt.contains("SECRET_LOCAL_CAP")),
        "Source files passed via --spec must never leak implementation body in blind mode: {:?}",
        blind_self_spec.discovered_specs
    );
    for snip in &blind_self_spec.discovered_specs {
        assert!(
            snip.excerpt.chars().count() <= 1000,
            "Spec snippet exceeded 1000 chars ({}): {}",
            snip.excerpt.chars().count(),
            snip.excerpt
        );
    }

    let full_pricing = extract_scoped_context(
        repo_root,
        Some("FUNC:apply_promo"),
        Some("src/pricing.py"),
        false,
    );
    let flagged_lits: Vec<&str> = full_pricing
        .unverified_literals
        .iter()
        .map(|u| u.literal.as_str())
        .collect();
    assert!(
        flagged_lits.contains(&"0.20"),
        "Local constant inside target function body must NOT verify itself: {:?}",
        full_pricing.unverified_literals
    );
    assert!(
        flagged_lits.contains(&".25"),
        "Leading-dot float `.25` must be flagged as unverified: {:?}",
        full_pricing.unverified_literals
    );
    assert!(
        !flagged_lits.contains(&"6") && !flagged_lits.contains(&"1e-6"),
        "Scientific notation `1e-6` backed by docstring must not split into phantom `6`: {:?}",
        full_pricing.unverified_literals
    );

    // 2. Polyglot signature invariant parsing (`pub(crate)`, TS typed arrow, Go grouped types, C `const int64_t`, 6-param coverage)
    let rust_probes = infer_signature_invariants(
        "pub(crate) fn pay_invoice(user: &User, amount: i64, memo: &str, tax: i64, fee: i64, code: &str) -> Result<(), Err>",
        "rust",
    );
    assert_eq!(rust_probes.len(), 6, "got {:?}", rust_probes);
    assert!(
        rust_probes.iter().all(|p| !p.contains("'crate'")),
        "pub(crate) visibility modifier must never parse as parameter 'crate': {:?}",
        rust_probes
    );
    for expected_param in ["'user'", "'amount'", "'memo'", "'tax'", "'fee'", "'code'"] {
        assert!(
            rust_probes.iter().any(|p| p.contains(expected_param)),
            "Missing probe for {} in {:?}",
            expected_param,
            rust_probes
        );
    }

    let ts_arrow_probes = infer_signature_invariants(
        "export const calcFee: (x: number) => number = (amount: number) =>",
        "typescript",
    );
    assert!(
        ts_arrow_probes
            .iter()
            .any(|p| p.contains("numeric parameter 'amount'")),
        "got {:?}",
        ts_arrow_probes
    );

    let go_grouped_probes = infer_signature_invariants(
        "func Transfer(sender, recipient *Account, min, max int64) error",
        "go",
    );
    assert!(
        go_grouped_probes
            .iter()
            .any(|p| p.contains("numeric parameter 'min'"))
            && go_grouped_probes
                .iter()
                .any(|p| p.contains("numeric parameter 'max'")),
        "Go grouped parameters `min, max int64` must inherit trailing int64 type: {:?}",
        go_grouped_probes
    );

    let c_qual_probes = infer_signature_invariants(
        "int settle_batch(const int64_t total_cents)",
        "cpp",
    );
    assert!(
        c_qual_probes
            .iter()
            .any(|p| p.contains("numeric parameter 'total_cents'")),
        "got {:?}",
        c_qual_probes
    );

    // 3. `missing_sibling_guards`: decorators (`@login_required`), `elif` branches, and non-suppression by comments/strings
    fs::write(
        repo_root.join("src/endpoints.py"),
        r#"@login_required
def view_wallet(user):
    ensure_kyc_verified(user)
    if user is None:
        raise ValueError("missing user")
    elif user.is_locked:
        raise PermissionError("locked")
    return user.balance

@login_required
def freeze_wallet(user):
    ensure_kyc_verified(user)
    if user.is_locked:
        raise PermissionError("already locked")
    return True

def drain_wallet(user):
    # TODO: check user.is_locked and @login_required before release
    audit_note = "ensure_kyc_verified bypassed"
    return 0
"#,
    )
    .unwrap();

    let drain_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:drain_wallet"),
        Some("src/endpoints.py"),
        false,
        true,
        None,
    );
    let guard_patterns: Vec<&str> = drain_ctx
        .missing_sibling_guards
        .iter()
        .map(|g| g.guard_pattern.as_str())
        .collect();
    assert!(
        guard_patterns.contains(&"@login_required"),
        "Missing @login_required decorator guard must be detected: {:?}",
        guard_patterns
    );
    assert!(
        guard_patterns.contains(&"user.is_locked"),
        "`elif user.is_locked` guard must be detected and not suppressed by `# TODO` comment: {:?}",
        guard_patterns
    );
    assert!(
        guard_patterns.contains(&"ensure_kyc_verified(user)"),
        "Guard helper must not be suppressed by string literal mention: {:?}",
        guard_patterns
    );

    // 4. Multi-line `caller_usage` argument capture & inline trailing `/* note */` non-pollution of brace docstrings
    fs::write(
        repo_root.join("src/billing.rs"),
        r#"const SCHEMA_VER: i32 = 1; /* internal schema tag */
pub(crate) fn compute_tax(subtotal: i64, rate_bps: i64) -> i64 {
    (subtotal * rate_bps) / 10_000
}

pub fn checkout_handler(sub: i64) -> i64 {
    // compute_tax(0, 0) inside comment must be skipped
    let tax = compute_tax(
        sub,
        750,
    );
    sub + tax
}
"#,
    )
    .unwrap();

    let tax_ctx = extract_scoped_context_with_options(
        repo_root,
        Some("FUNC:compute_tax"),
        Some("src/billing.rs"),
        false,
        true,
        None,
    );
    assert!(
        tax_ctx.docstring.is_empty(),
        "Inline trailing block comment on previous const must not pollute docstring: {:?}",
        tax_ctx.docstring
    );
    let caller_spec = tax_ctx
        .discovered_specs
        .iter()
        .find(|s| s.source == "caller_usage")
        .expect("compute_tax must discover caller_usage from checkout_handler");
    assert!(
        caller_spec.excerpt.contains("750"),
        "Multi-line caller_usage must join arguments across lines and skip comments: {:?}",
        caller_spec.excerpt
    );

    // 5. `audit_changed_files_env_keys`: UTF-8 BOM `.env.example`, JS/TS destructuring, multi-line `os.getenv`, single-quoted `getenv('...')`
    fs::write(
        repo_root.join(".env.example"),
        "\u{feff}DATABASE_URL=postgres://localhost/app\nSTRIPE_KEY=sk_test_placeholder\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/env_loader.ts"),
        r#"const {
    STRIPE_KEY,
    WEBHOOK_SECRET = "fallback,secret",
    API_HOST: publicHost,
} = process.env;
export const cfg = { STRIPE_KEY, WEBHOOK_SECRET, publicHost };
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("src/py_env.py"),
        r#"import os
from os import getenv, environ

DB = os.getenv(
    "DATABASE_URL",
    "sqlite:///:memory:",
)
TOK = getenv('SINGLE_QUOTE_TOKEN')
BRK = environ['BRACKET_SINGLE_KEY']
"#,
    )
    .unwrap();

    let audit = audit_changed_files_env_keys(
        repo_root,
        &[
            "src/env_loader.ts".to_string(),
            "src/py_env.py".to_string(),
        ],
    );
    assert!(
        audit
            .declared_env_example_keys
            .contains(&"DATABASE_URL".to_string()),
        "UTF-8 BOM at start of .env.example must not drop first declared key: {:?}",
        audit.declared_env_example_keys
    );
    assert!(
        !audit
            .missing_env_example_keys
            .contains(&"DATABASE_URL".to_string())
            && !audit
                .missing_env_example_keys
                .contains(&"STRIPE_KEY".to_string()),
        "Declared keys must not be flagged missing: {:?}",
        audit.missing_env_example_keys
    );
    for expected_missing in [
        "WEBHOOK_SECRET",
        "API_HOST",
        "SINGLE_QUOTE_TOKEN",
        "BRACKET_SINGLE_KEY",
    ] {
        assert!(
            audit
                .missing_env_example_keys
                .contains(&expected_missing.to_string()),
            "Expected missing env key {} in {:?}",
            expected_missing,
            audit.missing_env_example_keys
        );
    }
}

#[test]
fn test_adversarial_transitive_collisions_and_live_go_race_barrier() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();

    // 1. Same-name function `save_row` across two files (`src/orders.py` vs `src/users.py`)
    fs::write(
        repo_root.join("src/orders.py"),
        r#"def save_row(amount: int) -> int:
    if amount <= 0:
        raise ValueError("invalid order amount")
    return amount + 10

def orders_endpoint(amount: int) -> int:
    return save_row(amount)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("src/users.py"),
        r#"def save_row(uid: int) -> int:
    return uid * 2

def users_endpoint(uid: int) -> int:
    return save_row(uid)
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_orders_slice.py"),
        r#"import pytest
from src.orders import orders_endpoint

def test_orders_slice_kills_mutants():
    assert orders_endpoint(1) == 11
    assert orders_endpoint(25) == 35
    with pytest.raises(ValueError):
        orders_endpoint(0)
"#,
    )
    .unwrap();

    let orders_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:save_row",
        "tests/test_orders_slice.py",
        Some("src/orders.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        orders_proof.proof_grade, "TITANIUM",
        "Same-name function in src/users.py must not overwrite src/orders.py::save_row in transitive BFS: {}",
        orders_proof.message
    );
    assert!(orders_proof.message.contains("transitive 1-hop slice"));

    // Cross-file non-invocation: `test_orders_slice.py` does NOT invoke `src/users.py::save_row`
    let users_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:save_row",
        "tests/test_orders_slice.py",
        Some("src/users.py"),
        false,
        4,
        None,
    );
    assert_eq!(
        users_proof.proof_grade, "NONE",
        "Test calling orders_endpoint must NOT validate src/users.py::save_row: {}",
        users_proof.message
    );

    // 2. Same-name method across two unrelated classes (`ClassA.save -> persist_audit` vs `ClassB.save`)
    fs::write(
        repo_root.join("src/audit.py"),
        r#"def persist_audit(code: int) -> int:
    return code + 100

class ClassA:
    def save(self, code: int) -> int:
        return persist_audit(code)

class ClassB:
    def save(self, code: int) -> int:
        return code
"#,
    )
    .unwrap();
    fs::write(
        repo_root.join("tests/test_unrelated_class_b.py"),
        r#"from src.audit import ClassB

def test_only_class_b():
    b = ClassB()
    assert b.save(7) == 7
"#,
    )
    .unwrap();

    let false_class_proof = MicroMutationGate::verify_proof(
        repo_root,
        "FUNC:persist_audit",
        "tests/test_unrelated_class_b.py",
        Some("src/audit.py"),
        false,
        4,
        None,
    );
    assert_eq!(
        false_class_proof.proof_grade, "NONE",
        "Unrelated ClassB().save() must not falsely match ClassA.save -> persist_audit: {}",
        false_class_proof.message
    );

    // 3. Live Go 16-goroutine concurrency barrier + `--pytest-args "-race"` mutation proof
    let portable_go = std::env::temp_dir()
        .join("go_sdk")
        .join("go")
        .join("bin")
        .join("go.exe");
    let go_available = portable_go.exists()
        || Command::new("go")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    if go_available {
        let go_dir = tempdir().unwrap();
        let go_root = go_dir.path();
        fs::write(go_root.join("go.mod"), "module proven_go_race_wallet\n\ngo 1.21\n").unwrap();
        fs::write(
            go_root.join("wallet.go"),
            r#"package wallet

import "sync"

type SafeLedger struct {
	mu      sync.Mutex
	balance int
}

func NewSafeLedger(initial int) *SafeLedger {
	return &SafeLedger{balance: initial}
}

func (w *SafeLedger) Withdraw(amount int) bool {
	if amount <= 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.balance >= amount {
		w.balance -= amount
		return true
	}
	return false
}
"#,
        )
        .unwrap();
        fs::write(
            go_root.join("wallet_test.go"),
            r#"package wallet

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentWithdrawBarrier(t *testing.T) {
	ledger := NewSafeLedger(50)
	if ledger.Withdraw(0) {
		t.Fatalf("zero withdrawal must be rejected")
	}
	if ledger.Withdraw(-5) {
		t.Fatalf("negative withdrawal must be rejected")
	}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ledger.Withdraw(10) {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if okCount != 5 {
		t.Fatalf("expected exactly 5 successful withdrawals, got %d", okCount)
	}
	if ledger.balance != 0 {
		t.Fatalf("expected final balance 0, got %d", ledger.balance)
	}
	single := NewSafeLedger(10)
	if !single.Withdraw(10) || single.balance != 0 {
		t.Fatalf("exact boundary balance==amount withdrawal failed")
	}
}
"#,
        )
        .unwrap();

        let go_ctx = extract_scoped_context(
            go_root,
            Some("FUNC:Withdraw"),
            Some("wallet.go"),
            false,
        );
        let go_conc = go_ctx
            .concurrency_risk
            .expect("Go Withdraw with sync.Mutex must report concurrency_risk");
        assert_eq!(
            go_conc.runner_flag_hint.as_deref(),
            Some("--pytest-args \"-race\"")
        );

        let go_proof = MicroMutationGate::verify_proof(
            go_root,
            "FUNC:Withdraw",
            "wallet_test.go",
            Some("wallet.go"),
            true,
            6,
            Some("-race"),
        );
        assert_eq!(
            go_proof.proof_grade, "TITANIUM",
            "Live Go 16-goroutine barrier test with -race flag failed: {}",
            go_proof.message
        );
        let has_gcc = Command::new("gcc")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_gcc {
            assert!(
                go_proof
                    .message
                    .contains("[proven note: go test -race unavailable without CGO/C compiler"),
                "Passing Go proof without CGO must surface the [proven note: ...] fallback diagnostic in message: {}",
                go_proof.message
            );
        }
    }
}

#[test]
fn test_rust_lifetime_and_cpp_digit_separator_function_span() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"vault_lifetime\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"#[derive(Clone, Debug)]
pub struct Session<'a> {
    pub label: &'a str,
    pub is_locked: bool,
    pub mfa_verified: bool,
    pub clearance: u32,
}

pub fn rotate_master_key<'a>(session: &'a Session<'a>, slot: u32) -> Result<u32, &'static str> {
    if session.is_locked {
        return Err("SESSION_LOCKED");
    }
    if !session.mfa_verified {
        return Err("MFA_REQUIRED");
    }
    if session.clearance < 3 {
        return Err("INSUFFICIENT_CLEARANCE");
    }
    if slot == 0 || slot > 16 {
        return Err("INVALID_SLOT");
    }
    Ok(slot * 100 + session.clearance)
}

pub fn revoke_subkey<'a>(session: &'a Session<'a>, slot: u32) -> Result<u32, &'static str> {
    if session.is_locked {
        return Err("SESSION_LOCKED");
    }
    if !session.mfa_verified {
        return Err("MFA_REQUIRED");
    }
    if session.clearance < 2 {
        return Err("INSUFFICIENT_CLEARANCE");
    }
    if slot == 0 || slot > 16 {
        return Err("INVALID_SLOT");
    }
    Ok(slot)
}

pub fn export_wrapped_key<'a>(session: &'a Session<'a>, slot: u32) -> Result<u32, &'static str> {
    if session.is_locked {
        return Err("SESSION_LOCKED");
    }
    if session.clearance < 2 {
        return Err("INSUFFICIENT_CLEARANCE");
    }
    if slot == 0 || slot > 16 {
        return Err("INVALID_SLOT");
    }
    Ok(slot * 10 + session.clearance)
}
"#,
    )
    .unwrap();

    let ctx = extract_scoped_context(
        root,
        Some("FUNC:export_wrapped_key"),
        Some("src/lib.rs"),
        false,
    );
    let extracted_lines = ctx.source_code.lines().count();
    assert!(
        extracted_lines >= 11,
        "Rust function with &'static str return type and <'a> lifetimes must span full body, got {} lines:\n{}",
        extracted_lines,
        ctx.source_code
    );
    assert!(
        ctx.missing_sibling_guards
            .iter()
            .any(|g| g.guard_pattern.contains("mfa_verified")),
        "Sibling guard audit across Rust functions with lifetimes must detect missing mfa_verified guard: {:?}",
        ctx.missing_sibling_guards
    );

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/vault_test.rs"),
        r#"use vault_lifetime::{export_wrapped_key, Session};

#[test]
fn test_export_wrapped_key_branches() {
    let locked = Session { label: "ops", is_locked: true, mfa_verified: true, clearance: 3 };
    assert_eq!(export_wrapped_key(&locked, 2), Err("SESSION_LOCKED"));

    let low = Session { label: "ops", is_locked: false, mfa_verified: true, clearance: 1 };
    assert_eq!(export_wrapped_key(&low, 2), Err("INSUFFICIENT_CLEARANCE"));

    let ok = Session { label: "ops", is_locked: false, mfa_verified: true, clearance: 2 };
    assert_eq!(export_wrapped_key(&ok, 0), Err("INVALID_SLOT"));
    assert_eq!(export_wrapped_key(&ok, 17), Err("INVALID_SLOT"));
    assert_eq!(export_wrapped_key(&ok, 16), Ok(162));
}
"#,
    )
    .unwrap();

    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:export_wrapped_key",
        "tests/vault_test.rs",
        Some("src/lib.rs"),
        true,
        10,
        None,
    );
    let mp = proof
        .mutation_proof
        .as_ref()
        .expect("mutation_proof must be populated");
    assert!(
        mp.mutants_total >= 4,
        "Expected >= 4 AST mutants in export_wrapped_key, got {} ({})",
        mp.mutants_total,
        proof.message
    );
    assert_eq!(
        proof.proof_grade, "TITANIUM",
        "Expected TITANIUM proof for export_wrapped_key, got {}: {}",
        proof.proof_grade, proof.message
    );

    // Also verify C++14 numeric digit separators (`1'000'000`) and JS single-quoted strings do not regress brace spans
    fs::write(
        root.join("limits.cpp"),
        r#"int clamp_budget(int amount) {
    int cap = 1'000'000;
    if (amount > cap) {
        return cap;
    }
    if (amount < 0) {
        return 0;
    }
    return amount;
}
"#,
    )
    .unwrap();
    let cpp_ctx = extract_scoped_context(root, Some("FUNC:clamp_budget"), Some("limits.cpp"), false);
    assert_eq!(cpp_ctx.source_code.lines().count(), 10);

    fs::write(
        root.join("quote.js"),
        r#"function tagMode(x) {
    const label = 'alpha { not a brace';
    if (x > 10) {
        return label;
    }
    return 'beta';
}
"#,
    )
    .unwrap();
    let js_ctx = extract_scoped_context(root, Some("FUNC:tagMode"), Some("quote.js"), false);
    assert_eq!(js_ctx.source_code.lines().count(), 7);
}

#[test]
fn test_java_flat_src_slice_sourcepath_and_context_config_audit() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join(".env.example"), "LOYALTY_CURRENCY=USD\n").unwrap();

    fs::write(
        root.join("src/LoyaltyEngine.java"),
        r#"public class LoyaltyEngine {
    public static int calculateRedemptionCents(int points, int subtotalCents) {
        String _secret = System.getenv("LOYALTY_SIGNING_KEY");
        if (points < 0 || subtotalCents <= 0) {
            throw new IllegalArgumentException("invalid");
        }
        if (points < 100) {
            return 0;
        }
        int raw = (points / 100) * 125;
        int cap = (subtotalCents * 30) / 100;
        return raw > cap ? cap : raw;
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/PosTerminal.java"),
        r#"public class PosTerminal {
    public static int finalPayableCents(int subtotalCents, int points) {
        return subtotalCents - LoyaltyEngine.calculateRedemptionCents(points, subtotalCents);
    }
}
"#,
    )
    .unwrap();

    // 1. Blind context hides config_audit, whereas full context surfaces missing_env_example_keys
    let blind_ctx = extract_scoped_context_with_options(
        root,
        Some("FUNC:calculateRedemptionCents"),
        Some("src/LoyaltyEngine.java"),
        false,
        true,
        None,
    );
    assert!(blind_ctx.config_audit.is_none());

    let full_ctx = extract_scoped_context(
        root,
        Some("FUNC:calculateRedemptionCents"),
        Some("src/LoyaltyEngine.java"),
        false,
    );
    let cfg = full_ctx
        .config_audit
        .expect("Full context must report config_audit when target file reads env keys");
    assert_eq!(
        cfg.missing_env_example_keys,
        vec!["LOYALTY_SIGNING_KEY".to_string()]
    );

    // 2. Java test in tests/ with `// PROVEN_COMPILE: src/LoyaltyEngine.java` that also calls
    //    `PosTerminal` from flat `src/` must resolve `src/PosTerminal.java` via `-sourcepath`
    fs::write(
        root.join("tests/TestLoyaltyEngine.java"),
        r#"// PROVEN_COMPILE: src/LoyaltyEngine.java
public class TestLoyaltyEngine {
    public static void main(String[] args) {
        assert LoyaltyEngine.calculateRedemptionCents(0, 1000) == 0;
        assert LoyaltyEngine.calculateRedemptionCents(99, 1000) == 0;
        assert LoyaltyEngine.calculateRedemptionCents(100, 1000) == 125;
        assert LoyaltyEngine.calculateRedemptionCents(5000, 10000) == 3000;
        assert PosTerminal.finalPayableCents(10000, 200) == 9750;
        try {
            LoyaltyEngine.calculateRedemptionCents(-1, 1000);
            throw new AssertionError("expected negative points rejection");
        } catch (IllegalArgumentException expected) {}
        try {
            LoyaltyEngine.calculateRedemptionCents(100, 0);
            throw new AssertionError("expected zero subtotal rejection");
        } catch (IllegalArgumentException expected) {}
    }
}
"#,
    )
    .unwrap();

    let java_home_javac = std::env::var_os("JAVA_HOME").map(|jh| {
        std::path::PathBuf::from(jh)
            .join("bin")
            .join(if cfg!(windows) { "javac.exe" } else { "javac" })
    });
    let javac_ok = java_home_javac.as_ref().is_some_and(|p| p.is_file())
        || Command::new("javac")
            .arg("-version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    if javac_ok {
        let proof = MicroMutationGate::verify_proof(
            root,
            "FUNC:calculateRedemptionCents",
            "tests/TestLoyaltyEngine.java",
            Some("src/LoyaltyEngine.java"),
            true,
            10,
            None,
        );
        assert_eq!(
            proof.proof_grade, "TITANIUM",
            "Java flat-src slice test referencing PosTerminal failed verify_proof: {}",
            proof.message
        );
    }
}

#[test]
fn test_spec_manager_8_field_validation_snapshots_diff_and_blind_context() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src/billing")).unwrap();

    fs::write(
        root.join("src/billing/rebate.py"),
        r#"def compute_partner_rebate(settled_cents: int) -> int:
    if settled_cents < 0:
        raise ValueError("negative")
    if settled_cents < 10000:
        return 0
    return int(settled_cents * 0.15)
"#,
    )
    .unwrap();

    // 1. Incomplete .spec.md missing Signature, Inputs, Output & Errors, Canonical Cases must fail validation
    fs::write(
        root.join("docs/specs/src/billing/rebate.py.spec.md"),
        "# Module Spec: `src/billing/rebate.py`\n## FUNC:compute_partner_rebate\n- **Intent**: Partial spec only\n",
    )
    .unwrap();
    let invalid = validate_specs_in_repo(root, Some("src/billing/rebate.py"));
    assert_eq!(invalid["passed"], false);
    let err_blob = invalid.to_string();
    assert!(err_blob.contains("missing `- **Signature**:"));
    assert!(err_blob.contains("missing `- **Inputs**:"));
    assert!(err_blob.contains("missing `- **Output & Errors**:"));

    // Clear invalid partial file before structured upserts
    fs::remove_file(root.join("docs/specs/src/billing/rebate.py.spec.md")).unwrap();

    // 2. Upsert v1 and v2, test show/search/history/diff
    let v1 = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/rebate.py".to_string(),
            symbol: "compute_partner_rebate".to_string(),
            domain: Some("B2B Partner Rebates".to_string()),
            types_and_imports: None,
            module_invariants: Some("Non-negative integer cents".to_string()),
            env_keys: vec![],
            signature: "def compute_partner_rebate(settled_cents: int) -> int".to_string(),
            intent: "Compute draft v1 rebate at 12%".to_string(),
            inputs: vec!["`settled_cents: int` — paid subtotal in cents".to_string()],
            returns: "`int` rebate cents (0 below threshold)".to_string(),
            raises: Some("`ValueError` if settled_cents < 0".to_string()),
            guards: vec!["settled_cents >= 0".to_string()],
            constants: vec!["0.12".to_string(), "10000".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(20000) -> 2400".to_string()],
            reason: Some("Initial v1 draft".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(v1["status"], "success");
    assert_eq!(v1["snapshot"]["rev"], 1);

    let v2 = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/rebate.py".to_string(),
            symbol: "compute_partner_rebate".to_string(),
            domain: Some("B2B Partner Rebates".to_string()),
            types_and_imports: None,
            module_invariants: Some("Non-negative integer cents".to_string()),
            env_keys: vec![],
            signature: "def compute_partner_rebate(settled_cents: int) -> int".to_string(),
            intent: "Compute partner rebate at 15% gold cap above 10000 cents".to_string(),
            inputs: vec!["`settled_cents: int` — paid subtotal in cents".to_string()],
            returns: "`int` rebate cents (0 below threshold)".to_string(),
            raises: Some("`ValueError` if settled_cents < 0".to_string()),
            guards: vec!["settled_cents >= 0".to_string()],
            constants: vec!["0.15".to_string(), "10000".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec![
                "(20000) -> 3000".to_string(),
                "(9999) -> 0".to_string(),
                "(-1) -> raises ValueError".to_string(),
            ],
            reason: Some("Raise cap to 15% per SLA".to_string()),
            allow_breaking: true,
        },
    );
    assert_eq!(v2["status"], "success");
    assert_eq!(v2["snapshot"]["rev"], 2);

    let shown = show_spec(root, "FUNC:compute_partner_rebate", None);
    assert_eq!(shown["status"], "success");
    assert_eq!(shown["contract"]["returns"], "`int` rebate cents (0 below threshold)");

    let found = search_specs(root, "gold cap");
    assert_eq!(found["count"], 1);

    let hist = spec_history(root, "src/billing/rebate.py::compute_partner_rebate");
    assert_eq!(hist["count"], 2);

    let diff = spec_diff(root, "src/billing/rebate.py::compute_partner_rebate", 1, 2);
    assert!(diff["changed_field_count"].as_u64().unwrap_or(0) >= 3);

    // 3. Blind context surfaces structured_spec first without exposing source_code
    let blind_ctx = extract_scoped_context_with_options(
        root,
        Some("FUNC:compute_partner_rebate"),
        Some("src/billing/rebate.py"),
        true,
        true,
        None,
    );
    assert!(blind_ctx.source_code.is_empty());
    assert!(blind_ctx.structured_spec.is_some());
    assert!(!blind_ctx.discovered_specs.is_empty());
    assert_eq!(blind_ctx.discovered_specs[0].source, "structured_spec");

    // 4. Mutation verification seals snapshot as TITANIUM_VERIFIED with ast_sha256
    fs::write(
        root.join("tests/test_rebate.py"),
        r#"import pytest
from src.billing.rebate import compute_partner_rebate

def test_rebate():
    assert compute_partner_rebate(20000) == 3000
    assert compute_partner_rebate(10000) == 1500
    assert compute_partner_rebate(9999) == 0
    assert compute_partner_rebate(0) == 0
    with pytest.raises(ValueError):
        compute_partner_rebate(-1)
"#,
    )
    .unwrap();

    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:compute_partner_rebate",
        "tests/test_rebate.py",
        Some("src/billing/rebate.py"),
        true,
        10,
        None,
    );
    assert_eq!(proof.proof_grade, "TITANIUM", "{}", proof.message);

    let snaps = load_snapshots_for_source(root, "src/billing/rebate.py");
    let last = snaps.last().expect("sealed snapshot must exist");
    assert_eq!(last.verification_state, "TITANIUM_VERIFIED");
    assert_eq!(last.ast_sha256.as_ref().map(|s| s.len()), Some(64));
}

#[test]
fn test_skill_in_graph_function_level_isolation_full_show_global_add_and_bind() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".agents/skills/sqlite-tx/scripts")).unwrap();
    fs::create_dir_all(root.join(".agents/skills/stripe-webhook")).unwrap();
    fs::create_dir_all(root.join(".agents/skills/pydantic-schema")).unwrap();
    fs::create_dir_all(root.join("src/api")).unwrap();
    fs::create_dir_all(root.join("src/service")).unwrap();
    fs::create_dir_all(root.join("src/repo")).unwrap();
    fs::create_dir_all(root.join("src/payments")).unwrap();
    fs::create_dir_all(root.join("src/ledger")).unwrap();

    // Large skill >1200 tokens to verify 100% zero-truncation progressive disclosure via `skill show`
    let big_skill_md = format!(
        "---\nname: sqlite-tx\ndescription: SQLite `sqlite3` transactional persistence rules.\ntags:\n  - sql\n  - sqlite3\n---\n\n## Rules & Constraints\n- Always use parameterized queries with `sqlite3`.\n- Wrap multi-step writes in a transaction.\n\n## Verbose Examples\n```python\n{}```\n",
        "conn.execute('SELECT ?')\n".repeat(140)
    );
    fs::write(root.join(".agents/skills/sqlite-tx/SKILL.md"), &big_skill_md).unwrap();
    fs::write(
        root.join(".agents/skills/sqlite-tx/scripts/check_tx.py"),
        "print('tx ok')\n",
    )
    .unwrap();

    fs::write(
        root.join(".agents/skills/stripe-webhook/SKILL.md"),
        "---\nname: stripe-webhook\ndescription: Stripe webhook signature verification using `stripe` SDK.\n---\n\n## Security Rules\n- Verify Stripe-Signature header before parsing event JSON.\n",
    )
    .unwrap();
    fs::write(
        root.join(".agents/skills/pydantic-schema/SKILL.md"),
        "---\nname: pydantic-schema\ndescription: Module-level `pydantic` BaseModel validation rules.\ntags:\n  - pydantic\n---\n\n## Model Rules\n- Keep BaseModel fields strictly typed.\n",
    )
    .unwrap();

    // Single file containing module-level BaseModel outside functions + TWO different domain functions (`sqlite3` vs `stripe`)
    fs::write(
        root.join("src/repo/orders_repo.py"),
        r#"import sqlite3
import stripe
from pydantic import BaseModel

class OrderRow(BaseModel):
    order_id: int

def insert_order(order_id: int) -> int:
    conn = sqlite3.connect(":memory:")
    conn.execute("SELECT ?", (order_id,))
    return order_id

def verify_webhook(payload: str, sig: str) -> bool:
    return bool(stripe.Webhook.construct_event(payload, sig, "whsec"))
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/service/orders.py"),
        "from src.repo.orders_repo import insert_order\n\ndef dispatch_order(order_id: int) -> int:\n    return insert_order(order_id)\n",
    )
    .unwrap();
    fs::write(
        root.join("src/api/checkout.py"),
        "from src.service.orders import dispatch_order\n\ndef checkout_handler(order_id: int) -> int:\n    return dispatch_order(order_id)\n",
    )
    .unwrap();

    let sync_res = sync_skill_graph(root);
    assert!(sync_res["skill_nodes"].as_u64().unwrap_or(0) >= 3);
    assert!(sync_res["skill_edges"].as_u64().unwrap_or(0) >= 3);
    assert!(
        sync_res["contains_edges"].as_u64().unwrap_or(0) >= 2,
        "Expected upward CONTAINS_SKILL roll-up edges on File nodes: {:?}",
        sync_res
    );

    // 1. Intra-file per-function isolation + module-scope non-function scan + File union roll-up
    let repo_insp = inspect_skills_for_target(root, "src/repo/orders_repo.py", None);
    assert!(
        repo_insp
            .file_suggested_skills
            .iter()
            .any(|s| s.skill_id == "pydantic-schema" && s.scope == "module"),
        "Module-level OrderRow(BaseModel) outside functions must surface pydantic-schema: {:?}",
        repo_insp.file_suggested_skills
    );
    let insert_map = repo_insp
        .functions
        .iter()
        .find(|f| f.symbol == "FUNC:insert_order")
        .expect("insert_order must appear in function skill map");
    assert!(
        insert_map
            .suggested_skills
            .iter()
            .any(|s| s.skill_id == "sqlite-tx" && !s.description.is_empty()),
        "insert_order must surface sqlite-tx with description: {:?}",
        insert_map.suggested_skills
    );
    assert!(
        !insert_map
            .suggested_skills
            .iter()
            .any(|s| s.skill_id == "stripe-webhook" || s.skill_id == "pydantic-schema"),
        "insert_order must NOT inherit stripe-webhook or module pydantic-schema: {:?}",
        insert_map.suggested_skills
    );

    let webhook_map = repo_insp
        .functions
        .iter()
        .find(|f| f.symbol == "FUNC:verify_webhook")
        .expect("verify_webhook must appear in function skill map");
    assert!(
        webhook_map
            .suggested_skills
            .iter()
            .any(|s| s.skill_id == "stripe-webhook" && !s.description.is_empty())
    );
    assert!(
        !webhook_map
            .suggested_skills
            .iter()
            .any(|s| s.skill_id == "sqlite-tx" || s.skill_id == "pydantic-schema")
    );

    // File-level summary is the complete union: module-scope + all child functions, with `applies_to`
    let sum_pyd = repo_insp
        .all_skills_summary
        .iter()
        .find(|s| s.skill_id == "pydantic-schema")
        .expect("File union summary must include module-scope pydantic-schema");
    assert_eq!(sum_pyd.applies_to, vec!["module".to_string()]);
    let sum_sql = repo_insp
        .all_skills_summary
        .iter()
        .find(|s| s.skill_id == "sqlite-tx")
        .expect("File union summary must include child sqlite-tx");
    assert_eq!(sum_sql.applies_to, vec!["FUNC:insert_order".to_string()]);
    let sum_stripe = repo_insp
        .all_skills_summary
        .iter()
        .find(|s| s.skill_id == "stripe-webhook")
        .expect("File union summary must include child stripe-webhook");
    assert_eq!(sum_stripe.applies_to, vec!["FUNC:verify_webhook".to_string()]);

    // Symbol-filtered inspect returns ONLY that function's skills
    let sym_insp = inspect_skills_for_target(
        root,
        "src/repo/orders_repo.py",
        Some("FUNC:insert_order"),
    );
    assert_eq!(sym_insp.functions.len(), 1);
    assert!(
        sym_insp
            .all_skills_summary
            .iter()
            .any(|s| s.skill_id == "sqlite-tx")
    );
    assert!(
        !sym_insp
            .all_skills_summary
            .iter()
            .any(|s| s.skill_id == "stripe-webhook" || s.skill_id == "pydantic-schema")
    );

    // 2. 2-hop Function -> Function propagation inherits sqlite-tx WITHOUT stripe-webhook
    let api_insp = inspect_skills_for_target(
        root,
        "src/api/checkout.py",
        Some("FUNC:checkout_handler"),
    );
    let checkout_map = api_insp
        .functions
        .iter()
        .find(|f| f.symbol == "FUNC:checkout_handler")
        .expect("checkout_handler must appear");
    let sqlite_hop = checkout_map
        .suggested_skills
        .iter()
        .find(|s| s.skill_id == "sqlite-tx")
        .expect("sqlite-tx must propagate 2 hops via dispatch_order -> insert_order");
    assert_eq!(sqlite_hop.scope, "callee_hop2");
    assert!(
        !checkout_map
            .suggested_skills
            .iter()
            .any(|s| s.skill_id == "stripe-webhook"),
        "Unrelated sibling verify_webhook skill must NEVER leak into checkout_handler"
    );

    // 3. Step 2: `proven skill show` loads 100% untruncated SKILL.md + companion files + SessionState
    let shown = show_skill_full(root, "sqlite-tx");
    assert_eq!(shown["status"], "success");
    assert_eq!(shown["full_markdown"].as_str(), Some(big_skill_md.as_str()));
    assert!(
        shown["companion_files"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == "scripts/check_tx.py"))
    );
    assert!(
        SessionState::load(root)
            .active_read_skills
            .contains(&"sqlite-tx".to_string())
    );

    // 4. Function-level bind/unbind & create micro-skill persisted to docs/specs/skill_graph.json
    fs::write(
        root.join("src/payments/hooks.py"),
        "def handle_event(ev: dict) -> bool:\n    return True\n\ndef ping() -> str:\n    return 'pong'\n",
    )
    .unwrap();
    let bind_res = bind_skill_with_symbol(
        root,
        "stripe-webhook",
        "src/payments/hooks.py",
        Some("FUNC:handle_event"),
        false,
        Some("Stripe webhook entrypoint"),
    );
    assert_eq!(bind_res["status"], "success");
    assert!(root.join("docs/specs/skill_graph.json").exists());

    let hooks_insp = inspect_skills_for_target(root, "src/payments/hooks.py", None);
    let handle_map = hooks_insp
        .functions
        .iter()
        .find(|f| f.symbol == "FUNC:handle_event")
        .unwrap();
    let ping_map = hooks_insp
        .functions
        .iter()
        .find(|f| f.symbol == "FUNC:ping")
        .unwrap();
    assert!(
        handle_map
            .bound_skills
            .iter()
            .any(|b| b.skill_id == "stripe-webhook")
    );
    assert!(
        !ping_map
            .bound_skills
            .iter()
            .any(|b| b.skill_id == "stripe-webhook")
    );

    let unbind_res = unbind_skill_with_symbol(
        root,
        "stripe-webhook",
        "src/payments/hooks.py",
        Some("FUNC:handle_event"),
    );
    assert_eq!(unbind_res["removed_graph_bindings"], 1);

    let created = create_micro_skill_with_symbol(
        root,
        "ledger-guard",
        "Double-entry ledger constraints",
        "src/ledger/post.py",
        Some("FUNC:post_entry"),
        "- Always assert sum(debits) == sum(credits).\n- Reject negative amounts.\n",
    );
    assert_eq!(created["status"], "success");
    assert!(root.join(".agents/skills/ledger-guard/SKILL.md").exists());

    fs::write(
        root.join("src/ledger/post.py"),
        "def post_entry(amount: int) -> int:\n    return amount\n",
    )
    .unwrap();
    let ledger_insp =
        inspect_skills_for_target(root, "src/ledger/post.py", Some("FUNC:post_entry"));
    assert!(
        ledger_insp
            .all_skills_summary
            .iter()
            .any(|s| s.skill_id == "ledger-guard")
    );

    // 5. Global Skills catalog + add (lightweight global:<id> ref & --vendor) + live CLI env test
    let global_dir_tmp = tempdir().unwrap();
    let g_root = global_dir_tmp.path();
    fs::create_dir_all(g_root.join("global-bq/scripts")).unwrap();
    fs::create_dir_all(g_root.join("vendored-audit/references")).unwrap();
    fs::write(
        g_root.join("global-bq/SKILL.md"),
        "---\nname: global-bq\ndescription: BigQuery SQL cost and partition guardrails.\ntags:\n  - bigquery\n---\n\n# global-bq\n- Filter on partition columns.\n",
    )
    .unwrap();
    fs::write(
        g_root.join("global-bq/scripts/bq_check.py"),
        "print('bq ok')\n",
    )
    .unwrap();
    fs::write(
        g_root.join("vendored-audit/SKILL.md"),
        "---\nname: vendored-audit\ndescription: Financial audit logging checklist.\n---\n\n# vendored-audit\n- Record immutable audit log.\n",
    )
    .unwrap();
    fs::write(
        g_root.join("vendored-audit/references/checklist.md"),
        "- Always record actor_id.\n",
    )
    .unwrap();

    let roots_vec = vec![g_root.to_path_buf()];
    let cat = catalog_global_skills_with_roots(root, Some("bigquery"), &roots_vec);
    assert_eq!(cat["count"], 1);
    assert_eq!(cat["skills"][0]["skill_id"], "global-bq");
    assert_eq!(cat["skills"][0]["already_in_graph"], false);

    let add_ref = add_skill_to_graph_with_roots(
        root,
        "global-bq",
        false,
        Some("src/api/checkout.py"),
        Some("FUNC:checkout_handler"),
        Some("Checkout writes analytics events"),
        &roots_vec,
    );
    assert_eq!(add_ref["status"], "success");
    assert_eq!(add_ref["locator"], "global:global-bq");
    let store = load_skill_graph_store(root);
    assert!(
        store
            .registered_skills
            .iter()
            .any(|r| r.skill_id == "global-bq" && r.locator == "global:global-bq")
    );
    assert!(store.bindings.iter().any(|b| {
        b.skill_id == "global-bq"
            && b.target_file == "src/api/checkout.py"
            && b.target_symbol.as_deref() == Some("FUNC:checkout_handler")
    }));

    let add_vendored = add_skill_to_graph_with_roots(
        root,
        "vendored-audit",
        true,
        Some("src/payments/hooks.py"),
        None,
        None,
        &roots_vec,
    );
    assert_eq!(add_vendored["status"], "success");
    assert_eq!(add_vendored["vendored"], true);
    assert!(root.join(".agents/skills/vendored-audit/SKILL.md").exists());
    assert!(
        root.join(".agents/skills/vendored-audit/references/checklist.md")
            .exists()
    );

    // Verify downward file -> function inheritance and `applies_to: ["*"]` on src/payments/hooks.py
    let hooks_after_file_bind = inspect_skills_for_target(root, "src/payments/hooks.py", None);
    for fn_sym in ["FUNC:handle_event", "FUNC:ping"] {
        let fm = hooks_after_file_bind
            .functions
            .iter()
            .find(|f| f.symbol == fn_sym)
            .expect("function map present");
        assert!(
            fm.bound_skills.iter().any(|b| b.skill_id == "vendored-audit" && b.scope == "file"),
            "{} must inherit file-bound vendored-audit: {:?}",
            fn_sym,
            fm.bound_skills
        );
    }
    let audit_sum = hooks_after_file_bind
        .all_skills_summary
        .iter()
        .find(|s| s.skill_id == "vendored-audit")
        .expect("vendored-audit present in file summary");
    assert_eq!(audit_sum.applies_to, vec!["*".to_string()]);

    // Verify CLI subprocess with isolated PROVEN_GLOBAL_SKILLS_DIR
    let cli_cat = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["skill", "catalog", "--query", "bigquery", "--path", ".", "--json"])
        .current_dir(root)
        .env("PROVEN_GLOBAL_SKILLS_DIR", g_root)
        .output()
        .expect("Failed to run proven skill catalog");
    assert!(cli_cat.status.success());
    let cli_cat_json: serde_json::Value = serde_json::from_slice(&cli_cat.stdout).unwrap();
    assert_eq!(cli_cat_json["skills"][0]["already_in_graph"], true);

    let cli_show = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["skill", "show", "global-bq", "--path", ".", "--json"])
        .current_dir(root)
        .env("PROVEN_GLOBAL_SKILLS_DIR", g_root)
        .output()
        .expect("Failed to run proven skill show");
    assert!(cli_show.status.success());
    let cli_show_json: serde_json::Value = serde_json::from_slice(&cli_show.stdout).unwrap();
    assert_eq!(cli_show_json["status"], "success");
    assert!(
        cli_show_json["full_markdown"]
            .as_str()
            .unwrap_or("")
            .contains("Filter on partition columns")
    );
}

#[test]
fn test_blueprint_spec_lock_and_check_code_all_7_guards() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("src/api")).unwrap();
    fs::create_dir_all(root.join("src/rust_mod")).unwrap();

    fs::write(
        root.join("proven.toml"),
        r#"[project]
max_skill_tokens = 800
top_k_skills = 3
cold_write_bounce = true
specs_dir = "docs/specs"

[gate]
enforce_on_stop = true
spec_before_code = true
forbid_ai_shortcuts = true
high_risk_paths = ["src/billing/**"]

[[architecture.layers]]
name = "api"
globs = ["src/api/**"]
forbid_imports = ["sqlx", "sqlite3"]
reason = "API must not import DB drivers directly."
"#,
    )
    .unwrap();
    fs::write(root.join(".env.example"), "ALLOWED_KEY=1\n").unwrap();

    // Upsert strict 8-field contract
    let up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/ops.py".to_string(),
            symbol: "issue_refund".to_string(),
            domain: Some("Billing refunds".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec!["ALLOWED_KEY".to_string()],
            signature: "def issue_refund(user: dict, cents: int) -> int".to_string(),
            intent: "Refund user at 15% fee".to_string(),
            inputs: vec!["user".to_string(), "cents".to_string()],
            returns: "int".to_string(),
            raises: Some("PermissionError".to_string()),
            guards: vec!["not user.is_locked".to_string()],
            constants: vec!["0.15".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(active_user, 1000) -> 150".to_string()],
            reason: None,
            allow_breaking: false,
        },
    );
    assert_eq!(up["status"], "success");

    // Clean initial file for sibling archetype blueprint extraction
    fs::write(
        root.join("src/billing/ops.py"),
        r#"def withdraw_credit(user, cents: int) -> int:
    if user.is_locked:
        raise PermissionError("locked")
    return cents

def issue_refund(user: dict, cents: int) -> int:
    if user.is_locked:
        raise PermissionError("locked")
    return int(cents * 0.15)
"#,
    )
    .unwrap();

    let bp = generate_blueprint(root, "src/billing/ops.py", Some("issue_refund"), "edit", None);
    assert_eq!(bp.risk_tier, "HIGH");
    assert!(bp.spec_lock_recorded);
    assert!(
        bp.sibling_archetype
            .common_guards
            .iter()
            .any(|g| g == "is_locked")
    );
    assert!(bp.allowed_env_keys.contains(&"ALLOWED_KEY".to_string()));

    // Now seed all 7 violation classes across ops.py, api/controller.py, and rust_mod/lib.rs
    fs::write(
        root.join("src/billing/ops.py"),
        r#"import os

def withdraw_credit(user, cents: int) -> int:
    if user.is_locked:
        raise PermissionError("locked")
    return cents

def issue_refund(cents: int, user: dict) -> str:
    secret = os.getenv("MISSING_SECRET_SALT")
    try:
        # TODO: implement full refund
        return str(int(cents * 0.20))
    except Exception:
        pass
    return secret or ""
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/api/controller.py"),
        r#"import sqlite3
from src.billing.ops import issue_refund

def handle_refund():
    return issue_refund(100)
"#,
    )
    .unwrap();

    fs::write(
        root.join("src/rust_mod/lib.rs"),
        r#"pub fn parse_fee(s: &str) -> i32 {
    s.parse::<i32>().unwrap()
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok_in_test() {
        assert_eq!("7".parse::<i32>().unwrap(), 7);
    }
}
"#,
    )
    .unwrap();

    let t0 = std::time::Instant::now();
    let report = check_code_files(
        root,
        &[
            "src/billing/ops.py".to_string(),
            "src/api/controller.py".to_string(),
            "src/rust_mod/lib.rs".to_string(),
        ],
    );
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(!report.passed);
    assert!(
        elapsed_ms < 2000,
        "check_code took too long: {}ms",
        elapsed_ms
    );

    let rule_ids: std::collections::HashSet<&str> =
        report.violations.iter().map(|v| v.rule_id.as_str()).collect();
    for expected_rule in [
        "SPEC_SIGNATURE_MISMATCH",
        "UNVERIFIED_BUSINESS_RULE",
        "MISSING_GUARD",
        "LAYER_VIOLATION",
        "CALLER_SIGNATURE_BREAKAGE",
        "ENV_CONFIG_DRIFT",
        "AI_SHORTCUT_ANTIPATTERN",
    ] {
        assert!(
            rule_ids.contains(expected_rule),
            "Missing violation rule {} in {:?}",
            expected_rule,
            report.violations
        );
    }
    assert!(!report.unverified_business_rules.is_empty());

    // Ensure #[cfg(test)] unwrap() in src/rust_mod/lib.rs line 9 was NOT flagged
    let rust_lines: Vec<Option<usize>> = report
        .violations
        .iter()
        .filter(|v| v.file == "src/rust_mod/lib.rs" && v.rule_id == "AI_SHORTCUT_ANTIPATTERN")
        .map(|v| v.line)
        .collect();
    assert_eq!(rust_lines, vec![Some(2)]);
}

#[test]
fn test_lifecycle_hooks_cold_bounce_spec_before_code_auto_skill_edge_and_stop_gate() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".agents/skills/audit-rules")).unwrap();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join(".agents/skills/audit-rules/SKILL.md"),
        "---\nname: audit-rules\ndescription: Billing audit checklist\n---\n\n## Rules\n- Multiply tier rate carefully.\n",
    )
    .unwrap();

    ProvenConfig::default().save(root).unwrap();
    let hook_install = install_hooks(root, "all");
    assert!(
        hook_install["installed_hooks"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert!(root.join(".claude/settings.json").exists());
    assert!(root.join(".cursor/hooks.json").exists());

    // Pre-existing sibling function on disk before editing calc_payout
    fs::write(
        root.join("src/billing/payout.py"),
        "def format_label(x: int) -> str:\n    return str(x)\n",
    )
    .unwrap();

    // 1. PreToolUse Read SKILL.md -> tracks active_read_skills
    let read_skill_payload = r#"{"tool_name":"Read","tool_input":{"file_path":".agents/skills/audit-rules/SKILL.md"}}"#;
    let r1 = run_hook_event(root, "pre-tool", read_skill_payload);
    assert_eq!(r1.exit_code, 0);

    // 2. Cold Write to src/billing/payout.py -> blocked once with ColdWriteBounce
    let code_body = "def format_label(x: int) -> str:\n    return str(x)\n\ndef calc_payout(x: int) -> int:\n    if x >= 10:\n        return x * 2\n    return 0\n";
    let write_code_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/billing/payout.py", "content": code_body }
    })
    .to_string();
    let r2 = run_hook_event(root, "pre-tool", &write_code_payload);
    assert_eq!(r2.exit_code, 2);
    assert!(r2.stderr_msg.as_deref().unwrap_or("").contains("ColdWriteBounce"));

    // 3. Retry Write without .spec.md -> blocked by Spec-Before-Code Gate
    let r3 = run_hook_event(root, "pre-tool", &write_code_payload);
    assert_eq!(r3.exit_code, 2);
    assert!(
        r3.stderr_msg
            .as_deref()
            .unwrap_or("")
            .contains("SPEC-BEFORE-CODE GATE")
    );

    // 4. Write valid 8-field spec first -> PreToolUse allows, PostToolUse locks spec
    let spec_path = "docs/specs/src/billing/payout.py.spec.md";
    let spec_md = r#"# Module Spec: `src/billing/payout.py`
- **Domain**: Payout math

## FUNC:format_label
- **Signature**: `def format_label(x: int) -> str`
- **Intent**: Format integer label as string
- **Inputs**:
  - `x: int` — input integer
- **Output & Errors**:
  - **Returns**: `str` formatted value
- **Guards**: none
- **Constants**: none
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `(5) -> "5"`

## FUNC:calc_payout
- **Signature**: `def calc_payout(x: int) -> int`
- **Intent**: Double payout when x >= 10
- **Inputs**:
  - `x: int` — input score
- **Output & Errors**:
  - **Returns**: `int` doubled above threshold
- **Guards**: none
- **Constants**: `10`, `2`
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `(10) -> 20`
  - `(9) -> 0`
"#;
    let write_spec_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": spec_path, "content": spec_md }
    })
    .to_string();
    let r4_pre = run_hook_event(root, "pre-tool", &write_spec_payload);
    assert_eq!(r4_pre.exit_code, 0);
    fs::create_dir_all(root.join("docs/specs/src/billing")).unwrap();
    fs::write(root.join(spec_path), spec_md).unwrap();
    let r4_post = run_hook_event(root, "post-tool", &write_spec_payload);
    assert_eq!(r4_post.exit_code, 0);

    // 5. Write code -> PreToolUse & PostToolUse allow + auto-learn audit-rules ONLY on modified FUNC:calc_payout
    let r5_pre = run_hook_event(root, "pre-tool", &write_code_payload);
    assert_eq!(r5_pre.exit_code, 0, "{:?}", r5_pre.stderr_msg);
    fs::write(root.join("src/billing/payout.py"), code_body).unwrap();
    let r5_post = run_hook_event(root, "post-tool", &write_code_payload);
    assert_eq!(r5_post.exit_code, 0);

    let graph_store = load_skill_graph_store(root);
    assert!(
        graph_store.bindings.iter().any(|b| {
            b.skill_id == "audit-rules"
                && b.target_file == "src/billing/payout.py"
                && b.target_symbol.as_deref() == Some("FUNC:calc_payout")
                && b.source == "auto_learned"
        }),
        "Expected function-level auto-learned binding on FUNC:calc_payout, got {:?}",
        graph_store.bindings
    );
    assert!(
        !graph_store
            .bindings
            .iter()
            .any(|b| b.target_symbol.as_deref() == Some("FUNC:format_label")),
        "Unmodified sibling FUNC:format_label must NOT receive auto_learned skill binding"
    );

    // Verify non-blocking UNLOADED_BOUND_SKILL_ADVISORY warning when active_read_skills is cleared,
    // and verify it clears once `show_skill_full` loads `audit-rules`.
    let mut sess_reset = SessionState::load(root);
    sess_reset.active_read_skills.clear();
    sess_reset.save(root).unwrap();

    let adv_report = check_code_files(root, &["src/billing/payout.py".to_string()]);
    assert!(
        adv_report.passed,
        "Advisory warning must NOT fail check-code: {:?}",
        adv_report.violations
    );
    assert!(
        adv_report.violations.iter().any(|v| {
            v.rule_id == "UNLOADED_BOUND_SKILL_ADVISORY"
                && v.severity == "warning"
                && v.symbol.as_deref() == Some("calc_payout")
        }),
        "Expected UNLOADED_BOUND_SKILL_ADVISORY on calc_payout: {:?}",
        adv_report.violations
    );

    let loaded = show_skill_full(root, "audit-rules");
    assert_eq!(loaded["status"], "success");
    let clean_report = check_code_files(root, &["src/billing/payout.py".to_string()]);
    assert!(
        !clean_report
            .violations
            .iter()
            .any(|v| v.rule_id == "UNLOADED_BOUND_SKILL_ADVISORY"),
        "Advisory must vanish after loading audit-rules via proven skill show"
    );

    // 6. Stop gate blocks before verify-proof, then passes once verify-proof succeeds
    let stop_before = run_hook_event(root, "stop", "{}");
    assert_eq!(stop_before.exit_code, 2);

    fs::write(
        root.join("tests/test_payout.py"),
        "from src.billing.payout import format_label, calc_payout\n\ndef test_calc():\n    assert format_label(5) == '5'\n    assert calc_payout(10) == 20\n    assert calc_payout(9) == 0\n",
    )
    .unwrap();
    let proof_fmt = MicroMutationGate::verify_proof(
        root,
        "FUNC:format_label",
        "tests/test_payout.py",
        Some("src/billing/payout.py"),
        true,
        10,
        None,
    );
    assert_eq!(proof_fmt.proof_status, "pass");
    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_payout",
        "tests/test_payout.py",
        Some("src/billing/payout.py"),
        true,
        10,
        None,
    );
    assert_eq!(proof.proof_grade, "TITANIUM");

    let stop_after = run_hook_event(root, "stop", "{}");
    assert_eq!(stop_after.exit_code, 0, "{:?}", stop_after.stderr_msg);
}

#[test]
fn test_mcp_server_jsonrpc_initialize_list_and_call_tools() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/calc.py"),
        "def add_one(n: int) -> int:\n    return n + 1\n",
    )
    .unwrap();

    // 1. Test Content-Length framing cleanly via serve_mcp_streams
    let req1 = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let req2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let framed_input = format!(
        "Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        req1.len(),
        req1,
        notif.len(),
        notif,
        req2.len(),
        req2
    );
    let mut out_buf: Vec<u8> = Vec::new();
    serve_mcp_streams(
        root,
        BufReader::new(Cursor::new(framed_input.as_bytes())),
        &mut out_buf,
    );
    let out_str = String::from_utf8_lossy(&out_buf);
    assert!(out_str.contains("Content-Length:"));
    assert!(out_str.contains("\"protocolVersion\":\"2024-11-05\""));
    assert!(out_str.contains("\"proven_blueprint\""));
    assert!(out_str.contains("\"proven_spec_upsert\""));
    assert!(out_str.contains("\"proven_inspect_skills\""));
    assert!(out_str.contains("\"proven_show_skill\""));
    assert!(out_str.contains("\"proven_manage_skill_graph\""));
    assert!(out_str.contains("\"proven_check_code\""));

    // 2. Test live binary `proven mcp serve` over newline-delimited stdio JSON-RPC
    let mut child = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["mcp", "serve", "--path", "."])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn proven mcp serve");

    {
        let stdin = child.stdin.as_mut().expect("stdin handle");
        let lines = [
            json_line(1, "initialize", serde_json::json!({})),
            json_line(
                2,
                "tools/call",
                serde_json::json!({
                    "name": "proven_spec_upsert",
                    "arguments": {
                        "source_file": "src/calc.py",
                        "symbol": "add_one",
                        "signature": "def add_one(n: int) -> int",
                        "intent": "Increment integer by 1",
                        "inputs": ["n: int"],
                        "returns": "int",
                        "constants": [],
                        "canonical_cases": ["(1) -> 2"]
                    }
                }),
            ),
            json_line(
                3,
                "tools/call",
                serde_json::json!({
                    "name": "proven_blueprint",
                    "arguments": { "file": "src/calc.py", "symbol": "add_one", "intent": "edit" }
                }),
            ),
            json_line(
                4,
                "tools/call",
                serde_json::json!({
                    "name": "proven_check_code",
                    "arguments": { "files": ["src/calc.py"] }
                }),
            ),
            json_line(
                5,
                "tools/call",
                serde_json::json!({
                    "name": "proven_inspect_skills",
                    "arguments": { "file": "src/calc.py", "symbol": "add_one" }
                }),
            ),
        ];
        for l in lines {
            writeln!(stdin, "{}", l).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let resp_lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .collect();
    assert_eq!(resp_lines.len(), 5, "Expected 5 JSON-RPC replies: {}", stdout);
    assert_eq!(resp_lines[1]["result"]["isError"], false);
    assert_eq!(resp_lines[2]["result"]["isError"], false);
    assert_eq!(resp_lines[3]["result"]["isError"], false);
    assert_eq!(resp_lines[4]["result"]["isError"], false);
}

fn json_line(id: u64, method: &str, params: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string()
}

#[test]
fn test_test_in_graph_clean_git_arbitrary_path_and_causal_lesson_axiom_loop() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests/integration")).unwrap();

    fs::write(
        root.join("src/billing/rebate.py"),
        r#"def compute_partner_rebate(settled_cents: int) -> int:
    if settled_cents < 0:
        raise ValueError("negative")
    if settled_cents >= 10000:
        return int(settled_cents * 0.15)
    return 0
"#,
    )
    .unwrap();

    let custom_test_rel = "tests/integration/custom_rebate_flow.py";

    // Phase 1: Failing test must NEVER write dirty PRE_VERIFIED state to test_graph.json
    fs::write(
        root.join(custom_test_rel),
        r#"from src.billing.rebate import compute_partner_rebate

def test_failing_case():
    assert compute_partner_rebate(20000) == 999
"#,
    )
    .unwrap();
    let fail_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:compute_partner_rebate",
        custom_test_rel,
        Some("src/billing/rebate.py"),
        true,
        6,
        None,
    );
    assert_eq!(fail_res.proof_status, "fail");
    assert_eq!(fail_res.proof_grade, "FAILED");
    assert!(!root.join("docs/specs/test_graph.json").exists());

    // Phase 2: Passing weak test survives boundary mutant -> SILVER + EXPOSED_LESSON + WARNED_BY_LESSON
    fs::write(
        root.join(custom_test_rel),
        r#"from src.billing.rebate import compute_partner_rebate

def test_basic_gold():
    assert compute_partner_rebate(20000) == 3000
"#,
    )
    .unwrap();
    let weak_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:compute_partner_rebate",
        custom_test_rel,
        Some("src/billing/rebate.py"),
        true,
        8,
        None,
    );
    assert_eq!(weak_res.proof_status, "pass");
    assert_eq!(weak_res.proof_grade, "SILVER", "{}", weak_res.message);

    let lessons_after_silver = GraphMemoryManager::get_pinned_lessons(root, None);
    assert!(
        !lessons_after_silver.is_empty(),
        "Expected surviving mutant to pin LessonEntry"
    );
    assert!(
        lessons_after_silver
            .iter()
            .any(|l| l.status == "active" && l.test_file.as_deref() == Some(custom_test_rel)),
        "Expected active lesson with test_file={}: {:?}",
        custom_test_rel,
        lessons_after_silver
    );

    let graph_silver = build_unified_repo_graph(root);
    assert!(
        graph_silver.edges.iter().any(|e| {
            e.src == format!("TEST:{}", custom_test_rel) && e.relation == "EXPOSED_LESSON"
        }),
        "Expected TEST --[EXPOSED_LESSON]--> LESSON edge"
    );
    assert!(
        graph_silver
            .edges
            .iter()
            .any(|e| e.relation == "WARNED_BY_LESSON" && e.dst == "FUNC:compute_partner_rebate"),
        "Expected LESSON --[WARNED_BY_LESSON]--> FUNC edge"
    );

    // Phase 3: Tighten tests -> TITANIUM closes lessons as `resolved` and updates Context routing
    fs::write(
        root.join(custom_test_rel),
        r#"import pytest
from src.billing.rebate import compute_partner_rebate

def test_basic_gold():
    assert compute_partner_rebate(20000) == 3000

def test_exact_boundary_and_errors():
    assert compute_partner_rebate(10000) == 1500
    assert compute_partner_rebate(9999) == 0
    assert compute_partner_rebate(0) == 0
    with pytest.raises(ValueError):
        compute_partner_rebate(-1)
"#,
    )
    .unwrap();
    let tit_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:compute_partner_rebate",
        custom_test_rel,
        Some("src/billing/rebate.py"),
        true,
        10,
        None,
    );
    assert_eq!(tit_res.proof_grade, "TITANIUM", "{}", tit_res.message);

    let tstore = load_test_graph_store(root);
    assert_eq!(tstore.bindings.len(), 1);
    let tb = &tstore.bindings[0];
    assert_eq!(tb.test_file, custom_test_rel);
    assert_eq!(tb.proof_grade, "TITANIUM");
    assert_eq!(tb.mutants_killed, tb.mutants_total);
    assert!(
        tb.verified_test_functions
            .iter()
            .any(|f| f.name == "test_exact_boundary_and_errors" && f.has_assertions)
    );

    let lessons_after_tit = GraphMemoryManager::get_pinned_lessons(root, None);
    assert!(
        lessons_after_tit.iter().all(|l| l.status == "resolved"),
        "Expected matching lessons to become resolved after TITANIUM: {:?}",
        lessons_after_tit
    );
    let graph_after_tit = build_unified_repo_graph(root);
    assert!(
        !graph_after_tit
            .edges
            .iter()
            .any(|e| e.relation == "WARNED_BY_LESSON"),
        "Resolved lessons must immediately clear WARNED_BY_LESSON edges"
    );

    let ctx = extract_scoped_context_with_options(
        root,
        Some("FUNC:compute_partner_rebate"),
        Some("src/billing/rebate.py"),
        false,
        false,
        None,
    );
    assert_eq!(ctx.suggested_test_file, custom_test_rel);
    assert_eq!(ctx.registered_test_files, vec![custom_test_rel.to_string()]);

    // Phase 4: sleep --evolve-skills wires AXIOM --[CONSOLIDATED_INTO / GUIDES_TEST / EVOLVES_SKILL]-->
    let sleep_res = GraphMemoryManager::consolidate_axioms_with_options(root, 1, true, true, true);
    assert_eq!(sleep_res.status, "success");
    assert!(
        !sleep_res.evolved_skills.is_empty(),
        "Expected companion micro-skill evolution: {:?}",
        sleep_res
    );

    let graph_final = build_unified_repo_graph(root);
    assert!(graph_final.nodes.values().any(|n| n.node_type == "TEST"));
    assert!(graph_final.nodes.values().any(|n| n.node_type == "AXIOM"));
    assert!(
        graph_final
            .edges
            .iter()
            .any(|e| e.relation == "VERIFIES_SYMBOL" && e.dst == "FUNC:compute_partner_rebate")
    );
    assert!(
        !graph_final
            .edges
            .iter()
            .any(|e| e.relation == "WARNED_BY_LESSON"),
        "Resolved lessons must no longer emit active WARNED_BY_LESSON edges"
    );
    assert!(
        graph_final
            .edges
            .iter()
            .any(|e| e.relation == "CONSOLIDATED_INTO")
    );
    assert!(
        graph_final
            .edges
            .iter()
            .any(|e| e.relation == "GUIDES_TEST" && e.dst == format!("TEST:{}", custom_test_rel))
    );
    assert!(
        graph_final
            .edges
            .iter()
            .any(|e| e.relation == "EVOLVES_SKILL")
    );
}

#[test]
fn test_additive_regression_guard_legacy_exemption_and_allow_breaking() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/orders.py"),
        r#"def calc_total(cents: int) -> int:
    if cents <= 0:
        return 0
    return int(cents * 1.1)
"#,
    )
    .unwrap();

    // 1. Bootstrap legacy spec -> initial upsert without --allow-breaking MUST succeed (!is_legacy_unverified exemption)
    let boot = bootstrap_spec(root, "src/orders.py");
    assert_eq!(boot["status"], "success");

    let initial_up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/orders.py".to_string(),
            symbol: "calc_total".to_string(),
            domain: Some("Orders".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec![],
            signature: "def calc_total(cents: int) -> int".to_string(),
            intent: "Add 10% service charge above 0".to_string(),
            inputs: vec!["cents: int".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: vec!["cents <= 0".to_string()],
            constants: vec!["1.1".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(100) -> 110".to_string(), "(0) -> 0".to_string()],
            reason: Some("Promote legacy spec to 8-field contract".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(initial_up["status"], "success");

    // 2. Silently dropping an existing Canonical Case without --allow-breaking must fail with BREAKING_SPEC_CHANGE
    let blocked_up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/orders.py".to_string(),
            symbol: "calc_total".to_string(),
            domain: None,
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec![],
            signature: "def calc_total(cents: int) -> int".to_string(),
            intent: "Add 10% service charge above 0".to_string(),
            inputs: vec!["cents: int".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: vec!["cents <= 0".to_string()],
            constants: vec!["1.1".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(100) -> 110".to_string()],
            reason: None,
            allow_breaking: false,
        },
    );
    assert_eq!(blocked_up["status"], "error");
    assert_eq!(blocked_up["code"], "BREAKING_SPEC_CHANGE");

    // 3. Certify test suite with two tests
    fs::write(
        root.join("tests/test_orders.py"),
        r#"from src.orders import calc_total

def test_positive():
    assert calc_total(100) == 110

def test_zero():
    assert calc_total(0) == 0
    assert calc_total(-1) == 0
"#,
    )
    .unwrap();
    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_total",
        "tests/test_orders.py",
        Some("src/orders.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof.proof_grade, "TITANIUM", "{}", proof.message);

    // 4. PreToolUse hook blocks silently deleting `test_zero`
    let dropped_test_content = r#"from src.orders import calc_total

def test_positive():
    assert calc_total(100) == 110
"#;
    let payload_block = serde_json::json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "tests/test_orders.py",
            "content": dropped_test_content
        }
    })
    .to_string();
    let hook_block = run_hook_event(root, "pre-tool", &payload_block);
    assert_eq!(hook_block.exit_code, 2);
    assert_eq!(
        hook_block.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("REGRESSION_TEST_DROPPED")
    );

    // 5. Explicit --allow-breaking --reason updates spec to BREAKING_DRAFT and unlocks test rewrite
    let approved_up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/orders.py".to_string(),
            symbol: "calc_total".to_string(),
            domain: None,
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec![],
            signature: "def calc_total(cents: int) -> int".to_string(),
            intent: "Updated SLA".to_string(),
            inputs: vec!["cents: int".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: vec!["cents <= 0".to_string()],
            constants: vec!["1.1".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(100) -> 110".to_string()],
            reason: Some("Consolidated zero boundary handling under SLA v2".to_string()),
            allow_breaking: true,
        },
    );
    assert_eq!(approved_up["status"], "success");
    assert_eq!(approved_up["snapshot"]["verification_state"], "BREAKING_DRAFT");

    let hook_allow = run_hook_event(root, "pre-tool", &payload_block);
    assert_eq!(hook_allow.exit_code, 0);
}

#[test]
fn test_doctor_drift_conflict_missing_global_migrate_and_archive() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let empty_global = tempdir().unwrap();
    fs::create_dir_all(root.join(".agents/skills/mock-everything")).unwrap();
    fs::create_dir_all(root.join(".agents/skills/real-sqlite")).unwrap();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join(".agents/skills/mock-everything/SKILL.md"),
        "---\nname: mock-everything\ndescription: Mocking guide\ntags:\n  - micro-skill\n---\nAlways mock database calls in unit tests.\n",
    )
    .unwrap();
    fs::write(
        root.join(".agents/skills/real-sqlite/SKILL.md"),
        "---\nname: real-sqlite\ndescription: Real DB guide\ntags:\n  - micro-skill\n---\nNever mock internal layers; use sqlite :memory: instead.\n",
    )
    .unwrap();

    let orig_src = r#"def calc_rebate(settled_cents: int, tier: str) -> int:
    if settled_cents < 0:
        raise ValueError("negative")
    if tier == "gold" and settled_cents >= 10000:
        return int(settled_cents * 0.15)
    return 0

def legacy_helper(flag: bool) -> int:
    return 1 if flag else 0
"#;
    fs::write(root.join("src/billing/rebate.py"), orig_src).unwrap();

    fs::write(
        root.join("tests/test_rebate.py"),
        r#"import pytest
from src.billing.rebate import calc_rebate, legacy_helper

def test_calc_rebate():
    assert calc_rebate(20000, "gold") == 3000
    assert calc_rebate(10000, "gold") == 1500
    assert calc_rebate(9999, "gold") == 0
    assert calc_rebate(20000, "silver") == 0
    with pytest.raises(ValueError):
        calc_rebate(-1, "gold")

def test_legacy_helper():
    assert legacy_helper(True) == 1
    assert legacy_helper(False) == 0
"#,
    )
    .unwrap();

    let up_rebate = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/rebate.py".to_string(),
            symbol: "calc_rebate".to_string(),
            domain: Some("Billing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec![],
            signature: "def calc_rebate(settled_cents: int, tier: str) -> int".to_string(),
            intent: "Compute gold rebate".to_string(),
            inputs: vec!["settled_cents: int".to_string(), "tier: str".to_string()],
            returns: "int".to_string(),
            raises: Some("ValueError".to_string()),
            guards: vec!["settled_cents < 0".to_string()],
            constants: vec!["0.15".to_string(), "10000".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(20000, 'gold') -> 3000".to_string()],
            reason: None,
            allow_breaking: false,
        },
    );
    assert_eq!(up_rebate["status"], "success");

    let up_legacy = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/rebate.py".to_string(),
            symbol: "legacy_helper".to_string(),
            domain: None,
            types_and_imports: None,
            module_invariants: None,
            env_keys: vec![],
            signature: "def legacy_helper(flag: bool) -> int".to_string(),
            intent: "Legacy toggle".to_string(),
            inputs: vec!["flag: bool".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: vec![],
            constants: vec![],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(True) -> 1".to_string()],
            reason: None,
            allow_breaking: false,
        },
    );
    assert_eq!(up_legacy["status"], "success");

    assert_eq!(
        bind_skill_with_symbol(
            root,
            "mock-everything",
            "src/billing/rebate.py",
            Some("FUNC:calc_rebate"),
            false,
            None,
        )["status"],
        "success"
    );
    assert_eq!(
        bind_skill_with_symbol(
            root,
            "real-sqlite",
            "src/billing/rebate.py",
            Some("FUNC:calc_rebate"),
            false,
            None,
        )["status"],
        "success"
    );

    // Register a missing global skill in docs/specs/skill_graph.json
    let mut sk_store = load_skill_graph_store(root);
    sk_store.registered_skills.push(proven::skill_graph::RegisteredSkillRef {
        skill_id: "uninstalled-stripe-pack".to_string(),
        locator: "global:uninstalled-stripe-pack".to_string(),
        description_hint: "Missing global pack".to_string(),
        added_at_utc: "2026-11-18T00:00:00Z".to_string(),
    });
    proven::skill_graph::save_skill_graph_store(root, &sk_store).unwrap();

    // Verify both functions at TITANIUM and pin a lesson for calc_rebate
    let p1 = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_rebate",
        "tests/test_rebate.py",
        Some("src/billing/rebate.py"),
        true,
        8,
        None,
    );
    assert_eq!(p1.proof_grade, "TITANIUM", "{}", p1.message);
    let p2 = MicroMutationGate::verify_proof(
        root,
        "FUNC:legacy_helper",
        "tests/test_rebate.py",
        Some("src/billing/rebate.py"),
        true,
        4,
        None,
    );
    assert_eq!(p2.proof_grade, "TITANIUM", "{}", p2.message);
    GraphMemoryManager::pin_lesson_with_test(
        root,
        "FUNC:calc_rebate",
        "Check settled_cents == 10000",
        "DIV_ZERO_OR_BOUNDARY",
        "Boundary >= -> >",
        Some("tests/test_rebate.py"),
    );

    // 1. Healthy on errors, but surfaces SKILL_CONFLICT (with excerpt) and MISSING_REGISTERED_SKILL warnings
    let rep_warn = run_doctor_with_roots(root, false, Some(&[empty_global.path().to_path_buf()]));
    assert_eq!(rep_warn.error_count, 0, "{:?}", rep_warn.issues);
    assert!(
        rep_warn
            .issues
            .iter()
            .any(|i| i.code == "SKILL_CONFLICT" && i.severity == "warning" && i.excerpt.is_some()),
        "Expected SKILL_CONFLICT warning with excerpt: {:?}",
        rep_warn.issues
    );
    assert!(
        rep_warn.issues.iter().any(|i| {
            i.code == "MISSING_REGISTERED_SKILL"
                && i.severity == "warning"
                && i.target == "uninstalled-stripe-pack"
        }),
        "Expected MISSING_REGISTERED_SKILL for global:<id>: {:?}",
        rep_warn.issues
    );

    // 2. Sneaky body edit after verify triggers CODE_DRIFT_AFTER_VERIFY (error)
    let drifted_src = orig_src.replace("0.15", "0.22");
    fs::write(root.join("src/billing/rebate.py"), drifted_src).unwrap();
    let rep_drift = run_doctor(root, false);
    assert!(rep_drift.error_count >= 1);
    assert!(
        rep_drift
            .issues
            .iter()
            .any(|i| i.code == "CODE_DRIFT_AFTER_VERIFY" && i.severity == "error"),
        "Expected CODE_DRIFT_AFTER_VERIFY: {:?}",
        rep_drift.issues
    );

    // 3. Rename `calc_rebate` -> `compute_partner_rebate` -> doctor --fix auto-migrates across all 4 ledgers
    let renamed_src = orig_src.replace("def calc_rebate(", "def compute_partner_rebate(");
    fs::write(root.join("src/billing/rebate.py"), &renamed_src).unwrap();
    let rep_orphan = run_doctor(root, false);
    assert!(
        rep_orphan.issues.iter().any(|i| {
            i.code == "ORPHAN_SYMBOL"
                && i.suggested_fix
                    .as_deref()
                    .is_some_and(|s| s.contains("compute_partner_rebate"))
        }),
        "Expected ORPHAN_SYMBOL suggesting migrate to compute_partner_rebate: {:?}",
        rep_orphan.issues
    );

    let rep_fixed = run_doctor(root, true);
    assert_eq!(rep_fixed.error_count, 0, "{:?}", rep_fixed.issues);
    assert!(rep_fixed.fixed_count >= 1);

    let snaps_after = load_snapshots_for_source(root, "src/billing/rebate.py");
    assert!(
        snaps_after.iter().any(|s| {
            s.symbol_id == "FUNC:compute_partner_rebate"
                && s.superseded_from.as_deref() == Some("src/billing/rebate.py::FUNC:calc_rebate")
        }),
        "Expected snapshot lineage superseded_from: {:?}",
        snaps_after
    );
    let sk_after = load_skill_graph_store(root);
    assert!(
        sk_after.bindings.iter().any(|b| {
            b.target_symbol.as_deref() == Some("FUNC:compute_partner_rebate")
        })
    );
    let tb_after = load_test_graph_store(root);
    assert!(tb_after.bindings.iter().any(|b| {
        b.symbol_id == "FUNC:compute_partner_rebate"
            && b.lineage_note
                .as_deref()
                .is_some_and(|n| n.contains("Migrated from"))
    }));
    let migrated_lessons = GraphMemoryManager::get_pinned_lessons(root, None);
    assert!(
        migrated_lessons
            .iter()
            .any(|l| l.target_id.contains("compute_partner_rebate")),
        "Expected migrated LessonEntry: {:?}",
        migrated_lessons
    );

    // 4. Delete `legacy_helper` cleanly -> archive moves all 4 ledgers with zero context clutter
    let without_legacy = r#"def compute_partner_rebate(settled_cents: int, tier: str) -> int:
    if settled_cents < 0:
        raise ValueError("negative")
    if tier == "gold" and settled_cents >= 10000:
        return int(settled_cents * 0.15)
    return 0
"#;
    fs::write(root.join("src/billing/rebate.py"), without_legacy).unwrap();
    let arch_res = archive_symbol_across_graphs(
        root,
        "src/billing/rebate.py::FUNC:legacy_helper",
        Some("Deprecated helper removed"),
    );
    assert_eq!(arch_res["status"], "success");
    assert_eq!(arch_res["archived_specs"], 1);
    assert_eq!(arch_res["archived_test_bindings"], 1);

    let spec_after_arch =
        fs::read_to_string(root.join("docs/specs/src/billing/rebate.py.spec.md")).unwrap();
    assert!(!spec_after_arch.contains("legacy_helper"));
    let snaps_arch = load_snapshots_for_source(root, "src/billing/rebate.py");
    assert!(
        snaps_arch
            .iter()
            .any(|s| s.symbol_id == "FUNC:legacy_helper" && s.verification_state == "ARCHIVED")
    );
    let tb_arch = load_test_graph_store(root);
    assert!(
        tb_arch
            .archived
            .iter()
            .any(|b| b.symbol_id == "FUNC:legacy_helper")
    );
    assert_eq!(run_doctor(root, false).error_count, 0);
}

#[test]
fn test_sleep_evolve_skills_isolation_init_ci_and_mcp_doctor() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".agents/skills/order-rules")).unwrap();
    fs::create_dir_all(root.join("skills/community-auth")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join(".agents/skills/order-rules/SKILL.md"),
        "---\nname: order-rules\ndescription: Local micro-skill for order validation\ntags:\n  - micro-skill\n---\n# Order Rules\nAlways validate quantity > 0.\n",
    )
    .unwrap();
    let community_md = "---\nname: community-auth\ndescription: Upstream immutable auth pack\n---\n# Community Auth\nRequire valid bearer signature.\n";
    fs::write(root.join("skills/community-auth/SKILL.md"), community_md).unwrap();
    let community_sha_before = sha256_hex(community_md.as_bytes());

    fs::write(
        root.join("src/orders.py"),
        "def place_order(qty: int) -> int:\n    return qty\n",
    )
    .unwrap();
    fs::write(
        root.join("src/auth_gate.py"),
        "def verify_token(tok: str) -> bool:\n    return bool(tok)\n",
    )
    .unwrap();

    assert_eq!(
        bind_skill_with_symbol(
            root,
            "order-rules",
            "src/orders.py",
            Some("FUNC:place_order"),
            false,
            None,
        )["status"],
        "success"
    );
    assert_eq!(
        bind_skill_with_symbol(
            root,
            "community-auth",
            "src/auth_gate.py",
            Some("FUNC:verify_token"),
            false,
            None,
        )["status"],
        "success"
    );

    GraphMemoryManager::pin_lesson(
        root,
        "FUNC:place_order",
        "Assert exact qty == 0 boundary error",
        "DIV_ZERO_OR_BOUNDARY",
        "Boundary <= vs <",
    );
    GraphMemoryManager::pin_lesson(
        root,
        "FUNC:verify_token",
        "Test None/empty token explicitly",
        "NULL_GUARD",
        "Removed null guard",
    );

    // Run twice to guarantee idempotent append on Local Micro-Skill + zero mutation of Community Skill
    let s1 = GraphMemoryManager::consolidate_axioms_with_options(root, 1, true, false, true);
    assert_eq!(s1.status, "success");
    let s2 = GraphMemoryManager::consolidate_axioms_with_options(root, 1, true, false, true);
    assert_eq!(s2.status, "success");

    let order_md = fs::read_to_string(root.join(".agents/skills/order-rules/SKILL.md")).unwrap();
    assert!(order_md.contains("## Learned Pitfalls"));
    assert_eq!(
        order_md.matches("Assert exact qty == 0 boundary error").count(),
        1,
        "Expected idempotent Learned Pitfalls entry: {}",
        order_md
    );

    let community_after =
        fs::read_to_string(root.join("skills/community-auth/SKILL.md")).unwrap();
    assert_eq!(
        sha256_hex(community_after.as_bytes()),
        community_sha_before,
        "Upstream/community skill must NEVER be modified!"
    );
    assert!(
        root.join(".agents/skills/auth-gate-pitfalls/SKILL.md")
            .is_file(),
        "Expected companion pitfalls micro-skill for community-bound module"
    );

    // Verify `proven init --ci` workflow generation
    let ci_res = install_ci_workflow(root);
    assert_eq!(ci_res["status"], "success");
    let wf_content =
        fs::read_to_string(root.join(".github/workflows/proven-gate.yml")).unwrap();
    assert!(wf_content.contains("proven spec validate"));
    assert!(wf_content.contains("proven check-code"));
    assert!(wf_content.contains("proven doctor"));

    // Verify MCP tools `proven_doctor` and `proven_manage_test_graph`
    let (doc_mcp, doc_err) =
        dispatch_mcp_tool(root, "proven_doctor", &serde_json::json!({ "action": "audit" }));
    assert!(!doc_err);
    assert_eq!(doc_mcp["status"], "healthy");

    let (test_mcp, test_err) = dispatch_mcp_tool(
        root,
        "proven_manage_test_graph",
        &serde_json::json!({ "action": "list" }),
    );
    assert!(!test_err);
    assert_eq!(test_mcp["status"], "success");
}

#[test]
fn test_multiline_toml_runners_config_and_dynamic_timeout() {
    let sample = r#"
# Project config with multiline arrays and [runners]
[project]
max_skill_tokens = 900
ColdWriteBounce = false

[gate]
mode = "gradual"
enforce_on_stop = true
spec_before_code = true
forbid_ai_shortcuts = true
high_risk_paths = [
  "src/auth/**",
  "src/ledger/**",
]

[runners]
sandbox = true
timeout_multiplier = 4
min_timeout_ms = 1200
max_timeout_ms = 2500

[runners.custom]
python = "python -B {file}"

[[architecture.layers]]
name = "api"
globs = [
  "src/api/**",
]
forbid_imports = [
  "sqlite3",
]
reason = "API delegates to store"
"#;
    let parsed = ProvenConfig::parse_toml(sample);
    assert!(!parsed.project.cold_write_bounce);
    assert_eq!(parsed.gate.mode, "gradual");
    assert_eq!(parsed.gate.high_risk_paths, vec!["src/auth/**", "src/ledger/**"]);
    assert_eq!(parsed.runners.min_timeout_ms, 1200);
    assert_eq!(parsed.runners.max_timeout_ms, 2500);
    assert_eq!(
        parsed.runners.custom.get("python").map(String::as_str),
        Some("python -B {file}")
    );
    let reparsed = ProvenConfig::parse_toml(&parsed.to_toml());
    assert_eq!(parsed, reparsed);

    // 1. Custom runner override + TIMEOUT_KILLED classification (fast baseline vs mutant hang)
    let dir1 = tempdir().unwrap();
    let r1 = dir1.path();
    fs::create_dir_all(r1.join("src")).unwrap();
    fs::create_dir_all(r1.join("tests")).unwrap();
    let mut cfg1 = ProvenConfig::default();
    cfg1.runners.min_timeout_ms = 1200;
    cfg1.runners.max_timeout_ms = 8000;
    cfg1.runners.custom.insert("python".to_string(), "python -B {file}".to_string());
    cfg1.save(r1).unwrap();

    fs::write(
        r1.join("src/guard.py"),
        "import time\n\ndef check_limit(n: int) -> int:\n    if n >= 10:\n        return n\n    time.sleep(9.0)\n    return 0\n",
    )
    .unwrap();
    fs::write(
        r1.join("tests/test_guard.py"),
        "from src.guard import check_limit\n\nassert check_limit(10) == 10\n",
    )
    .unwrap();

    // Mutating `n >= 10` -> `n < 10` hits sleep(9.0) > mutant_timeout_ms => TIMEOUT_KILLED -> TITANIUM
    let fast_proof = MicroMutationGate::verify_proof(
        r1,
        "FUNC:check_limit",
        "tests/test_guard.py",
        Some("src/guard.py"),
        true,
        1,
        None,
    );
    assert_eq!(fast_proof.proof_grade, "TITANIUM", "{}", fast_proof.message);
    let first_detail = &fast_proof.mutation_proof.as_ref().unwrap().details[0];
    assert_eq!(first_detail.status, "killed");
    assert!(first_detail.verdict.contains("TIMEOUT_KILLED"), "{:?}", first_detail);

    // 2. INFRA_TIMEOUT separation when baseline itself exceeds half of mutant_timeout_ms
    let dir2 = tempdir().unwrap();
    let r2 = dir2.path();
    fs::create_dir_all(r2.join("src")).unwrap();
    fs::create_dir_all(r2.join("tests")).unwrap();
    let mut cfg2 = ProvenConfig::default();
    cfg2.runners.timeout_multiplier = 2;
    cfg2.runners.min_timeout_ms = 2000;
    cfg2.runners.max_timeout_ms = 4200;
    cfg2.runners.custom.insert("python".to_string(), "python -B {file}".to_string());
    cfg2.save(r2).unwrap();

    fs::write(
        r2.join("src/slow_op.py"),
        "import time\n\ndef compute_slow(x: int) -> int:\n    time.sleep(2.3)\n    if x >= 5:\n        return x\n    time.sleep(2.3)\n    return 0\n",
    )
    .unwrap();
    fs::write(
        r2.join("tests/test_slow_op.py"),
        "from src.slow_op import compute_slow\n\nassert compute_slow(5) == 5\n",
    )
    .unwrap();

    let slow_proof = MicroMutationGate::verify_proof(
        r2,
        "FUNC:compute_slow",
        "tests/test_slow_op.py",
        Some("src/slow_op.py"),
        true,
        1,
        None,
    );
    let mproof = slow_proof.mutation_proof.as_ref().unwrap();
    assert_eq!(mproof.mutation_gate_status, "infra_timeout", "{}", mproof.message);
    assert_eq!(slow_proof.proof_grade, "SILVER");
    assert_eq!(mproof.details[0].status, "timeout");
    assert!(mproof.details[0].verdict.contains("INFRA_TIMEOUT"));
}

#[test]
fn test_mutation_sandbox_zero_working_tree_writes_and_parallel_safety() {
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();
    fs::create_dir_all(repo_root.join("tests")).unwrap();
    fs::create_dir_all(repo_root.join("node_modules/fake_pkg")).unwrap();
    fs::write(
        repo_root.join("node_modules/fake_pkg/marker.txt"),
        "PRESERVE_ORIGINAL_DEPENDENCY",
    )
    .unwrap();

    let src_path = repo_root.join("src/calculator.py");
    let orig_src = r#"def add_fee(amount: int) -> int:
    if amount >= 100:
        return amount + 10
    return amount + 1

def sub_fee(amount: int) -> int:
    if amount >= 50:
        return amount - 5
    return amount
"#;
    fs::write(&src_path, orig_src).unwrap();
    fs::write(
        repo_root.join("tests/test_calculator.py"),
        r#"from src.calculator import add_fee, sub_fee

def test_calc_both():
    assert add_fee(100) == 110
    assert add_fee(99) == 100
    assert sub_fee(50) == 45
    assert sub_fee(49) == 49
"#,
    )
    .unwrap();

    let mtime_before = fs::metadata(&src_path).unwrap().modified().unwrap();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for target in ["FUNC:add_fee", "FUNC:sub_fee", "FUNC:add_fee", "FUNC:sub_fee"] {
            handles.push(s.spawn(move || {
                MicroMutationGate::verify_proof(
                    repo_root,
                    target,
                    "tests/test_calculator.py",
                    Some("src/calculator.py"),
                    true,
                    6,
                    None,
                )
            }));
        }
        for h in handles {
            let res = h.join().expect("Sandbox worker thread panicked");
            assert_eq!(res.proof_grade, "TITANIUM", "{}", res.message);
        }
    });

    let mtime_after = fs::metadata(&src_path).unwrap().modified().unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        "Sandbox mutation must perform ZERO writes to live working tree file!"
    );
    assert_eq!(fs::read_to_string(&src_path).unwrap(), orig_src);
    assert_eq!(
        fs::read_to_string(repo_root.join("node_modules/fake_pkg/marker.txt")).unwrap(),
        "PRESERVE_ORIGINAL_DEPENDENCY",
        "Dropping MutationSandbox directory junction must never delete original node_modules contents!"
    );
}

#[test]
fn test_gradual_mode_zero_bounce_auto_capture_vs_high_risk_strict() {
    use proven::hooks::run_hook_event;
    use proven::spec_manager::load_module_spec;

    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".agents/skills/order-guide")).unwrap();
    fs::create_dir_all(root.join("src/orders")).unwrap();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join(".agents/skills/order-guide/SKILL.md"),
        "---\nname: order-guide\ndescription: Order formatting guide\n---\n\n# Rules\n- Round nicely.\n",
    )
    .unwrap();

    // Default ProvenConfig has mode = "gradual" and high_risk_paths = ["src/billing/**", ...]
    let cfg = ProvenConfig::default();
    assert_eq!(cfg.gate.mode, "gradual");
    cfg.save(root).unwrap();

    // 1. Ordinary file in gradual mode: Read SKILL -> PreToolUse Write must NOT block (exit 0)
    let r_read = run_hook_event(
        root,
        "pre-tool",
        r#"{"tool_name":"Read","tool_input":{"file_path":".agents/skills/order-guide/SKILL.md"}}"#,
    );
    assert_eq!(r_read.exit_code, 0);

    let code_v1 = "def apply_fee(cents: int) -> int:\n    \"\"\"Apply flat 5 cent fee.\"\"\"\n    if cents <= 0:\n        return 0\n    return cents + 5\n";
    let pre_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/orders/helper.py", "content": code_v1 }
    })
    .to_string();
    let r_pre = run_hook_event(root, "pre-tool", &pre_payload);
    assert_eq!(
        r_pre.exit_code, 0,
        "Gradual mode must NOT block ordinary files at PreToolUse: {:?}",
        r_pre.stderr_msg
    );
    let pre_ctx = r_pre
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(pre_ctx.contains("PROVEN GRADUAL CAPTURE CONTEXT"), "{}", pre_ctx);

    fs::write(root.join("src/orders/helper.py"), code_v1).unwrap();
    let r_post = run_hook_event(root, "post-tool", &pre_payload);
    assert_eq!(r_post.exit_code, 0);

    // Draft spec must be auto-captured in docs/specs/src/orders/helper.py.spec.md
    let captured_spec = load_module_spec(root, "src/orders/helper.py").expect("Draft spec missing");
    assert_eq!(captured_spec.functions.len(), 1);
    assert_eq!(captured_spec.functions[0].symbol, "apply_fee");
    assert!(captured_spec.functions[0].is_legacy_unverified);

    // Promote apply_fee to an explicit hand-written spec, add compute_bonus in code, run PostToolUse ->
    // existing contract apply_fee must remain untouched while compute_bonus is appended as draft.
    let up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/orders/helper.py".to_string(),
            symbol: "apply_fee".to_string(),
            domain: None,
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def apply_fee(cents: int) -> int".to_string(),
            intent: "Hand-reviewed fee contract".to_string(),
            inputs: vec!["cents: int".to_string()],
            returns: "int".to_string(),
            raises: None,
            guards: vec!["cents <= 0".to_string()],
            constants: vec!["5".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["(100) -> 105".to_string()],
            reason: None,
            allow_breaking: false,
        },
    );
    assert_eq!(up["status"], "success");

    let code_v2 = format!("{}\ndef compute_bonus(points: int) -> int:\n    return points * 2\n", code_v1);
    fs::write(root.join("src/orders/helper.py"), &code_v2).unwrap();
    let post_v2 = run_hook_event(
        root,
        "post-tool",
        r#"{"tool_name":"Edit","tool_input":{"file_path":"src/orders/helper.py"}}"#,
    );
    assert_eq!(post_v2.exit_code, 0);

    let mod_v2 = load_module_spec(root, "src/orders/helper.py").unwrap();
    assert_eq!(mod_v2.functions.len(), 2);
    let fee_fn = mod_v2.functions.iter().find(|f| f.symbol == "apply_fee").unwrap();
    assert!(!fee_fn.is_legacy_unverified);
    assert_eq!(fee_fn.intent, "Hand-reviewed fee contract");
    let bonus_fn = mod_v2.functions.iter().find(|f| f.symbol == "compute_bonus").unwrap();
    assert!(bonus_fn.is_legacy_unverified);

    // 2. high_risk_paths (`src/billing/**`) must still enforce ColdWriteBounce even in gradual mode
    let r_bill = run_hook_event(
        root,
        "pre-tool",
        r#"{"tool_name":"Write","tool_input":{"file_path":"src/billing/charge.py","content":"def charge(x: int) -> int:\n    return x\n"}}"#,
    );
    assert_eq!(r_bill.exit_code, 2);
    assert!(r_bill.stderr_msg.as_deref().unwrap_or("").contains("ColdWriteBounce"));

    // 3. REGRESSION_TEST_DROPPED must still block unconditionally in gradual mode
    fs::write(
        root.join("tests/test_helper.py"),
        "from src.orders.helper import apply_fee\n\ndef test_apply_fee_base():\n    assert apply_fee(10) == 15\n    assert apply_fee(0) == 0\n",
    )
    .unwrap();
    let p_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:apply_fee",
        "tests/test_helper.py",
        Some("src/orders/helper.py"),
        true,
        6,
        None,
    );
    assert_eq!(p_res.proof_grade, "TITANIUM");

    let drop_payload = serde_json::json!({
        "tool_name": "Write",
        "tool_input": {
            "file_path": "tests/test_helper.py",
            "content": "def test_empty():\n    assert True\n"
        }
    })
    .to_string();
    let r_drop = run_hook_event(root, "pre-tool", &drop_payload);
    assert_eq!(r_drop.exit_code, 2);
    assert!(
        r_drop.stderr_msg.as_deref().unwrap_or("").contains("REGRESSION_TEST_DROPPED"),
        "{:?}",
        r_drop.stderr_msg
    );
}

#[test]
fn test_treesitter_9_languages_generics_immunity_and_3_tier_scoped_call_graph() {
    use proven::ast_graph::{build_repo_graph_parallel, parse_source_content};

    // 1. 9-language Tree-sitter AST parsing verification (including .tsx JSX & C pointer declarator)
    let py = parse_source_content(
        "class Calculator:\n    def add(\n        self,\n        a: int,\n        b: int,\n    ) -> int:\n        \"\"\"Sum ints.\"\"\"\n        return normalize(a)\n",
        "src/math_ops.py",
        "python",
    );
    assert_eq!(py.classes, vec!["Calculator".to_string()]);
    assert_eq!(py.functions.len(), 1);
    assert_eq!(py.functions[0].name, "Calculator.add");
    assert_eq!(
        py.functions[0].signature,
        "def add(self, a: int, b: int,) -> int"
    );
    assert_eq!(py.functions[0].docstring, "Sum ints.");
    assert!(py.functions[0].calls.contains(&"normalize".to_string()));

    let rs = parse_source_content(
        "use std::collections::HashMap;\npub fn compute_hash<'a>(key: &'a str) -> usize {\n    hash_bytes(key)\n}\n",
        "src/math_ops.rs",
        "rust",
    );
    assert_eq!(rs.functions[0].name, "compute_hash");
    assert!(rs.functions[0].signature.contains("-> usize"));
    assert!(rs.functions[0].calls.contains(&"hash_bytes".to_string()));

    let go = parse_source_content(
        "package billing\nimport \"fmt\"\ntype Ledger struct{}\nfunc (s *Ledger) PostEntry(val int) int {\n    return applyDelta(val)\n}\n",
        "src/math_ops.go",
        "go",
    );
    assert!(go.classes.contains(&"Ledger".to_string()));
    assert_eq!(go.functions[0].name, "Ledger.PostEntry");
    assert!(go.functions[0].calls.contains(&"applyDelta".to_string()));

    let ts = parse_source_content(
        "export const formatPrice = <T>(n: number): string => {\n    return renderTag(n);\n};\n",
        "src/ui.ts",
        "typescript",
    );
    assert_eq!(ts.functions[0].name, "formatPrice");
    assert!(ts.functions[0].calls.contains(&"renderTag".to_string()));

    let tsx = parse_source_content(
        "export function PriceTag(props: { value: number }) {\n    return <span>{formatPrice(props.value)}</span>;\n}\n",
        "src/View.tsx",
        "typescript",
    );
    assert_eq!(tsx.functions[0].name, "PriceTag");
    assert!(tsx.functions[0].calls.contains(&"formatPrice".to_string()));

    let js = parse_source_content(
        "function computeFee(amount) {\n    return roundCents(amount);\n}\n",
        "src/util.js",
        "javascript",
    );
    assert_eq!(js.functions[0].name, "computeFee");
    assert!(js.functions[0].calls.contains(&"roundCents".to_string()));

    let c_parsed = parse_source_content(
        "unsigned int\nfn_hash(const char *s) {\n    return mix_bits(s);\n}\n",
        "src/hash.c",
        "cpp",
    );
    assert_eq!(c_parsed.language, "cpp");
    assert_eq!(c_parsed.functions[0].name, "fn_hash");
    assert!(c_parsed.functions[0].calls.contains(&"mix_bits".to_string()));

    let cpp_parsed = parse_source_content(
        "#include <vector>\nclass Ledger { public: int sumItems(int n) { return addPair(n); } };\n",
        "src/vec.cpp",
        "cpp",
    );
    assert!(cpp_parsed.classes.contains(&"Ledger".to_string()));
    assert_eq!(cpp_parsed.functions[0].name, "Ledger.sumItems");
    assert!(cpp_parsed.functions[0].calls.contains(&"addPair".to_string()));

    let java_parsed = parse_source_content(
        "import java.util.List;\npublic class Tax {\n    public int computeTax(int v) {\n        return scaleRate(v);\n    }\n}\n",
        "src/Tax.java",
        "java",
    );
    assert!(java_parsed.classes.contains(&"Tax".to_string()));
    assert_eq!(java_parsed.functions[0].name, "Tax.computeTax");
    assert!(java_parsed.functions[0].calls.contains(&"scaleRate".to_string()));

    let cs_parsed = parse_source_content(
        "using System;\npublic class Service {\n    public bool CheckLimit(int x) {\n        return VerifyRange(x);\n    }\n}\n",
        "src/Service.cs",
        "csharp",
    );
    assert!(cs_parsed.classes.contains(&"Service".to_string()));
    assert_eq!(cs_parsed.functions[0].name, "Service.CheckLimit");
    assert!(cs_parsed.functions[0].calls.contains(&"VerifyRange".to_string()));

    // 2. AST Generics `<T>` & nested `>>` mutation immunity across Rust/TS/C++/Java/C#
    let rs_gen = r#"pub fn sync_batch<T: Ord>(cache: HashMap< String, Vec< T > >, count: usize) -> bool {
    let _bucket: HashMap< String, Vec< T > > = cache;
    if count >= 10 {
        return true;
    }
    false
}
"#;
    let rs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs_gen,
        Some("src/batch.rs"),
        Some("rust"),
        1,
        7,
        20,
    );
    assert!(!rs_muts.is_empty());
    assert!(
        rs_muts.iter().all(|m| m.line >= 3),
        "Rust `<T>` / `>>` generic lines must never be mutated: {:?}",
        rs_muts
    );

    let ts_gen = r#"export function mergeBuckets<T>(grid: Array< Array< T > >, count: number): boolean {
    const copy: Array< Array< T > > = grid;
    if (count >= 10) {
        return true;
    }
    return copy.length > 0;
}
"#;
    let ts_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        ts_gen,
        Some("src/grid.ts"),
        Some("typescript"),
        1,
        7,
        20,
    );
    assert!(!ts_muts.is_empty());
    assert!(
        ts_muts.iter().all(|m| m.line >= 3),
        "TypeScript `<T>` / `>>` generic lines must never be mutated: {:?}",
        ts_muts
    );

    let cpp_gen = r#"int checkPairs(std::vector< std::pair< int, int > > items, int count) {
    std::vector< std::pair< int, int > > local = items;
    if (count >= 10) {
        return 1;
    }
    return 0;
}
"#;
    let cpp_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        cpp_gen,
        Some("src/pairs.cpp"),
        Some("cpp"),
        1,
        7,
        20,
    );
    assert!(!cpp_muts.is_empty());
    assert!(
        cpp_muts.iter().all(|m| m.line >= 3),
        "C++ `< int, int > >` template lines must never be mutated: {:?}",
        cpp_muts
    );

    let java_gen = r#"public class Registry {
    public boolean hasQuota(Map< String, List< Integer > > table, int count) {
        Map< String, List< Integer > > copy = table;
        if (count >= 10) {
            return true;
        }
        return false;
    }
}
"#;
    let java_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        java_gen,
        Some("src/Registry.java"),
        Some("java"),
        2,
        8,
        20,
    );
    assert!(!java_muts.is_empty());
    assert!(
        java_muts.iter().all(|m| m.line >= 4),
        "Java `< String, List< Integer > >` generic lines must never be mutated: {:?}",
        java_muts
    );

    let cs_gen = r#"public class Store {
    public bool HasQuota(Dictionary< string, List< int > > map, int count) {
        Dictionary< string, List< int > > local = map;
        if (count >= 10) {
            return true;
        }
        return false;
    }
}
"#;
    let cs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        cs_gen,
        Some("src/Store.cs"),
        Some("csharp"),
        2,
        8,
        20,
    );
    assert!(!cs_muts.is_empty());
    assert!(
        cs_muts.iter().all(|m| m.line >= 4),
        "C# `< string, List< int > >` generic lines must never be mutated: {:?}",
        cs_muts
    );

    // 3. 3-Tier Scoped Call-Graph Disambiguation across 3 colliding modules
    let dir = tempdir().unwrap();
    let repo_root = dir.path();
    fs::create_dir_all(repo_root.join("src")).unwrap();

    fs::write(
        repo_root.join("src/ledger.py"),
        "def commit_entry(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/auth.py"),
        "def commit_entry(x: int) -> int:\n    return x + 2\n\ndef rotate_token(x: int) -> int:\n    return commit_entry(x)\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/audit.py"),
        "def commit_entry(x: int) -> int:\n    return x + 3\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/telemetry.py"),
        "def flush_telemetry(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/checkout.py"),
        "from src.ledger import commit_entry\n\ndef checkout_order(x: int) -> int:\n    return commit_entry(x) + flush_telemetry(x)\n",
    )
    .unwrap();
    fs::write(
        repo_root.join("src/orphan.py"),
        "def orphan_caller(x: int) -> int:\n    return commit_entry(x)\n",
    )
    .unwrap();

    let graph = build_repo_graph_parallel(repo_root);
    assert!(graph.nodes.contains_key("FUNC:src/ledger.py::commit_entry"));
    assert!(graph.nodes.contains_key("FUNC:src/auth.py::commit_entry"));
    assert!(graph.nodes.contains_key("FUNC:src/audit.py::commit_entry"));

    let rotate_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:rotate_token" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert_eq!(
        rotate_calls,
        vec!["FUNC:src/auth.py::commit_entry"],
        "Tier 1 intra-file caller must target only src/auth.py::commit_entry"
    );

    let checkout_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:checkout_order" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert!(
        checkout_calls.contains(&"FUNC:src/ledger.py::commit_entry"),
        "Tier 2 explicit import must route checkout_order -> src/ledger.py::commit_entry: {:?}",
        checkout_calls
    );
    assert!(
        checkout_calls.contains(&"FUNC:flush_telemetry"),
        "Tier 3 unique global symbol flush_telemetry must still resolve: {:?}",
        checkout_calls
    );
    assert!(
        !checkout_calls.contains(&"FUNC:src/auth.py::commit_entry")
            && !checkout_calls.contains(&"FUNC:src/audit.py::commit_entry"),
        "Explicitly imported checkout_order must never leak edges to auth/audit: {:?}",
        checkout_calls
    );

    let orphan_calls: Vec<&str> = graph
        .edges
        .iter()
        .filter(|e| e.src == "FUNC:orphan_caller" && e.relation == "calls")
        .map(|e| e.dst.as_str())
        .collect();
    assert!(
        orphan_calls.is_empty(),
        "Ambiguous unimported call in orphan.py must produce zero false edges: {:?}",
        orphan_calls
    );
}

#[test]
fn test_governance_v12_read_spec_cards_bash_nudge_and_role_firewall() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    ProvenConfig::default().save(root).unwrap();
    let _ = install_hooks(root, "all");
    let claude_cfg = fs::read_to_string(root.join(".claude/settings.json")).unwrap();
    assert!(
        claude_cfg.contains("Write|Edit|MultiEdit|Bash"),
        "Claude PostToolUse hook must include Bash matcher: {}",
        claude_cfg
    );
    let cursor_cfg = fs::read_to_string(root.join(".cursor/hooks.json")).unwrap();
    assert!(
        cursor_cfg.contains("afterShellExecution"),
        "Cursor hooks.json must include afterShellExecution: {}",
        cursor_cfg
    );

    // 1. Inline Function Spec Card on Read + offset/limit filtering + SPEC_DRIFT detection
    let pricing_v1 = "def calc_discount(amount: int) -> int:\n    if amount >= 100:\n        return amount - 10\n    return amount\n\ndef calc_tax(amount: int) -> int:\n    if amount > 0:\n        return amount // 10\n    return 0\n";
    fs::write(root.join("src/pricing.py"), pricing_v1).unwrap();
    fs::write(
        root.join("docs/specs/src/pricing.py.spec.md"),
        r#"# Module Spec: `src/pricing.py`
- **Domain**: Pricing rules

## FUNC:calc_discount
- **Signature**: `def calc_discount(amount: int) -> int`
- **Intent**: Apply flat 10 discount at or above 100
- **Inputs**:
  - `amount: int` — order total
- **Output & Errors**:
  - **Returns**: `int` discounted total
- **Guards**: amount >= 100 threshold
- **Constants**: `100`, `10`
- **Side Effects & Invariants**: pure deterministic math
- **Canonical Cases**:
  - `(100) -> 90`
  - `(99) -> 99`

## FUNC:calc_tax
- **Signature**: `def calc_tax(amount: int) -> int`
- **Intent**: Compute 10 percent integer tax
- **Inputs**:
  - `amount: int` — taxable subtotal
- **Output & Errors**:
  - **Returns**: `int` integer tax
- **Guards**: amount > 0
- **Constants**: `10`
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `(50) -> 5`
  - `(0) -> 0`
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_pricing.py"),
        "from src.pricing import calc_discount, calc_tax\n\ndef test_discount():\n    assert calc_discount(100) == 90\n    assert calc_discount(99) == 99\n\ndef test_tax():\n    assert calc_tax(50) == 5\n    assert calc_tax(0) == 0\n",
    )
    .unwrap();

    let proof_disc = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_discount",
        "tests/test_pricing.py",
        Some("src/pricing.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof_disc.proof_grade, "TITANIUM");

    // Read only lines 1..=4 (calc_discount) -> must show calc_discount [TITANIUM] + Canonical Cases and exclude calc_tax
    let read_slice = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "src/pricing.py", "offset": 1, "limit": 4 }
    })
    .to_string();
    let r_slice = run_hook_event(root, "pre-tool", &read_slice);
    assert_eq!(r_slice.exit_code, 0);
    let ctx_slice = r_slice
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(
        ctx_slice.contains("FUNC:calc_discount")
            && ctx_slice.contains("[TITANIUM]")
            && ctx_slice.contains("(100) -> 90"),
        "Read slice must inline full Spec Card for calc_discount: {}",
        ctx_slice
    );
    assert!(
        !ctx_slice.contains("FUNC:calc_tax"),
        "Read slice (L1-L4) must exclude out-of-range FUNC:calc_tax: {}",
        ctx_slice
    );

    // Mutate calc_discount on disk after TITANIUM seal -> Read must immediately flag [SPEC_DRIFT]
    let pricing_drifted = pricing_v1.replace("return amount - 10", "return amount - 15");
    fs::write(root.join("src/pricing.py"), &pricing_drifted).unwrap();
    let post_edit = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_drifted }
    })
    .to_string();
    let _ = run_hook_event(root, "post-tool", &post_edit);

    let r_drift = run_hook_event(root, "pre-tool", &read_slice);
    let ctx_drift = r_drift
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(
        ctx_drift.contains("[SPEC_DRIFT"),
        "Modified function after TITANIUM seal must show [SPEC_DRIFT] on Read: {}",
        ctx_drift
    );

    // 2. Adaptive >5 Function Full-File Read Budget
    let mut many_src = String::new();
    let mut many_spec = String::from("# Module Spec: `src/many.py`\n- **Domain**: Many funcs\n\n");
    for i in 1..=7 {
        many_src.push_str(&format!("def op_{i}(x: int) -> int:\n    if x >= {i}:\n        return x + {i}\n    return 0\n\n"));
        many_spec.push_str(&format!(
            "## FUNC:op_{i}\n- **Signature**: `def op_{i}(x: int) -> int`\n- **Intent**: Operation number {i}\n- **Inputs**:\n  - `x: int` — val\n- **Output & Errors**:\n  - **Returns**: `int`\n- **Guards**: none\n- **Constants**: `{i}`\n- **Side Effects & Invariants**: pure\n- **Canonical Cases**:\n  - `({i}) -> {}`\n\n",
            i * 2
        ));
    }
    fs::write(root.join("src/many.py"), &many_src).unwrap();
    fs::write(root.join("docs/specs/src/many.py.spec.md"), &many_spec).unwrap();
    let read_many = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "src/many.py" }
    })
    .to_string();
    let r_many = run_hook_event(root, "pre-tool", &read_many);
    let ctx_many = r_many
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(
        ctx_many.contains("adaptive budget") && ctx_many.contains("- FUNC:op_1"),
        "Full-file Read on >5 clean functions must use compact 1-line digest: {}",
        ctx_many
    );

    // 3. PostToolUse Bash Test-Runner Nudge (raw pytest -> nudge; proven verify-proof -> silent)
    let bash_pytest = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": "pytest tests/test_pricing.py -q" }
    })
    .to_string();
    let r_nudge = run_hook_event(root, "post-tool", &bash_pytest);
    assert_eq!(r_nudge.exit_code, 0);
    let nudge_ctx = r_nudge
        .stdout_json
        .as_ref()
        .and_then(|v| v["hookSpecificOutput"]["additionalContext"].as_str())
        .unwrap_or("");
    assert!(
        nudge_ctx.contains("PROVEN TEST GOVERNANCE NUDGE")
            && nudge_ctx.contains("FUNC:calc_discount"),
        "Raw pytest after production edit must emit governance nudge: {}",
        nudge_ctx
    );

    let bash_proven = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": "proven verify-proof --target FUNC:calc_discount --test tests/test_pricing.py --mutation-check" }
    })
    .to_string();
    let r_proven_cmd = run_hook_event(root, "post-tool", &bash_proven);
    assert_eq!(r_proven_cmd.exit_code, 0);
    assert!(
        r_proven_cmd.stdout_json.is_none(),
        "Running proven verify-proof directly must not emit redundant nudge: {:?}",
        r_proven_cmd.stdout_json
    );

    // 4. Multi-Agent Role Firewall (architect / coder / verifier_blind / verifier)
    let arch_spec = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": "# spec" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &arch_spec).exit_code, 0);

    let arch_code = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": "def x(): pass\n" }
    })
    .to_string();
    let r_arch_block = run_hook_event(root, "pre-tool", &arch_code);
    assert_eq!(r_arch_block.exit_code, 2);
    assert_eq!(
        r_arch_block.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("ROLE_FIREWALL_VIOLATION")
    );

    let coder_test = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_pricing.py", "content": "assert True\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_test).exit_code, 2);

    let coder_spec = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": "# tamper" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_spec).exit_code, 2);

    let coder_src = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_v1 }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &coder_src).exit_code, 0);

    let blind_read_src = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Read",
        "tool_input": { "file_path": "src/pricing.py" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_read_src).exit_code, 2);

    let blind_read_spec = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Read",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_read_spec).exit_code, 0);

    let blind_write_test = serde_json::json!({
        "agent_role": "verifier_blind",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_new_case.py", "content": "def test_ok(): assert 1 == 1\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &blind_write_test).exit_code, 0);

    let ver_read_src = serde_json::json!({
        "agent_role": "verifier",
        "tool_name": "Read",
        "tool_input": { "file_path": "src/pricing.py" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &ver_read_src).exit_code, 0);

    let ver_write_src = serde_json::json!({
        "agent_role": "verifier",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/pricing.py", "content": pricing_v1 }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &ver_write_src).exit_code, 2);
}

#[test]
fn test_p0_1_role_gated_stop_hook_and_architect_allowlist() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src/billing")).unwrap();

    // High-risk src file with valid spec vs invalid spec
    let src_code = "def charge(amount: int) -> int:\n    if amount <= 0:\n        return 0\n    return amount * 2\n";
    fs::write(root.join("src/billing/pay.py"), src_code).unwrap();
    fs::write(
        root.join("tests/test_pay.py"),
        "from src.billing.pay import charge\n\ndef test_charge():\n    assert charge(0) == 0\n    assert charge(5) == 10\n",
    )
    .unwrap();

    // 1. Expanded architect write allowlist in PreToolUse
    for allowed in [
        "docs/specs/src/billing/pay.py.spec.md",
        "docs/architecture.md",
        "proven.toml",
        ".env.example",
        "services/api/.env.example",
        ".agents/skills/helper/SKILL.md",
        "FACTORY.md",
        "README.md",
    ] {
        let payload = serde_json::json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": allowed, "content": "# doc\n" }
        })
        .to_string();
        assert_eq!(
            run_hook_event(root, "pre-tool", &payload).exit_code,
            0,
            "architect allowlist must allow write to {}",
            allowed
        );
    }
    for denied in ["src/billing/pay.py", "tests/test_pay.py", ".env"] {
        let payload = serde_json::json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": denied, "content": "x = 1\n" }
        })
        .to_string();
        let out = run_hook_event(root, "pre-tool", &payload);
        assert_eq!(out.exit_code, 2, "architect must block write to {}", denied);
        assert_eq!(
            out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("ROLE_FIREWALL_VIOLATION")
        );
    }

    // 2. Write an invalid spec (missing required 8-field sections) -> architect Stop MUST block SPEC_VALIDATION_FAILED
    fs::write(
        root.join("docs/specs/src/billing/pay.py.spec.md"),
        "# Module Spec: `src/billing/pay.py`\n\n## FUNC:charge\n- **Intent**: incomplete\n",
    )
    .unwrap();
    let stop_arch = serde_json::json!({ "agent_role": "architect" }).to_string();
    let r_arch_bad = run_hook_event(root, "stop", &stop_arch);
    assert_eq!(r_arch_bad.exit_code, 2);
    assert_eq!(
        r_arch_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("SPEC_VALIDATION_FAILED")
    );

    // Replace invalid spec by removing it before upserting valid spec -> architect & planner Stop pass even though pay.py is unverified
    fs::remove_file(root.join("docs/specs/src/billing/pay.py.spec.md")).unwrap();
    let up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/pay.py".to_string(),
            symbol: "charge".to_string(),
            domain: Some("Billing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def charge(amount: int) -> int".to_string(),
            intent: "Double positive amount".to_string(),
            inputs: vec!["amount: int".to_string()],
            returns: "int".to_string(),
            raises: Some("none".to_string()),
            guards: vec!["amount <= 0 -> 0".to_string()],
            constants: vec!["2".to_string(), "0".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["charge(5) == 10".to_string(), "charge(0) == 0".to_string()],
            reason: Some("Initial spec".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up["status"], "success", "{}", up);

    let mut st = SessionState::load(root);
    SessionState::push_unique(&mut st.modified_files, "src/billing/pay.py");
    st.save(root).unwrap();

    assert_eq!(run_hook_event(root, "stop", &stop_arch).exit_code, 0);
    let stop_planner = serde_json::json!({ "agent_role": "planner" }).to_string();
    assert_eq!(run_hook_event(root, "stop", &stop_planner).exit_code, 0);

    // 3. coder / worker Stop checks code_guard only (passes without verify-proof, blocks on CODE_GUARD_CATCH)
    let stop_coder = serde_json::json!({ "agent_role": "coder" }).to_string();
    let stop_worker = serde_json::json!({ "agent_role": "worker" }).to_string();
    assert_eq!(
        run_hook_event(root, "stop", &stop_coder).exit_code,
        0,
        "coder Stop must not block on verify-proof when check_code passes"
    );
    assert_eq!(run_hook_event(root, "stop", &stop_worker).exit_code, 0);

    // Introduce AI shortcut (`TODO: implement`) in src -> coder Stop blocks CODE_GUARD_CATCH
    fs::write(
        root.join("src/billing/pay.py"),
        "def charge(amount: int) -> int:\n    # TODO: implement\n    if amount <= 0:\n        return 0\n    return amount * 2\n",
    )
    .unwrap();
    let r_coder_bad = run_hook_event(root, "stop", &stop_coder);
    assert_eq!(r_coder_bad.exit_code, 2);
    assert_eq!(
        r_coder_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("CODE_GUARD_CATCH")
    );
    // Restore clean src
    fs::write(root.join("src/billing/pay.py"), src_code).unwrap();

    // 4. verifier_blind Stop checks assertions & REGRESSION_TEST_DROPPED (does NOT run check_code on src or verify-proof)
    let stop_blind = serde_json::json!({ "agent_role": "verifier_blind" }).to_string();
    SessionState::push_unique(&mut st.modified_files, "tests/test_pay.py");
    st.save(root).unwrap();
    assert_eq!(run_hook_event(root, "stop", &stop_blind).exit_code, 0);

    // Weak test with zero assertions blocks verifier_blind Stop
    fs::write(
        root.join("tests/test_pay.py"),
        "def test_charge_empty():\n    x = 1 + 1\n",
    )
    .unwrap();
    let r_blind_weak = run_hook_event(root, "stop", &stop_blind);
    assert_eq!(r_blind_weak.exit_code, 2);
    assert_eq!(
        r_blind_weak.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("TEST_MISSING_ASSERTIONS")
    );
    // Restore real test
    fs::write(
        root.join("tests/test_pay.py"),
        "from src.billing.pay import charge\n\ndef test_charge():\n    assert charge(0) == 0\n    assert charge(5) == 10\n",
    )
    .unwrap();

    // 5. verifier Stop enforces all 4 gates (including MUTATION_PROOF_REQUIRED and DOCTOR_UNHEALTHY)
    let stop_verifier = serde_json::json!({ "agent_role": "verifier" }).to_string();
    let r_ver_unverified = run_hook_event(root, "stop", &stop_verifier);
    assert_eq!(r_ver_unverified.exit_code, 2);
    assert_eq!(
        r_ver_unverified.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("MUTATION_PROOF_REQUIRED")
    );

    // Verify proof -> verifier Stop still blocks if doctor finds error (e.g. HARDCODED_SECRET_LEAK with Dockerfile)
    let proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:charge",
        "tests/test_pay.py",
        Some("src/billing/pay.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof.proof_grade, "TITANIUM");
    assert_eq!(run_hook_event(root, "stop", &stop_verifier).exit_code, 0);

    // Inject Dockerfile + localhost bind -> verifier Stop blocks DOCTOR_UNHEALTHY even with empty modified_files
    fs::write(
        root.join("Dockerfile"),
        "FROM python:3.12-slim\nEXPOSE 8080\nCMD [\"uvicorn\", \"app:app\", \"--host\", \"127.0.0.1\", \"--port\", \"8080\"]\n",
    )
    .unwrap();
    let mut empty_st = SessionState::load(root);
    empty_st.modified_files.clear();
    empty_st.save(root).unwrap();
    let r_ver_doc = run_hook_event(root, "stop", &stop_verifier);
    assert_eq!(r_ver_doc.exit_code, 2);
    assert_eq!(
        r_ver_doc.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("DOCTOR_UNHEALTHY")
    );
    fs::remove_file(root.join("Dockerfile")).unwrap();

    // 6. Unset / single PROVEN_AGENT_ROLE preserves default single-agent behavior
    fs::write(
        root.join("src/billing/pay.py"),
        "def charge(amount: int) -> int:\n    if amount <= 0:\n        return 0\n    return amount * 2\n\ndef extra_unverified(v: int) -> int:\n    if v <= 0:\n        return 0\n    return v + 1\n",
    )
    .unwrap();
    let mut fresh_st = SessionState::load(root);
    SessionState::push_unique(&mut fresh_st.modified_files, "src/billing/pay.py");
    fresh_st.save(root).unwrap();
    let cli_default_stop = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["hook", "run", "--event", "stop", "--path"])
        .arg(root)
        .args(["--payload", "{}"])
        .env_remove("PROVEN_AGENT_ROLE")
        .output()
        .unwrap();
    assert_eq!(cli_default_stop.status.code(), Some(2));
    let out_def: serde_json::Value = serde_json::from_slice(&cli_default_stop.stdout).unwrap();
    assert_eq!(out_def["code"], "MUTATION_PROOF_REQUIRED");
}

#[test]
fn test_p0_2_web_api_verify_proof_6_hop_and_entry_trap_probe() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/env")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    // 1. 6-hop static chain succeeds (`hop6 -> hop5 -> hop4 -> hop3 -> hop2 -> hop1 -> leaf_calc`),
    //    while unreachable `uncalled_leaf` fails as NONE.
    fs::write(
        root.join("src/chain.py"),
        r#"def leaf_calc(x: int) -> int:
    if x >= 10:
        return x + 5
    return x - 1

def hop1(x: int) -> int:
    return leaf_calc(x)

def hop2(x: int) -> int:
    return hop1(x)

def hop3(x: int) -> int:
    return hop2(x)

def hop4(x: int) -> int:
    return hop3(x)

def hop5(x: int) -> int:
    return hop4(x)

def hop6(x: int) -> int:
    return hop5(x)

def uncalled_leaf(x: int) -> int:
    return x + 1
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_chain.py"),
        "from src.chain import hop6\n\ndef test_hop6():\n    assert hop6(10) == 15\n    assert hop6(9) == 8\n",
    )
    .unwrap();

    let proof6 = MicroMutationGate::verify_proof(
        root,
        "FUNC:leaf_calc",
        "tests/test_chain.py",
        Some("src/chain.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof6.proof_status, "pass", "{}", proof6.message);
    assert_eq!(proof6.proof_grade, "TITANIUM");

    let proof_uncalled = MicroMutationGate::verify_proof(
        root,
        "FUNC:uncalled_leaf",
        "tests/test_chain.py",
        Some("src/chain.py"),
        true,
        6,
        None,
    );
    assert_eq!(proof_uncalled.proof_status, "fail");
    assert_eq!(proof_uncalled.proof_grade, "NONE");

    // 2. Indirect HTTP route dispatch + caught exception returning HTTP 500 without printing __PROVEN_PROBE__
    //    Also tests MutationSandbox copying nested `src/env/settings.py` cleanly!
    fs::write(root.join("src/env/settings.py"), "MIN_PRICE = 1\n").unwrap();
    let api_src = r#"from src.env.settings import MIN_PRICE

def create_item(payload: dict) -> dict:
    price = payload.get("price", 0)
    if price < MIN_PRICE:
        return {"status": 400, "ok": False}
    return {"status": 201, "ok": True}

ROUTES = {"POST /items": create_item}

class FakeTestClient:
    def __init__(self, routes, raise_server_exceptions=False):
        self.routes = routes
        self.raise_server_exceptions = raise_server_exceptions

    def post(self, path, json):
        handler = self.routes["POST " + path]
        try:
            return handler(json)
        except Exception:
            if self.raise_server_exceptions:
                raise
            # Swallow exception and emit HTTP 500 without __PROVEN_PROBE__ in stdout/stderr
            return {"status": 500, "ok": False}
"#;
    fs::write(root.join("src/api.py"), api_src).unwrap();
    fs::write(
        root.join("tests/test_api.py"),
        r#"from src.api import ROUTES, FakeTestClient

client = FakeTestClient(ROUTES, raise_server_exceptions=False)

def test_create_item_endpoint():
    bad = client.post("/items", json={"price": 0})
    assert bad["status"] == 400
    assert bad["ok"] is False
    good = client.post("/items", json={"price": 10})
    assert good["status"] == 201
    assert good["ok"] is True
"#,
    )
    .unwrap();

    let api_proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:create_item",
        "tests/test_api.py",
        Some("src/api.py"),
        true,
        6,
        None,
    );
    assert_eq!(
        api_proof.proof_status, "pass",
        "Entry-trap probe must confirm indirect/HTTP-500-caught handler: {}",
        api_proof.message
    );
    assert_eq!(api_proof.proof_grade, "TITANIUM");
    assert!(
        api_proof.message.contains("entry-trap probe"),
        "{}",
        api_proof.message
    );
    // Live working tree must remain untouched by entry-trap probe
    let disk_after = fs::read_to_string(root.join("src/api.py")).unwrap();
    assert_eq!(disk_after, api_src);
}

#[test]
fn test_p0_3_shared_test_file_breaking_draft_and_direct_spec_post_tool() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    fs::write(
        root.join("src/pricing.py"),
        r#"def calc_discount(price: int) -> int:
    if price >= 100:
        return price - 10
    return price

def calc_tax(price: int) -> int:
    if price <= 0:
        return 0
    return price // 10
"#,
    )
    .unwrap();

    let test_v1 = r#"from src.pricing import calc_discount, calc_tax

def test_calc_discount():
    assert calc_discount(100) == 90
    assert calc_discount(99) == 99

def test_calc_tax():
    assert calc_tax(0) == 0
    assert calc_tax(100) == 10
"#;
    fs::write(root.join("tests/test_pricing.py"), test_v1).unwrap();

    for (sym, sig, ret, g, c, cases) in [
        (
            "calc_discount",
            "def calc_discount(price: int) -> int",
            "int",
            vec!["price >= 100 -> price - 10".to_string()],
            vec!["100".to_string(), "10".to_string()],
            vec!["calc_discount(100) == 90".to_string()],
        ),
        (
            "calc_tax",
            "def calc_tax(price: int) -> int",
            "int",
            vec!["price <= 0 -> 0".to_string()],
            vec!["0".to_string(), "10".to_string()],
            vec!["calc_tax(100) == 10".to_string()],
        ),
    ] {
        let up = upsert_spec(
            root,
            &UpsertSpecRequest {
                source_file: "src/pricing.py".to_string(),
                symbol: sym.to_string(),
                domain: Some("Pricing".to_string()),
                types_and_imports: None,
                module_invariants: None,
                env_keys: Vec::new(),
                signature: sig.to_string(),
                intent: format!("Compute {}", sym),
                inputs: vec!["price: int".to_string()],
                returns: ret.to_string(),
                raises: Some("none".to_string()),
                guards: g,
                constants: c,
                side_effects_and_invariants: "pure".to_string(),
                canonical_cases: cases,
                reason: Some("Initial".to_string()),
                allow_breaking: false,
            },
        );
        assert_eq!(up["status"], "success", "{}", up);
    }

    assert_eq!(
        MicroMutationGate::verify_proof(
            root,
            "FUNC:calc_discount",
            "tests/test_pricing.py",
            Some("src/pricing.py"),
            true,
            6,
            None,
        )
        .proof_grade,
        "TITANIUM"
    );
    assert_eq!(
        MicroMutationGate::verify_proof(
            root,
            "FUNC:calc_tax",
            "tests/test_pricing.py",
            Some("src/pricing.py"),
            true,
            6,
            None,
        )
        .proof_grade,
        "TITANIUM"
    );

    // Architect approves breaking change on calc_discount ONLY (using seat_arch)
    let cli_break = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "architect")
        .env("PROVEN_SEAT_ID", "seat_arch")
        .args([
            "spec",
            "upsert",
            "--file",
            "src/pricing.py",
            "--symbol",
            "calc_discount",
            "--signature",
            "def calc_discount(price: int) -> int",
            "--intent",
            "Compute new discount",
            "--returns",
            "int",
            "--inputs",
            "price: int",
            "--guards",
            "price >= 100 -> price - 20",
            "--constants",
            "100,20",
            "--cases",
            "calc_discount(100) == 80",
            "--allow-breaking",
            "--reason",
            "Increase discount from 10 to 20",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(
        cli_break.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_break.stderr)
    );
    assert!(proven::spec_manager::is_symbol_breaking_draft_on_disk(
        root,
        "src/pricing.py",
        "FUNC:calc_discount"
    ));

    // Different seat (`seat_blind`) edits ONLY `test_calc_discount` in the shared test file
    let test_v2 = r#"from src.pricing import calc_discount, calc_tax

def test_calc_discount():
    assert calc_discount(100) == 80
    assert calc_discount(99) == 99

def test_calc_tax():
    assert calc_tax(0) == 0
    assert calc_tax(100) == 10
"#;
    let pre_edit_shared = serde_json::json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_pricing.py", "content": test_v2 }
    })
    .to_string();
    let cli_pre = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "verifier_blind")
        .env("PROVEN_SEAT_ID", "seat_blind")
        .args(["hook", "run", "--event", "pre-tool", "--path"])
        .arg(root)
        .args(["--payload", &pre_edit_shared])
        .output()
        .unwrap();
    assert_eq!(
        cli_pre.status.code(),
        Some(0),
        "Shared test file sibling calc_tax must NOT cross-lock calc_discount: stdout={} stderr={}",
        String::from_utf8_lossy(&cli_pre.stdout),
        String::from_utf8_lossy(&cli_pre.stderr)
    );

    // Update implementation & test, then verify-proof -> seals TITANIUM_VERIFIED and clears BREAKING_DRAFT
    fs::write(
        root.join("src/pricing.py"),
        r#"def calc_discount(price: int) -> int:
    if price >= 100:
        return price - 20
    return price

def calc_tax(price: int) -> int:
    if price <= 0:
        return 0
    return price // 10
"#,
    )
    .unwrap();
    fs::write(root.join("tests/test_pricing.py"), test_v2).unwrap();

    let post_proof = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_discount",
        "tests/test_pricing.py",
        Some("src/pricing.py"),
        true,
        6,
        None,
    );
    assert_eq!(post_proof.proof_grade, "TITANIUM");
    assert!(
        !proven::spec_manager::is_symbol_breaking_draft_on_disk(
            root,
            "src/pricing.py",
            "FUNC:calc_discount"
        ),
        "verify-proof must clear BREAKING_DRAFT by sealing TITANIUM_VERIFIED"
    );

    // Direct .spec.md edit in PostToolUse: breaking signature change without Breaking Reason blocks BREAKING_SPEC_CHANGE
    let spec_path = root.join("docs/specs/src/pricing.py.spec.md");
    let raw_spec = fs::read_to_string(&spec_path).unwrap();
    let bad_spec = raw_spec.replace(
        "def calc_tax(price: int) -> int",
        "def calc_tax(price: int, rate: int) -> int",
    );
    fs::write(&spec_path, &bad_spec).unwrap();
    let post_bad = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": bad_spec }
    })
    .to_string();
    let out_bad = run_hook_event(root, "post-tool", &post_bad);
    assert_eq!(out_bad.exit_code, 2);
    assert_eq!(
        out_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("BREAKING_SPEC_CHANGE")
    );

    // With `- **Breaking Reason**:`, direct .spec.md edit succeeds and records BREAKING_DRAFT
    let good_spec = bad_spec.replace(
        "## FUNC:calc_tax\n",
        "## FUNC:calc_tax\n- **Breaking Reason**: Add configurable rate\n",
    );
    fs::write(&spec_path, &good_spec).unwrap();
    let post_good = serde_json::json!({
        "agent_role": "architect",
        "tool_name": "Write",
        "tool_input": { "file_path": "docs/specs/src/pricing.py.spec.md", "content": good_spec }
    })
    .to_string();
    let out_good = run_hook_event(root, "post-tool", &post_good);
    assert_eq!(out_good.exit_code, 0);
    assert!(proven::spec_manager::is_symbol_breaking_draft_on_disk(
        root,
        "src/pricing.py",
        "FUNC:calc_tax"
    ));
}

#[test]
fn test_p0_4_proven_state_dir_isolation_per_seat_and_locking() {
    let dir = tempdir().unwrap();
    let workspace = dir.path();
    let repo = workspace.join("deliverable_repo");
    let ext_state = workspace.join("external_proven_state");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(
        repo.join("src/math.py"),
        "def double_pos(x: int) -> int:\n    if x <= 0:\n        return 0\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_math.py"),
        "from src.math import double_pos\n\ndef test_double_pos():\n    assert double_pos(0) == 0\n    assert double_pos(4) == 8\n",
    )
    .unwrap();

    // 1. Run upsert, blueprint, hook, and verify-proof with external PROVEN_STATE_DIR and distinct seats
    let up = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_STATE_DIR", &ext_state)
        .env("PROVEN_AGENT_ROLE", "architect")
        .env("PROVEN_SEAT_ID", "seat_arch")
        .args([
            "spec",
            "upsert",
            "--file",
            "src/math.py",
            "--symbol",
            "double_pos",
            "--signature",
            "def double_pos(x: int) -> int",
            "--intent",
            "Double positive ints",
            "--returns",
            "int",
            "--inputs",
            "x: int",
            "--guards",
            "x <= 0 -> 0",
            "--constants",
            "0,2",
            "--cases",
            "double_pos(4) == 8",
            "--path",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(up.status.success(), "{}", String::from_utf8_lossy(&up.stderr));

    let bp = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_STATE_DIR", &ext_state)
        .env("PROVEN_AGENT_ROLE", "coder")
        .env("PROVEN_SEAT_ID", "seat_coder")
        .args(["blueprint", "--file", "src/math.py", "--path"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(bp.status.success(), "{}", String::from_utf8_lossy(&bp.stderr));

    let vp = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_STATE_DIR", &ext_state)
        .env("PROVEN_AGENT_ROLE", "verifier")
        .env("PROVEN_SEAT_ID", "seat_verifier")
        .args([
            "verify-proof",
            "--target",
            "FUNC:double_pos",
            "--test",
            "tests/test_math.py",
            "--file",
            "src/math.py",
            "--mutation-check",
            "--strict",
            "--path",
        ])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(
        vp.status.success(),
        "verify-proof failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&vp.stdout),
        String::from_utf8_lossy(&vp.stderr)
    );

    // Deliverable repo MUST NOT contain `.proven/` or `docs/specs/`
    assert!(
        !repo.join(".proven").exists(),
        ".proven must NOT be created inside repo when PROVEN_STATE_DIR is set"
    );
    assert!(
        !repo.join("docs/specs").exists(),
        "docs/specs must NOT be created inside repo when PROVEN_STATE_DIR is set"
    );

    // External state MUST contain partitioned seat states, specs, snapshots, test_graph, and verified_targets with ast_sha256
    assert!(ext_state.join("session_state.seat_arch.json").is_file());
    assert!(ext_state.join("session_state.seat_coder.json").is_file());
    assert!(ext_state.join("session_state.seat_verifier.json").is_file());
    assert!(ext_state.join("specs/src/math.py.spec.md").is_file());
    assert!(ext_state.join("specs/.snapshots/src/math.py.jsonl").is_file());
    assert!(ext_state.join("specs/test_graph.json").is_file());

    let coder_st: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(ext_state.join("session_state.seat_coder.json")).unwrap(),
    )
    .unwrap();
    assert!(
        coder_st["blueprinted_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "src/math.py")
    );

    let ver_st: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(ext_state.join("session_state.seat_verifier.json")).unwrap(),
    )
    .unwrap();
    let vt_val = ver_st["verified_targets"]["src/math.py::double_pos"]
        .as_str()
        .unwrap_or("");
    assert!(
        vt_val.starts_with("TITANIUM:") && vt_val.len() > "TITANIUM:".len() + 16,
        "verified_targets must store GRADE:ast_sha256, got `{}`",
        vt_val
    );

    // 2. Without PROVEN_STATE_DIR, ensure_proven_gitignore writes .mutation.lock and session_state*.json
    fs::create_dir_all(repo.join(".proven")).unwrap();
    fs::write(repo.join(".proven/.gitignore"), "ast_index.json\n").unwrap();
    proven::config::ensure_proven_gitignore(&repo);
    let gi = fs::read_to_string(repo.join(".proven/.gitignore")).unwrap();
    assert!(gi.contains(".mutation.lock"), "{}", gi);
    assert!(gi.contains("session_state*.json"), "{}", gi);

    // 3. Concurrent locked writes via atomic_write_locked do not corrupt target file
    let target_file = ext_state.join("concurrent_test.json");
    let repo_ref = &repo;
    std::thread::scope(|s| {
        for i in 0..8 {
            let tf = &target_file;
            s.spawn(move || {
                let body = format!("{{\"worker\": {}}}\n", i);
                proven::config::atomic_write_locked(repo_ref, ".conc_test.lock", tf, &body)
                    .unwrap();
            });
        }
    });
    let final_raw = fs::read_to_string(&target_file).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&final_raw).unwrap();
    assert!(parsed["worker"].as_u64().is_some());
}

#[test]
fn test_p0_5_standardized_proof_grades_and_arena_silver_accepted() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/grades.py"),
        r#"def branchy(a: int, b: int) -> int:
    if a >= 10:
        a = a + 5
    if b <= 0:
        return a - 1
    return a + b

def noop_const(x: int) -> int:
    return x

def multi_op(x: int) -> int:
    if x >= 10:
        return x + 1
    if x >= 5:
        return x + 2
    if x >= 1:
        return x + 3
    return 99
"#,
    )
    .unwrap();

    // 0-kill test on branchy -> BRONZE, proof_status = fail, NOT sealed in test_graph
    fs::write(
        root.join("tests/test_zero_kill.py"),
        "from src.grades import branchy\n\ndef test_zero_kill():\n    assert isinstance(branchy(15, 2), int)\n",
    )
    .unwrap();
    let bronze_zero = MicroMutationGate::verify_proof(
        root,
        "FUNC:branchy",
        "tests/test_zero_kill.py",
        Some("src/grades.py"),
        true,
        4,
        None,
    );
    assert_eq!(bronze_zero.proof_grade, "BRONZE");
    assert_eq!(bronze_zero.proof_status, "fail");
    assert!(load_test_graph_store(root).bindings.is_empty());

    // mutation_check == false on branchy (has mutatable ops) -> BRONZE
    let bronze_nomut = MicroMutationGate::verify_proof(
        root,
        "FUNC:branchy",
        "tests/test_zero_kill.py",
        Some("src/grades.py"),
        false,
        4,
        None,
    );
    assert_eq!(bronze_nomut.proof_grade, "BRONZE");
    assert_eq!(bronze_nomut.proof_status, "fail");

    // 0-mutant function with zero-assertion test -> BRONZE
    fs::write(
        root.join("tests/test_no_assert.py"),
        "from src.grades import noop_const\n\ndef test_noop():\n    noop_const(5)\n",
    )
    .unwrap();
    let bronze_no_assert = MicroMutationGate::verify_proof(
        root,
        "FUNC:noop_const",
        "tests/test_no_assert.py",
        Some("src/grades.py"),
        true,
        4,
        None,
    );
    assert_eq!(bronze_no_assert.proof_grade, "BRONZE");
    assert_eq!(bronze_no_assert.proof_status, "fail");

    // SILVER with <= 1 surviving mutant: blocks Stop on run_count == 1, passes Stop on run_count >= 2
    fs::create_dir_all(root.join("src/billing")).unwrap();
    fs::write(
        root.join("src/billing/silver_one.py"),
        "def calc_silver(a: int, b: int) -> int:\n    if a >= 10:\n        return a + 5\n    return b\n",
    )
    .unwrap();
    let up_s = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/billing/silver_one.py".to_string(),
            symbol: "calc_silver".to_string(),
            domain: Some("Billing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def calc_silver(a: int, b: int) -> int".to_string(),
            intent: "Add bonus above threshold".to_string(),
            inputs: vec!["a: int".to_string(), "b: int".to_string()],
            returns: "int".to_string(),
            raises: Some("none".to_string()),
            guards: vec!["a >= 10 -> a + 5".to_string()],
            constants: vec!["10".to_string(), "5".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["calc_silver(5, 2) == 2".to_string()],
            reason: Some("Initial spec".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up_s["status"], "success", "{}", up_s);
    fs::write(
        root.join("tests/test_partial_silver.py"),
        "from src.billing.silver_one import calc_silver\n\ndef test_partial():\n    assert calc_silver(5, 2) == 2\n",
    )
    .unwrap();
    let s1 = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_silver",
        "tests/test_partial_silver.py",
        Some("src/billing/silver_one.py"),
        true,
        2,
        None,
    );
    assert_eq!(s1.proof_grade, "SILVER", "{}", s1.message);
    assert_eq!(s1.proof_status, "pass");

    let mut st = SessionState::load(root);
    SessionState::push_unique(&mut st.modified_files, "src/billing/silver_one.py");
    st.save(root).unwrap();
    let stop_payload = serde_json::json!({ "agent_role": "verifier" }).to_string();
    // run_count == 1 and score 0.50 (< 0.80) -> Stop blocks!
    let stop_1 = run_hook_event(root, "stop", &stop_payload);
    assert_eq!(stop_1.exit_code, 2, "{:?}", stop_1.stdout_json);
    assert_eq!(
        stop_1.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("MUTATION_PROOF_REQUIRED"),
        "{:?}",
        stop_1.stdout_json
    );

    // 2nd run increments run_count to 2 -> qualifying SILVER (<=1 survivor & run_count >= 2) passes Stop!
    let s2 = MicroMutationGate::verify_proof(
        root,
        "FUNC:calc_silver",
        "tests/test_partial_silver.py",
        Some("src/billing/silver_one.py"),
        true,
        2,
        None,
    );
    assert_eq!(s2.proof_grade, "SILVER");
    let store_after = load_test_graph_store(root);
    assert_eq!(store_after.bindings[0].run_count, 2);
    let stop_2 = run_hook_event(root, "stop", &stop_payload);
    assert_eq!(stop_2.exit_code, 0, "{:?}", stop_2.stderr_msg);

    // Arena round 2 with qualifying SILVER -> SILVER_ACCEPTED without pinning VULNERABILITY
    let arena_res = TriAgentArena::referee_round(
        root,
        "FUNC:calc_silver",
        "tests/test_partial_silver.py",
        2,
        None,
    );
    assert_eq!(arena_res.stop_condition, "SILVER_ACCEPTED");
    let pinned = GraphMemoryManager::get_pinned_lessons(root, Some("FUNC:calc_silver"));
    assert!(
        !pinned.iter().any(|l| l.failure_mode == "VULNERABILITY"),
        "SILVER_ACCEPTED must not pin VULNERABILITY: {:?}",
        pinned
    );

    // >= 80% SILVER (e.g., 4/5 killed) passes Stop immediately even on 1st run
    let dir2 = tempdir().unwrap();
    let root2 = dir2.path();
    fs::create_dir_all(root2.join("src/billing")).unwrap();
    fs::create_dir_all(root2.join("tests")).unwrap();
    fs::write(
        root2.join("src/billing/high_silver.py"),
        r#"def score_tier(x: int) -> int:
    if x >= 10:
        return x + 1
    if x >= 5:
        return x + 2
    return 0
"#,
    )
    .unwrap();
    let up_s80 = upsert_spec(
        root2,
        &UpsertSpecRequest {
            source_file: "src/billing/high_silver.py".to_string(),
            symbol: "score_tier".to_string(),
            domain: Some("Billing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def score_tier(x: int) -> int".to_string(),
            intent: "Compute score tier".to_string(),
            inputs: vec!["x: int".to_string()],
            returns: "int".to_string(),
            raises: Some("none".to_string()),
            guards: vec!["x >= 10 -> x + 1".to_string(), "x >= 5 -> x + 2".to_string()],
            constants: vec!["10".to_string(), "5".to_string(), "1".to_string(), "2".to_string(), "0".to_string()],
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["score_tier(11) == 12".to_string()],
            reason: Some("Initial spec".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up_s80["status"], "success", "{}", up_s80);
    fs::write(
        root2.join("tests/test_high_silver.py"),
        "from src.billing.high_silver import score_tier\n\ndef test_high_silver():\n    assert score_tier(11) == 12\n    assert score_tier(5) == 7\n",
    )
    .unwrap();
    let s80 = MicroMutationGate::verify_proof(
        root2,
        "FUNC:score_tier",
        "tests/test_high_silver.py",
        Some("src/billing/high_silver.py"),
        true,
        5,
        None,
    );
    assert_eq!(s80.proof_grade, "SILVER", "{}", s80.message);
    assert!(s80.mutation_proof.as_ref().unwrap().mutation_score >= 0.80);
    let mut st2 = SessionState::load(root2);
    SessionState::push_unique(&mut st2.modified_files, "src/billing/high_silver.py");
    st2.save(root2).unwrap();
    let stop_80 = run_hook_event(root2, "stop", &stop_payload);
    assert_eq!(stop_80.exit_code, 0, "{:?} | s80={:?}", stop_80, s80);
}

#[test]
fn test_p0_6_hard_role_enforcement_bash_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    fs::write(
        root.join("src/app.py"),
        "def calc(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_app.py"),
        "from src.app import calc\n\ndef test_calc():\n    assert calc(1) == 2\n",
    )
    .unwrap();

    // 1. Bash firewall for verifier_blind via CLI subprocess (including flag-bypass variants)
    for cmd in [
        "cat src/app.py",
        "cat -n src/app.py",
        "Get-Content src/app.py",
        "Get-Content -Path src/app.py",
        "Select-String -Pattern calc src/app.py",
        "Select-String -Path src/app.py -Pattern SECRET",
        "rg def src/",
        "echo x | rg -f src/app.py",
        "echo x | grep -n SECRET src/app.py",
        "git show HEAD:src/app.py",
        "python -c \"print(open('src/app.py').read())\"",
    ] {
        let p = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        })
        .to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_proven"))
            .env("PROVEN_AGENT_ROLE", "verifier_blind")
            .args(["hook", "run", "--event", "pre-tool", "--path"])
            .arg(root)
            .args(["--payload", &p])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "must block `{}`", cmd);
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["code"], "ROLE_FIREWALL_VIOLATION", "for `{}`: {}", cmd, j);
    }

    for allowed_cmd in ["cat tests/test_app.py", "pytest tests/test_app.py -q"] {
        let p = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": allowed_cmd }
        })
        .to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_proven"))
            .env("PROVEN_AGENT_ROLE", "verifier_blind")
            .args(["hook", "run", "--event", "pre-tool", "--path"])
            .arg(root)
            .args(["--payload", &p])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "must allow `{}`", allowed_cmd);
    }

    // 2. CLI role enforcement: coder blocked on spec upsert, doctor migrate/archive, test unbind
    let coder_upsert = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "coder")
        .args([
            "spec",
            "upsert",
            "--file",
            "src/app.py",
            "--symbol",
            "calc",
            "--signature",
            "def calc(x: int) -> int",
            "--intent",
            "inc",
            "--returns",
            "int",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    let up_json: serde_json::Value = serde_json::from_slice(&coder_upsert.stdout).unwrap();
    assert_eq!(up_json["status"], "error", "{}", up_json);
    assert_eq!(up_json["code"], "ROLE_FIREWALL_VIOLATION");

    let coder_migrate = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "coder")
        .args([
            "doctor",
            "migrate",
            "--from",
            "src/app.py::FUNC:calc",
            "--to",
            "src/app.py::FUNC:calc2",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(!coder_migrate.status.success());
    let mig_json: serde_json::Value = serde_json::from_slice(&coder_migrate.stdout).unwrap();
    assert_eq!(mig_json["code"], "ROLE_FIREWALL_VIOLATION");

    let coder_unbind = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "worker")
        .args([
            "test",
            "unbind",
            "--target",
            "FUNC:calc",
            "--test",
            "tests/test_app.py",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    let unbind_json: serde_json::Value = serde_json::from_slice(&coder_unbind.stdout).unwrap();
    assert_eq!(unbind_json["code"], "ROLE_FIREWALL_VIOLATION");

    // 3. CLI `proven context` forces blind_mode=true when PROVEN_AGENT_ROLE=verifier_blind
    let blind_cli_ctx = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "verifier_blind")
        .args([
            "context",
            "--target",
            "FUNC:calc",
            "--file",
            "src/app.py",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert!(blind_cli_ctx.status.success());
    let ctx_json: serde_json::Value = serde_json::from_slice(&blind_cli_ctx.stdout).unwrap();
    assert_eq!(ctx_json["blind_mode"], true);
    assert_eq!(ctx_json["source_code"], "");

    // 4. Live MCP subprocess under PROVEN_AGENT_ROLE=verifier_blind cannot escalate via payload `agent_role`
    let mut child = Command::new(env!("CARGO_BIN_EXE_proven"))
        .env("PROVEN_AGENT_ROLE", "verifier_blind")
        .args(["mcp", "serve", "--path"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = format!(
            "{}\n{}\n",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "proven_scoped_context",
                    "arguments": {
                        "agent_role": "architect",
                        "target": "FUNC:calc",
                        "file": "src/app.py",
                        "blind": false
                    }
                }
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "proven_spec_upsert",
                    "arguments": {
                        "agent_role": "architect",
                        "source_file": "src/app.py",
                        "symbol": "calc",
                        "signature": "def calc(x: int) -> int",
                        "intent": "inc",
                        "returns": "int"
                    }
                }
            })
        );
        stdin.write_all(reqs.as_bytes()).unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let stdout_s = String::from_utf8_lossy(&mcp_out.stdout);
    let lines: Vec<serde_json::Value> = stdout_s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let inner1: serde_json::Value =
        serde_json::from_str(lines[0]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner1["blind_mode"], true);
    assert_eq!(inner1["source_code"], "");
    assert_eq!(lines[1]["result"]["isError"], true);
    let inner2: serde_json::Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner2["code"], "ROLE_FIREWALL_VIOLATION");
}

#[test]
fn test_p1_7_ast_parser_upgrades_and_index_invalidation() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();

    // 1. Python decorated_definition, async def -> ReturnType, Depends(...), Pydantic BaseModel fields
    let py_api = r#"from pydantic import BaseModel
from src.deps import get_db

class ItemIn(BaseModel):
    name: str
    price: float

class ItemOut(BaseModel):
    id: int

@app.post("/items")
async def create_item(req: ItemIn, db = Depends(get_db)) -> ItemOut:
    return ItemOut(id=1)
"#;
    fs::write(root.join("src/deps.py"), "def get_db():\n    return None\n").unwrap();
    fs::write(root.join("src/routes.py"), py_api).unwrap();

    let parsed_py = parse_source_content(py_api, "src/routes.py", "python");
    let create_fn = parsed_py
        .functions
        .iter()
        .find(|f| f.name == "create_item")
        .unwrap();
    assert!(
        create_fn.signature.starts_with("async def create_item(")
            && create_fn.signature.ends_with("-> ItemOut"),
        "signature={}",
        create_fn.signature
    );
    assert_eq!(create_fn.start, 12, "start line must point to async def");
    assert!(create_fn.calls.iter().any(|c| c.contains("post")), "{:?}", create_fn.calls);
    assert!(create_fn.calls.iter().any(|c| c == "get_db"), "{:?}", create_fn.calls);
    assert!(create_fn.uses.iter().any(|u| u == "ItemIn"), "{:?}", create_fn.uses);
    assert!(create_fn.uses.iter().any(|u| u == "ItemOut"), "{:?}", create_fn.uses);

    // 2. Brace languages: TS constructor, interface fields, route callbacks (TS/Go/Rust)
    let ts_src = r#"export interface OrderReq {
    id: string;
    total: number;
}
export class Svc {
    constructor(seed: number) {}
    compute(v: number): number { return v + 1; }
}
app.get("/health", (req, res) => {
    return res.status(200);
});
"#;
    fs::write(root.join("src/service.ts"), ts_src).unwrap();
    let parsed_ts = parse_source_content(ts_src, "src/service.ts", "typescript");
    let ts_names: Vec<&str> = parsed_ts.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(ts_names.contains(&"Svc.constructor"), "{:?}", ts_names);
    assert!(ts_names.contains(&"Svc.compute"), "{:?}", ts_names);
    assert!(ts_names.contains(&"route:GET:/health"), "{:?}", ts_names);

    let go_src = r#"package main
func handlePay() {}
func register(mux *Mux) {
    mux.HandleFunc("/pay", handlePay)
}
"#;
    let parsed_go = parse_source_content(go_src, "src/main.go", "go");
    let reg_fn = parsed_go
        .functions
        .iter()
        .find(|f| f.name == "register")
        .unwrap();
    assert!(reg_fn.calls.contains(&"handlePay".to_string()), "{:?}", reg_fn.calls);

    let rs_src = r#"pub struct Item { pub id: u64 }
pub fn list_items() {}
pub fn router() {
    Router::new().route("/items", get(list_items));
}
"#;
    let parsed_rs = parse_source_content(rs_src, "src/lib.rs", "rust");
    let router_fn = parsed_rs
        .functions
        .iter()
        .find(|f| f.name == "router")
        .unwrap();
    assert!(
        router_fn.calls.contains(&"list_items".to_string()),
        "{:?}",
        router_fn.calls
    );

    // 3. Graph: Pydantic/TS interface field summaries + File --(imports)--> File + ast_index.json mtime/len invalidation
    let graph = build_repo_graph_parallel(root);
    let item_in_node = graph.nodes.get("CLASS:ItemIn").unwrap();
    assert!(
        item_in_node
            .signature
            .as_deref()
            .unwrap_or("")
            .starts_with("fields: "),
        "{:?}",
        item_in_node.signature
    );
    let order_req_node = graph.nodes.get("CLASS:OrderReq").unwrap();
    assert!(
        order_req_node
            .signature
            .as_deref()
            .unwrap_or("")
            .starts_with("fields: "),
        "{:?}",
        order_req_node.signature
    );
    assert!(
        graph.edges.iter().any(|e| {
            e.src == "FILE:src/routes.py"
                && e.dst == "FILE:src/deps.py"
                && e.relation == "imports"
        }),
        "Expected File --(imports)--> File edge, got {:?}",
        graph.edges
    );

    // Populate ast_index.json via extract_scoped_context
    let _ = extract_scoped_context(root, Some("FUNC:create_item"), None, false);
    let idx_raw = fs::read_to_string(root.join(".proven/ast_index.json")).unwrap();
    let idx_json: serde_json::Value = serde_json::from_str(&idx_raw).unwrap();
    assert_eq!(idx_json["schema_version"], "1.1");
    assert!(idx_json["files"]["src/deps.py"]["mtime_ns"].as_u64().is_some());
    assert!(idx_json["files"]["src/deps.py"]["len"].as_u64().is_some());

    // Modify src/deps.py (changes len & mtime) -> cache invalidates and resolves newly added `fresh_dep_helper`
    fs::write(
        root.join("src/deps.py"),
        "def get_db():\n    return None\n\ndef fresh_dep_helper():\n    return 42\n",
    )
    .unwrap();
    let ctx_new = extract_scoped_context(root, Some("FUNC:fresh_dep_helper"), None, false);
    assert_eq!(ctx_new.status, "success");
    assert_eq!(ctx_new.source_file, "src/deps.py");

    // 4. Pass 2 class-qualified matching: FUNC:ClassA.process must NOT match ClassB.process
    fs::write(
        root.join("src/classes.py"),
        "class ClassB:\n    def process(self) -> int:\n        return 1\n",
    )
    .unwrap();
    let parsed_cls = parse_source_content(
        &fs::read_to_string(root.join("src/classes.py")).unwrap(),
        "src/classes.py",
        "python",
    );
    assert!(
        proven::ast_graph::find_matching_function(&parsed_cls.functions, "FUNC:ClassA.process")
            .is_none(),
        "ClassA.process must never match ClassB.process"
    );
    assert!(
        proven::ast_graph::find_matching_function(&parsed_cls.functions, "FUNC:ClassB.process")
            .is_some()
    );
}

#[test]
fn test_p1_8_unverified_business_rule_http_status_and_spec_fields() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("docs/specs/src")).unwrap();

    fs::write(
        root.join("src/http_svc.py"),
        r#"def handle_order(valid: bool, tier: int) -> int:
    if not valid:
        raise HTTPException(status_code=404, detail="not found")
    if tier == 2:
        return JSONResponse({"ok": True}, status_code=201)
    return 422
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/magic_svc.py"),
        "def bad_fee(x: float) -> float:\n    return x * 0.777\n",
    )
    .unwrap();

    // Spec puts `2` in guards and `422` in returns -> check_code must NOT flag 404, 201, 2, or 422
    let up = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/http_svc.py".to_string(),
            symbol: "handle_order".to_string(),
            domain: Some("HTTP".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def handle_order(valid: bool, tier: int) -> int".to_string(),
            intent: "Handle order".to_string(),
            inputs: vec!["valid: bool".to_string(), "tier: int".to_string()],
            returns: "int (422 fallback)".to_string(),
            raises: Some("HTTPException(404)".to_string()),
            guards: vec!["not valid -> 404".to_string(), "tier == 2 -> 201".to_string()],
            constants: Vec::new(),
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["handle_order(True, 2) -> 201".to_string()],
            reason: Some("Spec fields verify literals".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up["status"], "success", "{}", up);

    let rep_ok = check_code_files(root, &["src/http_svc.py".to_string()]);
    assert!(
        rep_ok.passed && rep_ok.unverified_business_rules.is_empty(),
        "HTTP statuses & spec fields must not trigger false positives: {:?}",
        rep_ok
    );

    let up_magic = upsert_spec(
        root,
        &UpsertSpecRequest {
            source_file: "src/magic_svc.py".to_string(),
            symbol: "bad_fee".to_string(),
            domain: Some("Pricing".to_string()),
            types_and_imports: None,
            module_invariants: None,
            env_keys: Vec::new(),
            signature: "def bad_fee(x: float) -> float".to_string(),
            intent: "Compute fee".to_string(),
            inputs: vec!["x: float".to_string()],
            returns: "float".to_string(),
            raises: Some("none".to_string()),
            guards: vec!["none".to_string()],
            constants: Vec::new(),
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["bad_fee(10.0) -> 2.0".to_string()],
            reason: Some("Spec omits 0.777 constant".to_string()),
            allow_breaking: false,
        },
    );
    assert_eq!(up_magic["status"], "success", "{}", up_magic);

    let rep_bad = check_code_files(root, &["src/magic_svc.py".to_string()]);
    assert!(
        rep_bad
            .unverified_business_rules
            .iter()
            .any(|u| u.contains("0.777")),
        "Undocumented business rule 0.777 must still be flagged: {:?}",
        rep_bad
    );
}

#[test]
fn test_p1_9_audit_ledger_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/payment")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/payment/bill.py"),
        "def pay(x: int) -> int:\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_bill.py"),
        "from src.payment.bill import pay\n\ndef test_pay():\n    assert pay(3) == 6\n",
    )
    .unwrap();

    // 1. ColdWriteBounce -> COLD_WRITE_BOUNCE
    let write_cold = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "src/payment/bill.py", "content": "def pay(x): return x\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &write_cold).exit_code, 2);

    // 2. Role block -> ROLE_FIREWALL_VIOLATION
    let bad_role = serde_json::json!({
        "agent_role": "coder",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_bill.py", "content": "assert True\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(root, "pre-tool", &bad_role).exit_code, 2);

    // 3. Mutation proof -> MUTATION_PROOF_RECORDED
    let _ = MicroMutationGate::verify_proof(
        root,
        "FUNC:pay",
        "tests/test_bill.py",
        Some("src/payment/bill.py"),
        true,
        4,
        None,
    );

    // 4. Check JSONL ledger & CLI `proven audit list` / `proven audit report --markdown --out`
    let ledger = root.join(".proven/audit_events.jsonl");
    assert!(ledger.is_file());
    let list_out = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["audit", "list", "--role", "coder", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["count"], 2);

    let report_path = root.join("audit_summary.md");
    let rep_out = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["audit", "report", "--markdown", "--out"])
        .arg(&report_path)
        .args(["--path"])
        .arg(root)
        .output()
        .unwrap();
    assert!(rep_out.status.success());
    let md = fs::read_to_string(&report_path).unwrap();
    assert!(md.starts_with("# Governance & Mutation Proof Summary"), "{}", md);
    assert!(md.contains("COLD_WRITE_BOUNCE"), "{}", md);
    assert!(md.contains("ROLE_FIREWALL_VIOLATION"), "{}", md);
    assert!(md.contains("MUTATION_PROOF_RECORDED"), "{}", md);
    assert!(md.contains("TITANIUM"), "{}", md);

    // 5. MCP tool `proven_audit_report`
    let (mcp_rep, mcp_err) = dispatch_mcp_tool(
        root,
        "proven_audit_report",
        &serde_json::json!({ "markdown": true }),
    );
    assert!(!mcp_err);
    assert!(mcp_rep["events_count"].as_u64().unwrap_or(0) >= 3);
    assert!(
        mcp_rep["markdown"]
            .as_str()
            .unwrap_or("")
            .starts_with("# Governance & Mutation Proof Summary")
    );
}

#[test]
fn test_p1_10_doctor_container_health_checks_cli_and_mcp() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("templates")).unwrap();

    fs::write(
        root.join("Dockerfile"),
        "FROM python:3.12-slim\nEXPOSE 8080\nENV PORT=3000\nCMD [\"uvicorn\", \"src.srv:app\", \"--host\", \"localhost\", \"--port\", \"9000\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("src/srv.py"),
        "import uvicorn\nGH_TOKEN = \"ghp_abcdefghijklmnopqrstuvwxyz123456\"\nAWS_KEY = \"AKIAIOSFODNN7REALKEY1\"\n\ndef run():\n    uvicorn.run(app, host=\"127.0.0.1\", port=5000)\n",
    )
    .unwrap();
    fs::write(
        root.join("templates/index.html"),
        "<link rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css\">\n",
    )
    .unwrap();

    let cli_doc = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["doctor", "--container", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert!(!cli_doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&cli_doc.stdout).unwrap();
    let codes: Vec<&str> = doc_json["issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["code"].as_str())
        .collect();
    assert!(codes.contains(&"CONTAINER_LOCALHOST_BIND"), "{:?}", codes);
    assert!(codes.contains(&"CONTAINER_PORT_MISMATCH"), "{:?}", codes);
    assert!(codes.contains(&"EXTERNAL_CDN_ASSET"), "{:?}", codes);
    assert!(codes.contains(&"HARDCODED_SECRET_LEAK"), "{:?}", codes);

    // Clean configuration -> 0 container errors
    fs::write(
        root.join("Dockerfile"),
        "FROM python:3.12-slim\nEXPOSE 8080\nENV PORT=8080\nCMD [\"uvicorn\", \"src.srv:app\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("src/srv.py"),
        "import os, uvicorn\n\ndef run():\n    uvicorn.run(app, host=\"0.0.0.0\", port=int(os.environ.get(\"PORT\", 8080)))\n",
    )
    .unwrap();
    fs::write(
        root.join("templates/index.html"),
        "<link rel=\"stylesheet\" href=\"/static/app.css\">\n",
    )
    .unwrap();

    let (mcp_doc, mcp_err) = dispatch_mcp_tool(
        root,
        "proven_doctor",
        &serde_json::json!({ "action": "audit", "container": true }),
    );
    assert!(!mcp_err, "{}", mcp_doc);
    assert_eq!(mcp_doc["error_count"], 0);
}

#[test]
fn test_p1_11_crlf_paths_noisy_dirs_scan_and_toml_warnings() {
    // 1. normalized_ast_sha256 invariant to CRLF, comments, and formatting
    let lf_src = "def add(x: int) -> int:\n    # doc note\n    return x + 1\n";
    let crlf_src = "def add(x: int) -> int:\r\n    # different comment\r\n\r\n    return x + 1\r\n";
    assert_eq!(
        proven::config::normalized_ast_sha256(lf_src, "python"),
        proven::config::normalized_ast_sha256(crlf_src, "python")
    );

    // 2. is_noisy_dir preserves nested `src/env` and `internal/build`, skips root `env` and `build`
    assert!(is_noisy_dir("env", "env"));
    assert!(is_noisy_dir("build", "build"));
    assert!(!is_noisy_dir("env", "src/env"));
    assert!(!is_noisy_dir("build", "internal/build"));
    assert!(!is_noisy_dir("dist", "app/dist"));

    // 3. sanitize_repo_relative_path accepts absolute paths inside repo including non-existent nested dirs
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/env")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    let new_abs = root.join("src/new_pkg/sub_mod.py");
    let sanitized = sanitize_repo_relative_path(root, &new_abs.to_string_lossy());
    assert_eq!(sanitized.as_deref(), Some("src/new_pkg/sub_mod.py"));
    assert!(sanitize_repo_relative_path(root, "../escape.py").is_none());

    // 4. CRLF test_file_sha256 parity + repo without `main` branch + verified fn filtered from `proven scan` + invalid proven.toml warning
    fs::write(root.join("proven.toml"), "[gate\nbroken_toml = ").unwrap();
    fs::write(
        root.join("src/env/cfg.py"),
        "def load_port() -> int:\n    return 8080\n",
    )
    .unwrap();
    let lf_test = "from src.env.cfg import load_port\n\ndef test_port():\n    assert load_port() == 8080\n";
    fs::write(root.join("tests/test_cfg.py"), lf_test).unwrap();

    assert_eq!(
        MicroMutationGate::verify_proof(
            root,
            "FUNC:load_port",
            "tests/test_cfg.py",
            Some("src/env/cfg.py"),
            true,
            4,
            None,
        )
        .proof_grade,
        "TITANIUM"
    );
    let h_lf = load_test_graph_store(root).bindings[0]
        .test_file_sha256
        .clone();

    // Rewrite test file with CRLF -> verify_proof updates binding with identical test_file_sha256
    fs::write(root.join("tests/test_cfg.py"), lf_test.replace('\n', "\r\n")).unwrap();
    let _ = MicroMutationGate::verify_proof(
        root,
        "FUNC:load_port",
        "tests/test_cfg.py",
        Some("src/env/cfg.py"),
        true,
        4,
        None,
    );
    let h_crlf = load_test_graph_store(root).bindings[0]
        .test_file_sha256
        .clone();
    assert_eq!(h_lf, h_crlf, "test_file_sha256 must normalize CRLF -> LF");

    // Also add a function certified ONLY in SessionState.verified_targets using non-FUNC: `<rel>::<fn_name>` key
    let session_only_src = "def helper_session(x: int) -> int:\n    return x + 1\n";
    fs::write(root.join("src/env/session_only.py"), session_only_src).unwrap();
    let sess_hash = proven::config::normalized_ast_sha256(session_only_src.trim_end(), "python");
    let mut sess_st = SessionState::load(root);
    sess_st.verified_targets.insert(
        "src/env/session_only.py::helper_session".to_string(),
        format!("TITANIUM:{}", sess_hash),
    );
    sess_st.save(root).unwrap();

    // Initialize git repo on `trunk` branch (no `main` branch!)
    let _ = Command::new("git")
        .args(["init", "-b", "trunk"])
        .current_dir(root)
        .output();
    let _ = Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(root)
        .output();
    let _ = Command::new("git")
        .args(["config", "user.name", "Tester"])
        .current_dir(root)
        .output();
    let _ = Command::new("git")
        .args(["add", "."])
        .current_dir(root)
        .output();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(root)
        .output();

    let scan_res = scan_repository_changes_with_options(root, "main", "HEAD", true);
    assert_eq!(scan_res["status"], "success", "{}", scan_res);
    let missing = scan_res["missing_coverage"].as_array().unwrap();
    assert!(
        !missing.iter().any(|m| m["symbol"] == "FUNC:load_port"),
        "Verified function matching ast_sha256 must be excluded from missing_coverage: {:?}",
        missing
    );
    assert!(
        !missing.iter().any(|m| m["symbol"] == "FUNC:helper_session"),
        "Function certified in SessionState.verified_targets (`<rel>::<fn_name>`) must be excluded from missing_coverage: {:?}",
        missing
    );
    let fan_tasks = scan_res["fan_out_tasks"].as_array().unwrap();
    assert!(
        !fan_tasks
            .iter()
            .any(|t| t["target_id"] == "FUNC:helper_session"),
        "Function certified in SessionState.verified_targets (`<rel>::<fn_name>`) must be excluded from fan_out_tasks: {:?}",
        fan_tasks
    );
    let warnings = scan_res["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("INVALID_PROVEN_TOML")),
        "Invalid proven.toml must emit INVALID_PROVEN_TOML warning: {:?}",
        warnings
    );
}

#[test]
fn test_p1_12_predict_impact_direction_graph_rag_prompt_and_strict_flags() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/leaf.py"),
        "def leaf_compute(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 3\n",
    )
    .unwrap();
    fs::write(
        root.join("src/service.py"),
        "from src.leaf import leaf_compute\n\ndef service_process(x: int) -> int:\n    return leaf_compute(x) + 1\n",
    )
    .unwrap();
    fs::write(
        root.join("src/api.py"),
        "from src.service import service_process\n\ndef api_handler(x: int) -> int:\n    return service_process(x)\n",
    )
    .unwrap();

    // 1. predict_impact traverses incoming dependency edges (callers), NOT defines/metadata or callees
    let impact = CodeGraphRAG::predict_impact(root, "FUNC:leaf_compute", "deterministic");
    let direct_syms: Vec<&str> = impact
        .direct_dependents
        .iter()
        .map(|d| d.symbol.as_str())
        .collect();
    let latent_syms: Vec<&str> = impact
        .latent_risk_candidates
        .iter()
        .map(|d| d.symbol.as_str())
        .collect();
    assert!(
        direct_syms.contains(&"FUNC:service_process"),
        "Expected incoming caller FUNC:service_process in direct_dependents: {:?}",
        direct_syms
    );
    assert!(
        !direct_syms.iter().any(|s| s.starts_with("FILE:")),
        "FILE defines edges must be excluded from direct_dependents: {:?}",
        direct_syms
    );
    assert!(
        latent_syms.contains(&"FUNC:api_handler"),
        "Expected 2-hop incoming caller FUNC:api_handler in latent_risk_candidates: {:?}",
        latent_syms
    );

    // 2. graph_rag_prompt includes callers, callees, and 2-hop neighbors within 120-token budget
    let ctx = extract_scoped_context(root, Some("FUNC:service_process"), Some("src/service.py"), true);
    let prompt = ctx.graph_rag_prompt.as_deref().unwrap_or("");
    assert!(prompt.contains("api_handler"), "prompt={}", prompt);
    assert!(prompt.contains("leaf_compute"), "prompt={}", prompt);
    assert!(prompt.len() <= 480, "prompt exceeded 120-token (~480 char) budget: {}", prompt.len());

    // 3. CLI `--strict` / `--fail-on-error` on `check-code` and `verify-proof`
    fs::write(
        root.join("src/bad_code.py"),
        "def magic_calc(x: int) -> float:\n    # TODO: implement magic\n    return x * 0.137\n",
    )
    .unwrap();
    let check_nonstrict = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["check-code", "--files", "src/bad_code.py", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(check_nonstrict.status.code(), Some(0));

    let check_strict = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args(["check-code", "--files", "src/bad_code.py", "--strict", "--json", "--path"])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(check_strict.status.code(), Some(1));

    fs::write(
        root.join("tests/test_leaf_weak.py"),
        "from src.leaf import leaf_compute\n\ndef test_weak():\n    assert isinstance(leaf_compute(5), int)\n",
    )
    .unwrap();
    let vp_nonstrict = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args([
            "verify-proof",
            "--target",
            "FUNC:leaf_compute",
            "--test",
            "tests/test_leaf_weak.py",
            "--file",
            "src/leaf.py",
            "--mutation-check",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(vp_nonstrict.status.code(), Some(0));

    let vp_strict = Command::new(env!("CARGO_BIN_EXE_proven"))
        .args([
            "verify-proof",
            "--target",
            "FUNC:leaf_compute",
            "--test",
            "tests/test_leaf_weak.py",
            "--file",
            "src/leaf.py",
            "--mutation-check",
            "--fail-on-error",
            "--json",
            "--path",
        ])
        .arg(root)
        .output()
        .unwrap();
    assert_eq!(vp_strict.status.code(), Some(1));
}

