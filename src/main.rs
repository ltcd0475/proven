use clap::{Parser, Subcommand};
use proven::arena::TriAgentArena;
use proven::ast_graph::{
    extract_scoped_context_with_options, scan_repository_changes,
    scan_repository_changes_with_options,
};
use proven::audit::{
    build_audit_report_summary, format_audit_report_markdown, read_audit_events,
};
use proven::benchmark::BenchmarkEngine;
use proven::blueprint::generate_blueprint;
use proven::code_guard::check_code_files;
use proven::config::{
    ProvenConfig, SessionState, current_agent_role, ensure_proven_gitignore,
};
use proven::doctor::{
    archive_symbol_across_graphs, migrate_symbol_across_graphs, run_doctor_with_options,
};
use proven::graph_rag::CodeGraphRAG;
use proven::hooks::{install_ci_workflow, install_hooks, run_hook_event};
use proven::mcp::serve_mcp_stdio;
use proven::memory_cls::GraphMemoryManager;
use proven::mutation_gate::MicroMutationGate;
use proven::skill_graph::{
    add_skill_to_graph, bind_skill_with_symbol, catalog_global_skills,
    create_micro_skill_with_symbol, inspect_skills_for_target, list_all_skills_json,
    remove_skill_from_graph, show_skill_full, sync_skill_graph, unbind_skill_with_symbol,
};
use proven::spec_manager::{
    UpsertSpecRequest, bootstrap_spec, search_specs, show_spec, spec_diff, spec_history,
    upsert_spec, validate_specs_in_repo,
};
use proven::test_graph::{list_test_graph_json, show_test_bindings_json, unbind_test_json};
use std::io::{IsTerminal, Read};
use std::path::Path;

fn print_json<T: serde::Serialize>(val: &T) {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
    );
}

#[derive(Parser)]
#[command(
    name = "proven",
    version,
    about = "Spec-first AST context, skill routing, static code guard, and mutation testing CLI for coding agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan repository diff/files and list untested functions
    Scan {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        fan_out: bool,
        #[arg(long)]
        json: bool,
    },
    /// Refresh the repository AST topology and runtime verification map
    Refresh {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        json: bool,
    },
    /// Extract scoped AST context, call-graph attention, and failure memory for a target
    Context {
        #[arg(long, alias = "targets")]
        target: Option<String>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        blind: bool,
        #[arg(long)]
        spec: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run target tests and AST mutation verification
    VerifyProof {
        #[arg(long, alias = "targets")]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        mutation_check: bool,
        #[arg(long, default_value_t = 3)]
        max_mutants: usize,
        #[arg(long)]
        pytest_args: Option<String>,
        #[arg(long, alias = "fail-on-error")]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Explain multi-hop topological attention (GraphRAG) for a target symbol
    ExplainAttention {
        #[arg(long)]
        target: String,
        #[arg(long, default_value_t = 3)]
        hops: usize,
        #[arg(long, default_value_t = 5)]
        top_k: usize,
        #[arg(long, default_value = "topological")]
        mode: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        visualize: bool,
        #[arg(long)]
        json: bool,
    },
    /// Predict change impact blast radius
    Impact {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "deterministic")]
        mode: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Deterministic Graph Bug Triage & Reviewer Recommendation
    Triage {
        #[arg(allow_hyphen_values = true)]
        query_pos: Option<String>,
        #[arg(long = "query", allow_hyphen_values = true)]
        query_flag: Option<String>,
        #[arg(long, default_value_t = 3)]
        max_devs: usize,
        #[arg(long, default_value_t = 5)]
        max_files: usize,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Referee a Tri-Agent Adversarial Arena round (Blue vs 3 Red Personas)
    Arena {
        #[arg(long)]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long, default_value_t = 1)]
        round: usize,
        #[arg(long)]
        mutation_check: bool,
        #[arg(long)]
        pytest_args: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Run Neocortex Sleep Consolidation to synthesize lessons into axioms & Meta-Axioms
    Sleep {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value_t = 10)]
        threshold: usize,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        meta: bool,
        #[arg(long)]
        evolve_skills: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage CLS Hierarchical Memory Graph
    Memory {
        #[arg(long, alias = "repo")]
        path: Option<String>,
        #[command(subcommand)]
        sub: MemorySubcommands,
    },
    /// Local 4-Regime Self-Test Smoke Suite & Agent Challenge Arena (alias: benchmark)
    #[command(name = "selftest", visible_alias = "benchmark")]
    Selftest {
        #[command(subcommand)]
        sub: BenchmarkSubcommands,
    },
    /// Initialize proven.toml, .proven/.gitignore, unified graph, lifecycle hooks, and optional CI workflow
    Init {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "all")]
        hooks: String,
        #[arg(long)]
        ci: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage 8-field function contracts, snapshots, and documentation search in the graph
    #[command(visible_alias = "doc")]
    Spec {
        #[command(subcommand)]
        sub: SpecSubcommands,
    },
    /// Manage function-primary Skill-in-Graph discovery, inspection, full skill loading, global catalog, and bindings
    Skill {
        #[command(subcommand)]
        sub: SkillSubcommands,
    },
    /// Generate pre-code implementation blueprint, function-level skill map, sibling archetype, and Spec Lock
    Blueprint {
        #[arg(long)]
        file: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value = "edit")]
        intent: String,
        #[arg(long)]
        spec: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Run static code guard checking Spec Signature, Spec Lock literals, guards, layers, callers, .env, and AI shortcuts
    CheckCode {
        #[arg(long, value_delimiter = ',', num_args = 1..)]
        files: Vec<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, alias = "fail-on-error")]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Install and execute lifecycle hooks for Claude Code, Cursor, and Git
    Hook {
        #[command(subcommand)]
        sub: HookSubcommands,
    },
    /// Run built-in JSON-RPC MCP server over stdio
    Mcp {
        #[command(subcommand)]
        sub: McpSubcommands,
    },
    /// Inspect and manage verified Test-in-Graph registry (`docs/specs/test_graph.json`)
    Test {
        #[command(subcommand)]
        sub: TestSubcommands,
    },
    /// Audit graph drift/conflicts and migrate or archive orphan symbols across Spec, Skill, Test, and Memory graphs
    Doctor {
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        container: bool,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        sub: Option<DoctorSubcommands>,
    },
    /// Query and report governance telemetry from audit_events.jsonl
    Audit {
        #[command(subcommand)]
        sub: AuditSubcommands,
    },
}

#[derive(Subcommand)]
enum SpecSubcommands {
    Show {
        query: String,
        #[arg(long)]
        rev: Option<usize>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Search {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    History {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Diff {
        symbol: String,
        #[arg(long)]
        from: usize,
        #[arg(long)]
        to: usize,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Upsert {
        #[command(flatten)]
        args: Box<SpecUpsertArgs>,
    },
    Bootstrap {
        #[arg(long)]
        file: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Validate {
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
struct SpecUpsertArgs {
    #[arg(long)]
    file: String,
    #[arg(long)]
    symbol: String,
    #[arg(long)]
    signature: String,
    #[arg(long)]
    intent: String,
    #[arg(long)]
    returns: String,
    #[arg(long)]
    inputs: Vec<String>,
    #[arg(long)]
    raises: Option<String>,
    #[arg(long)]
    guards: Vec<String>,
    #[arg(long)]
    constants: Vec<String>,
    #[arg(long, default_value = "pure")]
    side_effects: String,
    #[arg(long)]
    cases: Vec<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    types: Option<String>,
    #[arg(long)]
    module_invariants: Option<String>,
    #[arg(long)]
    env_keys: Vec<String>,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    allow_breaking: bool,
    #[arg(long, alias = "repo", default_value = ".")]
    path: String,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum SkillSubcommands {
    Sync {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    #[command(visible_alias = "route")]
    Inspect {
        #[arg(long)]
        file: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value = "edit")]
        intent: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Show {
        skill: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Catalog {
        #[arg(long)]
        query: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Add {
        #[command(flatten)]
        args: Box<SkillAddArgs>,
    },
    Remove {
        skill: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Bind {
        #[arg(long)]
        skill: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Unbind {
        #[arg(long)]
        skill: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        rules: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
struct SkillAddArgs {
    skill: String,
    #[arg(long)]
    vendor: bool,
    #[arg(long)]
    file: Option<String>,
    #[arg(long)]
    symbol: Option<String>,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    allow_breaking: bool,
    #[arg(long, alias = "repo", default_value = ".")]
    path: String,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum HookSubcommands {
    Install {
        #[arg(long, default_value = "all")]
        target: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Run {
        #[arg(long)]
        event: String,
        #[arg(long)]
        payload: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
    },
    ResetSession {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpSubcommands {
    Serve {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
    },
}

#[derive(Subcommand)]
enum TestSubcommands {
    List {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Show {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Bind {
        #[arg(long, alias = "targets")]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        no_mutation_check: bool,
        #[arg(long, default_value_t = 6)]
        max_mutants: usize,
        #[arg(long)]
        pytest_args: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Unbind {
        #[arg(long)]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DoctorSubcommands {
    Audit {
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        container: bool,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Migrate {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Archive {
        #[arg(long)]
        target: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AuditSubcommands {
    List {
        #[arg(long)]
        event_type: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Report {
        #[arg(long)]
        markdown: bool,
        #[arg(long)]
        out: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MemorySubcommands {
    List {
        #[arg(long)]
        target: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Pin {
        #[arg(long)]
        target: String,
        #[arg(long)]
        lesson: String,
        #[arg(long, default_value = "BOUNDARY_OFF_BY_ONE")]
        failure_mode: String,
        #[arg(long, default_value = "MANUAL_PIN")]
        mutant_desc: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Consolidate {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value_t = 10)]
        threshold: usize,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    MetaPromote {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    MetaList {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    RecordSuccess {
        #[arg(long, alias = "target")]
        function_id: String,
        #[arg(long, default_value_t = 1)]
        mutants_killed: usize,
        #[arg(long, default_value_t = 1)]
        total_mutants: usize,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BenchmarkSubcommands {
    Run {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "all")]
        regime: String,
        #[arg(long)]
        external_repo: Option<String>,
        #[arg(long)]
        report: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Init {
        #[arg(long, default_value = ".proven/benchmark_arena")]
        dir: String,
        #[arg(long)]
        json: bool,
    },
    Grade {
        #[arg(long, default_value = ".proven/benchmark_arena")]
        dir: String,
        #[arg(long)]
        report: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Report {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "docs/BENCHMARK_REPORT.md")]
        output: String,
        #[arg(long)]
        json: bool,
    },
}

fn execute_command(cmd: Commands) {
    match cmd {
        Commands::Scan {
            path,
            base,
            head,
            fan_out,
            json: _,
        } => {
            let res = scan_repository_changes_with_options(Path::new(&path), &base, &head, fan_out);
            print_json(&res);
        }
        Commands::Refresh {
            path,
            base,
            head,
            json: _,
        } => {
            let res = scan_repository_changes(Path::new(&path), &base, &head);
            print_json(&res);
        }
        Commands::Context {
            target,
            file,
            path,
            blind,
            spec,
            json: _,
        } => {
            let eff_blind = blind || current_agent_role().as_deref() == Some("verifier_blind");
            let res = extract_scoped_context_with_options(
                Path::new(&path),
                target.as_deref(),
                file.as_deref(),
                true,
                eff_blind,
                spec.as_deref(),
            );
            print_json(&res);
        }
        Commands::VerifyProof {
            target,
            test,
            file,
            path,
            mutation_check,
            max_mutants,
            pytest_args,
            strict,
            json: _,
        } => {
            let res = MicroMutationGate::verify_proof(
                Path::new(&path),
                &target,
                &test,
                file.as_deref(),
                mutation_check,
                max_mutants,
                pytest_args.as_deref(),
            );
            print_json(&res);
            if strict && res.proof_status != "pass" {
                std::process::exit(1);
            }
        }
        Commands::ExplainAttention {
            target,
            hops,
            top_k,
            mode,
            path,
            visualize,
            json,
        } => {
            let res = CodeGraphRAG::extract_subgraph_attention(
                Path::new(&path),
                &target,
                hops,
                top_k,
                &mode,
            );
            if json && !visualize {
                print_json(&res);
            } else {
                println!("{}\n\n{}", res.ascii_tree, res.prompt_block);
            }
        }
        Commands::Impact {
            target,
            mode,
            path,
            json: _,
        } => {
            let res = CodeGraphRAG::predict_impact(Path::new(&path), &target, &mode);
            print_json(&res);
        }
        Commands::Triage {
            query_pos,
            query_flag,
            max_devs,
            max_files,
            path,
            json: _,
        } => {
            let query = query_flag.or(query_pos).unwrap_or_default();
            let res = CodeGraphRAG::triage_bug(Path::new(&path), &query, max_devs, max_files);
            print_json(&res);
        }
        Commands::Arena {
            target,
            test,
            round,
            mutation_check: _,
            pytest_args,
            path,
            json: _,
        } => {
            let res = TriAgentArena::referee_round(
                Path::new(&path),
                &target,
                &test,
                round,
                pytest_args.as_deref(),
            );
            print_json(&res);
        }
        Commands::Sleep {
            path,
            threshold,
            force,
            meta,
            evolve_skills,
            json: _,
        } => {
            let res = GraphMemoryManager::consolidate_axioms_with_options(
                Path::new(&path),
                threshold,
                force,
                meta,
                evolve_skills,
            );
            print_json(&res);
        }
        Commands::Memory {
            path: parent_path,
            sub,
        } => {
            let resolve_p = |sub_p: String| -> String {
                if let Some(pp) = &parent_path
                    && sub_p == "." {
                        return pp.clone();
                    }
                sub_p
            };
            match sub {
                MemorySubcommands::List {
                    target,
                    path,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::get_pinned_lessons(
                        Path::new(&eff_p),
                        target.as_deref(),
                    );
                    print_json(&res);
                }
                MemorySubcommands::Pin {
                    target,
                    lesson,
                    failure_mode,
                    mutant_desc,
                    path,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::pin_lesson(
                        Path::new(&eff_p),
                        &target,
                        &lesson,
                        &failure_mode,
                        &mutant_desc,
                    );
                    print_json(&res);
                }
                MemorySubcommands::Consolidate {
                    path,
                    threshold,
                    force,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::consolidate_axioms(
                        Path::new(&eff_p),
                        threshold,
                        force,
                        false,
                    );
                    print_json(&res);
                }
                MemorySubcommands::MetaPromote { path, json: _ } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::promote_to_meta_axioms(Path::new(&eff_p));
                    print_json(&res);
                }
                MemorySubcommands::MetaList { path, json: _ } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::load_meta_axioms(Path::new(&eff_p));
                    print_json(&res);
                }
                MemorySubcommands::RecordSuccess {
                    function_id,
                    mutants_killed,
                    total_mutants,
                    path,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::record_success(
                        Path::new(&eff_p),
                        &function_id,
                        mutants_killed,
                        total_mutants,
                    );
                    print_json(&res);
                }
            }
        }
        Commands::Selftest { sub } => match sub {
            BenchmarkSubcommands::Run {
                path,
                regime,
                external_repo,
                report,
                json,
            } => {
                let res = match regime.as_str() {
                    "small" => BenchmarkEngine::evaluate_small_regime(Path::new(&path)),
                    "large" => BenchmarkEngine::evaluate_large_scale_regime(),
                    "dirty" => BenchmarkEngine::evaluate_dirty_zero_test_regime(),
                    "cross-repo" => BenchmarkEngine::evaluate_cross_repo_regime(),
                    _ => BenchmarkEngine::evaluate_all_regimes(
                        Path::new(&path),
                        external_repo.as_deref(),
                    ),
                };
                if let Some(rp) = report {
                    let _ = BenchmarkEngine::write_benchmark_report(&res, Path::new(&rp));
                }
                if json || regime != "all" {
                    print_json(&res);
                } else {
                    println!("{}", BenchmarkEngine::render_cli_summary(&res));
                }
            }
            BenchmarkSubcommands::Init { dir, json: _ } => {
                let res = BenchmarkEngine::init_arena(Path::new(&dir));
                print_json(&res);
            }
            BenchmarkSubcommands::Grade {
                dir,
                report,
                json: _,
            } => {
                let res = BenchmarkEngine::grade_arena(Path::new(&dir), report.as_deref());
                print_json(&res);
            }
            BenchmarkSubcommands::Report { path, output, json } => {
                let summary = BenchmarkEngine::evaluate_all_regimes(Path::new(&path), None);
                let res = BenchmarkEngine::write_benchmark_report(&summary, Path::new(&output));
                if json {
                    print_json(&res);
                } else {
                    println!("Wrote benchmark report to {}", output);
                }
            }
        },
        Commands::Init {
            path,
            hooks,
            ci,
            json: _,
        } => {
            let repo = Path::new(&path);
            ensure_proven_gitignore(repo);
            let toml_existed = repo.join("proven.toml").exists();
            let cfg = ProvenConfig::load(repo);
            if !toml_existed {
                let _ = cfg.save(repo);
            }
            let sync = sync_skill_graph(repo);
            let hook_res = if hooks.eq_ignore_ascii_case("none") {
                serde_json::json!({ "status": "skipped" })
            } else {
                install_hooks(repo, &hooks)
            };
            let ci_res = if ci {
                install_ci_workflow(repo)
            } else {
                serde_json::json!({ "status": "skipped" })
            };
            print_json(&serde_json::json!({
                "status": "success",
                "config_file": "proven.toml",
                "config_created": !toml_existed,
                "graph_sync": sync,
                "hooks": hook_res,
                "ci_workflow": ci_res,
            }));
        }
        Commands::Spec { sub } => match sub {
            SpecSubcommands::Show {
                query,
                rev,
                path,
                json: _,
            } => print_json(&show_spec(Path::new(&path), &query, rev)),
            SpecSubcommands::Search {
                query,
                path,
                json: _,
            } => print_json(&search_specs(Path::new(&path), &query)),
            SpecSubcommands::History {
                query,
                path,
                json: _,
            } => print_json(&spec_history(Path::new(&path), &query)),
            SpecSubcommands::Diff {
                symbol,
                from,
                to,
                path,
                json: _,
            } => print_json(&spec_diff(Path::new(&path), &symbol, from, to)),
            SpecSubcommands::Upsert { args } => {
                let req = UpsertSpecRequest {
                    source_file: args.file,
                    symbol: args.symbol,
                    domain: args.domain,
                    types_and_imports: args.types,
                    module_invariants: args.module_invariants,
                    env_keys: args.env_keys,
                    signature: args.signature,
                    intent: args.intent,
                    inputs: args.inputs,
                    returns: args.returns,
                    raises: args.raises,
                    guards: args.guards,
                    constants: args.constants,
                    side_effects_and_invariants: args.side_effects,
                    canonical_cases: args.cases,
                    reason: args.reason,
                    allow_breaking: args.allow_breaking,
                };
                print_json(&upsert_spec(Path::new(&args.path), &req));
            }
            SpecSubcommands::Bootstrap {
                file,
                path,
                json: _,
            } => print_json(&bootstrap_spec(Path::new(&path), &file)),
            SpecSubcommands::Validate {
                file,
                path,
                json: _,
            } => print_json(&validate_specs_in_repo(Path::new(&path), file.as_deref())),
        },
        Commands::Skill { sub } => match sub {
            SkillSubcommands::Sync { path, json: _ } => {
                print_json(&sync_skill_graph(Path::new(&path)))
            }
            SkillSubcommands::Inspect {
                file,
                symbol,
                intent: _,
                path,
                json: _,
            } => {
                let repo = Path::new(&path);
                let res = inspect_skills_for_target(repo, &file, symbol.as_deref());
                if !res.target_file.is_empty() {
                    let mut st = SessionState::load(repo);
                    SessionState::push_unique(&mut st.blueprinted_files, &res.target_file);
                    let _ = st.save(repo);
                }
                print_json(&res);
            }
            SkillSubcommands::Show {
                skill,
                path,
                json: _,
            } => print_json(&show_skill_full(Path::new(&path), &skill)),
            SkillSubcommands::Catalog {
                query,
                path,
                json: _,
            } => print_json(&catalog_global_skills(Path::new(&path), query.as_deref())),
            SkillSubcommands::Add { args } => print_json(&add_skill_to_graph(
                Path::new(&args.path),
                &args.skill,
                args.vendor,
                args.file.as_deref(),
                args.symbol.as_deref(),
                args.reason.as_deref(),
            )),
            SkillSubcommands::Remove {
                skill,
                path,
                json: _,
            } => print_json(&remove_skill_from_graph(Path::new(&path), &skill)),
            SkillSubcommands::Bind {
                skill,
                target,
                symbol,
                persist,
                reason,
                path,
                json: _,
            } => print_json(&bind_skill_with_symbol(
                Path::new(&path),
                &skill,
                &target,
                symbol.as_deref(),
                persist,
                reason.as_deref(),
            )),
            SkillSubcommands::Unbind {
                skill,
                target,
                symbol,
                path,
                json: _,
            } => print_json(&unbind_skill_with_symbol(
                Path::new(&path),
                &skill,
                &target,
                symbol.as_deref(),
            )),
            SkillSubcommands::Create {
                name,
                target,
                symbol,
                rules,
                description,
                path,
                json: _,
            } => print_json(&create_micro_skill_with_symbol(
                Path::new(&path),
                &name,
                &description,
                &target,
                symbol.as_deref(),
                &rules,
            )),
            SkillSubcommands::List { path, json: _ } => {
                print_json(&list_all_skills_json(Path::new(&path)))
            }
        },
        Commands::Blueprint {
            file,
            symbol,
            intent,
            spec,
            path,
            json: _,
        } => {
            let bp = generate_blueprint(
                Path::new(&path),
                &file,
                symbol.as_deref(),
                &intent,
                spec.as_deref(),
            );
            print_json(&bp);
        }
        Commands::CheckCode {
            files,
            path,
            strict,
            json: _,
        } => {
            let report = check_code_files(Path::new(&path), &files);
            print_json(&report);
            if strict && !report.passed {
                std::process::exit(1);
            }
        }
        Commands::Hook { sub } => match sub {
            HookSubcommands::Install {
                target,
                path,
                json: _,
            } => print_json(&install_hooks(Path::new(&path), &target)),
            HookSubcommands::Run {
                event,
                payload,
                path,
            } => {
                let raw_stdin = if let Some(p) = payload {
                    p
                } else {
                    let mut buf = String::new();
                    let stdin = std::io::stdin();
                    if !stdin.is_terminal() {
                        let _ = stdin.lock().read_to_string(&mut buf);
                    }
                    buf
                };
                let outcome = run_hook_event(Path::new(&path), &event, &raw_stdin);
                if let Some(ref j) = outcome.stdout_json {
                    print_json(j);
                }
                if let Some(ref err) = outcome.stderr_msg {
                    eprintln!("{}", err);
                }
                if outcome.exit_code != 0 {
                    std::process::exit(outcome.exit_code);
                }
            }
            HookSubcommands::ResetSession { path, json: _ } => {
                let res = SessionState::reset(Path::new(&path));
                match res {
                    Ok(()) => print_json(&serde_json::json!({
                        "status": "success",
                        "message": "Session state cleared.",
                    })),
                    Err(e) => print_json(&serde_json::json!({
                        "status": "error",
                        "message": e,
                    })),
                }
            }
        },
        Commands::Mcp { sub } => match sub {
            McpSubcommands::Serve { path } => serve_mcp_stdio(Path::new(&path)),
        },
        Commands::Test { sub } => match sub {
            TestSubcommands::List { path, json: _ } => {
                print_json(&list_test_graph_json(Path::new(&path)))
            }
            TestSubcommands::Show {
                query,
                path,
                json: _,
            } => print_json(&show_test_bindings_json(Path::new(&path), &query)),
            TestSubcommands::Bind {
                target,
                test,
                file,
                no_mutation_check,
                max_mutants,
                pytest_args,
                path,
                json: _,
            } => {
                let res = MicroMutationGate::verify_proof(
                    Path::new(&path),
                    &target,
                    &test,
                    file.as_deref(),
                    !no_mutation_check,
                    max_mutants,
                    pytest_args.as_deref(),
                );
                print_json(&res);
                if res.proof_status != "pass" {
                    std::process::exit(1);
                }
            }
            TestSubcommands::Unbind {
                target,
                test,
                file,
                path,
                json: _,
            } => print_json(&unbind_test_json(
                Path::new(&path),
                &target,
                &test,
                file.as_deref(),
            )),
        },
        Commands::Doctor {
            fix: parent_fix,
            container: parent_container,
            path: parent_path,
            json: _,
            sub,
        } => {
            let pick_path = |sub_path: String| -> String {
                if sub_path == "." && parent_path != "." {
                    parent_path.clone()
                } else {
                    sub_path
                }
            };
            match sub {
                None => {
                    let report = run_doctor_with_options(
                        Path::new(&parent_path),
                        parent_fix,
                        parent_container,
                    );
                    print_json(&report);
                    if report.error_count > 0 {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Audit {
                    fix,
                    container,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let report = run_doctor_with_options(
                        Path::new(&eff_p),
                        fix || parent_fix,
                        container || parent_container,
                    );
                    print_json(&report);
                    if report.error_count > 0 {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Migrate {
                    from,
                    to,
                    reason,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let res = migrate_symbol_across_graphs(
                        Path::new(&eff_p),
                        &from,
                        &to,
                        reason.as_deref(),
                    );
                    let err = res["status"].as_str() == Some("error");
                    print_json(&res);
                    if err {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Archive {
                    target,
                    reason,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let res =
                        archive_symbol_across_graphs(Path::new(&eff_p), &target, reason.as_deref());
                    let err = res["status"].as_str() == Some("error");
                    print_json(&res);
                    if err {
                        std::process::exit(1);
                    }
                }
            }
        }
        Commands::Audit { sub } => match sub {
            AuditSubcommands::List {
                event_type,
                role,
                limit,
                path,
                json: _,
            } => {
                let events = read_audit_events(
                    Path::new(&path),
                    event_type.as_deref(),
                    role.as_deref(),
                    limit,
                );
                print_json(&serde_json::json!({
                    "status": "success",
                    "count": events.len(),
                    "events": events,
                }));
            }
            AuditSubcommands::Report {
                markdown,
                out,
                path,
                json,
            } => {
                let repo = Path::new(&path);
                let events = read_audit_events(repo, None, None, None);
                let summary = build_audit_report_summary(&events);
                let md = format_audit_report_markdown(repo, &events);
                if let Some(ref out_file) = out {
                    let out_p = Path::new(out_file);
                    if let Some(parent) = out_p.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let body = if markdown || out_file.to_ascii_lowercase().ends_with(".md") {
                        md.clone()
                    } else {
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "success",
                            "summary": summary,
                            "events_count": events.len(),
                            "events": events,
                        }))
                        .unwrap_or_else(|_| "{}".to_string())
                    };
                    if let Err(e) = std::fs::write(out_p, body) {
                        print_json(&serde_json::json!({
                            "status": "error",
                            "message": format!("Failed to write audit report to {}: {}", out_file, e),
                        }));
                        std::process::exit(1);
                    }
                }
                if markdown && !json {
                    println!("{}", md);
                } else {
                    let mut payload = serde_json::json!({
                        "status": "success",
                        "events_count": events.len(),
                        "summary": summary,
                    });
                    if markdown {
                        payload["markdown"] = serde_json::json!(md);
                    }
                    if let Some(out_file) = out {
                        payload["output_file"] = serde_json::json!(out_file);
                    }
                    print_json(&payload);
                }
            }
        },
    }
}

fn main() {
    let mut raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(|s| s.as_str()) == Some("agent") {
        raw_args.remove(1);
    }
    let cli = Cli::parse_from(raw_args);
    execute_command(cli.command);
}

