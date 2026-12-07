# Proven CLI & Skill Scripts API Reference

All skill wrapper scripts in `skills/proven/scripts/` are thin wrappers around the binary (`proven`). Every script supports `--schema` and `--json`.

---

## 1. Core Verification Loop (Tier 1)

### `scan_impact.py` -> `proven scan`
Scans git diffs (`base..head`), working tree changes, and untracked files to identify untested functions and audit environment variable drift against `.env.example` / `.env.sample` / `.env.template`.
```bash
python skills/proven/scripts/scan_impact.py --path . --base main --head HEAD [--fan-out] --json
```
- **Key Output Fields**: `status`, `track`, `language`, `changed_count`, `missing_count`, `changed_files`, `changed_nodes`, `missing_coverage`, `fan_out_tasks` (when `--fan-out` is passed; includes `blind_context_cmd`, `context_cmd`, and `verify_cmd`), `warnings`, `config_audit` (`ConfigAuditReport`: `env_example_files`, `referenced_env_keys`, `declared_env_example_keys`, `missing_env_example_keys`).

### `get_target_context.py` -> `proven context`
Extracts external specifications, sibling guard omissions, signature domain invariants, scoped AST source slice, 1-hop callers/callees, 3-hop call-graph PageRank context, integration/concurrency hints, and `<80`-token failure rules.
```bash
python skills/proven/scripts/get_target_context.py --target "FUNC:my_func" [--file "src/mod.py"] [--blind] [--spec "SPEC.md"] --path . --json
```
- **Key Output Fields** (`TargetContext`): `status`, `track`, `target_id`, `language`, `source_file`, `module_path`, `signature`, `docstring`, `source_code` (empty when `--blind`), `imports`, `functions`, `callers`, `callees`, `suggested_test_file`, `existing_test_file_exists`, `existing_test_preview`, `repo_memory`, `graph_rag_prompt`, `pinned_lessons`, `blind_mode`, `discovered_specs`, `inferred_invariants`, `missing_sibling_guards`, `unverified_literals`, `integration_slice`, `concurrency_risk`.

### `verify_runtime_proof.py` -> `proven verify-proof`
Executes the test suite (supporting direct target invocation, up to 6-hop transitive call-graph traversal, and a 1-shot sandboxed runtime entry-trap probe for indirect/web handlers, plus Go `GOMAXPROCS=4` / `-race`) and runs the 3-Persona Red Team AST Mutation Gate.
```bash
python skills/proven/scripts/verify_runtime_proof.py --target "FUNC:my_func" --test "tests/test_mod.py" --mutation-check [--max-mutants 6] [--pytest-args "-race"] [--strict] --json
```
- **Flags**: `--strict` (alias `--fail-on-error`) exits with code `1` whenever `proof_status != "pass"`.
- **Key Output Fields** (`VerifyProofResult`): `status` (`success` | `error`), `track`, `proof_status` (`pass` | `fail`), `proof_grade` (`TITANIUM` | `SILVER` | `BRONZE` | `NONE` | `FAILED`), `target_id`, `test_target`, `pytest_passed`, `pytest_returncode`, `message`, `covered_fraction`, `covered_lines`, `covered_line_count`, `function_line_count`, `mutation_proof` (`MutationGateResult`).
- **Grade Rules**:
  - `TITANIUM` (`pass`): `100%` mutants killed with zero timeouts, or `0`-mutant target with real assertions. Always passes `Stop`.
  - `SILVER` (`pass`): Partial mutant kills (`> 0` killed, `> 0` survived), or `0`-mutant target with assertions when `--mutation-check` was skipped. Passes `Stop` only when qualifying (`>= 80%` mutation score, or `<= 1` surviving equivalent mutant after `>= 2` runs).
  - `BRONZE` (`fail`): `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a mutatable function, or `0`-mutant target with zero assertions. Never sealed; always blocks `Stop`.
  - `NONE` / `FAILED` (`fail`): `FAILED` on baseline test failure; `NONE` when target is never invoked.

### `run_arena.py` -> `proven arena`
Referees a single adversarial round between Blue Team (Test Author) and Red Team (3-Persona AST Mutator).
```bash
python skills/proven/scripts/run_arena.py --target "FUNC:my_func" --test "tests/test_mod.py" --round 1 --json
```
- **Key Output Fields** (`ArenaRoundResult`): `target_id`, `test_target`, `round`, `max_rounds`, `stop_condition` (`TITANIUM_VICTORY` | `SILVER_ACCEPTED` | `CONTINUE_ARENA` | `MAX_ROUNDS_EXCEEDED_VULNERABILITY`), `is_titanium`, `proof_grade`, `mutation_score`, `message`, `reflexion_prompt`, `red_swarm_summary`.

---

## 2. Topological GraphRAG, Impact & Memory (Tier 2)

### `explain_attention.py` -> `proven explain-attention`
Computes deterministic multi-hop Personalized PageRank + degree-normalized decay over the AST call graph.
```bash
python skills/proven/scripts/explain_attention.py --target "FUNC:my_func" --hops 3 --top-k 5 [--visualize] [--json]
```
- **Key Output Fields** (`SubgraphAttentionResult`): `target_id`, `target_label`, `hops`, `mode`, `engine`, `total_subgraph_nodes`, `attended_nodes`, `prompt_block`, `ascii_tree`.

### `query_impact.py` -> `proven impact`
Predicts the change impact blast radius, direct dependents, and latent risk candidates.
```bash
python skills/proven/scripts/query_impact.py --target "FUNC:my_func" --path . --json
```
- **Key Output Fields** (`ImpactPredictionResult`): `status`, `project`, `target`, `target_type`, `mode`, `direct_impact_count`, `direct_dependents`, `latent_risk_candidates`, `warnings`.

### `triage_expert.py` -> `proven triage`
Ranks suspect files and recommended reviewers using AST symbol matching + `git log` ownership topology.
```bash
python skills/proven/scripts/triage_expert.py --query "Null pointer in payment webhook" --path . --json
```
- **Key Output Fields** (`TriageResult`): `status`, `project`, `query`, `top_engineers`, `related_files`.

### `consolidate_memory.py` -> `proven sleep`
Runs Neocortex Sleep Consolidation to compress `.proven/memory.json` into deduplicated axioms (`<= 45` words) and optionally promote universal Meta-Axioms (`--meta`).
```bash
python skills/proven/scripts/consolidate_memory.py --path . --force --meta --json
```
- **Key Output Fields** (`SleepConsolidationResult`): `status`, `consolidated_lessons`, `axioms_count`, `promoted_meta_axioms`, `axioms_file`, `message`.

### `commit_axiom.py` -> `proven memory`
Lists or pins lessons into `.proven/memory.json`, or manages `.proven/meta_axioms.json`.
```bash
python skills/proven/scripts/commit_axiom.py --target "FUNC:my_func" --lesson "Assert exact boundary equality" --failure-mode "DIV_ZERO_OR_BOUNDARY" --json
python skills/proven/scripts/commit_axiom.py --list --json
python skills/proven/scripts/commit_axiom.py --meta-promote --json
python skills/proven/scripts/commit_axiom.py --meta-list --json
```

### `refresh_runtime_map.py` -> `proven refresh`
Re-indexes the repository AST graph and refreshes the verification status map.
```bash
python skills/proven/scripts/refresh_runtime_map.py --path . --json
```

### `run_benchmark.py` -> `proven benchmark`
Runs the 4-Regime Empirical Benchmark or initializes/grades the 4-Regime Agent Challenge Arena.
```bash
python skills/proven/scripts/run_benchmark.py --regime all --json
python skills/proven/scripts/run_benchmark.py --init-arena .proven/benchmark_arena --json
python skills/proven/scripts/run_benchmark.py --grade-arena .proven/benchmark_arena --report docs/SCORE.md --json
```

---

## 3. Governance, Specs, Skills, Doctor & Audit (Tier 3)

### `blueprint.py` -> `proven blueprint`
Generates a pre-code implementation blueprint, function-level skill map, sibling archetype, and Spec Lock.
```bash
python skills/proven/scripts/blueprint.py --file "src/mod.py" [--symbol "FUNC:my_func"] --intent edit --path . --json
```

### `check_code.py` -> `proven check-code`
Runs the `<50ms` static code guard checking Spec Signature, Spec Lock literals, guards, layer boundaries, callers, `.env` drift, and AI shortcuts.
```bash
python skills/proven/scripts/check_code.py --files "src/mod.py" --path . [--strict] --json
```
- **Flags**: `--strict` (alias `--fail-on-error`) exits with code `1` when `!report.passed`.

### `manage_spec.py` -> `proven spec`
Manages 8-field function contracts, snapshots, diffs, bootstrapping, and validation (`show|search|history|diff|upsert|bootstrap|validate`).
```bash
python skills/proven/scripts/manage_spec.py upsert --file "src/mod.py" --symbol "my_func" \
  --signature "def my_func(x: int) -> int" --intent "..." --returns "..." --cases "..." --path . --json
python skills/proven/scripts/manage_spec.py validate --path . --json
```
- **Role Enforcement**: When `PROVEN_AGENT_ROLE` is set, `upsert` is restricted to `architect` and `planner`; signature or `canonical_cases` shrinkage requires `--allow-breaking --reason "<why>"` (recorded as `BREAKING_DRAFT`).

### `route_skills.py` -> `proven skill`
Manages function-primary skill routing and bindings (`sync|inspect|show|catalog|add|remove|bind|unbind|create|list`).
```bash
python skills/proven/scripts/route_skills.py inspect --file "src/mod.py" [--symbol "FUNC:my_func"] --path . --json
python skills/proven/scripts/route_skills.py show "<skill_id>" --path . --json
```

### `doctor.py` -> `proven doctor`
Audits Spec/Skill/Test/Memory graph drift and container/production readiness (`audit|migrate|archive`).
```bash
python skills/proven/scripts/doctor.py audit [--container] [--fix] --path . --json
python skills/proven/scripts/doctor.py migrate --from "FUNC:old_name" --to "FUNC:new_name" --reason "..." --path . --json
python skills/proven/scripts/doctor.py archive --target "FUNC:removed" --reason "..." --path . --json
```
- **`--container` Checks** (also auto-enabled when a `Dockerfile` is present): detects hardcoded `127.0.0.1`/`localhost` server binds (`CONTAINER_LOCALHOST_BIND`), `EXPOSE`/`PORT` conflicts (`CONTAINER_PORT_MISMATCH`), external `http(s)://` CDN assets (`EXTERNAL_CDN_ASSET`), and hardcoded secret patterns (`HARDCODED_SECRET_LEAK`).
- **Role Enforcement**: `migrate` and `archive` require `PROVEN_AGENT_ROLE` to be `architect`, `planner`, or unset.

### `audit.py` -> `proven audit`
Queries and summarizes the append-only governance telemetry ledger (`audit_events.jsonl`).
```bash
python skills/proven/scripts/audit.py list [--event-type HOOK_BLOCKED] [--role coder] [--limit 50] --path . --json
python skills/proven/scripts/audit.py report --markdown [--out GOVERNANCE_SUMMARY.md] --path .
```
- **Tracked Event Types**: `HOOK_BLOCKED`, `ROLE_FIREWALL_VIOLATION`, `COLD_WRITE_BOUNCE`, `CODE_GUARD_CATCH`, `BASELINE_BUG_CAUGHT`, `MUTATION_PROOF_RECORDED`, `BREAKING_SPEC_APPROVED`.
- **`report --markdown`**: Emits `# Governance & Mutation Proof Summary` with event counts, role/seat breakdown, proof grade distribution (`TITANIUM`, `SILVER`, `BRONZE`, `NONE`, `FAILED`), and catches/blocks table.

---

## 4. Environment Variables & Multi-Seat Enforcement

| Variable | Default | Behavior |
| :--- | :--- | :--- |
| `PROVEN_STATE_DIR` | unset (uses `<repo>/.proven` & `<repo>/docs/specs`) | Relocates all mutable state (`.proven/*`, `specs/`, `test_graph.json`, `skill_graph.json`, `.snapshots/`, `audit_events.jsonl`, `memory.json`, `axioms.md`) outside the repository root. |
| `PROVEN_SEAT_ID` | falls back to `PROVEN_AGENT_ROLE` | Partitions `session_state.<seat_id>.json` so parallel agent seats remain isolated (falls back to `session_state.json` when both are unset). |
| `PROVEN_AGENT_ROLE` | unset (single-agent mode) | Enforced across `PreToolUse` (file + shell firewall), `PostToolUse`, `Stop`, CLI (`spec upsert`, `doctor migrate|archive`, `test unbind`, `context`), and MCP (`proven mcp serve`, overriding payload `agent_role`). |
| `PROVEN_BIN` | unset (auto-discovered / `PATH`) | Explicit path to the `proven` executable used by `_rust_bridge.py` and external orchestrators. |
