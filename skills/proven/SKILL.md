---
name: proven
description: |
  Mandatory Coding Agent Governance, 8-field Spec-in-Graph, function-level Skill routing, <50ms static CodeGuard, and sandboxed AST mutation verification across 9 languages. Use whenever you create, modify, debug, refactor, or fix production logic, and whenever you write, update, or run tests (pytest, vitest, jest, cargo test, go test, dotnet test, etc.) — including tests written as a follow-up step to a bug fix or feature — or when orchestrating multi-agent Architect/Coder/Verifier handoffs.
version: 1.2.0
author: LTCD
license: MIT OR Apache-2.0
tags:
  - governance
  - testing
  - mutation-testing
  - ast
  - call-graph
  - specifications
  - multi-agent
---

# Proven — Coding Agent Governance & Mutation Verification Kit

**Proven (`proven`)** enforces specification-driven engineering, function-primary skill routing, `<50ms` static guardrails, role-isolated handoffs, and sandboxed AST mutation verification across **9 languages** (`Python`, `Rust`, `Go`, `TypeScript`, `JavaScript`, `C`, `C++`, `Java`, `C#`).

> **Invocation Note**: Run wrapper scripts inside `<skill_dir>/scripts/` (e.g. `python <skill_dir>/scripts/verify_runtime_proof.py ...`) or call `proven` directly on `PATH`. Never stop after running a plain test runner (`pytest`, `cargo test`, `vitest`, `go test`) on modified logic — always seal modified functions with `verify_runtime_proof.py --mutation-check` (`TITANIUM`).

---

## Choose Your Execution Track

Pick the track that matches your current situation:

### Track A — Co-Authoring / Post-Edit Fast Path *(Same Agent Editing Code + Writing Tests)*
Use this track whenever you are fixing a bug, refactoring, or adding a feature **and** writing/updating tests in the same turn (you have already read or edited the production file):

1. **Pre-Edit / Post-Edit Blueprint & Static Guard (`<50ms`)**:
   ```bash
   python <skill_dir>/scripts/blueprint.py --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --intent edit --path . --json
   python <skill_dir>/scripts/check_code.py --files "<rel_file>" --path . --json
   ```
   - Load any bound/suggested skill you need via `python <skill_dir>/scripts/route_skills.py show "<skill_id>" --path . --json`.
   - In `gradual` mode (default), draft specs capture automatically; for `HIGH`-risk paths (`src/auth/**`, `src/billing/**`, etc.) or `strict` mode, upsert the 8-field contract first via `manage_spec.py upsert`.
2. **Full Context Audit *(Skip `--blind` since you just authored the code)***:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<fn_name>" --file "<rel_file>" --path . --json
   ```
   - Check `missing_sibling_guards`, `integration_slice` (use real `:memory:` DB/callers without mocking internal callees), `concurrency_risk`, `unverified_literals`, and `pinned_lessons`.
3. **Mandatory Sandboxed Mutation Seal *(Replaces plain `pytest`-only sign-off)***:
   ```bash
   python <skill_dir>/scripts/verify_runtime_proof.py \
     --target "FUNC:<fn_name>" \
     --test "<test_file>" \
     --file "<rel_file>" \
     --mutation-check \
     --path . \
     --json
   ```
   - Strengthen assertions for any survived mutants in `mutation_proof.details` until `proof_grade == "TITANIUM"`.

---

### Track B — Blind QA / PR Audit Path *(Independent Testing of Unseen Code)*
Use this track when asked to write tests for existing functions/PRs you did **not** just write in this turn:

1. **Phase A — Blind Spec-First (`--blind`, do NOT read production source yet)**:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<target_name>" --file "<rel_file>" --blind [--spec "<spec>"] --path . --json
   ```
   - Author Turn-1 tests strictly from `structured_spec` / `discovered_specs`, `missing_sibling_guards`, and `inferred_invariants` (`0`, `-1`, empty, `None`). Never rewrite failing spec tests to match broken implementation output; report candidate bugs cleanly.
2. **Phase B — Full Context & Sandboxed Mutation Gate**:
   - Inspect full context (`get_target_context.py` without `--blind`) for `integration_slice` and `concurrency_risk`, then run `verify_runtime_proof.py --mutation-check` until `proof_grade == "TITANIUM"`.

---

### Track C — Autonomous Multi-Agent Factory *(3-Agent Role Firewall: `PROVEN_AGENT_ROLE`)*
Use this track in decoupled multi-agent pipelines (*"An agent never grades its own homework"*):

1. **Agent 1 — Spec Architect (`PROVEN_AGENT_ROLE=architect`)**:
   - Runs `blueprint.py` + `route_skills.py inspect|show` and locks the 8-field contract in `docs/specs/<rel_file>.spec.md` (`manage_spec.py upsert`). OS hook blocks writes to `src/**` and `tests/**`.
2. **Agent 2 — Implementation Worker (`PROVEN_AGENT_ROLE=coder`)**:
   - Implements production code conforming to Spec Lock and passes `check_code.py` (`<50ms`). OS hook blocks tampering with `docs/specs/**` or `tests/**`.
3. **Agent 3 — Blind & Mutation Verifier (`PROVEN_AGENT_ROLE=verifier_blind` → `verifier`)**:
   - Under `verifier_blind`, OS hook blocks `Read`ing production `src/**` while authoring spec-first tests in `tests/**`.
   - Under `verifier`, runs `verify_runtime_proof.py --mutation-check` inside isolated `MutationSandbox`; surviving mutants or spec failures route structured `causal_reflexion` back to Agent 2 or Agent 3 until `TITANIUM_VERIFIED` is sealed.

---

## Core Governance Commands & Graph Maintenance

### 8-Field Spec Management (`docs/specs/<rel_file>.spec.md`)
```bash
python <skill_dir>/scripts/manage_spec.py upsert --file "<rel_file>" --symbol "<fn_name>" \
  --signature "<sig>" --intent "<why>" --returns "<ret>" --cases "<case1>" --path . --json
python <skill_dir>/scripts/manage_spec.py validate --path . --json
```
- **Additive Regression Guard**: Never silently delete certified `test_*` functions or existing `Canonical Cases`. Pass `--allow-breaking --reason "<why>"` only for intentional contract changes.

### Skill Graph, Doctor Audit & CLS Memory Consolidation
```bash
python <skill_dir>/scripts/route_skills.py inspect --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --path . --json
python <skill_dir>/scripts/route_skills.py show "<skill_id>" --path . --json
python <skill_dir>/scripts/route_skills.py bind --skill "<skill_id>" --target "<rel_file>" --symbol "FUNC:<fn_name>" --reason "<why>" --path . --json
python <skill_dir>/scripts/doctor.py audit [--fix] --path . --json
python <skill_dir>/scripts/consolidate_memory.py --force --meta --evolve-skills --path . --json
```

---

## Reference Index

| Situation | Reference | Purpose |
| :--- | :--- | :--- |
| CLI flags & JSON output schemas | [`references/scripts_api_reference.md`](references/scripts_api_reference.md) | Schemas for `proven` subcommands and wrapper scripts. |
| Multi-round mutation feedback | [`references/tri_agent_arena.md`](references/tri_agent_arena.md) | Iterative mutation verification (`proven arena`, max 3 rounds). |
| Test failed execution or mutation check | [`references/proof_gate_guide.md`](references/proof_gate_guide.md) | Diagnosis codes (`WEAK_ASSERTION`, `UNCHECKED_SIDE_EFFECT`, `MISSING_EXCEPTION_CONTRACT`). |
| Impact analysis or reviewer lookup | [`references/tier2_guide.md`](references/tier2_guide.md) | Call-graph PageRank impact estimation and `git log` triage. |
| Polyglot projects (Rust, Go, JS, TS, C, C++, Java, C#) | [`references/universal_lcov_guide.md`](references/universal_lcov_guide.md) | 9-language Tree-sitter AST extraction and `[runners]` config. |
| Installing across agent tools | [`references/agent_integration.md`](references/agent_integration.md) | Setup via `proven init --hooks all --ci` or `npx skills add`. |
