---
name: proven
description: |
  Spec-first AST context extraction, function-level Skill-in-Graph progressive disclosure, 8-field spec snapshots, static code guard, and AST mutation testing CLI for coding agents. Use when authoring new code or features, writing or reviewing tests, auditing PRs, or verifying implementations against specifications and mutations.
version: 1.1.0
author: LTCD
license: MIT OR Apache-2.0
tags:
  - testing
  - mutation-testing
  - ast
  - call-graph
  - specifications
  - agent-kit
---

# Proven — Agent Control Kit

**Proven (`proven`)** orchestrates specification-driven implementation, function-primary skill routing, static guardrails, and AST mutation verification across **9 languages**:

- **Function-Primary Skill-in-Graph (`proven skill inspect|show|catalog|add|bind`)**: Maps `SKILL.md` / `.cursor/rules` / `CLAUDE.md` directly to individual functions (`FUNC:<name>`) via AST body isolation, 1–2 hop Call-Graph propagation, and git-tracked `docs/specs/skill_graph.json`. Step 1 (`inspect`) lists **all** bound and suggested skills per function + `description` with zero Top-K cutoff; Step 2 (`show`) loads **100% untruncated** `SKILL.md` instructions for your chosen skill.
- **Pre-Code Blueprint & Spec Lock (`proven blueprint` / `blueprint.py`)**: Extracts the full function-level `skill_map`, `docs/specs/` contracts, canonical sibling archetypes (return types & mandatory guards), layer rules, and `.env.example` keys, locking `Spec Lock`.
- **8-Field Structured Specs & Snapshots (`proven spec` / `manage_spec.py`)**: Maintains 1-to-1 `docs/specs/<rel_path>.spec.md` (`Signature`, `Intent`, `Inputs`, `Output & Errors`, `Guards`, `Constants`, `Side Effects & Invariants`, `Canonical Cases`) with append-only snapshots and `show|search|history|diff|upsert|bootstrap|validate`.
- **Static Code Guard (`proven check-code` / `check_code.py`)**: Verifies spec signature match, locked constants, sibling/spec guards, architecture layer boundaries, caller arity compatibility, `.env.example` keys, non-blocking unloaded-skill advisories, and AI error-handling shortcuts (`<50ms`).
- **Blind Spec Context & AST Mutation Gate (`proven context --blind`, `proven verify-proof --mutation-check`)**: Runs two-phase spec-first testing across units, integration slices, concurrency barriers, and mutations, automatically sealing `TITANIUM_VERIFIED` spec snapshots.

> **Invocation Note**: Run the wrapper scripts inside `<skill_dir>/scripts/` (e.g. `python <skill_dir>/scripts/blueprint.py ...`) or invoke `proven` directly on `PATH`. On first run after `npx skills add minhquang0407/proven`, the wrapper downloads or builds `proven` into `<skill_dir>/bin/`.

---

## Reference Index

| Situation | Reference | Purpose |
| :--- | :--- | :--- |
| CLI flags & JSON output schemas | [`references/scripts_api_reference.md`](references/scripts_api_reference.md) | Schemas for `proven` subcommands and wrapper scripts. |
| Multi-round mutation feedback | [`references/tri_agent_arena.md`](references/tri_agent_arena.md) | Iterative mutation verification (`proven arena`, max 3 rounds). |
| Test failed execution or mutation check | [`references/proof_gate_guide.md`](references/proof_gate_guide.md) | Diagnosis codes (`WEAK_ASSERTION`, `UNCHECKED_SIDE_EFFECT`, `MISSING_EXCEPTION_CONTRACT`). |
| Impact analysis or reviewer lookup | [`references/tier2_guide.md`](references/tier2_guide.md) | Call-graph PageRank impact estimation and `git log` triage. |
| Polyglot projects (Rust, Go, JS, TS, C, C++, Java, C#) | [`references/universal_lcov_guide.md`](references/universal_lcov_guide.md) | 9-language AST extraction and custom test runner configuration. |
| Installing across agent tools | [`references/agent_integration.md`](references/agent_integration.md) | Setup via `npx skills add minhquang0407/proven` or local installer. |

---

## Closed-Loop Agent Workflow

### Stage 1: BLUEPRINT & PROGRESSIVE SKILL DISCLOSURE (Before Creating or Editing Code)
```bash
python <skill_dir>/scripts/blueprint.py --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --intent edit --path . --json
# Or inspect only the skill map:
python <skill_dir>/scripts/route_skills.py inspect --file "<rel_file>" [--symbol "FUNC:<fn_name>"] --path . --json
```
- **Step 1 (Choose without truncation loss)**: Review `skill_map.functions[]` (`bound_skills`, `suggested_skills`, and `description`) plus `applicable_layer_rules`, `sibling_archetype.common_guards`, and `allowed_env_keys`.
- **Step 2 (Load 100% full rules)**: Pick only the skill(s) matching your current task goal and load the complete `SKILL.md` body:
  ```bash
  python <skill_dir>/scripts/route_skills.py show "<skill_id>" --path . --json
  ```

### Stage 2: SPEC-BEFORE-CODE (8-Field Contract in `docs/specs/`)
- For new or `MEDIUM`/`HIGH`-risk logic, create or update the mirrored contract in `docs/specs/<rel_file>.spec.md` **before** editing production code:
  ```bash
  python <skill_dir>/scripts/manage_spec.py upsert --file "<rel_file>" --symbol "<fn_name>" \
    --signature "<sig>" --intent "<why>" --returns "<ret>" --cases "<case1>" --path . --json
  ```
- Include all 8 fields (`Signature`, `Intent`, `Inputs`, `Output & Errors`, `Guards`, `Constants`, `Side Effects & Invariants`, `Canonical Cases`) so callers and blind tests need zero implementation code.

### Stage 3: IMPLEMENT & STATIC GUARD (`proven check-code`)
- Write production code conforming to `Spec Lock`, loaded skills, `applicable_layer_rules`, and `sibling_archetype`, avoiding `.unwrap()`/`.expect()`/`except: pass`/`TODO: implement`.
- Run immediate verification (`<50ms`):
  ```bash
  python <skill_dir>/scripts/check_code.py --files "<rel_file>" --path . --json
  ```
- Resolve every error violation (`SPEC_SIGNATURE_MISMATCH`, `UNVERIFIED_BUSINESS_RULE`, `MISSING_GUARD`, `LAYER_VIOLATION`, `CALLER_SIGNATURE_BREAKAGE`, `ENV_CONFIG_DRIFT`, `AI_SHORTCUT_ANTIPATTERN`) before testing.

### Stage 4: BLIND SPEC-FIRST TESTS & FULL CONTEXT
1. **Phase A (`--blind`)**: Extract specs, `missing_sibling_guards`, and `inferred_invariants` without reading implementation bodies:
   ```bash
   python <skill_dir>/scripts/get_target_context.py --target "FUNC:<target_name>" --file "<rel_file>" --blind [--spec "<spec>"] --path . --json
   ```
   Write Turn-1 tests strictly from `structured_spec` / `discovered_specs`, `missing_sibling_guards`, and boundary probes (`0`, `-1`, empty, `None`). **When testing existing code**, never rewrite failing spec tests to match broken implementation output; report candidate bugs cleanly.
2. **Phase B (Full Context)**: Inspect integration slice (`integration_slice != null` -> use real SQLite `:memory:` / callers without mocking internal callees), concurrency barriers (`concurrency_risk != null` -> spawn multi-worker Barrier tests, Go `-race`), `[ORACLE_REVIEW]` (`unverified_literals`), and `config_audit`.

### Stage 5: MUTATION GATE, TEST-IN-GRAPH & SNAPSHOT SEAL
```bash
python <skill_dir>/scripts/verify_runtime_proof.py \
  --target "FUNC:<target_name>" \
  --test "tests/test_<module>.py" \
  --file "<rel_file>" \
  --mutation-check \
  --path . \
  --json
```
- Add assertions targeting survived mutants in `mutation_proof.details` until `proof_grade == "TITANIUM"` (or run `run_arena.py`). Passing verification automatically seals `TITANIUM_VERIFIED` + `ast_sha256` into `docs/specs/.snapshots/`, records `VERIFIES_SYMBOL` + `test_*` hashes into git-tracked `docs/specs/test_graph.json`, and marks matching `LESSON` entries `resolved`.
- **Additive Guard**: Never silently remove certified `test_*` functions or existing `Canonical Cases`. Use `manage_spec.py upsert --allow-breaking --reason "<why>"` only for intentional spec changes.

### Stage 6: SKILL GRAPH, DOCTOR AUDIT & SKILL EVOLUTION
- Discover global skills, add needed skills to `docs/specs/skill_graph.json`, bind to specific functions (`--symbol FUNC:<fn_name>`), audit drift/conflicts with `doctor.py`, or evolve Local Micro-Skills via `consolidate_memory.py --evolve-skills`:
  ```bash
  python <skill_dir>/scripts/route_skills.py catalog --query "<keyword>" --path . --json
  python <skill_dir>/scripts/route_skills.py add "<skill_id_or_path>" [--vendor] --file "<rel_file>" --symbol "FUNC:<fn_name>" --path . --json
  python <skill_dir>/scripts/route_skills.py bind --skill "<skill_id>" --target "<rel_file>" --symbol "FUNC:<fn_name>" --reason "<why>" --path . --json
  python <skill_dir>/scripts/route_skills.py create --name "<slug>" --target "<rel_file>" --symbol "FUNC:<fn_name>" --rules "<rules>" --path . --json
  python <skill_dir>/scripts/doctor.py audit [--fix] --path . --json
  python <skill_dir>/scripts/doctor.py migrate --from "<old_file>::FUNC:<old>" --to "<new_file>::FUNC:<new>" --path . --json
  python <skill_dir>/scripts/doctor.py archive --target "<file>::FUNC:<old>" --path . --json
  python <skill_dir>/scripts/consolidate_memory.py --force --meta --evolve-skills --path . --json
  ```
