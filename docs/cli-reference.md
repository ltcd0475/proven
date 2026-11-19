# Proven CLI Reference (`proven` v1.1.0)

`proven` provides AST/call-graph indexing, 8-field Spec snapshots, function-level Skill-in-Graph routing, static guardrails (`<50ms`), lifecycle hooks, stdio MCP tools, isolated AST mutation verification, and failure-rule consolidation through a single CLI binary.

> **Note**: Every subcommand can be called directly (`proven <subcommand>`) or under the `agent` namespace (`proven agent <subcommand>`).

---

## 1. Initialization & Configuration (`proven init`)
Initializes `proven.toml`, `.proven/.gitignore`, unified graph sync, lifecycle hooks (`--hooks claude|cursor|git|all|none`), and optional GitHub Actions CI gate (`--ci`).

```bash
proven init --path . --hooks all --ci --json
```

### Key `proven.toml` Settings
- **`[gate].mode`**: `"gradual"` *(default — non-blocking Blueprint + PostToolUse draft spec capture on ordinary files; strict gates enforced on `high_risk_paths` and regression test deletion)* or `"strict"` *(enforces ColdWriteBounce and Spec-Before-Code on all non-trivial files)*.
- **`[runners]`**:
  - `sandbox = true` *(default — runs AST mutation tests inside an isolated temporary sandbox with linked `node_modules`/`.venv` so the working tree is never edited in-place)*
  - `timeout_multiplier = 4`, `min_timeout_ms = 10000`, `max_timeout_ms = 120000` *(dynamic timeout computed from measured baseline latency)*
  - `[runners.custom]` *(per-language overrides such as `typescript = "npx vitest run {test}"`, `java = "./gradlew test --tests {test}"`)*

---

## 2. Structured Contracts (`proven spec`, alias: `doc`)
Manages 8-field function contracts in `docs/specs/<file>.spec.md` and append-only snapshot ledgers in `docs/specs/.snapshots/`.

```bash
proven spec show "FUNC:calculate_order_total" --path . --json
proven spec search "discount" --path . --json
proven spec history "FUNC:calculate_order_total" --path . --json
proven spec diff "FUNC:calculate_order_total" --from 1 --to 2 --path . --json
proven spec bootstrap --file "src/pricing.py" --path . --json
proven spec validate --path . --json
proven spec upsert --file "src/pricing.py" --symbol "calculate_order_total" \
  --signature "def calculate_order_total(amount: float) -> float" \
  --intent "Compute total with discount guards" --returns "float" \
  --cases "(100.0) -> 100.0" [--allow-breaking --reason "..."] --path . --json
```

---

## 3. Function-Primary Skill Routing (`proven skill`)
Maps `SKILL.md` / `.cursor/rules` / `CLAUDE.md` directly to `FUNC:<name>` nodes via AST body matching and 1–2 hop Call-Graph propagation, with 2-step untruncated loading.

```bash
proven skill inspect --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
proven skill show "<skill_id>" --path . --json
proven skill catalog [--query "<keyword>"] --path . --json
proven skill add "<skill_id_or_path>" [--vendor] --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
proven skill bind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
proven skill unbind --skill "<skill_id>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --path . --json
proven skill remove "<skill_id>" --path . --json
proven skill create --name "<slug>" --target "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --rules "<rules>" --path . --json
proven skill list --path . --json
proven skill sync --path . --json
```

---

## 4. Pre-Code Blueprint & Static Guard (`proven blueprint`, `proven check-code`)

```bash
proven blueprint --file "src/pricing.py" [--symbol "FUNC:calculate_order_total"] --intent edit --path . --json
proven check-code --files "src/pricing.py" --path . --json
```

Checks `SPEC_SIGNATURE_MISMATCH`, `UNVERIFIED_BUSINESS_RULE`, `MISSING_GUARD`, `LAYER_VIOLATION`, `CALLER_SIGNATURE_BREAKAGE`, `ENV_CONFIG_DRIFT`, `UNLOADED_BOUND_SKILL_ADVISORY`, and `AI_SHORTCUT_ANTIPATTERN`.

---

## 5. Lifecycle Hooks & MCP Server (`proven hook`, `proven mcp`)

```bash
proven hook install --target all --path .
proven hook run --event pre-tool --path .   # or post-tool | stop | pre-commit (reads JSON on stdin)
proven hook reset-session --path . --json
proven mcp serve --path .
```

---

## 6. Graph Drift & Conflict Auditor (`proven doctor`)

```bash
proven doctor audit [--fix] --path . --json
proven doctor migrate --from "src/old.py::FUNC:old_fn" --to "src/new.py::FUNC:new_fn" --path . --json
proven doctor archive --target "src/old.py::FUNC:dead_fn" --path . --json
```

---

## 7. Context Extraction & Test Verification (`proven scan`, `proven refresh`, `proven context`, `proven verify-proof`, `proven test`, `proven arena`)

```bash
proven scan --path . --base main --head HEAD [--fan-out] [--json]
proven refresh --path . [--base main] [--head HEAD] [--json]
proven context --target "FUNC:calculate_order_total" [--file "src/pricing.py"] [--blind] [--spec "<spec>"] --path . [--json]
proven verify-proof --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" [--file "src/pricing.py"] [--mutation-check] [--max-mutants 6] --path . [--json]
proven test list --path . --json
proven test show "FUNC:calculate_order_total" --path . --json
proven test bind --symbol "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" --path . --json
proven test unbind --symbol "src/pricing.py::FUNC:calculate_order_total" --test "tests/test_pricing.py" --path . --json
proven arena --target "FUNC:calculate_order_total" --test "tests/test_pricing.py" --round 1 --path . [--json]
```

---

## 8. Call-Graph Attention, Impact & Reviewer Triage (`proven explain-attention`, `proven impact`, `proven triage`)

```bash
proven explain-attention --target "FUNC:calculate_order_total" [--hops 3] [--top-k 5] [--visualize] [--json]
proven impact --target "FUNC:calculate_order_total" --path . [--json]
proven triage --query "discount off by one" [--max-devs 3] [--max-files 5] --path . [--json]
```

---

## 9. Failure Memory & Skill Evolution (`proven sleep`, `proven memory`)

```bash
proven sleep --path . [--threshold 10] [--force] [--meta] [--evolve-skills] [--json]
proven memory list [--target "FUNC:calculate_order_total"] --path . [--json]
proven memory pin --target "FUNC:calculate_order_total" --lesson "..." --failure-mode "DIV_ZERO_OR_BOUNDARY" --path .
proven memory meta-promote --path . [--json]
proven memory meta-list --path . [--json]
```

---

## 10. Local Self-Test Smoke Suite (`proven selftest`, alias: `benchmark`)
Runs local synthetic verification checks (see `docs/ab_*.json` for the 120-repo empirical benchmark datasets).

```bash
proven selftest run [--regime all|small|large|dirty|cross-repo] [--json]
proven selftest init --dir .proven/selftest_arena [--json]
proven selftest grade --dir .proven/selftest_arena [--report docs/ARENA_SCORE.md] [--json]
proven selftest report --path . --output docs/SELFTEST_REPORT.md [--json]
```
