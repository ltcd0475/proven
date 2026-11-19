# Quickstart Guide (`proven` v1.1.0)

## Option A: Install as an Agent Skill via `npx`
```bash
npx skills add minhquang0407/proven
# Or globally:
npx skills add minhquang0407/proven -g
```
On first invocation, the skill wrapper downloads the prebuilt `proven` release binary for your OS/CPU (Windows x64, Linux x64, macOS arm64/x64) or builds via `cargo` if available.

---

## Option B: Build or Install the Standalone CLI
- **Rust Toolchain** (`cargo` / `rustc` 1.85+)

```bash
cargo install --git https://github.com/minhquang0407/proven
# Or from a local clone:
cargo build --release
./target/release/proven --version
```

---

## Step 1: Initialize Project Config, Graphs & Lifecycle Hooks
```bash
proven init --path . --hooks all [--ci] --json
```
By default `proven.toml` uses **`[gate].mode = "gradual"`** (low-friction capture: injects Blueprints non-blockingly and auto-drafts `[LEGACY_UNVERIFIED]` specs on ordinary edits while keeping strict PreToolUse gates on `high_risk_paths` and blocking `REGRESSION_TEST_DROPPED`). Set `mode = "strict"` to require 8-field specs before editing any non-trivial file.

You can also customize per-language runners under `[runners.custom]` and sandbox execution (`sandbox = true` default) inside `proven.toml`.

---

## Step 2: Install Agent Skill Wrappers (Optional Standalone Setup)
Copy the `proven` skill into your coding agent directories (`.claude/skills/proven`, `.agents/skills/proven`, `.windsurf/skills/proven`, `.openclaw/skills/proven`):
```bash
python skills/proven/scripts/install_skill.py --target all
```

---

## Step 3: Run the Verification Workflow

### 1. Inspect Blueprint & Route Function-Level Skills
```bash
proven blueprint --file "src/pricing.py" --symbol "FUNC:calculate_order_total" --path . --json
proven skill show "<chosen_skill_id>" --path . --json
```

### 2. Static Guard & Two-Phase Blind Spec Context
```bash
proven check-code --files "src/pricing.py" --path . --json
proven context --target "FUNC:calculate_order_total" --file "src/pricing.py" --blind --path . --json
proven context --target "FUNC:calculate_order_total" --file "src/pricing.py" --path . --json
```

### 3. Run Tests & Isolated AST Mutation Verification
```bash
proven verify-proof \
  --target "FUNC:calculate_order_total" \
  --test "tests/test_pricing.py" \
  --file "src/pricing.py" \
  --mutation-check \
  --json
```
If `proof_grade` is `"SILVER"`, inspect `mutation_proof.details` for surviving mutants and add assertions until `proof_grade` reaches `"TITANIUM"` (`0` surviving mutants), sealing `.snapshots/` and `docs/specs/test_graph.json`.

### 4. Audit Drift & Evolve Learned Pitfalls
```bash
proven doctor audit [--fix] --path . --json
proven sleep --force --meta --evolve-skills --path . --json
```
