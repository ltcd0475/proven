# Runtime Execution & AST Mutation Gate Guide

## Why Line Coverage Is Not Enough
Traditional coverage tools only check whether a line of code was *executed* during a test run. An agent can write `def test_foo(): foo(1); assert True` to achieve 100% line coverage while catching 0% of actual bugs.

Proven enforces a 2-Stage Verification Gate (`src/mutation_gate.rs`):

---

## Stage 1: Execution & Static Invocation Proof
When you run:
```bash
proven verify-proof --target "FUNC:calculate_total" --test "tests/test_billing.py" --json
```
Proven verifies:
1. **Path Security**: Both `--test` and `--file` must reside inside the repository root (symlink escape and `..` path traversal are strictly rejected) and must not start with `-` (argument injection prevention).
2. **Test Suite Execution**: Runs the language-appropriate test runner (`python -B -m pytest`, `cargo test --quiet`, `go test`, `node` / `npx --no-install jest`) without a shell (`Command::new`) so shell metacharacters cannot execute arbitrary commands.
3. **Body & Transitive Invocation Proof**: Parses the test file (stripping comments, docstrings, and `import`/`from`/`use` statements) to verify the target symbol is invoked directly or within `<= 6` transitive call-graph hops. If static traversal returns `false` after baseline tests pass, Proven runs a **1-shot sandboxed runtime entry-trap probe** inside an isolated `MutationSandbox` (never mutating the working tree) to confirm indirect/framework handler execution (such as web route callbacks) before mutation testing.

---

## Stage 2: AST Mutation Gate (`--mutation-check`)
When `--mutation-check` is enabled:
```bash
proven verify-proof --target "FUNC:calculate_total" --test "tests/test_billing.py" --mutation-check --max-mutants 6 --json
```
Proven's AST mutator generates up to `--max-mutants` (clamped to `>= 1`) targeted mutants sampled evenly across the target function body (plus secondary operators on compound conditions when budget allows) across three operator groups:
- **`Red1_BoundaryHunter`**: Flips boundary and comparison operators (`>=` <-> `<`, `<=` <-> `>`, `>` <-> `<=`, `<` <-> `>=`, `==` <-> `!=`, `===` <-> `!==`), arithmetic operators (`+` <-> `-`, `*` <-> `//` in Python, `*` <-> `/` in brace languages), and bitwise shifts (`<<` <-> `>>`, `>>> 0` -> `>>> 1`).
- **`Red2_SideEffectNullifier`**: Mutates augmented assignments (`+=` <-> `-=`, `*=` <-> `/=`, `//=` -> `*=`, `|=` <-> `&=`, `<<=` <-> `>>=`), boolean assignments/literals (`= True` <-> `= False`, `= true` <-> `= false`), and scalar sentinel returns (`return 0` -> `return 1`, `return -1` -> `return 1`).
- **`Red3_ChaosPoisoner`**: Mutates logical connectors (`and` <-> `or`, `&&` <-> `||`), membership and null guards (`in` <-> `not in`, `is None` <-> `is not None`), and negated branch guards (`if not ` -> `if `, `if (!` -> `if (`).

### Crash-Safe & Thread-Safe Atomic Restoration (`FileRestoreGuard` + `RepoMutationLockGuard`)
Before mutating a source file on disk, `RepoMutationLockGuard` serializes concurrent mutation checks across threads and processes (`.proven/.mutation.lock`), and `FileRestoreGuard` captures the exact original bytes in memory and guarantees restoration in its `Drop` implementation—even if the test runner times out or panics. If the source file is read-only and cannot be written, the mutant is safely skipped rather than falsely counted as survived.

---

## Understanding Proof Grades
- **`TITANIUM`** (`proof_status: "pass"`): Tests pass, target is invoked, and **100% of tested AST mutants are killed** with zero infrastructure timeouts (or `0` mutable operators exist with real assertions). Always passes `Stop`.
- **`SILVER`** (`proof_status: "pass"`): Tests pass and target is invoked, with partial mutant kills (`> 0` killed and `> 0` survived, or `0`-mutant function with assertions when `--mutation-check` was omitted). Survived mutants are diagnosed (`causal_reflexion`) and recorded in `memory.json`. Passes `Stop` only when qualifying (`mutation_score >= 0.80`, or `<= 1` surviving equivalent mutant after `>= 2` runs); sub-threshold `SILVER` blocks at `Stop`.
- **`BRONZE`** (`proof_status: "fail"`): `0` mutants killed when `mutants_total > 0`, `--mutation-check` omitted on a function with mutable AST operators, or `0` mutants with zero assertions. Never sealed as verified and always blocks at `Stop` when `enforce_on_stop = true`.
- **`NONE` / `FAILED`** (`proof_status: "fail"`): `FAILED` when baseline tests fail; `NONE` when baseline passes but the target is never reached (even after 6-hop traversal and sandboxed entry-trap probe).
