# Runnable per-protocol invariant fuzz harness

Fuzzing finds accounting and state-machine bugs manual review misses, and most
contestants skip per-protocol invariant setup because it is tedious. This
generator emits a ready-to-run Foundry invariant suite seeded with the
protocol's real functions, actors, and invariants, so the tedious part is done.

It is a Phase 5 capability. Phase 2 discovers invariants and Phase 5 scaffolds
handlers; this makes them compile and run.

## Supported inputs

- The target repository (in-scope Solidity under `src/` and `contracts/`).
- The run's `invariants.json` (accounting, authorization, lifecycle, economic).
- Optionally a named target contract; otherwise the contract with the most
  state-changing entry points is chosen.

## Commands

| Command | Purpose |
|---|---|
| `audit-core gen-invariants <repo>` | Generate the suite, record it in `test-workspace.json`. Add `--run` to run it. |
| MCP `gen_invariants` | Same, with `run_forge` to run. |

## What is generated

Two files under `<repo>/test/audit-core/`:

- `Handler.sol`: extends forge-std `Test`, holds the target and a shared actor
  set. Each state-changing entry point gets a handler function that selects a
  pranked actor, bounds its uint inputs, fills address parameters with the actor
  and other types with safe defaults, and calls the target. View and pure
  functions are skipped.
- `Invariants.t.sol`: a setUp that deploys the target, wires the handler as the
  fuzz target, funds the actors with `vm.deal`, and restricts the fuzzer to the
  handler's state-changing selectors via `targetSelector`. Each discovered
  invariant that carries a Solidity expression is asserted; expressionless
  invariants become clearly-marked TODO stubs so the suite stays compilable.

## Running and ingestion

With `--run`, the suite is executed with `forge test` when Foundry is present.
Failing invariants are parsed and folded into `test-results.json` as violations
(property, method, tool, counterexample, high severity) plus a summary test run,
matching the dynamic-results shape the Phase 5 pipeline already ingests. When
Foundry is absent the run skips gracefully; the failure parser is covered
directly, so a seeded violation is caught without the toolchain.

The generated files are recorded in `test-workspace.json` (a handler scaffold
entry plus the file paths under `invariantHarnesses`).

## Testing

Each stage has fixtures: the handler and invariant generators; the realistic
setup wiring; the failure parser and run integration; the file writing and
manifest; and a self-contained `MiniVault` with a seeded accounting bug that
asserts the emitted suite is structurally compile-ready and that the seeded
violation is caught. A `forge build` plus `forge test` integration test runs
when Foundry is installed and skips otherwise.
