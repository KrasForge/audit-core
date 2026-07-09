# Halmos symbolic-execution integration (Phase 5B)

Phase 5B already generates a runnable Foundry **fuzzing** invariant suite
(`gen-invariants` → `Handler.sol` + `Invariants.t.sol`). Halmos adds the
complementary **symbolic-execution** lane: instead of throwing concrete random
inputs at the protocol, it proves each invariant holds for *every* input on a
bounded path — or hands back a concrete counterexample when it does not.

## What it generates

`halmos-check` writes `test/audit-core/HalmosChecks.t.sol`, a Foundry test
contract that:

- inherits `SymTest` (Halmos cheatcodes) and forge-std `Test`;
- deploys the busiest in-scope contract in `setUp`;
- exposes a `_symbolicActions()` helper that drives every state-changing entry
  point once with Halmos symbolic values (`svm.createUint256`,
  `svm.createAddress`, `svm.createBool`, …);
- emits one `check_<invariant>()` function per discovered invariant. Each drives
  the symbolic actions and then asserts the invariant's Solidity expression.
  Invariants without a machine-checkable expression become clearly-marked
  `// TODO` stubs so the suite still compiles.

Invariants come from `p2_threat_modeling/invariants.json` (accounting,
authorization, lifecycle, economic, or a flat `invariants` list) and are seeded
with the protocol-type invariant library (ERC20/ERC4626/AMM/lending) detected
from the target source, so the suite carries real assertions even without an
artefact.

## Running it

Halmos is an optional external tool. When the `halmos` binary is absent (or
`--skip-tools` is passed) the harness is still written and the run degrades
gracefully with `available: false` — nothing else in the pipeline breaks.

```
audit-core halmos-check <repo> [--invariants <path>] [--target <Contract>] \
    [--output-dir <dir>] [--skip-tools]
```

Under the hood it runs:

```
halmos --function check_ --match-contract HalmosChecks
```

## Results

Output is folded into `p5_dynamic_analysis/test-results.json`:

- **counterexamples** → `violations` (`tool: "halmos"`, `method: "symbolic"`,
  `severity: "high"`, with the reported counterexample model);
- **proved functions** → `provenProperties` (`tool: "halmos"`);
- a per-function `testRuns` entry (`pass`/`fail`) for each `check_*`.

## MCP tool

The same flow is exposed as the `halmos_check` MCP tool
(`repo`, `output_dir`, `target`, `skip_tools`), mirroring `gen_invariants`.

## Where it lives

- `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py` — generation,
  `parse_halmos_output`, `run_halmos`, and the test-results fold.
- `halmos-check` CLI command in `src/audit_core/cli.py`.
- `halmos_check` MCP tool in `src/audit_core/mcp_server.py`.
- Halmos is registered in the tool doctor (`tools_report.py`, Formal
  verification, phases p2/p5).
