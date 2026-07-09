# solc SMTChecker (CHC/BMC) integration (Phase 5B)

`smtcheck` runs solc's **built-in SMTChecker** over the in-scope sources and
folds the result back into the phase-5 dynamic-analysis artefacts. Unlike the
other phase-5 formal tools (`halmos-check`, `certora-prep`, `scribble-arm`), the
SMTChecker ships *inside the compiler* — there is **no external dependency**
beyond a `solc` that was built with an SMT solver (z3).

Where fuzzing and symbolic execution drive the protocol's own bytecode, the
SMTChecker discharges a fixed set of built-in **safety targets** — `assert`
reachability, arithmetic `overflow`/`underflow`, `divByZero`, `outOfBounds`,
`popEmptyArray`, `balance` — with either engine:

| Engine | What it does |
|---|---|
| CHC (Constrained Horn Clauses) | Proves a target across *all* transaction sequences |
| BMC (Bounded Model Checking) | Checks a target up to a bounded number of steps |

## What it does

1. Gathers the in-scope Solidity sources (`src/`, `contracts/`, skipping
   vendored/test dirs) via the shared `gather_sources` helper.
2. Assembles a solc **Standard-JSON** input carrying *every* source (so imports
   resolve) with `settings.modelChecker` enabled for the chosen engine, the
   default safety targets, and an optional per-query timeout.
3. Invokes `solc --standard-json` and parses the SMTChecker diagnostics.

`parse_smtchecker_output` accepts the Standard-JSON dict, its JSON text, or plain
CLI text. A solc warning is treated as an SMTChecker diagnostic when its error
code is a known SMTChecker code (`6328` assert, `4984` overflow, `3944`
underflow, `4144` divByZero, `8656` outOfBounds, …) or its text carries an
SMTChecker phrase signature. Each becomes a structured finding
`{target, file, line, message, engine, code[, counterexample]}`.

**Proven vs. violated.** Under an SMT-enabled run, every requested safety target
that produced *no* warning has been discharged by the solver, so it is recorded
as a **proven property**; every warning becomes a **violation** with any
`Counterexample:` model captured. Both fold into
`p5_dynamic_analysis/test-results.json` (`provenProperties`, `violations`,
`testRuns`).

## Graceful degradation

The run degrades gracefully — `available: false` with a `skippedReason`, no
folding — when:

- `--skip-tools` is passed,
- no in-scope Solidity sources are found,
- `solc` is not on `PATH`, or
- the available `solc` was built **without an SMT solver** (detected from output
  like "no SMT solver was found" / "compiled without SMT support").

This keeps CI green on machines without a z3-enabled compiler.

## CLI

```
audit-core smtcheck <repo> \
    [--engine chc|bmc] \
    [--timeout <ms>] \
    [--skip-tools] \
    [--output-dir <dir>]
```

## MCP

The `smtcheck` tool mirrors the CLI: it runs `run_smtchecker` over the repo and
writes the folded `test-results.json` under the audit output directory.
