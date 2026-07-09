# Certora CVL scaffolding + prover run (Phase 5B)

`certora-prep` emits a [Certora Verification Language](https://docs.certora.com/)
(CVL) specification scaffold and a matching `certora.conf` from the invariants
discovered in earlier phases, then runs the Certora Prover and folds each rule's
result back into the phase-5 dynamic-analysis artefacts.

Where fuzzing (`test-workspace`) and symbolic execution (`halmos-check`) drive
the protocol's own bytecode, the Certora Prover compiles each contract to its
internal representation and discharges CVL rules/invariants with an SMT backend,
proving a property over every reachable state or returning a concrete
counterexample.

## What it generates

For the busiest in-scope contract (or `--target <Name>`):

- `certora/specs/<Contract>.spec` — a CVL scaffold:
  - a `methods { ... }` block declaring zero-arg view getters `envfree`;
  - one `invariant <id>() <expr>;` block per discovered invariant that carries a
    machine-checkable expression (the Solidity `target.`/`t.` handle is stripped
    for CVL surface syntax);
  - a `rule <id>() { // TODO ... }` stub for every invariant whose property
    could not be inferred, so the spec stays structurally complete.
- `certora/<Contract>.conf` — `files`, `verify` (`Contract:certora/specs/Contract.spec`),
  `solc` (derived from the p1 fingerprint's `compiler.versions[0]`, mapped to the
  Certora binary name, e.g. `0.8.19` → `solc8.19`), `msg`, and `rule_sanity`.

Invariants are read from `p2_threat_modeling/invariants.json` (via
`invariants_from_artefacts`) and seeded with protocol-type library invariants
detected from the target source, so the spec carries real assertions even
without an `invariants.json`.

## Running the prover

The scaffold is **always** written. The prover only runs when **both**:

1. `certoraRun` is on `PATH`, and
2. a `CERTORAKEY` is present in the environment.

When either is missing (or `--skip-tools` is passed), the run degrades
gracefully — the result carries `available: false` and a `skippedReason`, and no
prover call is made. This keeps CI green on machines without a Certora licence.

When the prover runs, `parse_certora_output` classifies each rule/invariant:
`SUCCESS`/`VERIFIED`/`PASSED` become **proven properties**, while
`VIOLATED`/`FAILED`/`ERROR`/`TIMEOUT`/`UNKNOWN` become **violations** with the
reporting line captured as the counterexample. Both fold into
`p5_dynamic_analysis/test-results.json` (`provenProperties`, `violations`,
`testRuns`).

## CLI

```
audit-core certora-prep <repo> \
    [--invariants invariants.json] \
    [--fingerprint fingerprint.json] \
    [--target Contract] \
    [--skip-tools] \
    [--output-dir <dir>]
```

## MCP

The `certora_prep` tool mirrors the CLI: it reads upstream `invariants.json` and
`fingerprint.json` from the audit output directory, runs `run_certora`, and
writes the folded `test-results.json`.
