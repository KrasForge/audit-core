# Scribble annotation instrumentation (Phase 5B)

`scribble-arm` derives [Scribble](https://docs.scribble.codes/) annotations from
the invariants discovered in earlier phases, embeds them as `///` NatSpec
comments in an annotated copy of the target contract, then runs `scribble --arm`
to rewrite the contract into an instrumented one the existing Foundry/Echidna
harness can run against.

Where fuzzing (`test-workspace`), symbolic execution (`halmos-check`) and the
Certora Prover (`certora-prep`) each express the protocol's invariants in a
tool-specific harness or spec that runs *alongside* the contract, Scribble embeds
the properties **inside** the Solidity source and rewrites the contract so every
annotation becomes an inline runtime check. The armed contract then breaks the
moment a property is violated under the *existing* test suite — no separate
driver required.

## What it generates

For the busiest in-scope contract (or `--target <Name>`):

- `scribble/<Contract>.sol` — an annotated copy of the source with `///`
  Scribble annotations inserted above the relevant declarations:
  - a contract-level `/// #invariant {:msg "<id>"} <expr>;` above the `contract`
    declaration for each global invariant that carries a machine-checkable
    expression;
  - a `/// #if_succeeds {:msg "<id>"} <expr>;` post-condition above a
    state-changing entry point when the invariant's id/description names that
    function;
  - a `/// #if_updated {:msg "<id>"} <expr>;` check above a state variable when
    the invariant's id/description names that variable;
  - a plain `// TODO: Scribble annotation for '<id>': <desc>` note above the
    contract for every invariant whose expression could not be inferred, so the
    reviewer can still see what was intended.

The Solidity `target.`/`t.` harness handle is stripped from each expression,
since a Scribble annotation lives *inside* the contract and references members
bare.

Invariants are read from `p2_threat_modeling/invariants.json` (via
`invariants_from_artefacts`) and seeded with protocol-type library invariants
detected from the target source, so annotations are produced even without an
`invariants.json`.

## Arming the contract

The annotated source is **always** written. `scribble --arm` only runs when the
`scribble` binary is on `PATH`. When it is absent (or `--skip-tools` is passed),
the run degrades gracefully — the result carries `available: false` and a
`skippedReason`, and no arming is attempted. This keeps CI green on machines
without Scribble installed.

When the arm runs, `parse_scribble_output` extracts the count of instrumented
annotations and any error lines; `scribble/*.sol` are collected into the
`instrumentedFiles` manifest. A single `testRun` (method `instrumentation`, tool
`scribble`) plus an instrumentation `notes` line fold into
`p5_dynamic_analysis/test-results.json`.

## CLI

```
audit-core scribble-arm <repo> \
    [--invariants invariants.json] \
    [--target Contract] \
    [--skip-tools] \
    [--output-dir <dir>]
```

## MCP

The `scribble_arm` tool mirrors the CLI: it resolves the repo/output dir, reads
`p2_threat_modeling/invariants.json`, runs `run_scribble`, and folds the result
into `test-results.json`.

## Graceful degradation

| Condition                         | Behaviour                                      |
| --------------------------------- | ---------------------------------------------- |
| `--skip-tools`                    | annotations written, `available: false`        |
| `scribble` not on `PATH`          | annotations written, `available: false`        |
| no in-scope contract              | `skippedReason: no suitable target contract found` |
| annotation anchor not found       | that annotation is skipped (source unchanged)  |
