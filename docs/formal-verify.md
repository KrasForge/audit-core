# formal-verify — EVM formal-verification aggregator

`formal-verify` runs whichever of the four EVM formal tools are available and
merges their results into a single verdict, so you get one proven/violation
summary instead of reconciling four separate runs by hand.

## Tools

| name       | engine                     | module                  |
| ---------- | -------------------------- | ----------------------- |
| `halmos`   | symbolic execution         | `halmos_harness`        |
| `certora`  | Certora Prover (CVL)       | `certora_spec`          |
| `scribble` | runtime-check instrumentation | `scribble_instrument` |
| `smtcheck` | solc SMTChecker (CHC/BMC)  | `smtchecker`            |

Each tool degrades gracefully to `available: false` when its binary (or
`CERTORAKEY`) is missing, and a tool that raises is caught and recorded rather
than failing the whole run.

## CLI

```
audit-core formal-verify <repo> \
    [--tools halmos,certora,scribble,smtcheck] \
    [--engine chc|bmc] \
    [--invariants <invariants.json>] \
    [--skip-tools] \
    [--output-dir <dir>]
```

- `--tools` — comma-separated case-insensitive name filter; default runs all four.
- `--engine` — SMTChecker engine (`chc` or `bmc`, default `chc`).
- `--invariants` — invariants JSON; defaults to
  `<output-dir>/p2_threat_modeling/invariants.json`.
- `--skip-tools` — write scaffolds but invoke no external binary.

A per-tool availability + proven/violation-count table is printed to stderr; the
merged summary JSON is printed to stdout.

## MCP

Tool `formal_verify(repo, output_dir=None, tools=None, engine="chc",
skip_tools=False)` — same behaviour, returns the merged summary and writes the
artefacts.

## Behaviour

1. The shared invariants are loaded **once** (from `--invariants`/`invariants_data`,
   else the p2 artefact) and passed to `halmos`, `certora` and `scribble`;
   `smtcheck` receives `engine` instead.
2. Each selected tool's result is folded into
   `<output-dir>/p5_dynamic_analysis/test-results.json` via that tool's own
   `fold_into_test_results`.
3. A merged summary is written to
   `<output-dir>/p5_dynamic_analysis/formal-verification.json`.

`provenProperties` are deduped by property/target name; `violations` are deduped
by (name/target, file) — the same property flagged in two different files is kept
as two violations.

## Summary shape

```json
{
  "tools": [
    {"tool": "halmos", "available": true, "ran": true, "ok": false,
     "skippedReason": "", "violationCount": 1, "provenCount": 2}
  ],
  "provenProperties": [ ... deduped ... ],
  "violations": [ ... merged ... ],
  "available": ["halmos", "certora", "smtcheck"],
  "counts": {"proven": 4, "violations": 2, "toolsRun": 3}
}
```
