# Aggregate scan (scan-all)

`scan-all` runs every source-level detector pass in one invocation. It gathers
the repo's in-scope Solidity once and feeds it to each pass, then writes one
named run per pass into a single `static-analysis.json`, so a full detector sweep
is one command instead of twenty-two.

## What it runs

The aggregate covers the source-level Phase 3 passes, each via its uniform
findings entry point:

- The 19 detector families: oracle, arithmetic, access, proxy, dos, mev,
  lowlevel, randomness, vault, governance, bridge, gas, validation, nft,
  emergency, pragma, ethvalue, storage, encoding.
- The rounding, token, and signature passes.

Each contributes a run named like its standalone command (`oracle-scan`,
`gas-scan`, and so on), so the merged artefact is identical to running all of
them by hand, only faster and in a fixed order. The sources are read once and
shared across every pass.

## What it does not run

`scan-all` is source-level only. It does not run the reentrancy graph analysis or
the external static-analyzer wrappers (Slither and friends), which have their own
commands and heavier setup. Run those separately when needed.

## Commands

| Command | Purpose |
|---|---|
| `audit-core scan-all <repo>` | Run every source-level pass, merge into `static-analysis.json`. |
| MCP `scan_all` | Same, returning the merged artefact. |

Running an individual `*-scan` still works and is the right choice when you only
care about one bug class; `scan-all` is the convenience wrapper for a full sweep.
Each pass has its own doc — see the detector-pass tables in the
[documentation index](README.md#detector-passes).

## Output

Every pass appends a `StaticAnalysisRun` to `static-analysis.json` with its own
tool name, path filters, and findings, preserving any runs already present (for
example an earlier Slither run). All findings keep their per-pass DASP tags and
confidence, so the combined artefact flows through the triage and severity
pipeline exactly as the individual runs would.

## Testing

The registry is asserted to cover every expected tool with no duplicates. A
multi-bug fixture (a floating pre-0.8 pragma, `block.prevrandao` randomness, a
`.transfer` gas stipend, and an unchecked address setter) is run end to end
through both the CLI and the MCP tool, confirming a run is written for every
registered pass and that findings from several different passes appear together.

## Limitations

The set of passes is fixed at the source-level detectors; a new pass is included
by adding it to the registry. Because every pass runs, `scan-all` surfaces the
lower-confidence detectors too, so the merged output is broader and noisier than
a single targeted scan; triage and the severity pipeline rank the findings.

## Composability aggregate

The [composability detectors](composability-detection-roadmap.md) have their own
aggregate runner, [`composability-scan`](composability-detection-roadmap.md#feature-10--aggregate-composability-scan-command--),
which runs return-value assumptions, token-compatibility, read-only reentrancy,
Permit2 usage, integration version packs, ERC-compliance diff, and
reentrancy-lock-scope into one `composability.json`. It is separate from
`scan-all` (which covers the source-level detector passes above).
