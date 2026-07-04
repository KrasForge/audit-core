# Denial-of-service and griefing pass

Availability bugs are their own class: a flow that any user can make too
expensive to execute, or that a single bad actor can brick for everyone. A
Phase 3 source-level pass that folds findings into the triage flow.

## Detectors

- `unbounded-loop`: a `for` / `while` loop bound by a state array's `.length`.
  State arrays are declared `Type[] name;` at contract scope; a `memory` /
  `calldata` / `storage` location keyword sits between `]` and the name for
  locals and parameters, so a caller-supplied `calldata` array is not flagged.
  When any caller can grow the array, iteration cost climbs until the flow runs
  out of gas and can no longer complete.
- `call-in-loop`: an external `transfer` / `transferFrom` / `send` / `call` /
  `safeTransfer` / `safeTransferFrom` inside a loop body. This is the
  push-payment shape: one recipient that reverts or burns all the forwarded gas
  bricks the whole batch for everyone else. A call is reported once per
  call-site even when several loops nest around it.

## Why it matters

Both shapes turn a routine operation into a lever an attacker can pull. An
airdrop or a fee sweep that iterates a growable list stops confirming once the
list is large enough; a batch payout that pushes funds to each recipient halts
the moment one recipient is a contract that reverts on receive or consumes the
gas stipend. The funds and the flow are then stranded.

## Safe patterns

- Pull payment: let each account withdraw its own balance instead of pushing to
  a list. One bad recipient can only block itself.
- Bounded pagination: process a fixed-size window per call and checkpoint the
  cursor, so no single call is unbounded.
- Cap and checkpoint: cap the array a caller can grow, or record progress and
  resume, so total work is spread across transactions.

## Commands

| Command | Purpose |
|---|---|
| `audit-core dos-scan <repo>` | Fold DoS findings into `static-analysis.json`. |
| MCP `dos_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `DASP-6 Denial of Service`, both shapes high
severity with medium confidence, appended as a `dos-scan` run so they flow
through the triage and severity pipeline.

## Testing

Golden fixtures cover the unbounded state-array loop, a transfer in a loop, a
low-level `call` in a loop, and the nested-loop dedup, while a bounded
`calldata` loop and a pull-payment escrow stay quiet. The CLI and MCP paths are
covered end to end.

## Limitations

The pass is source-level and heuristic. It does not track whether a state array
is actually reachable by an unprivileged caller, so an owner-only maintenance
loop over an admin-managed list may still be reported; triage confirms
reachability. It looks for the common transfer and call tokens, so a call routed
through an unusual helper name is not matched.
