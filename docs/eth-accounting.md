# ETH value-accounting pass

Handling native ETH has two recurring mistakes: reusing `msg.value` across a
loop, and accepting ETH with no way to send it back out. A Phase 3 source-level
pass that folds findings into the triage flow.

## Detectors

- `msgvalue-in-loop`: `msg.value` read inside a brace-matched `for` / `while`
  loop body. `msg.value` is fixed for the whole call, so a `payable` batch or
  multicall that reads it once per iteration credits the same deposit N times.
- `locked-ether`: a contract that accepts ETH (a `payable` function other than
  the constructor, or a `receive` / `payable fallback`) but exposes no path to
  send ETH out (`.transfer(` / `.send(` / `.call{value` / `selfdestruct`). Any
  ETH sent in is stranded forever.

## Why it matters

The `msg.value`-in-loop bug is a classic multicall exploit: a contract that lets
a caller batch several `payable` operations, and reads `msg.value` inside the
batch loop, can be made to treat one real deposit as many. The attacker sends 1
ETH but is credited for it in every iteration, draining the contract of other
users' funds. Locked ether is the quieter failure: a contract marked `payable`
(often by copy-paste) with no withdraw path becomes a one-way sink, and the
stuck balance can only be recovered by a `selfdestruct` from elsewhere, if at
all.

## Safe patterns

- Read `msg.value` once and reconcile it against the total the loop consumes:
  `require(total == msg.value)` after the loop, or forbid `payable` on
  batchable entry points and pull funds per item.
- Only mark functions `payable` when the contract truly needs ETH, and always
  pair the deposit path with an authorised withdraw path.

## Commands

| Command | Purpose |
|---|---|
| `audit-core ethvalue-scan <repo>` | Fold ETH-accounting findings into `static-analysis.json`. |
| MCP `ethvalue_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `eth-accounting`: `msgvalue-in-loop` high severity
with medium confidence, `locked-ether` medium severity with low confidence,
appended as an `ethvalue-scan` run so they flow through the triage and severity
pipeline.

## Testing

Golden fixtures cover a `msg.value` credit inside a loop, a single-use deposit
(quiet), a deposit-only sink (locked), and a vault with a withdraw path (quiet).
The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and single-file. It reports any `msg.value` inside a
loop, even one that only reads it for a bound check rather than crediting it, so
triage confirms the value is accumulated. The locked-ether check looks for a
withdraw path in the same file, so a withdraw inherited from a base contract or
reached through a library may be missed.
