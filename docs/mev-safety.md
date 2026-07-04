# MEV and ordering pass

Trades and liquidity operations execute in an adversarial mempool, where a
searcher can reorder, insert, or delay transactions for profit. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `missing-slippage`: a swap / add-liquidity / remove-liquidity call that passes
  a literal `0` minimum-out (the Uniswap V2 positional form), or a struct field
  set to zero (`amountOutMinimum: 0`, `amountOutMin: 0`, `minAmountOut: 0`,
  `minReturn: 0`, and similar V3 / custom-router forms). The trade accepts any
  output, so a sandwich attack can extract the full price impact.
- `unprotected-deadline`: a swap-family call whose `deadline` argument is
  `block.timestamp` (positional, or `deadline: block.timestamp`). The proposer
  chooses `block.timestamp`, so the deadline provides no protection: a
  transaction held out of a block still passes the check and can be executed
  later at a worse price.

## Why it matters

A swap with no minimum-out is the textbook sandwich target: a searcher buys
ahead of the victim, lets the victim buy at the inflated price with no floor on
what they receive, then sells. A `block.timestamp` deadline looks like the
Uniswap interface but is inert, because the value it compares against is set by
the same actor who decides when the transaction lands.

## Safe patterns

- Compute the minimum-out from an oracle or an off-chain quote with a slippage
  tolerance, and pass it in from the caller. Never hard-code `0`.
- Pass a real future deadline (for example `block.timestamp + N` computed by the
  caller and supplied as an argument), so a delayed transaction expires instead
  of executing at a stale price.

## Commands

| Command | Purpose |
|---|---|
| `audit-core mev-scan <repo>` | Fold MEV findings into `static-analysis.json`. |
| MCP `mev_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `mev-ordering`: `missing-slippage` high severity,
`unprotected-deadline` medium, both medium confidence, appended as a `mev-scan`
run so they flow through the triage and severity pipeline.

## Testing

Golden fixtures cover a V2 zero-min-out swap, a V3 `ExactInputSingleParams`
struct with `amountOutMinimum: 0` and `deadline: block.timestamp`, a clean swap
that forwards a caller-supplied minimum-out and a checked deadline, and a
function merely *named* `swap` (a definition, not a call, so it stays quiet). The
CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It flags a `0` minimum-out and a
`block.timestamp` deadline but does not detect a deadline argument that is simply
*absent* from a signature it cannot resolve, nor a minimum-out that is present
but computed too loosely. It recognises the common swap and liquidity call
names; a trade routed through an unusual helper name is not matched. Triage
confirms exploitability.
