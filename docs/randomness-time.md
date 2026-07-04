# Randomness and time-dependence pass

On-chain values are public and proposer-influenced, so they make poor entropy
and poor clocks. A Phase 3 source-level pass that folds findings into the triage
flow.

## Detectors

- `weak-randomness`: randomness derived from block data. A direct
  `block.prevrandao` / `block.difficulty`, a `keccak256(...)` seeded with a block
  source (`block.timestamp` / `block.number` / `blockhash(` / `block.prevrandao`
  / `block.coinbase`), or a modulo `%` applied to such a source. The value is
  visible in the mempool and can be influenced by the proposer, so the outcome
  is predictable or biasable.
- `block-number-as-clock`: `block.number` used as a wall-clock, that is, a line
  that references `block.number` together with a numeric multiply or divide (a
  per-block-time assumption such as `(block.number - start) * 12`) or a
  `seconds` / `minutes` / `hours` / `days` / `weeks` unit. Block time is not
  fixed.

## Why it matters

A lottery, raffle, or NFT-trait roll that seeds from block data lets a
sophisticated actor compute the result before committing, or a proposer reorder
or withhold to land a winning block. Treating `block.number` as a clock silently
mis-times vesting, auctions, and reward accrual: the assumed seconds-per-block
changed at the Merge, differs across chains, and is sub-second on many L2s, so a
schedule expressed in blocks drifts from the intended wall-clock time.

## Safe patterns

- For randomness, use a commit-reveal scheme (participants commit a hidden value
  first, reveal later) or a verifiable random function (VRF) such as Chainlink
  VRF. Never derive the result from block data alone.
- For time, use `block.timestamp` for coarse-grained scheduling (it is
  proposer-nudgeable by a few seconds but not a fixed-interval assumption), and
  do not convert `block.number` into seconds.

## Commands

| Command | Purpose |
|---|---|
| `audit-core randomness-scan <repo>` | Fold randomness / time findings into `static-analysis.json`. |
| MCP `randomness_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `randomness-time`: `weak-randomness` high
severity with medium confidence, `block-number-as-clock` medium severity with
low confidence, appended as a `randomness-scan` run so they flow through the
triage and severity pipeline.

## Testing

Golden fixtures cover a `block.prevrandao` draw, a `keccak256` block seed, a
`block.timestamp` modulo, `(block.number - start) * 12`, a block.number
comparison against a time unit, and a clean contract that uses a VRF word and
`block.timestamp` for coarse time. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and line-based. It does not distinguish a
randomness-derived value that only feeds logging or an event from one that gates
a payout, so a low-stakes use of block entropy may still be reported; triage
confirms impact. A block-time assumption spread across multiple lines or hidden
in a named constant is not always matched.
