# Oracle safety pass

Two high-frequency, high-severity bug classes Slither does not flag: a Chainlink
answer consumed without staleness and validity checks, and a price derived from
live AMM reserves or a pool balance (flash-loan manipulable). This Phase 3
source-level pass flags both and folds findings into the triage flow. It runs as
part of [`scan-all`](scan-all.md); the complementary
[oracle answer-validation pass](oracle-validation.md) adds the Chainlink bound
and L2 sequencer-uptime checks this pass does not cover.

## Detectors

- `stale-oracle`: a function that consumes `latestRoundData` without both a
  staleness field (`updatedAt` / `answeredInRound` / sequencer-uptime /
  heartbeat) and a positive-answer check, so a stale or negative price is used.
- `spot-price`: a price derived from live `getReserves`, or from two live pool
  `balanceOf` reads and a division inside a price/rate/quote function, with no
  TWAP or external-oracle guard (`consult`, `price0CumulativeLast`, `observe`,
  `latestRoundData`).

## Commands

| Command | Purpose |
|---|---|
| `audit-core oracle-scan <repo>` | Fold oracle findings into `static-analysis.json`. |
| MCP `oracle_scan` | Same, returning the merged artefact. |

## Output

High-severity `StaticAnalysisFinding`s (detectors `stale-oracle` and
`spot-price`, tagged `oracle-manipulation`) appended as an `oracle-scan` run, so
they flow through the existing triage and severity pipeline.

## Testing

Both detectors have good/bad tests: an unchecked `latestRoundData` flags while a
fully guarded read stays quiet; a reserves-ratio or two-balance price flags while
a TWAP-guarded quote stays quiet. The CLI and MCP paths are covered end to end.
