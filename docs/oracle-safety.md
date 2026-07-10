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

Pull-based and optimistic oracles carry their own surface (bug classes 4.11–4.12
and 4.15). These shapes are **scope-gated** — only files that reference the
relevant oracle stack are examined, so a Chainlink-only or non-oracle contract
never trips them:

- `pull-oracle-unsafe-read`: a Pyth price read via `getPriceUnsafe` /
  `getEmaPriceUnsafe`, which skips the publish-time staleness check entirely, so
  an arbitrarily old price is accepted (use `getPriceNoOlderThan`).
- `pull-oracle-confidence-ignored`: a Pyth `getPrice` / `getEmaPrice` consumed
  without checking the confidence interval (`price.conf`), so a wide / uncertain
  band is treated as an exact price.
- `pull-oracle-nonatomic-update`: a Pyth read with no `updatePriceFeeds` in the
  same flow and no age-bounded `getPriceNoOlderThan` anywhere in the file — the
  update-then-read is non-atomic, so a stale or attacker-chosen update is used.
- `optimistic-oracle-unsettled-read`: a UMA assertion result read
  (`getAssertionResult`) with no settlement / liveness signal
  (`settleAndGetAssertionResult`, `settled`, `expirationTime`) anywhere, so an
  unsettled or disputed assertion is treated as resolved.

## Commands

| Command | Purpose |
|---|---|
| `audit-core oracle-scan <repo>` | Fold oracle findings into `static-analysis.json`. |
| MCP `oracle_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `oracle-manipulation`, appended as an
`oracle-scan` run so they flow through the existing triage and severity pipeline:
`stale-oracle` / `spot-price` / `pull-oracle-unsafe-read` (high),
`pull-oracle-confidence-ignored` (medium), and `pull-oracle-nonatomic-update` /
`optimistic-oracle-unsettled-read` (medium, lower confidence).

## Testing

Every detector has good/bad tests: an unchecked `latestRoundData` flags while a
fully guarded read stays quiet; a reserves-ratio or two-balance price flags while
a TWAP-guarded quote stays quiet; a `getPriceUnsafe` / confidence-ignored Pyth
read flags while an atomic, age-bounded, confidence-checked read stays quiet; and
a UMA result read with no settlement flags while a settle-and-read stays quiet.
The pull / optimistic shapes are validated zero-false-positive against the
`evm_clean` cross-pass precision corpus. The CLI and MCP paths are covered end to
end.
