# Restaking / LST-LRT domain pack

Restaking protocols (EigenLayer-style strategy and delegation managers, and the
liquid-restaking tokens built on them) concentrate staked value behind a share
accounting layer, a withdrawal queue, a slashing mechanism, an operator/AVS
delegation graph, and an exchange rate. That surface has a small set of
recurring, high-value bugs. This pack bundles the signals, a Phase 3 detector,
Phase 5 invariant templates, and the CLI/MCP surface for the domain, mirroring
the ERC-4626 vault pack.

## Domain recognition (Phase 1)

`selector_fingerprint._detect_ercs_in_source` tags a source as `Restaking` when
it references an EigenLayer-style manager (`IStrategyManager`,
`IDelegationManager`), a delegation call (`delegateTo`, `operatorShares`,
`delegatedShares`), a withdrawal queue (`queueWithdrawal`,
`completeQueuedWithdrawal`), operator/AVS registration, or a liquid-(re)staking
rate source (`totalPooledEther`, `getPooledEthByShares`, `stEthPerToken`,
`sharesToUnderlying`). The tag is additive and drives the rest of the pack.

## Detectors (Phase 3)

Source-level, heuristic, scoped to restaking-like files, folded into
`static-analysis.json` as a `restaking-scan` run.

- `exchange-rate-donation` (high / medium): an LST/LRT exchange rate built from
  pooled underlying over total shares (`totalUnderlying / totalShares`, raw
  division or `mulDiv`) with no donation mitigation in the file (virtual shares,
  a bootstrap or seeded deposit). A first staker donates underlying directly and
  inflates the rate so later stakes round down to zero shares — the vault
  inflation attack, ported to restaking.
- `withdrawal-queue-accounting` (high / medium): a `completeQueuedWithdrawal` /
  claim path that pays out a queued withdrawal without marking it processed
  (a `delete`, a `completed`/`claimed` flag, zeroing, or a replay guard). The
  same queued withdrawal is completed more than once, draining the strategy.
- `slashing-accounting` (medium / low): a `slash` path that computes the loss by
  raw division with no explicit rounding, so rounding under slashing leaks value
  or fails to socialise the loss cleanly across the pool.
- `delegation-share-math` (medium / low): an `undelegate` / share-removal path
  that converts delegated shares to underlying with a raw division and no
  explicit rounding direction, letting a staker withdraw slightly more
  underlying than their shares are worth.
- `collateral-depeg` (medium / medium): a dependent protocol that values LST
  collateral off a live restaking rate (`stEthPerToken`, `getPooledEthByShares`,
  `getRate`) with no depeg / deviation guard, so a collateral depeg is priced
  1:1 and bad debt accrues before liquidation can react.

## Invariant templates (Phase 5)

`invariant_library.library_invariants` seeds fuzzable assertions for restaking
targets, each gated on the getters actually present so the emitted Solidity
compiles:

| Invariant | Expression | Meaning |
|---|---|---|
| `restaking_shares_underlying_conservation` | `sharesToUnderlying(totalShares()) <= totalUnderlying()` | total shares redeem for no more underlying than the pool holds |
| `restaking_no_free_unstake` | `underlyingToShares(sharesToUnderlying(1e18)) <= 1e18` | an unstake round trip mints no free shares |
| `restaking_withdrawal_queue_nonneg` | `totalQueuedWithdrawals() <= totalUnderlying()` | queued withdrawals never exceed the pooled underlying |
| `restaking_exchange_rate_positive` | `getRate() > 0` | the rate never collapses to zero; outside slashing it is monotonic |

## Commands

| Command | Purpose |
|---|---|
| `audit-core restaking-scan <repo>` | Fold restaking findings into `static-analysis.json`. |
| MCP `restaking_scan` | Same, returning the merged artefact. |

The pass also runs as part of the aggregate `scan-all` sweep (`restaking-scan`
run).

## Output

`StaticAnalysisFinding`s tagged `restaking-lst-lrt`, appended as a
`restaking-scan` run so they flow through the triage and severity pipeline.

## Testing

Golden fixtures cover each bug class with a bad case that trips it and a
mitigated good case that stays quiet, plus a non-restaking contract that is
ignored, the Phase 1 domain recognition, the Phase 5 invariant templates, and
the CLI and MCP paths end to end.

## Limitations

The pass is source-level and heuristic. It recognises the common mitigation
markers (virtual shares, explicit rounding, replay flags, depeg guards), so an
unusual custom mitigation may still be reported. Exchange-rate monotonicity
across slashing events is a stateful property; the invariant library approximates
it with a rate-positivity check and leaves the full monotonicity property to the
fuzz harness. Triage confirms exploitability.
