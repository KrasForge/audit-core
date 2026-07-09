# 21. Restaking / LST-LRT

Canonical bug class IDs: `restaking-accounting`

Bugs specific to restaking and liquid-(re)staking-token protocols
(EigenLayer-style strategy / delegation managers, LSTs, LRTs). Their shared
surface — a share↔underlying exchange rate, a withdrawal queue, a slashing
mechanism, and an operator/AVS delegation graph — carries a small set of
recurring accounting bugs. Backed by the `restaking-scan` detector (see
[restaking-pack.md](../restaking-pack.md)); the manual side rides in
[4.2 accounting review](../4.%20manual-review/4C/4.2%20accounting%20review.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 21.1 | Exchange-rate donation | The LST/LRT exchange rate is built from a raw balance ratio (`totalUnderlying / totalShares`) with no donation mitigation (virtual shares/offset) → a donation inflates the rate and steals from the next depositor | ✅ | `restaking-scan` `exchange-rate-donation` (`restaking-pack.md`) |
| 21.2 | Withdrawal-queue double-completion | `completeQueuedWithdrawal` / claim pays out a queued withdrawal without marking it processed → the same withdrawal is completed more than once, draining the strategy | ✅ | `restaking-scan` `withdrawal-queue-accounting` |
| 21.3 | Slashing rounding leak | A `slash` path computes the loss by raw division with no explicit rounding direction → rounding under slashing leaks value from the pool | ✅ | `restaking-scan` `slashing-accounting` |
| 21.4 | Delegation share-math rounding | An `undelegate` / share-removal path converts delegated shares to underlying with a raw division and no rounding guard → drift on every delegation exit | ✅ | `restaking-scan` `delegation-share-math` |
| 21.5 | Collateral depeg mispricing | A dependent protocol values an LST/LRT via `getRate` with no depeg / deviation guard → a collateral depeg is priced at par and under-collateralized debt looks solvent | ✅ | `restaking-scan` `collateral-depeg` |

## Detection Approach for Gaps

**21.1–21.5 — Restaking (`restaking-scan`):** Flags an exchange rate built from a raw ratio with no donation mitigation, a withdrawal-queue claim that never marks the request processed, `slash` / `undelegate` share math that divides without a rounding direction, and a dependent protocol that prices an LST via `getRate` with no depeg guard. Pairs with the Phase-5 invariant templates `restaking_withdrawal_queue_nonneg` and `restaking_exchange_rate_positive`, and the 4.2 accounting review for the cross-file cases.
