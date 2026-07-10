# 21. Restaking / LST-LRT

Canonical bug class IDs: `restaking-accounting`

Bugs specific to restaking and liquid-(re)staking-token protocols
(EigenLayer-style strategy / delegation managers, LSTs, LRTs). Their shared
surface — a share↔underlying exchange rate, a withdrawal queue, a slashing
mechanism, an operator/AVS delegation graph, and (for pooled native-ETH
staking) the beacon deposit path and consensus-layer balance oracle — carries a
small set of recurring accounting bugs. Backed by the `restaking-scan` detector (see
[restaking-pack.md](../restaking-pack.md)); the manual side rides in
[4.2 accounting review](../4.%20manual-review/4C/4.2%20accounting%20review.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 21.1 | Exchange-rate donation | The LST/LRT exchange rate is built from a raw balance ratio (`totalUnderlying / totalShares`) with no donation mitigation (virtual shares/offset) → a donation inflates the rate and steals from the next depositor | ✅ | `restaking-scan` `exchange-rate-donation` (`restaking-pack.md`) |
| 21.2 | Withdrawal-queue double-completion | `completeQueuedWithdrawal` / claim pays out a queued withdrawal without marking it processed → the same withdrawal is completed more than once, draining the strategy | ✅ | `restaking-scan` `withdrawal-queue-accounting` |
| 21.3 | Slashing rounding leak | A `slash` path computes the loss by raw division with no explicit rounding direction → rounding under slashing leaks value from the pool | ✅ | `restaking-scan` `slashing-accounting` |
| 21.4 | Delegation share-math rounding | An `undelegate` / share-removal path converts delegated shares to underlying with a raw division and no rounding guard → drift on every delegation exit | ✅ | `restaking-scan` `delegation-share-math` |
| 21.5 | Collateral depeg mispricing | A dependent protocol values an LST/LRT via `getRate` with no depeg / deviation guard → a collateral depeg is priced at par and under-collateralized debt looks solvent | ✅ | `restaking-scan` `collateral-depeg` |
| 21.6 | Deposit / withdrawal-credential front-run | A native-ETH staking pool that batches user ETH and calls the beacon `DepositContract` is front-runnable: an attacker who submits a deposit for the same validator pubkey with attacker-controlled withdrawal credentials before the pool's own `deposit` captures the 32 ETH (the historical Lido deposit-front-running class). Rooted in trusting an operator-supplied pubkey / credentials with no deposit-data-root / front-run guard | ✅ | Review `4.2 accounting`; assumption audit (2.1.3); `restaking-scan` (operator-key trust) |
| 21.7 | Consensus-layer balance / rebase oracle | The LST rebase is driven by an oracle report of the pool's consensus-layer (beacon) validator balance and rewards; a missing sanity bound on the reported delta, a weak quorum / single reporter, or an unbounded per-report change → a wrong or manipulated report over- or under-states `totalPooledEther`, mis-pricing every share (cross-ref 4.4 multi-oracle, 21.5 depeg) | ✅ | Review `4.2 accounting` + `4.17` oracle; `restaking-scan` (exchange-rate) |

## Detection Approach for Gaps

**21.1–21.5 — Restaking (`restaking-scan`):** Flags an exchange rate built from a raw ratio with no donation mitigation, a withdrawal-queue claim that never marks the request processed, `slash` / `undelegate` share math that divides without a rounding direction, and a dependent protocol that prices an LST via `getRate` with no depeg guard. Pairs with the Phase-5 invariant templates `restaking_withdrawal_queue_nonneg` and `restaking_exchange_rate_positive`, and the 4.2 accounting review for the cross-file cases.

**21.6–21.7 — Native-ETH staking pool:** The deposit-front-run (21.6) is an assumption-audit item (2.1.3) — confirm the pool commits the deposit-data-root and can't be front-run into attacker withdrawal credentials, and that operator-supplied validator keys are vetted (no duplicate / reused / invalid key). For the rebase oracle (21.7), confirm the consensus-layer balance report is quorum-gated and sanity-bounded per report (a max positive / negative delta), so a single or malicious reporter can't mis-state `totalPooledEther` and mis-price shares (cross-ref 4.4).
