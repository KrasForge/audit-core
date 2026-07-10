# 33. Prediction Market / Conditional-Token Settlement

Canonical bug class IDs: `prediction-market`, `conditional-token`

Rule categories: `accounting`, `defi-math`

Prediction markets and conditional-token protocols (Polymarket, Azuro, Zeitgeist, Omen, and
the many forks of the Gnosis [Conditional Tokens Framework](https://docs.gnosis.io/conditionaltokens/))
lock collateral, split it into one ERC-1155 outcome token per outcome slot, let those tokens
trade until the market resolves, and then redeem them against an oracle-supplied payout vector.
Their bugs live in the split / merge / redeem conservation, the payout arithmetic, the index-set
partitions, and the nested-position derivation — the code-correctness of the settlement
*mechanism*. This is distinct from three surfaces it composes with and cross-references rather
than duplicates: the oracle *resolution* that supplies the payout vector is
[class 4](04-oracle-and-price-manipulation.md) (optimistic-oracle liveness / dispute at 4.15–4.16,
which already names Polymarket); the ERC-1155 position-token mechanics (callback reentrancy 1.7,
approval scope) are [class 6](06-token-standard-issues.md) / [class 1](01-reentrancy.md); and the
market-maker math shares [class 12](12-flash-loan-and-composability.md). Backed by the Phase-4
[prediction market & conditional-token settlement review](../4.%20manual-review/4C/4.33%20prediction%20market%20and%20conditional-token%20settlement%20review.md)
lane (4.33) and the `accounting` / `defi-math` / `rounding-scan` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 33.1 | Split / merge / redeem collateral conservation | `splitPosition` locks collateral (or a parent position) and mints one ERC-1155 outcome token per index set in the partition; `mergePositions` and `redeemPositions` are the inverses. The load-bearing invariant is that collateral in equals the outcome-token value out, and that a full-partition split→merge round-trips exactly. A rounding seam, an asymmetric split vs. merge, or a redeem that pays out more than the position backs → the framework leaks collateral on every round-trip | ✅ | Review `4.33`; `accounting` + `rounding-scan` (cross-ref 30.1 PT/YT split conservation, class 3) |
| 33.2 | Partition / index-set validation | `splitPosition` / `mergePositions` take a `partition` of index sets over `outcomeSlotCount` outcomes; each index set must be non-empty, in range (`< 2**outcomeSlotCount`), and the partition disjoint. A malformed partition — overlapping index sets, a bit set beyond the outcome count, or a non-covering set treated as covering — double-mints outcome tokens or strands collateral → value created or frozen | ✅ | Review `4.33`; `validation-scan` (cross-ref 2.10 input validation) |
| 33.3 | Payout-vector / `reportPayouts` accounting | Resolution sets a payout numerator per outcome with `payoutDenominator = Σ numerators`; `redeemPositions` pays `numerator / denominator` of the backing collateral. A zero denominator (never reported, or an all-zero payout) bricks redemption or divides by zero, a re-report that mutates an already-usable payout, or a `conditionId` not bound to the reporting oracle → mis-settlement or a redemption that can't complete. The *liveness / dispute* correctness of the oracle supplying the vector is 4.15–4.16; this row is the on-chain payout arithmetic that consumes it | ✅ | Review `4.33`; `accounting` + value-flow division-by-zero (cross-ref 4.15–4.16, 3.6) |
| 33.4 | Nested / deep-position collateralization & `collectionId` derivation | Positions nest — a condition can be collateralized by another condition's outcome token — and the `collectionId` combines a parent collection with `(conditionId, indexSet)` via alt_bn128 elliptic-curve point addition so nesting is order-independent. A malformed or spoofed parent collection, an EC point that isn't validated (9.29), or a nesting the redemption path doesn't fully unwind → a deep position that isn't backed 1:1 or can't be redeemed | ✅ | Review `4.33` (cross-ref 9.29 BN254 point validation, class 13 low-level) |
| 33.5 | Redemption lifecycle | `redeemPositions` must be gated on the condition being resolved (a payout vector reported), must burn the redeemed outcome tokens exactly once, and must credit the correct `indexSets` against the payout vector. Redeeming before resolution, redeeming the wrong index sets, double-redeeming (tokens not burned), or redeeming after transferring the position → collateral drawn twice or against an unresolved market | ✅ | Review `4.33`; `accounting` (cross-ref 14.3 state-machine transition, 1.7 ERC-1155 callback) |
| 33.6 | Market-maker layer (LMSR / FPMM) | The AMM that quotes outcome-token prices — an LMSR cost function (`C = b·ln Σ exp(qᵢ/b)`, the `b` liquidity parameter) or a Fixed-Product Market Maker (`Π reserves = k` over outcome-token reserves) — carries its own bugs: LMSR cost / price rounding and overflow in the exponential, FPMM funding add / remove not proportional across outcomes, fee accrual mis-split, or buy / sell rounding in the trader's favor → mispriced shares or leaked funding | ✅ | Review `4.33`; `defi-math` + `rounding-scan` (cross-ref class 12 AMM math, 5.1 slippage) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.33 review lane plus the `accounting` /
`defi-math` / `rounding-scan` categories. The class is the code-correctness of the conditional-token
settlement *mechanism*; the oracle *resolution* that feeds it is class 4 (4.15–4.16), the
ERC-1155 token mechanics are 1.7 / class 6, and the market-maker math shares class 12.

**33.1 — Conservation:** Seed a Phase-5 invariant that a full-partition `splitPosition` →
`mergePositions` round-trips to exactly the deposited collateral and that Σ outcome-token backing
never exceeds locked collateral. Diff any fork against the canonical `ConditionalTokens` split /
merge / redeem for a changed rounding direction (cross-ref 30.1).

**33.2 — Partitions:** Confirm every `splitPosition` / `mergePositions` rejects an index set that
is zero, `>= 2**outcomeSlotCount`, or overlaps another in the same partition, and that a partition
treated as the full set actually covers every outcome — a malformed partition is the double-mint /
stranded-collateral entry point.

**33.3 — Payouts:** Confirm `reportPayouts` binds the `conditionId` to the reporting oracle, that
`payoutDenominator` can't be zero at redemption (all-zero payout or never-reported), and that a
re-report can't mutate a payout already used to redeem. The oracle's own liveness / dispute
handling is 4.15–4.16.

**33.4 — Nested positions & `collectionId`:** Walk the `collectionId` combination (alt_bn128 point
addition) for a spoofed or malformed parent collection and confirm every EC point is validated
(9.29); confirm a deep (condition-on-condition) position redeems by fully unwinding each nesting
level so it stays backed 1:1.

**33.5 — Redemption:** Confirm `redeemPositions` is gated on resolution, burns exactly once, and
credits the correct `indexSets`; treat a redemption during an ERC-1155 receiver callback as
reentrancy (1.7) and a redeem-before-resolve as a state-machine violation (14.3).

**33.6 — Market maker:** Boundary-fuzz the LMSR cost / price functions (overflow in the exponential,
rounding direction) and the FPMM funding / fee math across imbalanced outcome reserves; confirm a
buy→sell round-trip can't net a gain and that funding add / remove is proportional (class 12).
