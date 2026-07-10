# 25. Perpetuals & Derivatives Accounting

Canonical bug class IDs: `perp-accounting`

Perpetuals, options, and synthetic-derivatives protocols carry a set of
accounting bugs that don't appear anywhere else: a funding rate that transfers value
between longs and shorts every block, a mark price that can diverge from an index, a
PnL that is realized and settled in pieces, and an insurance fund that backstops the
whole thing. This class is code-correctness — distinct from the incentive-design
failures in [class 22](22-economic-game-theoretic.md) and the collateral-liquidation
surface in [class 24](24-liquidation-and-bad-debt.md), which it cross-references.
Backed by the Phase-4 [perpetuals & derivatives review](../4.%20manual-review/4C/4.24%20perpetuals%20and%20derivatives%20review.md)
lane (4.24), the `accounting` / `accumulation` categories (funding accrual is a
reward-debt-shaped accumulator), and the Phase-5 perp-solvency invariant.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 25.1 | Funding-rate accrual error | Funding is not settled before a position size change, is applied retroactively over the elapsed window, or the long/short sign is flipped → funding transfers the wrong amount or direction (a reward-debt-shaped accumulator; cross-ref 23.1/23.6) | ✅ | `accounting` / `accumulation` categories; review `4.24` |
| 25.2 | Mark vs index price confusion | The mark price (used for PnL/liquidation) and the index price (used for funding/oracle) are swapped or conflated, or a manipulable mark drives liquidations and funding → value extraction via a moved mark | ✅ | `price-manipulation` / `oracle-scan`; review `4.17` + `4.24` |
| 25.3 | PnL settlement rounding / unrealized-as-collateral | Realized/unrealized PnL rounds in the trader's favor, or unrealized PnL is counted as usable collateral / margin → a position borrows against gains it hasn't locked in | ✅ | `rounding-scan` + `accounting` category; review `4.24` |
| 25.4 | Open-interest / skew caps not enforced | OI caps, per-market limits, or skew limits are missing or bypassable, so the protocol (and its LP/vault counterparty) takes unbounded directional risk | ✅ | Review `4.24`; business-logic `4.15` |
| 25.5 | ADL / socialized-loss accounting | Auto-deleveraging picks the wrong counterparty or size, or a loss that exceeds the insurance fund isn't fully socialized → the backstop or the LP vault goes insolvent (cross-ref 22.4) | ✅ | Review `4.24` (cross-ref 22.4) |
| 25.6 | Insurance-fund / backstop accounting | The insurance / backstop fund is drained without limit, double-counted as both reserve and payout, or never replenished from fees → the last claim can't be paid | ✅ | Review `4.24`; Phase-5 perp-solvency invariant |
| 25.7 | Margin / leverage health math | Cross- vs isolated-margin confusion, a wrong maintenance-margin or liquidation-price formula, or leverage that ignores unrealized PnL → positions are mis-margined and either over-leveraged or wrongly liquidated | ✅ | Review `4.24` (cross-ref class 24) |
| 25.8 | Option exercise / assignment accounting | American-style early exercise not gated to a live, fully-collateralized position; an exercise that doesn't debit the writer's collateral or credit the holder by the correct payoff; or assignment that selects the wrong writer, double-assigns, or lets a writer withdraw collateral out from under an in-the-money holder → a holder over-collects or a writer's collateral is mis-drawn | ✅ | Review `4.24`; `accounting` + `rounding-scan` (cross-ref class 24) |
| 25.9 | Settlement price / expiry & auto-exercise | Expiry settlement uses a manipulable or stale settlement price (a single spot read at expiry), an off-by-one at the expiry boundary lets a matured option be exercised or blocks a valid one, or cash-settlement / auto-exercise rounds the payoff in the holder's favour → mis-settlement at expiry | ✅ | Review `4.24`; `oracle-scan` + `rounding-scan` (cross-ref class 4, 25.2) |

## Detection Approach for Gaps

No open detection gaps remain — every row rides the 4.24 review lane, an
accounting/rounding/oracle detector, or the Phase-5 perp-solvency invariant. Perp
accounting is protocol-specific, so the lane is manual-but-structured.

**25.1 — Funding:** Treat funding exactly like a reward-debt accumulator (class 23):
settle each account's funding against its *old* size before the size changes, update
the cumulative funding index before reading it, and confirm the sign convention
(longs pay shorts when the mark trades above the index, and vice-versa).

**25.2, 25.7 — Prices & margin:** Confirm which price feeds mark vs index, that the
mark can't be cheaply manipulated into a liquidation or a funding swing (class-4
surface, `oracle-scan` + 4.17), and that the maintenance-margin / liquidation-price
math matches the intended cross/isolated model.

**25.3–25.6 — PnL & solvency:** Seed the Phase-5 perp-solvency invariant
(`oiLong + oiShort <= maxOpenInterest`; vault balance ≥ trader collateral +
insurance fund) so the fuzzer surfaces unrealized-PnL-as-collateral and
insurance-fund-drain paths, and model the ADL / socialized-loss selection in 4.24.

**25.8–25.9 — Options exercise & settlement:** The class covers options as well as perps;
these two rows are the option-specific surface. For **exercise / assignment**, confirm early
exercise is gated to a live, collateralized position, that exercise debits the writer and
credits the holder by the exact payoff (rounding against the holder), and that assignment
selects a real writer without double-assigning or letting collateral be withdrawn ahead of
an in-the-money holder. For **settlement**, confirm the expiry settlement price can't be
cheaply moved or read stale (class-4 surface, `oracle-scan` + 4.17), walk the expiry
timestamp for an off-by-one, and confirm cash-settlement / auto-exercise rounds against the
holder.
