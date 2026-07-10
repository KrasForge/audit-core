# 32. Lending / Money-Market Accounting

Canonical bug class IDs: `lending-accounting`, `money-market`

Money markets (Aave, Compound, Morpho, Euler, Spark, Radiant, and their thousands of
forks) take supplied collateral, mint a receipt claim against a per-market interest
index, and let users borrow against that collateral up to a health limit. Their
recurring bugs live in the *front-end accounting* — the interest-index accrual, the
receipt-token exchange rate, the borrow / supply caps, the collateral-tier math, the
utilization-driven rate model, and the reserve accounting. This is the code-correctness
side of a lending protocol, distinct from [class 24](24-liquidation-and-bad-debt.md),
which is really the *back-end* of the same protocol (the liquidation and bad-debt path):
class 24 asks whether an unhealthy position is cleared correctly; this class asks whether
the supply / borrow / accrue / redeem accounting that decides "healthy" is correct in the
first place. Only [14.5](14-logic-errors.md) (interest-rate-model boundary) touched this
surface before. Backed by the Phase-4 [lending / money-market review](../4.%20manual-review/4C/4.32%20lending%20and%20money-market%20review.md)
lane (4.32) and the `accounting` / `accumulation` / `defi-math` / `rounding-scan`
categories; the exchange-rate donation cross-refs [class 3](03-arithmetic-and-precision.md)
(vault inflation), collateral valuation cross-refs [class 4](04-oracle-and-price-manipulation.md),
and utilization manipulation cross-refs [class 12](12-flash-loan-and-composability.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 32.1 | Interest-index accrual staleness / accrue-before-action | A money market accrues interest through a per-market index (`borrowIndex` / `liquidityIndex` / `exchangeRateStored`) that must be brought current *before* any action reads or writes a balance; a supply / borrow / repay / redeem / liquidate path that skips `accrueInterest` / `updateState`, accrues twice, or accrues against the wrong block / timestamp delta → stale balances, mis-charged interest, or a value leak. The market-scale form of the reward-debt "settle-before-mutate" shape (23.1) | ✅ | Review `4.32`; `accounting` + `accumulation` categories (cross-ref 23.1) |
| 32.2 | Receipt-token exchange-rate rounding & first-depositor market donation | The supply receipt (cToken / aToken / share) exchange rate is `(cash + totalBorrows − reserves) / totalSupply`; built from a raw ratio with no virtual-shares / offset, a first depositor donates underlying (or is the sole supplier of 1 wei) to inflate the rate and steal from the next supplier — the ERC-4626 inflation attack (3.3) on a lending market — and mint / redeem rounding in the supplier's favor leaks reserves over time | ✅ | Review `4.32`; `erc4626` + `rounding-scan` (cross-ref 3.3, 3.2) |
| 32.3 | Borrow / supply cap & debt-ceiling enforcement | Per-asset borrow caps, supply caps, or an isolation debt ceiling are missing, compared against a stale (pre-accrual) total, enforced on one entry path but not another (`borrow` vs an on-behalf / flash path vs `mint`), or off-by-one at the boundary → exposure past the intended cap, or a cap-bypass that grows unbacked debt | ✅ | Review `4.32`; business-logic `4.15` |
| 32.4 | Collateral-tier / isolation-mode / e-mode LTV accounting | The LTV / liquidation-threshold *category* an asset sits in (Aave e-mode, isolation mode, siloed borrowing, per-collateral factors) is mis-classified, lets an isolated-mode borrower exceed its isolation ceiling or borrow a disallowed asset, applies the wrong tier's LTV, or isn't re-evaluated when the position's collateral mix changes → over-borrow against mis-weighted collateral | ✅ | Review `4.32` (cross-ref class 24, 4.17 oracle) |
| 32.5 | Utilization / interest-rate-model manipulation | The kinked rate model (14.5) is driven by `utilization = borrows / (cash + borrows)`; a flash-loan-sized deposit or borrow moves utilization within a block to game a utilization-dependent rate, reward, or fee, or the model has a discontinuity / division-by-zero at 0 % and 100 % utilization or at the kink → mis-priced interest or a manipulable utilization-gated branch | ✅ | Review `4.32`; `defi-math` (cross-ref 14.5, class 12 flash-loan) |
| 32.6 | Reserve-factor / protocol-fee & bad-debt-reserve accounting | The reserve factor skimmed from interest, the protocol fee, or the bad-debt / backstop reserve is double-counted as both reserve and lendable cash, computed on the wrong (pre- vs post-accrual) base, or a reserve withdrawal ignores outstanding debt → reserves overstated, cash lent that isn't there, or a shortfall the backstop can't cover | ✅ | Review `4.32`; `accounting` (cross-ref 24.6 bad-debt socialization) |
| 32.7 | Same-block supply→borrow / collateral-toggle atomicity | Enabling an asset as collateral, supplying, and borrowing against it in one tx without re-checking health at each step, an `enterMarket` / `exitMarket` that doesn't re-price outstanding debt, or read-only-reentrancy (1.4) on the market's exchange rate during a callback → a borrow taken against collateral that is already committed, being withdrawn, or transiently mis-valued | ✅ | Review `4.32` (cross-ref 1.4 read-only reentrancy, class 24) |
| 32.8 | Debt-share / interest-on-interest rounding & dust debt | Debt tracked as shares against a growing index rounds in the borrower's favor (a repay clears more debt than paid, or a 1-wei residual debt blocks closing the position), long-idle compounding accrues interest-on-interest wrong, or sub-dust debt / collateral is uneconomic to liquidate and sits as bad debt | ✅ | Review `4.32`; `rounding-scan` + `accounting` (cross-ref 24.8 dust bad debt) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.32 review lane plus the `accounting` /
`accumulation` / `defi-math` / `rounding-scan` categories. This is the code-correctness
front-end of a money market, distinct from the liquidation / bad-debt back-end (class 24)
and from the isolated interest-rate-model row (14.5).

**32.1 — Index accrual:** Confirm every state-touching entry point (`supply`, `borrow`,
`repay`, `redeem`, `liquidate`, `transfer` of the receipt token) accrues the market index
*first*, exactly once, against the correct elapsed delta — the settle-before-mutate
discipline of 23.1 at market scale. A path that reads a balance off a stale index
mis-prices the whole action.

**32.2 — Exchange rate:** Seed a Phase-5 invariant that the receipt-token exchange rate
can't be moved by a donation (`cash` inflated by a raw `transfer`) and that mint / redeem
round toward the market, not the user. The first-depositor case is the ERC-4626 inflation
attack (3.3) on a lending market — check for virtual shares / an initial burn / a seeded
first deposit.

**32.3–32.4 — Caps & tiers:** Enumerate every path that grows exposure (`borrow`, on-behalf
borrow, flash-borrow, `mint`) and confirm each is bound by the same cap / ceiling, checked
after accrual. Walk the collateral-tier classification (isolation / e-mode / siloed) and
confirm the applied LTV and liquidation threshold match the asset's live category and are
re-evaluated when the collateral mix changes (cross-ref the oracle valuation in 4.17).

**32.5 — Utilization / rate:** Boundary-fuzz the rate model at 0 %, 100 %, and the kink
(± 1 wei), and confirm a within-block deposit / borrow can't move a utilization-gated rate,
reward, or fee for profit (class 12). This extends 14.5 from "discontinuity" to
"manipulable input".

**32.6 — Reserves:** Confirm the reserve factor / protocol fee is skimmed from interest on
the correct base and is *not* also counted as lendable cash, and that a reserve withdrawal
can never take underlying that backs outstanding debt (cross-ref bad-debt socialization
24.6).

**32.7–32.8 — Atomicity & dust:** Re-check health after each step of a same-block
supply→borrow and treat the exchange-rate read during any callback as read-only-reentrancy
(1.4). Confirm debt-share rounding never lets a repay over-clear debt or leave un-closeable
dust, and that a debt floor stops sub-dust positions from accreting bad debt (24.8).
