# 29. Bonding Curve / Launchpad / Token Sale

Canonical bug class IDs: `bonding-curve`, `token-sale`

Bonding-curve tokens, launchpads, and primary token sales (friend.tech / pump.fun-style
curves, Balancer LBPs, fair launches, IDO / IEO sales) price a mint or sale from a curve
or schedule and hold a reserve that must back every exit. Their bugs live in the curve
integral, the reserve↔payout accounting, the graduation to an AMM, and cap / allocation
enforcement — the *code-correctness* side of a primary market, distinct from the
sustainability / ponzi incentive row (22.11) and the sybil-reward row (22.6). This class
is backed by the Phase-4 [bonding-curve / launchpad review](../4.%20manual-review/4C/4.29%20bonding%20curve%20and%20launchpad%20review.md)
lane (4.29) and the `defi-math` / `accounting` / `rounding-scan` categories; curve trades
share the MEV surface (class 5).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 29.1 | Bonding-curve integral / price math | A curve (linear / polynomial / exponential) prices a buy or sell as the integral over the supply range; a wrong integral, rounding that favours the trader, or buy↔sell asymmetry (a round-trip `buy` then `sell` nets a gain) → the curve mints cheap or leaks reserves on every trade | ✅ | Review `4.29`; `defi-math` + `rounding-scan` (cross-ref class 3) |
| 29.2 | Reserve backing & graduation / migration | The reserve (collateral in) must always cover the sell-side payout; a curve where total sell payouts can exceed reserves, or a graduation / migration-to-AMM step (pump.fun "bonding complete") that mis-transfers the reserve / LP, is front-runnable, or lets someone withdraw before migration → an under-collateralized curve or stolen graduation liquidity | ✅ | Review `4.29`; `accounting` (cross-ref 14.2, 12.9) |
| 29.3 | Launch sniping / sale front-running | The sale is sniped at open — a first-block buy captures the cheapest curve price then dumps on later buyers — or a curve trade with no slippage / min-out bound is sandwiched, or the sale parameters (price, cap, allowlist toggle) are front-runnable → early actors extract from later participants | ✅ | Review `4.29`; `mev-extraction` (cross-ref 5.1 / 5.2 / 5.5) |
| 29.4 | LBP weight-shift / price-discovery gaming | A Liquidity Bootstrapping Pool whose weights shift over time (high→low) has a weight-update schedule that is manipulable, front-runnable, or mis-scaled, or the pool can be entered / exited at a stale weight → price discovery is gamed and the raise is under- or mis-priced | ✅ | Review `4.29` (cross-ref 12.9 weighted-pool math) |
| 29.5 | Cap / allocation / vesting enforcement | Per-address or global sale caps, the allocation, or the post-sale vesting / claim aren't enforced consistently — a buyer exceeds the cap via multiple addresses or reentrancy, the allowlist is bypassable, or a claim draws more than allocated → over-allocation or over-claim | ✅ | Review `4.29`; business-logic `4.15` (cross-ref 14.13, 22.6) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.29 review lane plus the `defi-math` /
`accounting` / `rounding-scan` categories. This is the code-correctness side of a
primary market, distinct from the incentive rows in class 22 (sustainability 22.11,
sybil 22.6).

**29.1 — Curve math:** Re-derive the buy and sell integrals and confirm a round-trip
(`buy` then immediate `sell`) can never net a gain after fees; rounding favours the
reserve, not the trader (cross-ref class 3).

**29.2 — Reserve invariant:** Seed a Phase-5 invariant that the reserve balance always
covers the sum of outstanding sell-side claims, and walk the graduation / migration path
for a front-run or an early-exit that drains it.

**29.3 — Launch fairness:** Confirm curve trades carry a slippage / min-out bound (5.5),
and treat the open block as adversarial — a first-block snipe on the cheapest price is
the recurring finding (5.2).

**29.4 — LBP:** The weight schedule and any mid-sale weight update must not be
front-runnable or mis-scaled; the pool math itself is reviewed under 12.9 / 4.26.

**29.5 — Caps:** Confirm per-address / global caps and vesting are enforced on every path
(including multi-address sybil and reentrancy), and that the allowlist can't be bypassed
(14.13, 22.6).
