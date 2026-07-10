# 24. Liquidation & Bad Debt

Canonical bug class IDs: `liquidation-safety`, `bad-debt`

Liquidation is the single most exploited surface in lending, CDP, and perp
protocols: it is where an oracle move, a rounding edge, and an incentive meet, and
it is the mechanism that is supposed to keep the protocol solvent. This class
consolidates the liquidation surface hinted at by [14.1](14-logic-errors.md) into
a dedicated catalogue — the health/close-factor/bonus math, partial-liquidation and
dust handling, availability under stress, and bad-debt accounting. Backed by the
Phase-4 [liquidation & bad-debt review](../4.%20manual-review/4C/4.23%20liquidation%20and%20bad-debt%20review.md)
lane (4.23) and the Phase-5 lending-solvency invariant; oracle-driven rows cross-ref
[class 4](04-oracle-and-price-manipulation.md) / 4.17 and MEV rows cross-ref
[class 5](05-mev-and-transaction-ordering.md) / 4.12.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 24.1 | Self-liquidation for profit | The liquidator and borrower are the same actor (or collude), so a position liquidates itself to capture the liquidation bonus at the protocol's expense, or to escape a fee/loss it should bear | ✅ | Review `4.23 liquidation and bad-debt review` |
| 24.2 | No partial liquidation → cascading bad debt | Liquidation is all-or-nothing; a large position or a sharp price move can't be cleared incrementally, so it flips underwater and leaves bad debt the protocol must absorb | ✅ | Review `4.23`; Phase-5 lending-solvency invariant |
| 24.3 | Liquidation blocked when paused / oracle stale | The liquidate path reverts exactly when it is needed — a global pause, a stale/`minAnswer`-clamped feed, or a sequencer-down guard stops liquidations while positions rot | ✅ | Review `4.23`; `oracle-guard-scan` (stale/sequencer) |
| 24.4 | Bonus / close-factor / seizure rounding | The liquidation bonus, close factor, or collateral-seizure amount rounds in the liquidator's favor (or leaves dust); too large a bonus drains the healthy buffer, too small means no one liquidates | ✅ | Review `4.23`; `rounding-scan` |
| 24.5 | Healthy-position liquidation via oracle lag / manipulation | A solvent borrower is liquidated by moving the price feed (flash-manipulation, TWAP lag, decimal/scale error), so the "liquidation" is really theft of healthy collateral | ✅ | `price-manipulation` / `oracle-scan`; review `4.17` + `4.23` |
| 24.6 | Bad-debt socialization / insolvency accounting | When a liquidation can't cover the debt, the shortfall is not socialized, is double-counted, or is silently written off wrong → the last-out users are left insolvent or the loss lands on the wrong cohort | ✅ | Review `4.23` (cross-ref 22.4 bank-run) |
| 24.7 | Liquidation front-running / grief | The bonus is a public MEV opportunity: a borrower self-liquidates or JIT-repays to dodge, a liquidator is grief-reverted, or the seizure is sandwiched — first-come-first-served with no protection | ✅ | `mev-extraction` / `mev-scan`; review `4.12` + `4.23` |
| 24.8 | Dust / minimum-position bad debt | Positions below a gas-viable size are never worth liquidating, so they sit underwater and accumulate bad debt; no minimum-position / debt-floor enforcement | ✅ | Review `4.23`; Phase-5 lending-solvency invariant |
| 24.9 | Continuous / soft-liquidation (LLAMMA) accounting | A soft-liquidation AMM (crvUSD LLAMMA and similar) continuously converts collateral↔debt across a price band instead of a discrete liquidation: a mis-scaled band, a wrong conversion at a band boundary, an oracle-vs-AMM price divergence the band doesn't track, or a de-liquidation (recovery) path that credits the wrong amount → the borrower is over- or under-liquidated, or the loan de-pegs from its collateral | ✅ | Review `4.23`; `rounding-scan` (cross-ref class 4, 12.6–12.10 AMM math) |
| 24.10 | Global settlement / emergency-shutdown accounting | The emergency-shutdown / global-settlement path (MakerDAO-style `end`, or an emergency close that lets every user redeem at a frozen price) must value all debt and collateral consistently at the settlement price and honor claims in the right order; a wrong frozen price, a redemption that ignores outstanding debt or the surplus/deficit, or a path reachable out of order → over-redemption, stuck collateral, or a mis-allocated shortfall | ✅ | Review `4.23` (cross-ref 22.4 bank-run, 14.7 dual-path state) |

## Detection Approach for Gaps

No open detection gaps remain in this bug class — every row is covered by the 4.23
review lane, an oracle/MEV/rounding detector, or the Phase-5 solvency invariant. The
lane is manual-but-structured: liquidation correctness is protocol-specific, so the
rows are confirmed by reasoning through the health/close-factor/bonus math and by
fork-replaying the concrete path, not by a single static rule.

**24.1–24.4 — Mechanism math:** In 4.23, walk the liquidation once end-to-end:
who may call it, against which health condition, how much debt is repaid (close
factor) and how much collateral is seized (bonus + rounding direction), and whether
a position can be cleared partially. Confirm the bonus can't exceed the collateral,
and that a series of partial liquidations always converges to a healthy or
fully-cleared position.

**24.5 — Oracle-driven liquidation:** This is the class-4 oracle surface applied to
liquidation — `oracle-scan` / `oracle-guard-scan` flag the stale/spot/decimal/floor
shapes; 4.17 confirms manipulability and 4.23 confirms that a manipulated price
liquidates a genuinely-healthy position.

**24.6–24.8 — Solvency:** Seed the Phase-5 lending-solvency invariant (aggregate
collateral value ≥ aggregate debt; a liquidation never leaves the target *less*
healthy) so the fuzzer surfaces bad-debt paths, and model the socialization / dust
cases (who absorbs the shortfall, whether dust positions are floored) in 4.23.

**24.9 — Soft / continuous liquidation:** A LLAMMA-style band AMM replaces the
discrete liquidation with a continuous collateral↔debt conversion, so the "liquidation
math" is really pool math (class 12): walk each band boundary, confirm the conversion and
the loan health track the oracle price without a divergence an attacker can open, and that
the de-liquidation (recovery) path credits exactly what soft-liquidation removed. Boundary-
fuzz the band edges (5B).

**24.10 — Global settlement:** Walk the emergency-shutdown / `end` path as its own
lifecycle (14.7 dual-path): all debt and collateral are frozen and valued at one settlement
price, redemptions honor outstanding debt and the surplus/deficit, and no step is reachable
out of order (a redeem before the price is frozen, or twice). Confirm the last cohort can't
be left short (22.4).
