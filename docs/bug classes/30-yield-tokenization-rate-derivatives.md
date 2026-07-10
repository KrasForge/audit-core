# 30. Yield Tokenization / Rate Derivatives

Canonical bug class IDs: `yield-tokenization`, `rate-derivative`

Yield-tokenization protocols (Pendle, Spectra, Napier, Element, Sense, Term, Notional)
wrap a yield-bearing asset into a *standardized yield* (SY / ERC-5115) token and split it
into a **principal token** (PT, redeemable 1:1 for the underlying at maturity) and a
**yield token** (YT, which accrues the underlying's yield until maturity), then price PT
against SY on a purpose-built, time-decaying AMM. Their bugs live in the PT↔YT split
accounting, the interest-accrual index, the maturity boundary, and the rate curve — a
distinct surface from a plain vault (class 6 / ERC-4626), a perp (class 25), or reward
accounting (class 23), all of which this class cross-references. Backed by the Phase-4
[yield-tokenization / rate-derivative review](../4.%20manual-review/4C/4.30%20yield%20tokenization%20and%20rate-derivative%20review.md)
lane (4.30) and the `defi-math` / `accounting` / `rounding-scan` categories; PT-price reads
share the oracle surface (class 4) and the read-only-reentrancy surface (1.4).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 30.1 | PT/YT split conservation | A `mint` splits SY into `PT + YT` and a `redeem` recombines them; a rounding seam or an asymmetric split/recombine lets `redeem(PT) + redeem(YT)` draw more underlying than the SY deposited, or a PT redeemed without burning the matching YT (and vice-versa) → the wrapper leaks value on every round-trip | ✅ | Review `4.30`; `accounting` + `rounding-scan` (cross-ref 6.13–6.16, class 3) |
| 30.2 | Interest-index accrual manipulation / staleness | YT yield accrues against an interest index (`pyIndexCurrent` / exchange rate of the underlying); an index read before it is updated, an index taken from a manipulable source (donation / spot exchange-rate of the yield-bearing asset), or a stored `lastIndex` that can move backward → YT over- or under-collects and PT backing drifts | ✅ | Review `4.30`; `accumulation` category (cross-ref 23.1, class 4) |
| 30.3 | Maturity / expiry-boundary math | Before expiry YT accrues and PT trades at a discount; at/after expiry PT redeems 1:1 and YT is worthless. An off-by-one at the expiry timestamp (`>=` vs `>`), YT yield claimable after expiry, PT redeemable before expiry, or a post-maturity accrual that keeps running → value is drawn on the wrong side of the boundary | ✅ | Review `4.30`; lifecycle `4.6` (cross-ref 14.3, 14.13) |
| 30.4 | Rate-AMM curve & PT-price-as-oracle | The PT↔SY AMM prices on a time-decaying implied-yield curve (rate anchor / scalar / `rateScalar`, `rateAnchor`); a wrong or unbounded curve, a scalar that decays wrong near maturity, or decimals mis-scaling rounds against LPs, and the PT price / implied yield read as an oracle by a composing protocol is cheaply movable within a block | ✅ | Review `4.30`; `defi-math` + `rounding-scan` (cross-ref 12.8–12.10, 4.x oracle, 1.4) |
| 30.5 | SY wrapper (ERC-5115) assumptions / negative yield | The SY wrapper's `exchangeRate` / `deposit` / `redeem` assumes a monotonically rising, non-fee-on-transfer, non-rebasing underlying; a fee-on-transfer or rebasing underlying, a reward-token harvest booked into the exchange rate, or a *negative-yield* event (an LST/LRT underlying gets slashed, so the exchange rate drops) breaks PT backing or bricks redemption → PT is under-backed or the wrapper mis-accounts | ✅ | Review `4.30`; `accounting` (cross-ref 6.1–6.6 weird-ERC20, 21.5 depeg) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.30 review lane plus the `defi-math` /
`accounting` / `accumulation` / `rounding-scan` categories. This is the code-correctness
side of a rate market, distinct from the incentive rows in class 22 and the plain-vault
accounting in class 6.

**30.1 — Split conservation:** Seed a Phase-5 invariant that `mint` then immediate
`redeem` (PT + YT together) can never net more underlying than deposited after fees, and
that PT and YT supplies move together on every split/recombine. Confirm rounding on both
`mint` and `redeem` favours the wrapper, not the caller (cross-ref class 3).

**30.2 — Interest index:** Treat the accrual index like a reward-debt accumulator (23.1):
update it before any read, and confirm its source (the underlying's exchange rate) can't be
moved within a block by a donation or a spot read (cross-ref class 4). A stored index must
be monotonic — flag any path that can move `lastIndex` backward.

**30.3 — Maturity boundary:** Walk the expiry timestamp on both sides — YT yield must stop
accruing at `expiry` and PT must not redeem 1:1 before it. Fuzz the boundary block (5B) for
an off-by-one that lets value be drawn on the wrong side (cross-ref 14.3 state-machine,
14.13 vesting).

**30.4 — Rate AMM:** Re-derive the implied-rate curve (rate anchor / scalar) and boundary-
fuzz it near maturity, at extreme implied yields, and across high-/low-decimal SY (5B).
Confirm any PT price / implied yield read as an oracle is not cheaply movable within a block
and is never read mid-swap (read-only reentrancy, 1.4); the non-CPMM math itself is reviewed
under 12.8–12.10 / 4.26.

**30.5 — SY wrapper:** Confirm the ERC-5115 `exchangeRate` handles a fee-on-transfer /
rebasing underlying (class 6) and a *falling* exchange rate (negative yield / slashing,
21.5) without under-backing PT or bricking redemption, and that reward-token harvests are
accounted separately from the principal exchange rate.
