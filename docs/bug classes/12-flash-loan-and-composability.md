# 12. Flash Loan & Composability

Canonical bug class IDs: `flash-loan-manipulation`, `composability`

Rule categories: `flash-loan`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 12.1 | Single-tx state manipulation | Flash loan → manipulate observable state → exploit → repay | ✅ | `flash-loan-manipulation`; boundary analysis |
| 12.2 | Flash mint inflation | Flash-minting unbounded tokens to manipulate supply-based invariants | ✅ | `build_flash_loan_risks` — flash mint + totalSupply invariant co-occurrence |
| 12.3 | Callback re-entrancy in flash loan | Flash loan callback allows re-entering the lending protocol during loan | ✅ | `flash-loan` + `reentrancy` categories |
| 12.4 | Incorrect flash loan fee accounting | Flash loan fees not properly deducted or accounted, leading to protocol value leak | ✅ | `build_flash_loan_risks` — flashFee zero-return detection |
| 12.5 | Uniswap-v4 hook safety | A pool hook (`beforeSwap`/`afterSwap`/`beforeAddLiquidity`/…) runs attacker-influenced code inside the pool lifecycle: unauthenticated callbacks (no `onlyPoolManager`), unsettled flash-accounting deltas left open when the lock closes, hook-permission bits that don't match the implemented callbacks, and hook reentrancy into the PoolManager | ✅ | `hook-scan` (`univ4-hook.md`) — callback auth, unsettled deltas, permission-bit mismatch, hook reentrancy |
| 12.6 | AMM fee-growth accounting | Concentrated-liquidity fee accounting relies on *intentional* wrapping subtraction (`feeGrowthInside = feeGrowthGlobal − feeGrowthBelow − feeGrowthAbove`); a fork that "fixes" the underflow with checked math, forgets to update `feeGrowthGlobal` / `tokensOwed` on a tick cross, or reads fees without settling first, corrupts fee accounting and lets a position over- or under-collect | ✅ | `defi-math` + `rounding-scan`; review `4.2 accounting`; boundary-fuzz (5B) |
| 12.7 | Tick / liquidity-net math | A tick-crossing update applies the wrong sign to `liquidityNet`, violates tick spacing, leaves `sqrtPriceLimit` unenforced, or rounds `sqrtPrice`/`getAmount0/1Delta` in the pool's disfavor → mispriced swaps, stuck liquidity, or a drainable rounding edge | ✅ | `defi-math` + `rounding-scan`; review `4.2 accounting`; boundary-fuzz (5B) |

## Detection Approach for Gaps

**12.2 — Flash mint inflation:** Detect `flashMint` or `ERC3156FlashLender` implementation. Check if `totalSupply` is used as a pricing or governance invariant elsewhere in the protocol — if so, flash minting can manipulate it within a single transaction.

**12.4 — Flash loan fee accounting:** Trace the flash loan callback flow: verify that `amount + fee` is collected on repayment and that the fee is properly accounted in protocol reserves. Detect `flashFee` override that returns 0.

**12.5 — Uniswap-v4 hook safety:** `hook-scan` checks that hook callbacks gate on `msg.sender == poolManager`, that every taken delta is settled before the lock closes, that the hook address's permission bits match the callbacks it actually implements, and that hooks don't re-enter the PoolManager mid-lock.

**12.6–12.7 — AMM pool math:** `defi-math` / `rounding-scan` surface the fixed-point and rounding sites; the semantic checks are auditor- and fuzz-driven in `4.2` and Phase 5B. The most common fork bug is *removing* the deliberate `feeGrowthInside` underflow (the subtraction is meant to wrap in `uint256`) — diff the pool math against the canonical Uniswap-v3/v4 implementation and boundary-fuzz tick crossings, full-range vs narrow positions, and the `sqrtPriceLimit` edges to confirm `liquidityNet` sign, fee attribution, and rounding direction.
