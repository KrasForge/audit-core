# 12. Flash Loan & Composability

Canonical bug class IDs: `flash-loan-manipulation`, `composability`

Rule categories: `flash-loan`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 12.1 | Single-tx state manipulation | Flash loan → manipulate observable state → exploit → repay | ✅ | `flash-loan-manipulation`; boundary analysis |
| 12.2 | Flash mint inflation | Flash-minting unbounded tokens to manipulate supply-based invariants | ✅ | `build_flash_loan_risks` — flash mint + totalSupply invariant co-occurrence |
| 12.3 | Callback re-entrancy in flash loan | Flash loan callback allows re-entering the lending protocol during loan | ✅ | `flash-loan` + `reentrancy` categories |
| 12.4 | Incorrect flash loan fee accounting | Flash loan fees not properly deducted or accounted, leading to protocol value leak | ✅ | `build_flash_loan_risks` — flashFee zero-return detection |

## Detection Approach for Gaps

**12.2 — Flash mint inflation:** Detect `flashMint` or `ERC3156FlashLender` implementation. Check if `totalSupply` is used as a pricing or governance invariant elsewhere in the protocol — if so, flash minting can manipulate it within a single transaction.

**12.4 — Flash loan fee accounting:** Trace the flash loan callback flow: verify that `amount + fee` is collected on repayment and that the fee is properly accounted in protocol reserves. Detect `flashFee` override that returns 0.
