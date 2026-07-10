# 6. Token Standard Issues

Canonical bug class IDs: `token-behaviour`

Rule categories: `token`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 6.1 | Fee-on-transfer tokens | Protocol uses `amount` parameter instead of actual received balance | ✅ | `token` category; value-flow `fee_on_transfer`; adversarial mocks |
| 6.2 | Rebasing tokens | Balance changes between reads without transfer | ✅ | `token` category; value-flow `rebasing`; adversarial mocks |
| 6.3 | ERC-20 `transfer()` no return value | Some tokens (USDT) don't return `bool` — requires `SafeERC20` | ✅ | `token-behaviour` (SWC-130) |
| 6.4 | ERC-20 `approve` race condition | USDT requires approve to 0 before setting new non-zero value | ✅ | Value-flow `approval_patterns`; adversarial mocks |
| 6.5 | Non-standard decimals | Tokens with 2, 6, 8, or 36 decimals break hardcoded `1e18` scaling | ✅ | Adversarial mocks (weird-decimal template) |
| 6.6 | ERC-777 hooks without reentrancy guard | `tokensToSend` / `tokensReceived` hooks grant external control flow | ✅ | Trust boundaries ERC-777 detection |
| 6.7 | Pausable tokens | Token paused → protocol functions that transfer revert → user funds locked | ✅ | Value-flow `tokenSurface.pausableRisks`; boundary analysis `pausable` |
| 6.8 | Blocklist tokens (USDC, USDT) | Blocklisted address → `transfer` reverts → funds locked in protocol | ✅ | Value-flow `tokenSurface.blocklistRisks`; boundary analysis `blocklist` |
| 6.9 | Upgradeable tokens | Token implementation can change behavior post-deployment (USDC, USDT) | ✅ | Value-flow `tokenSurface.upgradeableTokenRisks`; boundary analysis `upgradeable token` |
| 6.10 | Multiple entry-point tokens | Tokens with two addresses (legacy proxy pattern, e.g., old SNX/sETH) → double-counting | ✅ | Value-flow `tokenSurface.multiEntryPointRisks`; boundary analysis `multi-entry` |
| 6.11 | Flash-mintable tokens | Token supply inflatable within a single tx → breaks supply-based invariants | ✅ | Value-flow `tokenSurface.flashMintRisks`; boundary analysis `flash mint` |
| 6.12 | Revert-on-zero-value transfer | Some tokens (e.g. LEND) revert on a `transfer`/`transferFrom` of `0` instead of succeeding; a flow that legitimately moves zero — fee sweep, zero-amount settlement, full-withdrawal remainder — then reverts and bricks the operation | ✅ | `token` category; adversarial mocks (revert-on-zero template); value-flow `tokenSurface` |
| 6.13 | Async-vault double-claim (ERC-7540) | A claim (`deposit`/`mint`/`redeem`/`withdraw`) pays out from a `claimableDepositRequest`/`claimableRedeemRequest` balance without zeroing or decrementing it → the same fulfilled request is claimed repeatedly | ✅ | `async-vault-scan` `double-claim` (`erc7540-async-vault.md`) |
| 6.14 | Async-vault controller authorization | A `requestDeposit` / `requestRedeem` / claim acts on a `controller` / `owner` operand without checking the caller is that controller or an approved operator | ✅ | `async-vault-scan` `unauthorized-controller` |
| 6.15 | Async pending/claimable double-count | A fulfil/claim moves value into `claimable` without decrementing the matching `pending` → pending and claimable double-count the same request | ✅ | `async-vault-scan` `pending-claimable-accounting` |
| 6.16 | Async price-at-claim manipulation | A claim converts the request at the *live* rate (`convertToShares`/`totalAssets`) instead of a rate fixed at request time → a manipulation window between request and claim | ✅ | `async-vault-scan` `price-at-claim` |
| 6.17 | ERC-6909 operator / allowance model | The minimal multi-token standard (used by Uniswap v4 for claim tokens): an over-broad `setOperator(true)` grants transfer rights over *all* ids, or `transferFrom` confuses per-id `allowance` with operator approval → an unauthorized transfer of another holder's balance | ❌ | Manual — token / authorization review `4.3` |
| 6.18 | ERC-2981 royalty assumed enforced | `royaltyInfo` is advisory metadata, not an on-chain transfer hook; code that assumes marketplaces enforce it, or that doesn't bound `royaltyAmount <= salePrice`, mis-handles or over-charges royalties | ❌ | Manual — token review |
| 6.19 | ERC-4907 rental expiry | `userOf` / `setUser` expiry not honored (an expired renter keeps access to a gated function), or `setUser` lacks an owner/approved check → rental rights leak | ❌ | Manual — authorization review `4.3` |
| 6.20 | ERC-7674 transient approval lifetime | An EIP-1153 transient (tx-scoped) approval set via `temporaryApprove` stays live until the end of the transaction; an approve-then-external-call in one function leaves the allowance spendable by a reentrant callee before it clears | ✅ | `aa-ext-scan` (`aa-extensions.md`) — transient-approval-live-callout |

## Detection Approach for Gaps

**6.7 — Pausable tokens:** Detect if protocol interacts with known pausable tokens (USDC, USDT, DAI) or if imported interfaces include `paused()` / `whenNotPaused`. Check whether the protocol handles transfer reverts from paused tokens (try/catch or pull-over-push pattern).

**6.8 — Blocklist tokens:** Same approach as 6.7. Check if addresses can be blocklisted by the token contract. Flag when the protocol has no rescue path for blocklisted user funds.

**6.9 — Upgradeable tokens:** Cross-reference token addresses with known upgradeable token list. Flag when protocol stores token addresses as `immutable` but the token itself is upgradeable.

**6.10 — Multiple entry-point tokens:** Detect when protocol interacts with known dual-address tokens, or when two different token variables point to the same underlying asset.

**6.11 — Flash-mintable tokens:** Detect `flashMint` or `ERC3156FlashLender` in token contracts. Flag protocols that use `totalSupply()` as an invariant when interacting with flash-mintable tokens.

**6.12 — Revert-on-zero-value transfer:** Flag protocol paths that can call `transfer` / `transferFrom` with a possibly-zero amount (fee splits, remainder sweeps, batch settlements) without a `amount == 0` guard. Exercise with a revert-on-zero adversarial mock (Phase 5B): the token reverts on the zero leg and the whole operation fails.

**6.13–6.16 — ERC-7540 async vaults (`async-vault-scan`):** Flags a claim that doesn't zero the claimable balance (double-claim), a request/claim acting on a `controller` without an operator check, `claimable` incremented without decrementing `pending`, and conversion at the live rate instead of the request-time rate. Because value moves through distinct pending → claimable buckets over time, any accounting slip lets a user extract more than they deposited.

**6.17–6.19 — Emerging standards (ERC-6909 / ERC-2981 / ERC-4907):** No dedicated scan yet — review-driven. For **ERC-6909**, confirm `setOperator` scope is intended (it grants over every id) and that `transferFrom` decrements the correct per-id allowance rather than silently relying on operator status. For **ERC-2981**, treat `royaltyInfo` as advisory: never assume enforcement, and bound the returned amount. For **ERC-4907**, confirm `userOf` returns `address(0)` once `expires` passes and that `setUser` is owner/approved-gated. These are `❌` gaps until a standard-specific detector exists.
