# Emerging token-standard safety (ERC-6909 / ERC-2981 / ERC-4907)

Three newer token standards each add a small, pattern-shaped bug surface. A Phase 3
source-level pass (`token-standard-scan`), scoped to files that reference the
relevant standard surface, folds findings into triage. It mirrors `async-vault-scan`
(ERC-7540, `erc7540-async-vault.md`) and `erc3009-scan` (`erc3009-safety.md`) and
maps to the `token-behaviour` bug class (SWC-130, Token Standard Non-Compliance).
It closes taxonomy rows 6.17–6.19.

## Detectors

### 6.17 — ERC-6909 operator / allowance model

ERC-6909 is the minimal multi-token standard (used by Uniswap v4 for claim tokens).
Its authorization splits an all-ids `operator` approval (`setOperator` / `isOperator`)
from a per-`id` `allowance`.

- `erc6909-operator-only-auth`: a `transferFrom` (with an `id` operand) that
  authorizes *solely* on the operator grant and never consults the per-id
  `allowance`. An operator approved via `setOperator(true)` can then move any token
  id — the grant is over-broad. Check `allowance[owner][spender][id]` when the caller
  is not an approved operator.
- `erc6909-allowance-not-spent`: a `transferFrom` that reads a per-id `allowance`
  but never decrements or spends it — the allowance is confused with an operator flag
  and can be reused without limit. Subtract the transferred amount from
  `allowance[owner][spender][id]` (unless it is the max sentinel).

### 6.18 — ERC-2981 royalty assumed enforced

`royaltyInfo` is advisory metadata, **not** an on-chain transfer hook.

- `erc2981-royalty-unbounded`: a `royaltyInfo` implementation whose returned amount
  is not derived from the `salePrice` operand (a flat or otherwise unbounded amount),
  so it is not capped at the sale price and can exceed it. Compute
  `salePrice * bps / denominator` and ensure `royaltyAmount <= salePrice`.
- `erc2981-royalty-payout-unbounded`: a caller that reads `royaltyInfo` and pays out
  the returned `royaltyAmount` with no `royaltyAmount <= salePrice` / `min` bound.
  Because `royaltyInfo` is advisory, a hostile or buggy implementation may return an
  amount above the sale price, over-charging the buyer or reverting the sale.

### 6.19 — ERC-4907 rental expiry

ERC-4907 adds a time-boxed `user` (renter) to an NFT.

- `erc4907-userof-ignores-expiry`: a `userOf` that returns the stored user without
  checking the rental expiry against `block.timestamp`; an expired renter keeps
  access to any `userOf`-gated function. Return `address(0)` once
  `expires < block.timestamp`.
- `erc4907-setuser-no-owner-gate`: a `setUser` with no owner/approved gate (no
  `_isApprovedOrOwner` / `ownerOf` / approval check); anyone can set the user of
  another holder's token, leaking rental rights. Require the caller owns or is
  approved for `tokenId`.

## Why it matters

These standards look like plain metadata or convenience helpers, so integrators
routinely treat them as stronger than they are: an ERC-6909 operator grant reads like
an ERC-20 `approve` but is far broader; `royaltyInfo` looks like an enforced fee but
is a hint no transfer honours; an ERC-4907 `user` looks permanent but is meant to
expire. Each detector flags the exact spot where that mismatch becomes an
unauthorized transfer, an over-charge, or a rental-rights leak.

## Command

`audit-core token-standard-scan <repo>` (MCP `token_standard_scan`); part of `scan-all`.
