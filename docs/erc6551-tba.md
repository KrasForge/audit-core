# ERC-6551 token-bound-account safety

ERC-6551 gives every ERC-721 token its own smart-contract account: a registry
deploys a deterministic account whose *owner is whoever currently holds the NFT*.
Control follows the token — selling or transferring the NFT hands over the account
and everything it holds. A Phase 3 source-level pass (`tba-scan`), scoped to files
that reference the ERC-6551 surface, folds findings into triage.

## Detectors

- `tba-execute-unauthorized`: an `execute` / `executeCall` / `executeBatch` that
  makes an arbitrary call or moves value without checking the caller is the current
  NFT owner or a valid signer. Anyone can drain the account — gate on
  `ownerOf(tokenId)` / `_isValidSigner`.
- `tba-cached-owner`: an `owner()` derived from stored state instead of the live
  `IERC721(tokenContract).ownerOf(tokenId)`. Control then does not follow the NFT on
  transfer, so a former holder keeps control. Read the owner from the token contract
  on every call.
- `tba-signer-no-owner-check`: an `isValidSigner` / `isValidSignature` that returns
  its magic value without verifying the signer is the current token owner — a former
  owner keeps signing for the account.

## Why it matters

The whole security model of a token-bound account is "control == current NFT
ownership." Any path that (a) executes without an owner check, (b) reads a stale
cached owner, or (c) validates a signature against anything but the live holder
breaks that equivalence — and because the account can hold arbitrary assets and act
as a signer elsewhere, the blast radius is the account's entire balance and every
protocol that trusts it.

## Safe patterns

- Derive the owner live: `(, address tc, uint256 id) = token(); owner = IERC721(tc).ownerOf(id);`.
- Gate every `execute` on `_isValidSigner(msg.sender)`, where the signer check
  resolves to the live owner (or an owner-approved operator).
- In `isValidSignature`, verify against `ownerOf(tokenId)` and bump the account
  `state()` nonce so signed operations can't be replayed.

## Command

`audit-core tba-scan <repo>` (MCP `tba_scan`); part of `scan-all`.
