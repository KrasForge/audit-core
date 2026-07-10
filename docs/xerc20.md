# ERC-7281 (xERC20) / ERC-7802 crosschain-token safety

Sovereign bridged tokens standardise who may mint/burn the token across chains. A
Phase 3 source-level pass (`xerc20-scan`), scoped to files that reference the xERC20
/ ERC-7802 surface, folds findings into triage.

## Detectors

- `xerc20-mint-no-rate-limit`: a `mint` / `burn` on an xERC20 that doesn't consume a
  per-bridge rate limit (`mintingCurrentLimitOf` / `_useMinterLimits`). A compromised
  or misconfigured bridge can then mint/burn unbounded, unbacked supply. Gate the
  amount on the caller's remaining limit and decrement it.
- `erc7802-crosschain-unauthorized`: a `crosschainMint` / `crosschainBurn` (ERC-7802)
  not gated to the authorised token bridge / crosschain messenger — anyone can mint
  or burn the token. Require `msg.sender` == the SuperchainTokenBridge / configured
  messenger.

## Why it matters

An xERC20's entire safety rests on the per-bridge rate limit: it bounds how much a
single bridge can mint if it is exploited, so one bridge compromise can't print
unlimited supply and drain every pool that lists the token. A mint path that skips
the limit removes that bound. ERC-7802's `crosschainMint`/`crosschainBurn` are raw
supply controls; if they aren't restricted to the one authorised messenger, the
token has an open mint function.

## Safe patterns

- In `mint`/`burn`, read and decrement the caller's limit
  (`_useMinterLimits(msg.sender, amount)`); revert if it exceeds the remaining
  allowance.
- Restrict `crosschainMint`/`crosschainBurn` to the canonical bridge predeploy
  (`require(msg.sender == Predeploys.SUPERCHAIN_TOKEN_BRIDGE)`), and set per-bridge
  limits behind a timelock.

## Command

`audit-core xerc20-scan <repo>` (MCP `xerc20_scan`); part of `scan-all`.
