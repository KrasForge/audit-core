# ERC-6492 / ERC-7739 smart-account signature validation

Smart-account signatures need two guarantees a raw `ecrecover` flow doesn't. A
Phase 3 source-level pass (`account-sig-scan`), scoped to files that implement or
consume smart-account signatures, folds findings into triage.

## Detectors

- `sig-7739-cross-account-replay`: an ERC-1271 `isValidSignature` that recovers over
  the raw hash without binding it to *this account* (`address(this)` / an EIP-712
  domain / the ERC-7739 nested `TypedDataSign`). The same signed digest is then valid
  on every account that shares the signer — cross-account replay. Rebind the hash to
  the account before recovery.
- `sig-6492-counterfactual-unsupported`: a verifier that validates a contract
  signature via ERC-1271 in a counterfactual-account context (EntryPoint / initCode /
  factory) with no ERC-6492 support. A signature from a *not-yet-deployed* smart
  account can't be validated — use the ERC-6492 universal validator for undeployed
  signers.

## Why it matters

**ERC-7739**: smart accounts are frequently deployed one-per-user from the same
owner key. Without account-domain binding, one signature the user produces for their
account A is a valid ERC-1271 signature for account B, C, … — an attacker replays it
across every account the victim controls. **ERC-6492**: modern wallets are
counterfactual — the address is known and funded before the account contract is
deployed. A verifier that calls `isValidSignature` on an undeployed address reverts
(or wrongly rejects), locking those users out, unless it uses the 6492 wrapper that
deploys-and-validates via the reverting universal validator.

## Safe patterns

- ERC-7739 / Solady-style defensive rehash: wrap the app's typed data in a
  `TypedDataSign` that includes the account's own domain separator before recovery.
- Validate external contract signatures with an ERC-6492-aware universal validator
  (`isValidSignatureNowAllowSideEffects` / `UniversalSigValidator`) so counterfactual
  signers verify.

## Command

`audit-core account-sig-scan <repo>` (MCP `account_sig_scan`); part of `scan-all`.
Confidence is deliberately low — these are review leads, not verdicts.
