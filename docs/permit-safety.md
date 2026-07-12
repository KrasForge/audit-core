# Permit2 + EIP-2612 permit safety

`permit`-family signatures are relayable bearer instruments: a holder signs an
EIP-712 message and *anyone* can submit it. That property gives the family a bug
surface distinct from a self-submitted call, and distinct from ERC-3009
(`transferWithAuthorization`, handled by `erc3009-scan`). A Phase 3 source-level
pass (`permit-scan`), scoped to files that reference the Permit2 / EIP-2612
surface, folds findings into triage.

## Detectors

- `permit2-sigtransfer-nonce-not-consumed`: a Permit2 `ISignatureTransfer`
  implementation (`permitTransferFrom` / `permitWitnessTransferFrom`) that never
  consumes its *unordered* nonce (no `nonceBitmap` / `_useUnorderedNonce`) → the
  signed transfer is replayable. The signed spender/amount/deadline must also be
  enforced. (taxonomy 9.10)
- `permit2-witness-unbound`: a `permitWitnessTransferFrom` that never binds the
  `witness` into the signed digest → the signature authorizes an action the signer
  never agreed to. The witness (with its `witnessTypeString`) must be hashed into
  the verified EIP-712 struct hash. (taxonomy 9.12)
- `permit2-allowance-expiration-ignored`: a Permit2 `IAllowanceTransfer` `permit`
  (the `PermitSingle` / `PermitBatch` struct-taking form) that sets the allowance
  without honouring the signed `expiration` → a time-boxed allowance becomes a
  standing, effectively unlimited one. (taxonomy 9.11)
- `permit-frontrun-dos`: an EIP-2612 integrator that submits a user's
  `IERC20Permit.permit(...)` and acts on it in the same function, with no
  `try/catch` and no allowance pre-check. Because anyone can relay the signed
  permit, an attacker front-runs it, consumes the nonce, and the integrator's own
  `permit` reverts, failing the whole bundled tx — a griefing DoS on every
  permit+deposit router / `permitAndCall` / bundled `multicall`. (taxonomy 9.30)

## Why it matters

The distinctive front-run bug is on the **integrator** side (9.30): unlike a
permit a user submits themselves, a signed permit is a bearer instrument anyone
can relay, so a protocol that relays it on the user's behalf can be grief-reverted
by an attacker who relays it first — wrapping the `permit` in `try/catch` (or
gating it on an allowance pre-check) makes the front-run harmless. On the Permit2
*implementation* side, a missing unordered-nonce consumption makes a
SignatureTransfer replayable, an unbound witness lets the signature authorize an
unintended action, and an ignored `expiration` turns a time-boxed AllowanceTransfer
allowance into a standing one.

This is distinct from a *missing* permit deadline (class 9.4); the router-scoped
form is 31.4.

## Safe patterns

- EIP-2612 integrators: wrap `permit` in `try/catch` and treat a revert as
  "already permitted", or gate the `permit` on an allowance pre-check
  (`token.allowance(owner, address(this)) < value`).
- Permit2 SignatureTransfer implementers: flip the unordered nonce bit before
  transferring and enforce the signed spender / amount / deadline; for
  `permitWitnessTransferFrom`, hash the witness (with its `witnessTypeString`)
  into the verified digest.
- Permit2 AllowanceTransfer implementers: store and enforce
  `PermitDetails.expiration` and consume the ordered nonce.

## Command

`audit-core permit-scan <repo>` (MCP `permit_scan`); part of `scan-all`.
