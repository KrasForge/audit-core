# ERC-3009 transferWithAuthorization safety

ERC-3009 is the signed-transfer standard USDC and other Circle-family tokens use for
gasless transfers: a holder signs an EIP-712 authorization and *anyone* can submit
it. That "anyone can submit" property, a random 32-byte nonce, and a `validAfter` /
`validBefore` window give it a bug surface distinct from EIP-2612 `permit` and from
Permit2. A Phase 3 source-level pass (`erc3009-scan`), scoped to files that reference
the ERC-3009 surface, folds findings into triage.

## Detectors

- `erc3009-transferwithauth-frontrunnable`: an integrator submits a user's
  `transferWithAuthorization` with no `try/catch`. Because anyone can relay the signed
  authorization, an attacker front-runs it, consumes the nonce, and the integrator's
  own call reverts — a griefing DoS on every auth-gated deposit. Use
  `receiveWithAuthorization` (which requires `msg.sender == the recipient`) or wrap the
  call in `try/catch`.
- `erc3009-auth-not-consumed`: an ERC-3009 *implementation* whose
  `transferWithAuthorization` / `receiveWithAuthorization` doesn't mark the
  authorization nonce used → the signed authorization is replayable.
- `erc3009-missing-validity-window`: an implementation that never checks the
  `validAfter` / `validBefore` window (no `block.timestamp` comparison) → the
  authorization is valid outside its intended window.

## Why it matters

The distinctive ERC-3009 bug is the **front-run griefing** on `transferWithAuthorization`:
unlike a `permit` a user submits themselves, a 3009 authorization is a bearer
instrument anyone can relay, so a protocol that relays it on the user's behalf can be
grief-reverted by an attacker who relays it first. That's exactly what
`receiveWithAuthorization` exists to prevent — it binds the submitter to the recipient.
On the token side, a missing nonce-consumption or validity-window check turns a
one-time authorization into a replayable or perpetually-valid one.

## Safe patterns

- Integrators: prefer `receiveWithAuthorization`; if you must use
  `transferWithAuthorization`, wrap it in `try/catch` and treat a revert as
  "already executed", checking the resulting balance/allowance.
- Implementers: record `(authorizer, nonce)` and reject a reused pair; require
  `validAfter < block.timestamp < validBefore`; enforce EIP-712 domain / chainid and
  reject `ecrecover == address(0)` (see class 9).

## Command

`audit-core erc3009-scan <repo>` (MCP `erc3009_scan`); part of `scan-all`.
