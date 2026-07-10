# ERC-7710/7715 / ERC-7484 / ERC-7674 smart-account & approval extensions

Three newer smart-account / approval EIPs each add an easy-to-miss check. A Phase 3
source-level pass (`aa-ext-scan`), scoped to files that reference the relevant
surface, folds findings into triage. Confidence is deliberately low — these are
review leads.

## Detectors

- `erc7710-delegation-no-caveat`: a `redeemDelegation` / `redeemDelegations`
  (ERC-7710/7715 delegation & permissions) that executes without enforcing the
  delegation's *caveats* — the scope the delegator granted. The delegate can then act
  beyond the intended permission. Run the caveat enforcers before executing.
- `erc7484-module-no-attestation`: an `installModule` / `installValidator` on an
  ERC-7579 account that trusts an ERC-7484 registry but installs without querying it
  (`registry.check(module)`). Unvetted module code is installed — check the module
  against the trusted attesters first.
- `erc7674-transient-approval-live-callout`: a function that sets an ERC-7674
  transient (EIP-1153) approval and then makes an external call in the *same*
  function without clearing it. The transient allowance lives until the end of the
  transaction, so a reentrant callee can spend it. Clear it before the call.

## Why it matters

- **Delegation (7710/7715)**: caveats *are* the permission — a redemption that skips
  them turns a scoped delegation into a blank cheque.
- **Registry (7484)**: the point of the attestation registry is to gate which module
  code a smart account will run; installing without the check defeats it and lets
  malicious module code into the account.
- **Transient approvals (7674)**: the convenience of a tx-scoped approval is also its
  hazard — it stays live for every call in the transaction, so an approve-then-call
  pattern hands the callee a spendable allowance.

## Safe patterns

- Enforce every caveat (via the caveat enforcers) before executing a delegated call.
- `registry.check(module)` (or `checkN` against a required attester set) before
  `installModule`.
- Set a transient approval immediately before the exact call that consumes it, and
  clear it (`temporaryApprove(spender, 0)`) right after — never across an untrusted
  external call.

## Command

`audit-core aa-ext-scan <repo>` (MCP `aa_ext_scan`); part of `scan-all`.
