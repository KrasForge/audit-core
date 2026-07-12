# Safe module / transaction-guard reachability (taxonomy 2.12-2.13)

A Gnosis-Safe / Safe{Core} *module* is a contract the Safe has enabled so it can move
value through `execTransactionFromModule` / `execTransactionFromModuleReturnData`
*without* collecting owner signatures — it bypasses the multisig threshold by design. A
transaction *guard* is the mirror image: a contract the Safe calls (`checkTransaction`
/ `checkAfterExecution`) on every `execTransaction` so it can veto a transaction. Both
sit on the Safe's authority boundary, and each over-privilege / bypass shape is
pattern-detectable. A Phase 3 source-level pass (`safe-module-scan`), scoped to files
that touch the Safe module / guard surface, folds findings into triage under
`access-control-bypass`.

## Detectors

- `safe-module-unguarded` (2.12): an externally reachable function routes a value-moving
  `execTransactionFromModule` / `...ReturnData` with no owner / self / role gate. Because
  a module bypasses the owner threshold by design, an unguarded caller path is a
  universal spend key that drains the Safe. Gate the module's entry point to its intended
  principal.
- `safe-enablemodule-unguarded` (2.12): `enableModule` is reachable from a
  non-owner / non-self path — the Safe's own definition, or a wrapper that installs a
  module, with no `authorized` self-gate, owner check, or role modifier. Installing a
  module is an unbounded grant of Safe authority, so anyone can enable their own spend
  module. Restrict it to `msg.sender == address(this)` (the Safe itself) or an owner.
- `safe-guard-delegatecall-bypass` (2.13): a `checkTransaction` guard inspects only the
  outer `execTransaction` and never looks at the `operation` (no `DelegateCall` check). A
  MultiSend `delegatecall` batch passes the guard on the outer call while the inner calls
  do anything. Reject or recurse into `Enum.Operation.DelegateCall` inside the guard.
- `safe-guard-brick` (2.13): a guard whose `checkTransaction` can revert
  *unconditionally*. Because removing or replacing a guard also routes through
  `execTransaction` (which calls the guard first), an always-reverting guard leaves no
  removal path and freezes the Safe permanently. Keep every guard revert conditional and
  reachable-past.

## Why it matters

A module trades the multisig threshold for a single narrow, audited spend path — the
moment that path is reachable by an arbitrary caller, the threshold is gone. `enableModule`
is the meta-privilege: whoever can call it can grant themselves a module. A guard is the
last veto on the way out; a guard that cannot see a delegatecall batch is no veto at all,
and a guard that always reverts is a lock with the key thrown away.

## Safe patterns

- Gate every module entry point that reaches `execTransactionFromModule` to the module's
  intended principal (owner / role / the Safe itself).
- Keep `enableModule` behind the Safe's `authorized` self-gate — only the Safe's own
  `execTransaction` should install a module.
- In a guard, branch on `operation`: reject `Enum.Operation.DelegateCall`, or decode and
  re-check the inner MultiSend batch.
- Never let `checkTransaction` revert unconditionally; guarantee a transaction that
  removes or replaces the guard can still pass it.

Design-level cases (is the enabled module itself trustworthy? does the guard's inner
inspection actually cover every reachable call?) remain the deep path for authorization
review lane `4.3`.

## Command

`audit-core safe-module-scan <repo>` (MCP `safe_module_scan`); part of `scan-all`.
