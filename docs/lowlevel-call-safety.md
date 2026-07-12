# Low-level call safety pass

Raw address calls sidestep the compiler's checks: they never revert on failure
and never validate the target. A Phase 3 source-level pass that folds findings
into the triage flow.

## Detectors

- `unchecked-call`: a `.call` / `.delegatecall` / `.staticcall` / `.send` whose
  boolean success value is discarded. The line neither captures it into a `bool`
  nor wraps it in `require` / `if` / `return`, so a failed call is silently
  ignored and execution continues as if it succeeded.
- `arbitrary-call`: a `.call` / `.staticcall` whose target is a function
  parameter, so the caller chooses which address the contract calls. The
  contract can be made to call any address as itself, which enables pulling its
  own token approvals, self-impersonation, and forwarder abuse. A brace-matching
  function extractor supplies the parameter names, and a backward receiver scan
  resolves `to.call(...)`, `address(to).call(...)`, and `IFoo(to).call(...)`.
- `router-approval-arbitrary-call`: the aggregator / swap-router drain (bug class
  31.1 / 31.2). An `arbitrary-call` where the contract *also* holds standing token
  approvals — it pulls funds with `transferFrom` / `safeTransferFrom` / a Permit2
  `permitTransferFrom` — and the call has no target allow-list. Crafted calldata
  can then name a token's `transferFrom` (or a malicious pool) and move a
  *different* user's approved balance: the recurring approval-drainer incident. An
  allow-list guard (`allowed…`, `whitelist`, `approvedTarget`, …) in the same
  function suppresses it, leaving only the lower-severity `arbitrary-call` note.
- `router-permissionless-sweep`: a `sweep` / `rescue` / `skim` / `recover`-family
  external function that moves the contract's *own* balance
  (`balanceOf(address(this))` / `address(this).balance`) out with no access-control
  guard (bug class 31.3). Anyone can drain funds another user left on the router (a
  fee-on-transfer remainder, an over-pull, a failed refund). An `onlyOwner` /
  role / `msg.sender == owner` gate suppresses it.
- `payable-multicall-value-reuse`: the payable-multicall `msg.value` double-count
  (bug class 13.7). A `payable` function that `delegatecall`s `address(this)`
  inside a loop — the `multicall(bytes[])` / `batch` shape. `msg.value` is a
  transaction-level constant that does not decrease between iterations, so every
  sub-call observes the *full* deposit; any per-call `msg.value` accounting credits
  a single deposit N times (and a signed `permit` / action bundled in the batch can
  be replayed). The receiver must resolve to self (`address(this)` / `this`) and
  the delegatecall must sit inside a `for` / `while` loop — a non-payable multicall,
  a single (unlooped) self-delegatecall, and a loop over an *external* target all
  stay quiet. Fix: make `multicall` non-payable, or track a running consumed-value
  total against `msg.value`.

## Why it matters

An ignored success flag turns a failed transfer or external call into a silent
no-op: the contract updates its own state as though the call worked, leaving
balances and accounting out of sync. A user-controlled call target is one of the
most powerful primitives an attacker can get: because the low-level call runs
with the contract's own address as `msg.sender`, it can reach any function that
trusts this contract, including its own token allowances.

## Safe patterns

- Capture and check the returned bool: `(bool ok, ) = target.call(...);
  require(ok, "call failed");`. Prefer a typed interface call, which reverts on
  failure automatically, or OpenZeppelin `Address.functionCall`.
- Never let the caller pick the target of a low-level call. Allow-list the
  addresses the contract may call, or replace the raw call with a typed
  interface to a fixed, immutable dependency.

## Commands

| Command | Purpose |
|---|---|
| `audit-core lowlevel-scan <repo>` | Fold low-level findings into `static-analysis.json`. |
| MCP `lowlevel_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s: `unchecked-call` tagged `DASP-4 Unchecked return
values` (medium severity, high confidence) and `arbitrary-call` tagged
`low-level-call` (high severity, medium confidence); the two router shapes
(`router-approval-arbitrary-call`, high; `router-permissionless-sweep`, medium)
are tagged `router-safety`; `payable-multicall-value-reuse` (high severity, medium
confidence) is tagged `payable-multicall`. All are appended as a `lowlevel-scan`
run so they flow through the triage and severity pipeline.

## Testing

Golden fixtures cover a bare `.call`, a checked `.call`, a parameter target both
direct and `address(...)`-wrapped, a fixed immutable target that stays quiet, an
approval-holding router with an arbitrary call (flagged) versus an allow-listed
one (quiet), and a permissionless versus owner-gated balance sweep. The CLI and
MCP paths are covered end to end. The router shapes are validated zero-false-positive
against the `evm_clean` cross-pass precision corpus.

## Limitations

The pass is source-level and heuristic. The 63/64 gas-forwarding rule and
return-bomb copies (a callee returning huge returndata to exhaust gas in the
copy) need assembly-level and gas-model analysis and are out of scope here.
`arbitrary-call` only resolves a target that is directly a function parameter; a
target passed through a struct field or an intermediate local is not tracked.
Triage confirms reachability and exploitability.
