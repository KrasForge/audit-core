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
`low-level-call` (high severity, medium confidence), appended as a
`lowlevel-scan` run so they flow through the triage and severity pipeline.

## Testing

Golden fixtures cover a bare `.call`, a checked `.call`, a parameter target both
direct and `address(...)`-wrapped, and a fixed immutable target that stays quiet.
The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. The 63/64 gas-forwarding rule and
return-bomb copies (a callee returning huge returndata to exhaust gas in the
copy) need assembly-level and gas-model analysis and are out of scope here.
`arbitrary-call` only resolves a target that is directly a function parameter; a
target passed through a struct field or an intermediate local is not tracked.
Triage confirms reachability and exploitability.
