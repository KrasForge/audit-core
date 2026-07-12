# Transient-storage (EIP-1153) failure-mode pass

`transient-scan` — a Phase 3 source-level pass that folds findings into triage.

EIP-1153 `TSTORE` / `TLOAD` gives a contract transaction-scoped storage that is
zeroed **only at the end of the transaction**, never between the internal or
external calls inside it. That single property is the root of a family of bugs
distinct from the reentrancy-guard bypass already covered by
`transient-storage-misuse` (taxonomy 1.5 — a `TSTORE` lock defeated by a
`try/catch` revert). This pass targets the *not-cleared-on-exit* and *double-count*
surfaces (taxonomy 13.13–13.14); it does not re-flag the 1.5 reentrancy shape.

## Detectors

- `transient-lock-not-cleared` (13.13): a function writes a non-zero value into a
  transient slot (`tstore(slot, 1)`) but has no matching `tstore(slot, 0)` reset.
  The lock / flag persists for the rest of the transaction — later calls that check
  it are bricked (a griefing DoS) or the guard is bypassable within the tx. High
  severity, medium confidence.
- `transient-lock-cleared-on-partial-exit` (13.13): the function *does* reset the
  slot, but an early `return` sits between the set and the reset, so an exit through
  that path skips the clear and leaks the lock. The reset must run on every exit
  path (a `try` / `finally`-style guard), not just the happy path. High severity,
  medium confidence.
- `transient-approval-survives-tx` (13.14): a transient allowance / callback-auth /
  "unlocked" flag (slot or function named `approve` / `allow` / `auth` / `unlock` /
  `credit` / `permit` / `callback` / `delegate`) set in one call and never zeroed.
  Because transient state clears only at tx end, the authorization stays live for
  every later call in the same transaction — or a bundled `multicall` — that the
  design assumed isolated: same-tx cross-contract authorization leakage. High
  severity, medium confidence.

## Why it matters

A transient lock that is not reset does not "expire" mid-transaction: a second
top-level call in the same tx (a batch, a bundled `multicall`, an AA
`executeBatch`) still sees it set. Depending on the sign of the check, that either
bricks the second call or lets state the design assumed fresh carry over. A
transient approval is the mirror image — it is meant to be live for exactly one
inner operation, and leaving it set hands the next call a standing allowance.

## Safe patterns

- Reset every transient lock on **all** exit paths, including revert and early
  return. Prefer a single guarded region that always runs the reset.
- Zero any transient allowance / auth / unlocked flag at the end of the operation
  that set it, before returning control to the caller.
- Treat `TLOAD` as reading *transaction-scoped*, not call-scoped, state: never
  assume a transient slot was cleared "between calls".

## Commands

| Command | Purpose |
|---|---|
| `audit-core transient-scan <repo>` | Fold transient-storage findings into `static-analysis.json`. |
| MCP `transient_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `transient-storage`, appended as a
`transient-scan` run so they flow through the triage and severity pipeline. All
three shapes are high severity, medium confidence. The pass is scoped to files
that reference the `tstore` / `tload` opcodes.

## Testing

Golden fixtures cover a lock set-but-never-cleared (flagged), a lock whose reset
is skipped by an early return (flagged), a transient approval that survives the tx
(flagged), and the two safe forms — a lock set-and-cleared with no early return,
and a scoped approval zeroed at the end of its operation — plus a non-transient
contract that stays out of scope. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It reads only literal-`0` writes as a
"clear"; a reset written as `tstore(slot, cleared)` where `cleared` is a variable
is not recognised. Slot identity is matched textually, so the same logical slot
addressed two different ways is treated as two slots. The partial-exit shape keys
on a textual `return` between the set and the reset and does not model control flow
precisely. Triage confirms reachability and exploitability.
