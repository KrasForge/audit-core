# Access control and privilege pass

Three high-frequency privilege bugs, flagged by a Phase 3 source-level pass that
folds findings into the triage flow.

## Detectors

- `unprotected-initializer`: an `initialize`-style reachable function with no
  `initializer` / `reinitializer` modifier or already-initialized guard; anyone
  can call it and seize the contract.
- `tx-origin-auth`: `tx.origin` used in an authorization check, which a phished
  user's call passes. Use `msg.sender`.
- `unprotected-setter`: a reachable, non-view function that writes privileged
  state (owner, admin, fee, paused, oracle, minter, ...) with no caller check
  (`onlyOwner`, a role modifier, or `require(msg.sender ...)`).

## Commands

| Command | Purpose |
|---|---|
| `audit-core access-scan <repo>` | Fold access-control findings into `static-analysis.json`. |
| MCP `access_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged DASP-2 (Access Control), with per-shape severity
(initializer and setter high, tx.origin medium), appended as an `access-scan`
run so they flow through the triage and severity pipeline. This complements
Slither's access-control detectors and runs offline without it.

## Testing

Each detector has good/bad tests: the unprotected initializer, `tx.origin`, and
unguarded setter flag, while the `initializer` modifier, `msg.sender`, and an
`onlyOwner` / `require(msg.sender)` guard stay quiet; a view getter is not a
setter. The CLI and MCP paths are covered end to end.
