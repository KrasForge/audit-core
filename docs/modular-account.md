# ERC-6900 / ERC-7579 modular smart-account safety

Modular smart accounts (ERC-6900, ERC-7579) let an account install third-party
*modules* — validators, executors, and hooks — at runtime through `installModule`
/ `installValidation` / `installExecution`, each module exposing `onInstall` /
`onUninstall` lifecycle hooks and a module-type id. That plug-in surface adds a
family of account-takeover bugs. A Phase 3 source-level pass, scoped to files
that reference the modular-account install / module surface, folds findings into
triage.

## Detectors

- `unguarded-module-install`: an `installModule` / `installValidation` /
  `installExecution` reachable with no owner / `onlyEntryPointOrSelf` gate. Anyone
  can install an arbitrary validator/executor/hook and seize the account.
- `missing-module-type-check`: an install that never checks the `moduleTypeId` or
  interface of the module — a type confusion where an execution module is
  installed into a validator slot (or vice-versa), bypassing validation.
- `validator-selector-bypass`: a validator / hook whose selector routing
  dispatches to a module without verifying the selector maps to a registered
  validation module, letting an unregistered or execution-typed selector bypass
  validation entirely.
- `unnamespaced-module-storage`: a module that writes fixed (non-namespaced)
  storage slots. Under ERC-7579 a module shares storage with the account and its
  siblings, so unnamespaced slots collide — ERC-7201 namespaced storage avoids
  this.

## Why it matters

A module install is the most privileged operation on a modular account: an
attacker who installs a validator module owns the account. Install paths that
lack an owner/self gate, or that never verify the module type, hand that power to
anyone. Selector-routed validation that trusts an unregistered selector lets an
execution module slip past the validator, and a module writing fixed slots
corrupts the account's (or a sibling module's) storage the moment it is installed.

## Safe patterns

- Gate every install behind `onlyEntryPointOrSelf` (or an owner check).
- Verify the module's `moduleTypeId` and/or `supportsInterface` before install.
- Route validation only to selectors proven to map to a registered validator, and
  reject the zero address.
- Give every module ERC-7201 namespaced storage.

## Commands

| Command | Purpose |
|---|---|
| `audit-core modular-account-scan <repo>` | Fold modular-account findings into `static-analysis.json`. |
| MCP `modular_account_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `erc6900-7579-modular`, appended as a
`modular-account-scan` run. `unguarded-module-install`,
`missing-module-type-check`, and `validator-selector-bypass` are high severity;
`unnamespaced-module-storage` is medium.

## Limitations

Heuristic and scoped to files that reference the modular-account surface. The
guard, type-check, and selector-routing detectors are structural (they look for
the presence of an access modifier, a type comparison, or a routing guard), so an
unusual routing helper may read as a miss. The storage-collision detector cannot
see cross-contract namespacing; triage confirms impact.
