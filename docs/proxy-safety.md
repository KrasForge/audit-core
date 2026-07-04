# Upgradeability and proxy-safety pass

Upgradeable contracts carry their own bug class. A Phase 3 source-level pass that
folds findings into the triage flow.

## Detectors

- `missing-disable-initializers`: an upgradeable contract (Initializable /
  `initializer`) that never calls `_disableInitializers`, so the implementation
  can be initialized by anyone.
- `arbitrary-delegatecall`: a `delegatecall` whose receiver is not `this` and not
  a declared `immutable` / `constant` address; if caller-controlled it executes
  arbitrary code in this contract's storage.
- `missing-storage-gap`: an upgradeable contract with state and no `__gap`, so a
  later version can collide storage.

## Commands

| Command | Purpose |
|---|---|
| `audit-core proxy-scan <repo>` | Fold proxy findings into `static-analysis.json`. |
| MCP `proxy_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `proxy-safety` with per-shape severity
(disable-initializers and arbitrary-delegatecall high, storage-gap medium),
appended as a `proxy-scan` run so they flow through the triage and severity
pipeline.

## Testing

Each detector has good/bad tests: the missing `_disableInitializers`, the
parameter-target delegatecall, and the missing `__gap` flag, while a
`_disableInitializers` constructor, an `immutable` delegatecall target, and a
`__gap` array stay quiet. The CLI and MCP paths are covered end to end.
