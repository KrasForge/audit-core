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
- `unprotected-upgrade-authorization`: a UUPS `_authorizeUpgrade` override whose
  modifier section and body carry no access guard (`onlyOwner` / `onlyRole` or an
  equivalent modifier, a `require(...)`, an `msg.sender` / `hasRole` / `_checkOwner`
  check). The empty-body override (`_authorizeUpgrade(address) internal override
  {}`) is the textbook case: in a UUPS proxy the upgrade path is gated only by
  this hook, so an unguarded one lets anyone upgrade to arbitrary code and seize
  the contract. A guarded override, and an abstract declaration with no body, stay
  quiet.

## Commands

| Command | Purpose |
|---|---|
| `audit-core proxy-scan <repo>` | Fold proxy findings into `static-analysis.json`. |
| MCP `proxy_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `proxy-safety` with per-shape severity
(disable-initializers, arbitrary-delegatecall and unprotected-upgrade-authorization
high, storage-gap medium), appended as a `proxy-scan` run so they flow through the
triage and severity pipeline.

## Testing

Each detector has good/bad tests: the missing `_disableInitializers`, the
parameter-target delegatecall, the missing `__gap`, and the empty-body
`_authorizeUpgrade` all flag, while a `_disableInitializers` constructor, an
`immutable` delegatecall target, a `__gap` array, and an `_authorizeUpgrade`
guarded by a modifier or a body `require` stay quiet. The CLI and MCP paths are
covered end to end.

## Limitations

The upgrade-authorization check recognizes a fixed set of guard tokens, so an
`_authorizeUpgrade` protected by an unusual custom modifier not in that set could
be reported; the empty-body case, which is the common real bug, is unambiguous.
