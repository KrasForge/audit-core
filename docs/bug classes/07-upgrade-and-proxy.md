# 7. Upgrade & Proxy

Canonical bug class IDs: `upgrade-safety`, `metamorphic-deploy`

Rule categories: `evm-edge`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 7.1 | Storage collision | New implementation has different storage layout → slot corruption | ✅ | `upgrade-safety` (SWC-124); storage layout viz (1.7.2) |
| 7.2 | Uninitialized implementation | Implementation not initialized → attacker calls `initialize()` and takes ownership | ✅ | `upgrade-safety`; detectable via Slither |
| 7.3 | UUPS missing upgrade guard | `_authorizeUpgrade()` not restricted → anyone can upgrade implementation | ✅ | `upgrade-safety` |
| 7.4 | Function selector clashing (transparent proxy) | Admin function selector collides with implementation function selector | ✅ | `build_upgrade_proxy_risks` — transparent proxy without ProxyAdmin isolation |
| 7.5 | Beacon proxy shared vulnerability | One beacon upgrade breaks all proxies simultaneously; no canary deployment | ✅ | `build_upgrade_proxy_risks` — beacon proxy without staged/canary rollout |
| 7.6 | Diamond storage collision | Multiple facets write to same storage namespace without layout separation | ✅ | Graph analysis `diamondUpgradeRisks` |
| 7.7 | Immutable variable loss on upgrade | `immutable` values baked into bytecode are lost when proxy points to new implementation | ✅ | `build_upgrade_proxy_risks` — immutable vars + upgradeable pattern co-occurrence |
| 7.8 | `delegatecall` to self-destructible target | Target calls `selfdestruct` → proxy bricked (pre-Dencun) or state-reset (post-Dencun) | ✅ | `metamorphic-deploy` |
| 7.9 | Implementation left initializable (missing `_disableInitializers`) | An upgradeable contract's constructor omits `_disableInitializers()`, so the logic contract itself is initializable by anyone; on UUPS the attacker then `upgradeToAndCall`s into a malicious / `selfdestruct` implementation | ✅ | `proxy-scan` (`proxy-safety.md`); review `4.7 upgradeability review`; Slither `unprotected-upgrade` |
| 7.10 | Missing storage `__gap` in upgradeable base | An inherited upgradeable base reserves no trailing `uint256[…] __gap`; appending state to the base in a later version shifts every child contract's storage slots → layout corruption on upgrade | ✅ | Storage-layout viz (1.7.2); review `4.7 upgradeability review` |
| 7.11 | ERC-7201 namespaced-storage misuse | The modern `erc7201:` namespaced-storage layout used with the wrong or duplicated namespace string, a namespace collision between two modules / facets, or an `erc7201:` struct mixed with sequential (non-namespaced) state → the computed storage slot overlaps another's on upgrade. The namespaced pattern replaces `__gap` (7.10) and fails differently — a hash mismatch, not a shifted slot | ✅ | Storage-layout viz (1.7.2); review `4.7 upgradeability review` |
| 7.12 | Upgrade state-migration logic | Beyond storage *layout* (7.1 / 7.10 / 7.11): the migration *logic* that runs on an upgrade — a reinitializer / `migrate()` that transforms old state to the new schema — is not atomic (a half-migrated state is observable or usable), not idempotent or re-run-guarded, not access-gated, or mis-maps old values → corrupted or partially-migrated state after the upgrade | ✅ | Review `4.7 upgradeability review`; `proxy-scan` (reinitializer gate) |

## Detection Approach for Gaps

**7.4 — Selector clashing:** Extract all 4-byte selectors from proxy admin functions and implementation functions. Check for collision. The selector fingerprint phase (1.3.2) already computes selectors — add a cross-check between proxy and implementation selectors.

**7.5 — Beacon proxy risk:** Detect `BeaconProxy` usage. Flag when beacon controls multiple proxies with no staged rollout mechanism. This is an operational risk more than a code bug — flag for auditor review.

**7.7 — Immutable loss on upgrade:** Detect `immutable` variable declarations in implementation contracts that sit behind proxies. Cross-reference `upgradeModel` from fingerprint. Immutable values set in the implementation constructor are baked into the implementation bytecode, not the proxy — on upgrade they reset to the new implementation's constructor values.

**7.9 — Missing `_disableInitializers`:** Flag `Initializable` / UUPS contracts whose constructor does not call `_disableInitializers()`. The implementation stays initializable; an attacker initializes it directly, and on UUPS the `_authorizeUpgrade` path then lets them brick or hijack every proxy pointing at it.

**7.10 — Missing storage `__gap`:** Flag upgradeable base contracts (inherited by others) that declare state but reserve no trailing `uint256[N] __gap`. Without the gap, any state appended to the base in a later version overlaps the child's slots — silent storage corruption on upgrade.

**7.11 — ERC-7201 namespaced storage:** For contracts using the namespaced pattern (`@custom:storage-location erc7201:<id>`), confirm each namespace id is unique across the whole inheritance/facet set, that the `keccak256` slot derivation matches the annotation, and that no `erc7201:` struct coexists with sequential state in the same contract. The storage-layout viz (1.7.2) surfaces the computed base slots; the 4.7 lane confirms the namespace strings are distinct and stable across versions.

**7.12 — State-migration logic:** Distinct from layout (7.1 / 7.10 / 7.11) — this is the code that *runs* on upgrade. Confirm the `reinitializer(n)` / `migrate()` is access-gated, runs exactly once (version-guarded, not re-runnable), and leaves no observable half-migrated state (no user-reachable function reads the new schema before migration completes). Diff the old→new field mapping for values dropped or mis-scaled during the transform.
