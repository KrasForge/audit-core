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

## Detection Approach for Gaps

**7.4 — Selector clashing:** Extract all 4-byte selectors from proxy admin functions and implementation functions. Check for collision. The selector fingerprint phase (1.3.2) already computes selectors — add a cross-check between proxy and implementation selectors.

**7.5 — Beacon proxy risk:** Detect `BeaconProxy` usage. Flag when beacon controls multiple proxies with no staged rollout mechanism. This is an operational risk more than a code bug — flag for auditor review.

**7.7 — Immutable loss on upgrade:** Detect `immutable` variable declarations in implementation contracts that sit behind proxies. Cross-reference `upgradeModel` from fingerprint. Immutable values set in the implementation constructor are baked into the implementation bytecode, not the proxy — on upgrade they reset to the new implementation's constructor values.
