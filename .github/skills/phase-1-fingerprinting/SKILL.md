---
name: phase-1-fingerprinting
description: Run audit-core Phase 1 (Fingerprinting) to perform comprehensive analysis of a Solidity target repository including protocol categorization, control/value flow mapping, dependency scanning, test coverage, and advanced security fingerprinting. Use after scoping to understand attack surface and identify risk areas.
---

# Phase 1 — Fingerprinting (Solidity)

## When to use
- After completing Phase 0 (Scoping) on a Solidity target repository
- Need comprehensive protocol analysis and attack surface identification
- Want to map control planes, value flows, and dependencies
- Preparing for threat modeling by identifying risk clusters

## When NOT to use
- For non-Solidity projects (use Soroban/Rust specific tools)
- If Phase 0 hasn't been completed (missing scope artifacts)
- When only needing high-level overview without detailed analysis

## Inputs required
1. Target repository path (replace `/path/to/target`)
2. Output directory (default: `./audit-output`)
3. Phase 0 artifacts: `scope.json`, `provenance.json`, `target-profile.json`

## Workflow

### 1. Set target and output
Replace placeholders:
- `Target repo: /path/to/target` → your repository path
- `Output dir: ./audit-output` → desired output directory

### 2. Environment & surface analysis
Run `environment_setup` to detect build system and run tests.
Read `audit://environment.json` and confirm build succeeds, note framework (Foundry/Hardhat/both).

Run `surface_scan` to classify protocol.
Read `audit://fingerprint.json` and extract:
- Protocol category (vault, lending, bridge, AMM, governance, etc.)
- Upgrade model
- Detected ERCs
- nSLOC count and scope classification
- Inheritance hierarchy

**Use `protocolCategory` and `upgradeModel` to route all subsequent tools and phases.**

### 3. Control & value analysis
Run `control_plane_scan` to map privileged roles.
Read `audit://actors.json` — map all privileged roles, auth patterns, admin powers.

Run `value_flow_scan` to map token flows.
Read `audit://value-flow.json` — map token flows, custody model, fee paths, MEV exposure.

### 4. Dependency & test baseline
Run `dependency_scan` to flag risky dependencies.
Read `audit://dependencies.json` — flag risky or outdated external deps.

Run `test_scan` to analyze test suite.
Read `audit://test-scan.json` — analyze existing test suite quality and coverage baseline.

### 5. Attack surface questions
Run `fingerprinting_questions` to identify attack surface.
Read `audit://attack-surface.json` — lifecycle events, timing dependencies, encoding patterns, invariant hints.

### 6. Coverage analysis
Based on framework detected in Step 2:
- Foundry → run `forge_coverage`
- Hardhat → run `hardhat_coverage`

Read the coverage artifact. Note contracts with <30% line coverage — these are high-risk review targets.

### 7. Advanced fingerprinting
Run all five fingerprint tools:
- `metadata_fingerprint` — compiler metadata per contract
- `selector_fingerprint` — function selector collisions and shadows
- `abi_fingerprint` — ABI-level known vulnerability patterns
- `structural_fingerprint` — AST structural fingerprinting
- `similarity_fingerprint` — cross-contract code similarity

Read each artifact. Flag:
- Selector collisions (potential proxy/diamond issues)
- Known vulnerable ABI patterns
- High similarity scores between contracts (copy-paste bugs)

### 8. Security surface analysis
Run `return_value_assumptions`.
Read `audit://composability-assumptions.json`. Flag:
- Discarded ERC-20 return values (silent transfer failures)
- Oracle values used in arithmetic without validation
- Control-flow decisions based on external state

Run `token_compatibility_matrix`.
Read `audit://token-compatibility.json`. For each value-moving function, check compatibility with:
- Fee-on-transfer tokens, rebasing tokens, ERC-777 callbacks
- Zero-decimal tokens, no-return transfers, pausable/blocklisted tokens

Run `read_only_reentrancy`.
Read `audit://read-only-reentrancy.json`. Identify:
- View/pure functions that return stale state during callback windows
- The pattern behind Curve, Balancer, and Euler exploits

### 9. ERC compliance
Run `erc_compliance`.
Read `audit://erc-compliance.json`. Check:
- ERC-4626 rounding direction compliance
- ERC-2612 permit replay protection
- ERC-4337 UserOp validation rules
- ERC-1155 batch callback safety

### 10. Documentation recon
Run `doc_recon`.
Read `audit://recon.json`. Extract:
- Previous audit reports and their findings
- Known exploits of this protocol or its forks
- Spec drift between documentation and implementation
- Git history hotspots (frequently changed files)

### 11. Architecture visualization
Run `source_level_arch_viz` — call graphs, inheritance, sequence diagrams.
Run `storage_layout_viz` — storage layout for upgrade safety.
Run `bytecode_arch_viz` — bytecode-level CFGs.

If the protocol is upgradeable, also run:
Run `storage_layout_diff(base_layout_json=<base>, head_layout_json=<head>)` — diff storage layouts between revisions.
Read `audit://storage-layout-diff.json`. Flag:
- Added, removed, or type-changed slots
- Storage gap exhaustion and collisions
- Renamed or shifted variables

Run `graph_analysis` — parse all visualization artifacts, extract structural facts, cross-reference.
Read `audit://graph-analysis.json`.

### 12. Summary and recommendations
After all tools complete, present a protocol profile:
1. **Category:** Protocol type and primary functionality
2. **Architecture:** Upgrade model, proxy pattern, key contracts
3. **ERCs:** Which standards are implemented and compliance status
4. **Scale:** nSLOC, contract count, dependency count
5. **Coverage:** Line/branch coverage baseline, zero-coverage contracts
6. **Risk Signals:** Selector collisions, known vuln patterns, similar code blocks, dependency risks, unchecked return values, read-only reentrancy surface
7. **Token Compatibility:** Which value-moving functions are vulnerable to weird tokens
8. **ERC Compliance:** Compliance issues per detected standard
9. **History:** Previous audits, known exploits, spec drift, git hotspots
10. **Actors:** Privileged roles, admin powers, trust assumptions
11. **Value Flow:** Token paths, custody, fees, MEV surface

Recommend proceeding to Phase 2 (Threat Modeling) and highlight which risk areas should drive threat model focus.

## Adaptive routing guidance
The **protocol category** detected in `fingerprint.json` drives the entire audit pipeline:

| Category | Key Fingerprinting Focus |
|----------|------------------------|
| **Vault / ERC-4626** | Share price math, rounding direction, `preview*` vs actual execution, fee-on-transfer compatibility |
| **Lending / CDP** | Oracle integration, liquidation thresholds, interest accrual, health factor calculation |
| **Bridge / Messaging** | Message encoding, nonce handling, finality assumptions, sequencer dependency |
| **AMM / DEX** | Price calculation, slippage protection, LP share math, reserve manipulation surface |
| **Governance / Timelock** | Vote weight sources, quorum calculation, proposal lifecycle, timelock bypass paths |

The **upgrade model** determines storage layout analysis priority:

| Upgrade Model | Storage Layout Priority |
|--------------|------------------------|
| UUPS / Transparent / Beacon | **Critical** — run `storage_layout_viz` carefully, check for collisions |
| Diamond | **Critical** — cross-facet storage isolation is the primary risk |
| Immutable | **Low** — storage layout is informational only |

## Common issues
- **Build failures:** Fix compilation issues before proceeding; fingerprinting depends on compiled artifacts
- **Missing dependencies:** Ensure private npm/git packages are accessible with proper credentials
- **Large repositories:** Some tools may take longer; monitor progress and check for timeouts

## Examples
```
Target repo: /home/user/projects/defi-vault
Output dir: ./audit-output

Run audit-core Phase 1 (Fingerprinting) on the repo above.
[Follow workflow steps 2-12]