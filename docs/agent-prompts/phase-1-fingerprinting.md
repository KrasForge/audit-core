# Phase 1 — Fingerprinting (Solidity)

Paste the prompt below into VS Code Agent mode to run full fingerprinting on a Solidity target repository. Fill in the repo path on the first line.

> For Soroban/Stellar Rust targets, use [phase-1-fingerprinting-soroban.md](soroban/phase-1-fingerprinting-soroban.md) instead.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 1 (Fingerprinting) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 1 artifacts are written to: {output_dir}/p1_fingerprinting/

### Step 1: Environment & Surface
Run environment_setup.
Read audit://environment.json. Confirm the build succeeds and note the framework (Foundry/Hardhat/both).

Run surface_scan.
Read audit://fingerprint.json. Extract:
- Protocol category (vault, lending, bridge, AMM, governance, etc.)
- Upgrade model
- Detected ERCs
- nSLOC count and scope classification
- Inheritance hierarchy

Use protocolCategory and upgradeModel to route all subsequent tools and phases.

### Step 2: Control & Value Analysis
Run control_plane_scan.
Read audit://actors.json — map all privileged roles, auth patterns, admin powers.

Run value_flow_scan.
Read audit://value-flow.json — map token flows, custody model, fee paths, MEV exposure.

### Step 3: Dependency & Test Baseline
Run dependency_scan.
Read audit://dependencies.json — flag risky or outdated external deps.

Run test_scan.
Read audit://test-scan.json — analyze existing test suite quality and coverage baseline.

### Step 4: Attack Surface Questions
Run fingerprinting_questions.
Read audit://attack-surface.json — lifecycle events, timing dependencies, encoding patterns, invariant hints.

### Step 5: Coverage Analysis
Based on the framework detected in Step 1:
- Foundry → run forge_coverage
- Hardhat → run hardhat_coverage
Read the coverage artifact. Note contracts with <30% line coverage — these are high-risk review targets.

### Step 6: Advanced Fingerprinting
Run all five fingerprint tools:
- metadata_fingerprint — compiler metadata per contract
- selector_fingerprint — function selector collisions and shadows
- abi_fingerprint — ABI-level known vulnerability patterns
- structural_fingerprint — AST structural fingerprinting
- similarity_fingerprint — cross-contract code similarity

Read each artifact. Flag:
- Selector collisions (potential proxy/diamond issues)
- Known vulnerable ABI patterns
- High similarity scores between contracts (copy-paste bugs)

### Step 6b: Security Surface Analysis
Run return_value_assumptions.
Read audit://composability-assumptions.json. Flag:
- Discarded ERC-20 return values (silent transfer failures)
- Oracle values used in arithmetic without validation
- Control-flow decisions based on external state

Run token_compatibility_matrix.
Read audit://token-compatibility.json. For each value-moving function, check compatibility with:
- Fee-on-transfer tokens, rebasing tokens, ERC-777 callbacks
- Zero-decimal tokens, no-return transfers, pausable/blocklisted tokens

Run read_only_reentrancy.
Read audit://read-only-reentrancy.json. Identify:
- View/pure functions that return stale state during callback windows
- The pattern behind Curve, Balancer, and Euler exploits

### Step 6c: ERC Compliance
Run erc_compliance.
Read audit://erc-compliance.json. Check:
- ERC-4626 rounding direction compliance
- ERC-2612 permit replay protection
- ERC-4337 UserOp validation rules
- ERC-1155 batch callback safety

### Step 7: Documentation Recon
Run doc_recon.
Read audit://recon.json. Extract:
- Previous audit reports and their findings
- Known exploits of this protocol or its forks
- Spec drift between documentation and implementation
- Git history hotspots (frequently changed files)

### Step 8: Architecture Visualization
Run source_level_arch_viz — call graphs, inheritance, sequence diagrams.
Run storage_layout_viz — storage layout for upgrade safety.
Run bytecode_arch_viz — bytecode-level CFGs.

If the protocol is upgradeable, also run:
Run storage_layout_diff(base_layout_json=<base>, head_layout_json=<head>) — diff storage layouts between revisions.
Read audit://storage-layout-diff.json. Flag:
- Added, removed, or type-changed slots
- Storage gap exhaustion and collisions
- Renamed or shifted variables

Run graph_analysis — parse all visualization artifacts, extract structural facts, cross-reference.
Read audit://graph-analysis.json.

### Summary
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

---
### Available audit-core MCP Tools (all phases)
Phase 0 — Scoping: scope_recon, provenance_check, target_profile
Phase 1 — Fingerprinting: environment_setup, surface_scan, control_plane_scan, value_flow_scan, dependency_scan, test_scan, return_value_assumptions, token_compatibility_matrix, doc_recon, metadata_fingerprint, selector_fingerprint, abi_fingerprint, structural_fingerprint, similarity_fingerprint, read_only_reentrancy, fingerprinting_questions, forge_coverage, hardhat_coverage, source_level_arch_viz, storage_layout_viz, storage_layout_diff, erc_compliance, bytecode_arch_viz, graph_analysis
Phase 2 — Threat Modeling: trust_boundaries, boundary_analysis, environment_audit, threat_tooling, spec_reconstruction, review_planning, threat_outputs, vm_semantic_diff, state_machine_analysis, message_lifecycle_analysis, config_interaction_analysis, oapp_integration_misuse_analysis, cross_chain_code_scan, assumption_liveness_analysis, scenario_harness_generator
Phase 3 — Automated Triage: standard_static_analyzers, triage_workflow, known_exploit_matching, coverage_analysis
Phase 4 — Manual Review: review_prep, review_workspace, add_finding, add_suspicious_site, promote_to_exploit_candidate, add_untested_invariant
Phase 5 — Dynamic Analysis: test_prep, test_workspace, test_results
Phase 6 — Exploit Development: exploit_prep, exploit_validation, validated_findings, economic_modeling
Phase 7 — Severity Triage: severity_prep, severity_calibration, severity_triage
Phase 8 — Reporting: report_prep, report_validation, report_write
Phase 9 — Remediation: remediation_check
Utility: list_artifacts, list_external_servers, check_external_server_env
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `environment_setup` | 1.1 | Detect compiler, build system, test framework; run build + tests | `environment.json` |
| `surface_scan` | 1.2.1 | Protocol category, ERCs, nSLOC, inheritance, scope classification | `fingerprint.json` |
| `control_plane_scan` | 1.2.2 | Privileged roles, auth model, access control patterns | `actors.json` |
| `value_flow_scan` | 1.2.3 | Token surface, custody model, fees, MEV exposure | `value-flow.json` |
| `dependency_scan` | 1.2.4 | External dependencies, lifecycle risks, coverage gaps | `dependencies.json` |
| `test_scan` | 1.2.5 | Existing test suite analysis, coverage baseline | `test-scan.json` |
| `metadata_fingerprint` | 1.3.1 | Compiler metadata fingerprinting per contract | `metadata-fingerprint.json` |
| `selector_fingerprint` | 1.3.2 | Function selector collision and shadow detection | `selector-fingerprint.json` |
| `abi_fingerprint` | 1.3.3 | ABI-level known vulnerability pattern matching | `abi-fingerprint.json` |
| `structural_fingerprint` | 1.3.4 | AST structural fingerprinting for code similarity | `structural-fingerprint.json` |
| `similarity_fingerprint` | 1.3.5 | Cross-contract similarity detection | `similarity-fingerprint.json` |
| `fingerprinting_questions` | 1.4 | Attack surface questions: lifecycle, timing, encoding, invariants | `attack-surface.json` |
| `forge_coverage` | 1.5.1 | Forge test coverage analysis | `forge-coverage.json` |
| `hardhat_coverage` | 1.5.2 | Hardhat test coverage analysis | `hardhat-coverage.json` |
| `doc_recon` | 1.6 | Previous audits, exploits, spec-drift, git history | `recon.json` |
| `source_level_arch_viz` | 1.7.1 | Call graphs, inheritance graphs, sequence diagrams | `visualizations.json` |
| `storage_layout_viz` | 1.7.2 | Storage layout extraction and upgrade baseline | `visualizations.json` |
| `bytecode_arch_viz` | 1.7.3 | Bytecode-level CFGs and decompilation | `visualizations.json` |
| `graph_analysis` | 1.7.5 | Parse visualization graphs, extract structural facts | `graph-analysis.json` |
| `storage_layout_diff` | 1.7.2b | Diff two storage layouts for upgrade safety (slot changes, collisions) | `storage-layout-diff.json` |
| `erc_compliance` | 1.8 | ERC compliance matrix: rounding, replay, validation, batch safety | `erc-compliance.json` |
| `return_value_assumptions` | 1.2.6 | Unchecked external-call return values and manipulation-sensitive reads | `composability-assumptions.json` |
| `token_compatibility_matrix` | 1.2.6b | Per-function weird-token compatibility (fee-on-transfer, rebasing, etc.) | `token-compatibility.json` |
| `read_only_reentrancy` | 1.7.6 | Read-only reentrancy surface: view functions returning stale state | `read-only-reentrancy.json` |

---

## Input Artifacts

| Artifact | Source |
|----------|--------|
| `audit://scope.json` | Phase 0 |
| `audit://provenance.json` | Phase 0 |
| `audit://target-profile.json` | Phase 0 |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://environment.json` | Build system, compiler, test framework detection |
| `audit://fingerprint.json` | Protocol category, ERCs, nSLOC, upgrade model, inheritance |
| `audit://actors.json` | Privileged roles, auth model, admin powers |
| `audit://value-flow.json` | Token flows, custody, fees, MEV exposure |
| `audit://dependencies.json` | External deps with risk scores |
| `audit://test-scan.json` | Test suite quality baseline |
| `audit://attack-surface.json` | Lifecycle events, timing, encoding, invariant hints |
| `audit://recon.json` | Previous audits, exploits, spec-drift, git hotspots |
| `audit://graph-analysis.json` | Structural facts from architecture visualizations |
| `audit://erc-compliance.json` | ERC compliance issues per detected standard |
| `audit://composability-assumptions.json` | Unchecked return values and manipulation-sensitive reads |
| `audit://token-compatibility.json` | Per-function weird-token compatibility matrix |
| `audit://read-only-reentrancy.json` | Read-only reentrancy surface map |
| `audit://storage-layout-diff.json` | Storage layout diff between revisions (if upgradeable) |
| Various fingerprint artifacts | Selector collisions, ABI patterns, similarity scores |

---

## Adaptive Routing

The **protocol category** detected in `fingerprint.json` drives the entire audit pipeline. Pay special attention to:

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
