# Phase 1 — Fingerprinting (Soroban)

Paste the prompt below into VS Code Agent mode to run full fingerprinting on a Soroban/Stellar Rust target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 1 (Fingerprinting) on the Soroban repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 1 artifacts are written to: {output_dir}/p1_fingerprinting/

### Step 1: Environment & Surface
Run environment_setup.
Read audit://environment.json. Confirm the build succeeds and note framework is Soroban.

Run surface_scan.
Read audit://fingerprint.json. Extract:
- Protocol category (bridge, messaging, vault, DEX, etc.)
- Upgrade model (WASM update capability)
- Detected Soroban traits and SEPs
- nSLOC count and scope classification
- Trait/impl structure and crate layout

Use protocolCategory and upgradeModel to route all subsequent tools.

### Step 2: Control & Value Analysis
Run control_plane_scan.
Read audit://actors.json — map all privileged roles, `require_auth` boundaries, admin checks, WASM upgrade capability.

Run value_flow_scan.
Read audit://value-flow.json — map `token::Client` transfers, `invoke_contract` value movement, fee paths, overflow/panic risks.

### Step 3: Dependency & Test Baseline
Run dependency_scan.
Read audit://dependencies.json — flag risky or outdated Cargo.toml deps (soroban-sdk, stellar-xdr, etc.). Check `cargo audit` CVE results.

Run test_scan.
Read audit://test-scan.json — analyze `#[test]`/`#[tokio::test]` counts, `#[should_panic]` coverage, proptest detection, cargo-tarpaulin line coverage.

### Step 4: Attack Surface Questions
Run fingerprinting_questions.
Read audit://attack-surface.json — lifecycle events, timing dependencies (ledger timestamps), cross-contract invoke boundaries, invariant hints.

### Step 5: Coverage Analysis
Coverage was already collected via cargo-tarpaulin in Step 3. Review `test-scan.json` for line coverage. Note crates with <30% coverage — these are high-risk review targets.

### Step 6: Documentation Recon
Run doc_recon.
Read audit://recon.json. Extract:
- Previous audit reports and their findings
- Known exploits of this protocol or its forks
- Spec drift between documentation and implementation (LLM uses .rs sources)
- Git history hotspots (frequently changed files)
- TODO/FIXME/HACK markers in .rs files

### Step 7: Architecture Visualization
Run source_level_arch_viz — Mermaid call graph from `pub fn` + `invoke_contract` parsing, trait/impl diagram, optional cargo-call-stack.

Run storage_layout_viz — ledger storage scan (`.persistent()`, `.temporary()`, `.instance()`), DataKey enum extraction, Mermaid storage diagram.

Run graph_analysis — parse all visualization artifacts, extract structural facts, cross-reference.
Read audit://graph-analysis.json.

### Summary
After all tools complete, present a protocol profile:
1. **Category:** Protocol type and primary functionality
2. **Architecture:** WASM update capability, crate layout, key contracts
3. **SEPs/Traits:** Which Stellar standards are implemented and compliance status
4. **Scale:** nSLOC, crate count, dependency count
5. **Coverage:** Line coverage baseline from tarpaulin, zero-coverage crates
6. **Risk Signals:** Dependency CVEs, panic/unwrap count, unchecked arithmetic, missing `require_auth`
7. **History:** Previous audits, known exploits, spec drift, git hotspots
8. **Actors:** Privileged roles, admin powers, `require_auth` boundaries, WASM upgrade gates
9. **Value Flow:** Token paths, custody, fees, cross-contract invoke patterns
10. **Storage:** Persistent vs temporary vs instance storage usage, TTL management, DataKey structure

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
| `environment_setup` | 1.1 | Detect Rust/Soroban toolchain, run cargo build + tests | `environment.json` |
| `surface_scan` | 1.2.1 | Protocol category, SEPs, nSLOC, trait structure, scope classification | `fingerprint.json` |
| `control_plane_scan` | 1.2.2 | `require_auth` boundaries, admin checks, WASM upgrade detection | `actors.json` |
| `value_flow_scan` | 1.2.3 | Token client transfers, cross-contract invokes, overflow/panic risks | `value-flow.json` |
| `dependency_scan` | 1.2.4 | Cargo.toml deps, `cargo audit` CVE scan | `dependencies.json` |
| `test_scan` | 1.2.5 | `#[test]` analysis, proptest detection, cargo-tarpaulin coverage | `test-scan.json` |
| `fingerprinting_questions` | 1.4 | Attack surface questions: lifecycle, timing, cross-contract, invariants | `attack-surface.json` |
| `doc_recon` | 1.6 | Previous audits, exploits, spec-drift (.rs sources), git history | `recon.json` |
| `source_level_arch_viz` | 1.7.1 | Mermaid call graphs, trait/impl diagrams, cargo-call-stack | `visualizations.json` |
| `storage_layout_viz` | 1.7.2 | Ledger storage scan, DataKey enum extraction | `visualizations.json` |
| `graph_analysis` | 1.7.5 | Parse visualization graphs, extract structural facts | `graph-analysis.json` |

**Not used for Soroban:** `metadata_fingerprint`, `selector_fingerprint`, `abi_fingerprint`, `structural_fingerprint`, `similarity_fingerprint`, `forge_coverage`, `hardhat_coverage`, `bytecode_arch_viz` — these are EVM-specific.

---

## Input Artifacts

| Artifact | Source |
|----------|--------|
| `audit://scope.json` | Phase 0 |
| `audit://provenance.json` | Phase 0 |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://environment.json` | Rust/Soroban toolchain, cargo build results |
| `audit://fingerprint.json` | Protocol category, SEPs, nSLOC, upgrade model, trait structure |
| `audit://actors.json` | Privileged roles, `require_auth` model, WASM upgrade gates |
| `audit://value-flow.json` | Token flows, cross-contract invokes, overflow/panic risks |
| `audit://dependencies.json` | Cargo deps with CVE scan results |
| `audit://test-scan.json` | Test suite quality, tarpaulin coverage baseline |
| `audit://attack-surface.json` | Lifecycle events, timing, cross-contract boundaries, invariant hints |
| `audit://recon.json` | Previous audits, exploits, spec-drift, git hotspots |
| `audit://graph-analysis.json` | Structural facts from architecture visualizations |

---

## Adaptive Routing

The **protocol category** detected in `fingerprint.json` drives the audit pipeline. Pay special attention to:

| Category | Key Fingerprinting Focus |
|----------|------------------------|
| **Bridge / Messaging** | Message encoding, nonce handling, `lz_receive` / `on_receive` trust, source chain verification, cross-contract invoke boundaries |
| **Vault / Liquidity** | Share price math, rounding direction, deposit/withdraw symmetry, fee accounting |
| **DEX / AMM** | Price calculation, slippage protection, LP share math, reserve manipulation surface |
| **Token / Asset** | SEP-41 compliance, `require_auth` on transfers, allowance/approval patterns |
| **Governance** | Vote weight sources, proposal lifecycle, timelock patterns |

### Soroban-Specific Risk Areas

| Risk Area | What to Look For |
|-----------|-----------------|
| **`require_auth` coverage** | Every state-changing `pub fn` should call `require_auth` on the appropriate `Address`. Missing auth = critical. |
| **Ledger storage TTL** | `extend_ttl` calls on persistent storage — missing TTL extension can cause data expiry. |
| **Cross-contract trust** | `invoke_contract` / `env.invoke_contract` calls — are return values validated? Can the callee be attacker-controlled? |
| **WASM upgrade control** | `update_current_contract_wasm` — who can call it? Is it auth-gated? Can it bypass other controls? |
| **Panic/unwrap DoS** | `.unwrap()` / `.expect()` / `panic!` in non-test code — any of these in a public function = DoS vector. |
| **Integer overflow** | Rust safe math prevents silent overflow but panics instead — still a DoS vector in on-chain execution. |
| **Storage type misuse** | `persistent` vs `temporary` vs `instance` — wrong type can cause unexpected data loss or permanent bloat. |

### Upgrade Model Priority

| Upgrade Model | Storage Priority |
|--------------|-----------------|
| `update_current_contract_wasm` present | **High** — can replace entire contract; check auth gates, verify storage migration strategy |
| No upgrade capability | **Low** — immutable deployment, storage layout is informational |
