---
name: phase-2-threat-modeling
description: Paste the prompt below into VS Code Agent mode to run threat modeling on a target repository. Fill in the repo path on the first line. | Tool | Sub-Phase | Purpose | Output |
---

# Phase 2 — Threat Modeling

## When to use
- When you need to run this specific audit phase
- After completing previous phases in the audit pipeline
- When focused on the specific analysis this phase provides

## When NOT to use
- If previous phases haven't been completed (missing required artifacts)
- For unrelated analysis outside the audit-core workflow

## Inputs required
1. Target repository path (replace `/path/to/target` in the workflow)
2. Output directory (default: `./audit-output`)
3. Required artifacts from previous phases (if any)

## Workflow

Copy and paste the following prompt into VS Code Agent mode, replacing `/path/to/target` with your actual repository path:

```
# Phase 2 — Threat Modeling

Paste the prompt below into VS Code Agent mode to run threat modeling on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 2 (Threat Modeling) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 2 artifacts are written to: {output_dir}/p2_threat_modeling/

### Step 1: Trust Boundary Mapping
Run trust_boundaries.
Read audit://threat-model.json. Identify:
- All external call sites (contract-to-contract, oracle reads, callback hooks)
- Privilege escalation paths (who can reach admin functions?)
- Oracle dependencies (which oracles, freshness checks, fallback logic)
- Inline assembly blocks (unchecked low-level operations)

Run boundary_analysis.
Read audit://threat-model.json. Map cross-boundary trust paths:
- Where does trusted data cross into untrusted context?
- Where does user input flow into privileged operations?
- Which boundaries lack validation?

### Step 2: Environment & Infrastructure
Run environment_audit.
Read audit://threat-model.json. Check:
- Deployment configuration risks (constructor args, initializer params)
- Compiler version and optimizer settings
- Infrastructure assumptions (chain-specific behavior, block time, gas limits)

### Step 3: Risk Clusters & Attack Trees
Run threat_tooling.
Read audit://threat-model.json. Extract:
- Risk clusters: groups of related vulnerabilities around a theme (e.g., "share price manipulation," "oracle staleness cascade")
- Attack hypotheses: specific attack scenarios with prerequisites and impact
- Attack trees: hierarchical decomposition of objectives → sub-goals → leaf actions

Use llm=True if LLM_BACKEND is configured — this produces richer hypotheses and attack trees.

### Step 4: Invariant Extraction
Run spec_reconstruction.
Read audit://invariants.json. Catalog:
- Protocol invariants stated in documentation or comments
- Implicit invariants inferred from code patterns
- Broken invariants: where code contradicts stated rules
- Untested invariants: rules with no corresponding test

Use llm=True if LLM_BACKEND is configured — this improves invariant discovery from natural language docs.

### Step 5: Review Planning
Run review_planning.
Read audit://threat-model.json. Review the proposed:
- Review lanes (grouped by risk cluster or contract area)
- Lane ordering (highest risk first)
- Tool suggestions per lane

### Step 6: Consolidation
Run threat_outputs.
Read audit://threat-model.json (updated). Verify the consolidated threat model includes:
- All risk clusters with severity estimates
- All invariants (tested, untested, broken)
- Prioritized attack hypotheses
- Review lane assignments

### Step 7: Cross-Chain Analysis (if bridge/messaging/cross-chain detected)
If protocolCategory is bridge, messaging, or cross-chain, run these additional tools:

Run cross_chain_code_scan.
Read audit://cross-chain-code-scan.json. Identify cross-chain patterns, config surfaces, OApp features, and bug candidates.

Run message_lifecycle_analysis.
Read audit://message-lifecycle.json. Analyze message replay, ordering, and duplication edge cases.

Run config_interaction_analysis.
Read audit://config-interactions.json. Map config surfaces, precedence rules, era transitions, and in-flight safety.

Run vm_semantic_diff(source_chain=<source>, dest_chain=<dest>).
Read audit://vm-semantic-diff.json. Detect boundary-condition mismatches between chains (gas, overflow, precompile differences).

If LayerZero OApp detected, also run:
Run oapp_integration_misuse_analysis.
Read audit://oapp-integration-misuse.json. Check hostile OApp scenarios and integration assumption violations.

Run assumption_liveness_analysis.
Read audit://assumption-liveness.json. Map weird-condition scenarios, operational failures, and recovery friction.

### Step 8: State Machine Analysis (if complex state machines detected)
Run state_machine_analysis.
Read audit://state-machine-analysis.json. Extract state enums, transitions, guards, and detect lifecycle risks (unreachable states, missing guards, stuck transitions).

### Step 9: Test Harness Generation
Run scenario_harness_generator.
Read audit://scenario-harnesses.json. Generate test harnesses from all threat-modeling artifacts gathered above.

### Summary
Present the threat model:
1. **Top 3 Risk Clusters** — the areas most likely to contain critical vulnerabilities
2. **Key Invariants** — the protocol's core safety properties and whether they're tested
3. **Attack Hypotheses** — the most plausible attack scenarios, ranked by impact × likelihood
4. **Review Lanes** — the recommended ordering for manual review
5. **Trust Assumptions** — what the protocol assumes is true (admin is honest, oracle is fresh, etc.)6. **Cross-Chain Risks** — (if applicable) message lifecycle issues, VM differences, config interaction risks
7. **State Machine Risks** — (if applicable) unreachable states, missing guards, stuck transitions
8. **Generated Harnesses** — scenario test harnesses ready for Phase 5
Recommend proceeding to Phase 3 (Automated Triage). Highlight which risk clusters should drive triage prioritization.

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
| `trust_boundaries` | 2.1.1 | External calls, privilege paths, oracles, assembly | `threat-model.json` |
| `boundary_analysis` | 2.1.2 | Cross-boundary trust paths and risk surfaces | `threat-model.json` |
| `environment_audit` | 2.1.3 | Deployment config, compiler, infrastructure risks | `threat-model.json` |
| `threat_tooling` | 2.1.4 | Risk clusters, hypotheses, attack trees | `threat-model.json` |
| `spec_reconstruction` | 2.3 | Invariants, flow specs from code + docs | `invariants.json` |
| `review_planning` | 2.2 | Lane assignments, sub-phase ordering | `threat-model.json` |
| `threat_outputs` | 2.4 | Final threat-model consolidation | `threat-model.json` |
| `vm_semantic_diff` | 2.5 | VM semantic diff: boundary-condition mismatches between chains | `vm-semantic-diff.json` |
| `message_lifecycle_analysis` | 2.6 | Message lifecycle: replay, ordering, duplication edge cases | `message-lifecycle.json` |
| `config_interaction_analysis` | 2.7 | Config surfaces, precedence, era transitions, in-flight safety | `config-interactions.json` |
| `oapp_integration_misuse_analysis` | 2.8 | OApp integration misuse: hostile OApp scenarios, assumption checks | `oapp-integration-misuse.json` |
| `assumption_liveness_analysis` | 2.9 | Assumption liveness: weird-condition scenarios, operational failures | `assumption-liveness.json` |
| `scenario_harness_generator` | 2.10 | Generate test harnesses from threat-modeling artifacts | `scenario-harnesses.json` |
| `state_machine_analysis` | 2.11 | State machine extraction: state enums, transitions, guards, lifecycle risks | `state-machine-analysis.json` |
| `cross_chain_code_scan` | 2.x | Cross-chain code patterns, config surfaces, OApp features, bug candidates | `cross-chain-code-scan.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | All tools — defines what's in scope |
| `audit://fingerprint.json` | Phase 1 | Protocol category drives risk cluster templates |
| `audit://actors.json` | Phase 1 | Privilege map feeds trust boundary analysis |
| `audit://value-flow.json` | Phase 1 | Token flows define what's at stake |
| `audit://attack-surface.json` | Phase 1 | Lifecycle events feed attack hypothesis generation |
| `audit://recon.json` | Phase 1 | Historical exploits seed attack trees || `audit://erc-compliance.json` | Phase 1 | ERC compliance issues inform standard-specific risks |
| `audit://token-compatibility.json` | Phase 1 | Weird-token compatibility gaps seed risk clusters |
| `audit://read-only-reentrancy.json` | Phase 1 | Read-only reentrancy surface for callback risks |
---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://threat-model.json` | External calls, privilege paths, oracle deps, assembly |
| `audit://threat-model.json` | Cross-boundary trust paths and validation gaps |
| `audit://threat-model.json` | Deployment and infrastructure risk assessment |
| `audit://threat-model.json` | Risk clusters, attack hypotheses, attack trees |
| `audit://invariants.json` | Protocol invariants: stated, inferred, broken, untested |
| `audit://threat-model.json` | Review lanes with ordering and tool suggestions |
| `audit://vm-semantic-diff.json` | VM boundary-condition mismatches between chains |
| `audit://message-lifecycle.json` | Message replay, ordering, duplication edge cases |
| `audit://config-interactions.json` | Config surfaces, precedence, era transitions |
| `audit://oapp-integration-misuse.json` | OApp integration misuse analysis |
| `audit://assumption-liveness.json` | Assumption liveness: weird conditions, recovery friction |
| `audit://state-machine-analysis.json` | State enums, transitions, guards, lifecycle risks |
| `audit://cross-chain-code-scan.json` | Cross-chain patterns, config surfaces, bug candidates |
| `audit://scenario-harnesses.json` | Generated test harnesses from threat artifacts |

---

## Risk Cluster Routing

The protocol category from Phase 1 seeds the initial risk cluster set:

| Category | Default Risk Clusters |
|----------|----------------------|
| **Vault / ERC-4626** | Share price manipulation, first depositor inflation, rounding direction, fee-on-transfer desync, preview accuracy |
| **Lending / CDP** | Oracle manipulation → bad debt, interest accrual drift, health factor bypass, liquidation incentive failure, flash-loan-enabled attacks |
| **Bridge / Messaging** | Message replay, ordering violation, finality assumption failure, sequencer dependency, nonce gap exploitation |
| **AMM / DEX** | Spot price oracle usage, sandwich/MEV extraction, LP share dilution, reserve donation attack, TWAP window manipulation |
| **Governance / Timelock** | Flash-loan voting, timelock bypass, proposal validation gaps, vote weight after transfer, emergency procedure abuse |

These are starting points — `threat_tooling` will discover protocol-specific clusters beyond these templates.

---

## Invariant Categories

`spec_reconstruction` extracts invariants in these categories:

| Category | Example |
|----------|---------|
| **Accounting** | `totalAssets() == sum of all deposit balances` |
| **Access Control** | `Only owner can call pause()` |
| **State Transition** | `Cannot withdraw while paused` |
| **Conservation** | `Total shares minted == total shares redeemable` |
| **Ordering** | `Propose → delay → execute (never skip delay)` |
| **Bound** | `Interest rate never exceeds MAX_RATE` |
| **Monotonicity** | `Share price never decreases (excluding fees)` |

Untested invariants from this phase become Phase 5 fuzzing targets.

```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
