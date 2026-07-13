---
name: phase-3-triage
description: Paste the prompt below into VS Code Agent mode to run automated triage on a target repository. Fill in the repo path on the first line. > **System prompt:** For deeper triage logic including classification rules, protocol-specific routing, and cross-referencing matrices, load [triage-agent.md](triage-agent.md) as the system prompt.
---

# Phase 3 — Automated Triage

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
# Phase 3 — Automated Triage

Paste the prompt below into VS Code Agent mode to run automated triage on a target repository. Fill in the repo path on the first line.

> **System prompt:** For deeper triage logic including classification rules, protocol-specific routing, and cross-referencing matrices, load [triage-agent.md](triage-agent.md) as the system prompt.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 3 (Automated Triage) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 3 artifacts are written to: {output_dir}/p3_automated_triage/

### Step 1: Static Analysis
Run standard_static_analyzers.
Read audit://static-analysis.json. This runs:
- Slither detectors (all severity levels)
- Aderyn analysis
- Custom pattern matching (audit-core bug class patterns)
- Bytecode analysis (if compiled artifacts exist)
- Visualization-based structural analysis

Use llm=True if LLM_BACKEND is configured — this enhances pattern classification.

Summarize raw findings count by severity and detector source.

### Step 2: Triage Workflow
Run triage_workflow.
Read audit://triage.json. This pipeline:
1. Sorts findings by severity and confidence
2. Deduplicates across detector sources
3. Cross-references against threat-model risk clusters
4. Runs FP classification to filter likely false positives
5. Produces a triaged finding set: confirmed / suspicious / dismissed

Use llm=True if LLM_BACKEND is configured — improves FP classification accuracy.

For each finding, verify:
- Is the risk cluster assignment correct?
- Does the FP classification make sense? (Check the "never auto-dismiss" list below)
- Are high-risk cluster findings promoted appropriately?

### Step 3: Coverage Analysis
Run coverage_analysis.
Read audit://coverage-analysis.json. Extract:
- Line/branch/function coverage per contract
- Zero-coverage contracts (highest risk — no tests protect this code)
- Critical-path coverage gaps (core accounting, auth, token transfer functions with low coverage)

### Step 4: Known Exploit Matching
Run known_exploit_matching.
Read audit://known-exploit-matches.json. This cross-references pipeline artifacts against a curated database of historical DeFi exploits (Euler, Curve, Mango, Beanstalk, Nomad, Ronin, Wormhole, Compound, Cream, etc.).

For each match, review:
- Confidence level (high/medium/low) and which patterns matched
- Whether the matching exploited vulnerability pattern exists in this codebase
- Whether existing mitigations address the historical attack vector

Cross-reference exploit matches against triage results:
- Findings in zero-coverage contracts → promote to "confirmed" if currently "suspicious"
- Findings in >80% coverage contracts with no related test failures → higher confidence in the finding (the test didn't catch it despite exercising the code)

### Summary
Present the triage results:
1. **Finding Distribution:** N confirmed, N suspicious, N dismissed (with source breakdown)
2. **Risk Cluster Mapping:** Which risk clusters have the most findings?
3. **Coverage Gaps:** Which critical contracts have <30% coverage?
4. **Known Exploit Matches:** Which historical exploits have pattern matches in this codebase?
5. **Promoted Findings:** Any findings promoted due to coverage gaps, risk cluster overlap, or exploit pattern matches
6. **Top 10 Findings:** Ranked by severity × confidence × risk cluster priority

Recommend proceeding to Phase 4 (Manual Review). Highlight which findings and contracts need the most manual attention.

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
| `standard_static_analyzers` | 3.1 | Slither + Aderyn + custom patterns + bytecode + visualization | `static-analysis.json` |
| `triage_workflow` | 3.2 | Sort → dedup → cross-reference → FP classify → output | `triage.json` |
| `coverage_analysis` | 3.3 | Line/branch/function coverage gap analysis | `coverage-analysis.json` |
| `known_exploit_matching` | 3.4 | Match artifacts against historical DeFi exploits (Euler, Curve, Nomad, etc.) | `known-exploit-matches.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter for static analysis |
| `audit://fingerprint.json` | Phase 1 | Protocol category for pattern routing |
| `audit://threat-model.json` | Phase 2 | Risk clusters for cross-referencing |
| `audit://invariants.json` | Phase 2 | Invariant violations boost finding confidence |
| `audit://erc-compliance.json` | Phase 1 | ERC compliance issues feed pattern matching |
| `audit://token-compatibility.json` | Phase 1 | Weird-token compatibility gaps for triage context |
| `audit://read-only-reentrancy.json` | Phase 1 | Read-only reentrancy surface for cross-referencing |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://static-analysis.json` | Raw static analysis results from all detectors |
| `audit://triage.json` | Triaged findings: confirmed / suspicious / dismissed |
| `audit://coverage-analysis.json` | Coverage gaps per contract and function |
| `audit://known-exploit-matches.json` | Historical exploit pattern matches with confidence levels |

---

## Never Auto-Dismiss

These finding types must always be reviewed manually, even if the FP classifier flags them:

- Reentrancy in any function that transfers tokens or updates balances
- Access control issues on state-changing functions
- Oracle price staleness or manipulation vectors
- Integer overflow/underflow in accounting or share price math
- Uninitialized storage in upgradeable contracts
- `delegatecall` to user-controlled addresses
- Missing return value checks on external calls
- `tx.origin` used for authentication

---

## Triage Classification Criteria

| Classification | Criteria |
|----------------|---------|
| **Confirmed** | Finding matches a known vulnerability pattern with high confidence AND maps to an active risk cluster AND has supporting evidence (code path, state requirement) |
| **Suspicious** | Finding matches a pattern but confidence is medium, OR the risk cluster mapping is uncertain, OR the code path hasn't been fully traced |
| **Dismissed** | Finding is flagged by a detector but has a clear mitigation in the code (e.g., reentrancy guard present, access control exists), OR it's a known false positive pattern for this detector |

---

## Coverage-Adjusted Triage

| Finding Location Coverage | Triage Adjustment |
|--------------------------|-------------------|
| 0% line coverage | Promote one level (suspicious → confirmed) |
| <30% line coverage | Flag as "under-tested — verify manually" |
| >80% line coverage | Higher confidence in the finding (tests exercise this code but miss the bug) |
| 100% branch coverage | If finding exists despite full branch coverage, it's likely a logic error not a missing-path issue |


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
