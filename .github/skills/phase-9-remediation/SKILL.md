---
name: phase-9-remediation
description: Paste the prompt below into VS Code Agent mode to verify fixes on a target repository. Fill in the repo path, fix branch, and base branch on the first lines. | Tool | Sub-Phase | Purpose | Output |
---

# Phase 9 — Remediation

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
# Phase 9 — Remediation

Paste the prompt below into VS Code Agent mode to verify fixes on a target repository. Fill in the repo path, fix branch, and base branch on the first lines.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output
Fix branch: fix/audit-findings
Base branch: main

Run audit-core Phase 9 (Remediation) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 9 artifacts are written to: {output_dir}/p9_remediation/

### Step 1: Run Remediation Check
Run remediation_check with the fix branch and base branch specified above.
Read audit://remediation.json. This verifies:

**Per-Finding Fix Verification:**
- Was the fix applied? (code diff matches the finding's target file/line)
- Does the fix address the root cause? (not just the symptom)
- Does the fix introduce new issues? (regressions, new attack vectors)
- Do existing tests still pass after the fix?

**Deployment Readiness:**
- Storage layout compatibility (for upgradeable contracts): no slot collisions between old and new
- Initializer safety: new state variables properly initialized
- Constructor/initializer parameter changes documented
- Migration steps required (if any)

**Operational Readiness:**
- Are new admin functions properly access-controlled?
- Do new features require monitoring or alerting changes?
- Are timelock delays appropriate for new privileged operations?

### Step 2: Review Results
For each original finding, present the remediation status:

| Status | Meaning |
|--------|---------|
| **Fixed** | Root cause addressed, fix verified, no regressions |
| **Partially Fixed** | Fix applied but incomplete — residual risk remains |
| **Not Fixed** | No changes addressing this finding |
| **Acknowledged** | Team accepts the risk, documented reasoning |
| **Disputed** | Team disagrees with the finding |
| **New Issue** | Fix introduced a new vulnerability |

### Summary
1. **Fix Coverage:** N/N findings addressed
2. **Fix Quality:** N fully fixed, N partially fixed, N not fixed, N acknowledged
3. **Regressions:** Any new issues introduced by fixes
4. **Deployment Blockers:** Storage collisions, missing initializers, migration gaps
5. **Operational Changes:** New admin functions, monitoring requirements, parameter changes

If all findings are addressed and no regressions exist, the audit is complete.
If regressions or partial fixes remain, recommend another review cycle.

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
| `remediation_check` | 9A | Fix verification, deployment readiness, operational readiness | `remediation.json` |

---

## Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repo` | Yes | Repository path |
| `fix_branch` | No | Branch containing fixes (default: current branch) |
| `base_branch` | No | Original audited branch for diff comparison |
| `output_dir` | No | Custom output directory |
| `deployment_info` | No | JSON string with deployment addresses for on-chain verification |
| `skip_tools` | No | Skip external tool execution |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://findings.json` | Phase 4 | Original finding set |
| `audit://triaged-findings.json` | Phase 7 | Severity-assigned findings (fallback) |
| `audit://test-results.json` | Phase 5 | Test suite baseline for regression detection |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://remediation.json` | Per-finding fix status, deployment readiness, operational readiness |

---

## Upgrade Safety Checks

For upgradeable contracts, remediation must verify:

| Check | Risk if Failed |
|-------|---------------|
| **Storage layout preserved** | Silent data corruption after upgrade |
| **New variables appended (not inserted)** | Existing slot values shift → broken state |
| **No `selfdestruct` in new implementation** | Destroys proxy permanently |
| **Initializer for new state** | New variables uninitialized → zero values in production |
| **`_authorizeUpgrade` still protected** | Unauthorized upgrade path introduced |
| **Beacon/diamond facet compatibility** | Cross-facet storage collision |

---

## Regression Detection

A fix is a regression if it:

1. **Breaks an existing test** — the fix changed behavior that a test depends on
2. **Introduces a new vulnerability** — the fix opens a different attack vector
3. **Widens the attack surface** — the fix adds new external functions or callbacks
4. **Changes trust assumptions** — the fix adds a new admin role or removes a timelock
5. **Modifies accounting** — the fix changes how values are calculated in a way that affects other functions

---

## When To Re-Run Earlier Phases

| Situation | Re-Run Phase |
|-----------|-------------|
| Fix adds new contracts or significant new code | Phase 1 (Fingerprinting) + Phase 3 (Triage) |
| Fix changes upgrade model or proxy pattern | Phase 1 (Fingerprinting) — storage layout |
| Fix modifies token flow paths or fee calculations | Phase 2 (Threat Modeling) — value flow |
| Fix introduces new external dependencies | Phase 1 (Dependency Scan) |
| Fix changes access control model | Phase 2 (Trust Boundaries) |
| Multiple fixes interact with each other | Phase 5 (Dynamic Analysis) — integration testing |


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
