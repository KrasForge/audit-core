---
name: phase-4-manual-review
description: Paste the prompt below into VS Code Agent mode to run manual review preparation and conduct findings collection. Fill in the repo path on the first line. | Tool | Sub-Phase | Purpose | Output |
---

# Phase 4 — Manual Review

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
# Phase 4 — Manual Review

Paste the prompt below into VS Code Agent mode to run manual review preparation and conduct findings collection. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 4 (Manual Review) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 4 artifacts are written to: {output_dir}/p4_manual_review/

### Step 1: Review Prep (Automated)
Run review_prep.
Read audit://review-prep.json. This identifies:
- Transfer sites: all locations where tokens move (transfer, transferFrom, safeTransfer, low-level call with value)
- Auth surface: all functions with access control and what roles they require
- Known CVE patterns: matches against known vulnerability databases
- Upgrade checks: initializer safety, storage layout compatibility, selfdestruct risk
- Gas patterns: unbounded loops, storage in loops, redundant SLOADs

Present the prioritized review targets, grouped by review lane from Phase 2.

### Step 2: Review Workspace (Semi-Automated)
Run review_workspace.
Read audit://review-workspace.json. This generates:
- Accounting equations: mathematical relationships that must hold (e.g., totalSupply == sum of balances)
- Diff targets: if a base branch exists, which functions changed and their risk assessment
- MEV surface: sandwich-vulnerable calls, front-runnable state changes, missing deadline/slippage
- Fuzz scaffolds: starter fuzz test templates targeting high-risk functions

Present the workspace artifacts. I'll use these to guide my manual code review.

### Step 3: Human-in-the-Loop Review
THIS IS A MANUAL PHASE. Wait for my input.

As I review the code, I'll use these tools to record findings:

**Record a confirmed finding:**
add_finding(title="...", severity="...", description="...", file="...", line=N)

**Record a suspicious code site (not yet confirmed):**
add_suspicious_site(file="...", function="...", reason="...")

**Promote a finding to exploit candidate (ready for Phase 6 PoC):**
promote_to_exploit_candidate(findingId="F-001", title="...", severity="...", attackPath="...")

**Record an untested invariant (should be fuzzed in Phase 5):**
add_untested_invariant(description="...", category="...")

After I've finished reviewing, read:
- audit://findings.json — all confirmed findings
- audit://suspicious-sites.json — suspicious but unconfirmed sites
- audit://exploit-candidates.json — findings ready for PoC
- audit://untested-invariants.json — invariants to test in Phase 5

Summarize the review output:
1. Total findings by severity
2. Number of suspicious sites pending investigation
3. Exploit candidates ready for Phase 6
4. Untested invariants for Phase 5 fuzzing
5. Coverage of review lanes (which lanes are complete, which need more time)

Recommend proceeding to Phase 5 (Dynamic Analysis) to fuzz untested invariants and suspicious sites.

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
| `review_prep` | 4A | Transfer sites, auth surface, CVEs, upgrade checks, gas patterns | `review-prep.json` |
| `review_workspace` | 4B | Accounting equations, diff targets, MEV surface, fuzz scaffolds | `review-workspace.json` |
| `add_finding` | 4C | Record a manual review finding (auto-generates ID) | `findings.json` |
| `add_suspicious_site` | 4C | Record a suspicious code site for further investigation | `suspicious-sites.json` |
| `promote_to_exploit_candidate` | 4C | Mark a finding as ready for Phase 6 PoC construction | `exploit-candidates.json` |
| `add_untested_invariant` | 4C | Record an invariant with no test coverage for Phase 5 | `untested-invariants.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://review-prep.json` | Phase 4A | Prioritized review targets |
| `audit://value-flow.json` | Phase 1 | Token flow context for review_workspace |
| `audit://invariants.json` | Phase 2 | Invariants to verify during review |
| `audit://provenance.json` | Phase 0 | Diff targets if base branch exists |
| `audit://threat-model.json` | Phase 2 | Risk clusters drive lane prioritization |
| `audit://triage.json` | Phase 3 | Confirmed/suspicious findings to verify manually |
| `audit://coverage-analysis.json` | Phase 3 | Zero-coverage areas need extra manual attention |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://review-prep.json` | Transfer sites, auth surface, CVEs, upgrade checks, gas patterns |
| `audit://review-workspace.json` | Accounting equations, diff targets, MEV surface, fuzz scaffolds |
| `audit://findings.json` | All manually confirmed findings with severity and details |
| `audit://suspicious-sites.json` | Code sites flagged for investigation |
| `audit://exploit-candidates.json` | Findings promoted for Phase 6 PoC construction |
| `audit://untested-invariants.json` | Invariants with no test coverage, targeting Phase 5 |

---

## add_finding Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repo` | Yes | Repository path |
| `title` | Yes | Finding title (concise, descriptive) |
| `severity` | Yes | `critical`, `high`, `medium`, `low`, `info` |
| `description` | Yes | What's wrong, where, why it matters |
| `file` | No | Affected file path |
| `line` | No | Affected line number |
| `lane` | No | Review lane this finding belongs to |
| `status` | No | `open` (default), `confirmed`, `disputed` |
| `riskCluster` | No | Risk cluster from threat model |
| `hypothesis` | No | Attack hypothesis this finding validates |
| `needsPoc` | No | Flag for Phase 6 PoC construction |
| `needsFuzz` | No | Flag for Phase 5 fuzz testing |
| `needsFormal` | No | Flag for formal verification |
| `finding_id` | No | Override auto-generated ID (e.g., `F-001`) |

---

## Review Lane Strategy

Work through review lanes in the order specified by `threat-model.json` (Phase 2). For each lane:

1. **Read the review-prep findings** for that lane's contracts
2. **Check triage results** — are there confirmed/suspicious findings here?
3. **Review accounting equations** — do the math relationships hold?
4. **Check coverage** — which functions have zero test coverage?
5. **Manual code review** — trace execution paths, check edge cases
6. **Record findings** — use `add_finding` for confirmed issues, `add_suspicious_site` for maybes
7. **Promote to exploit** — if a finding is exploitable, use `promote_to_exploit_candidate`
8. **Note untested invariants** — use `add_untested_invariant` for any safety property without a test

---

## What Makes a Good Finding

| Quality | Description |
|---------|-------------|
| **Specific** | Exact file, function, line. Not "there might be an issue somewhere." |
| **Impact-first** | Lead with what goes wrong, then explain the mechanism. |
| **Reproducible** | The attack path is clear enough to build a PoC. |
| **Categorized** | Mapped to a risk cluster and review lane. |
| **Actionable** | A developer reading this knows exactly what to fix. |


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
