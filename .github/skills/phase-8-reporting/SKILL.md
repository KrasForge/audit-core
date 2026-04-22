---
name: phase-8-reporting
description: Paste the prompt below into VS Code Agent mode to generate the audit report. Fill in the repo path on the first line. > **System prompt:** For the full report writing framework including finding templates, platform-specific formatting, writing quality standards, and adaptive report routing, load [report-agent.md](report-agent.md) as the system prompt.
---

# Phase 8 — Reporting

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
# Phase 8 — Reporting

Paste the prompt below into VS Code Agent mode to generate the audit report. Fill in the repo path on the first line.

> **System prompt:** For the full report writing framework including finding templates, platform-specific formatting, writing quality standards, and adaptive report routing, load [report-agent.md](report-agent.md) as the system prompt.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 8 (Reporting) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 8 artifacts are written to: {output_dir}/p8_reporting/

### Step 1: Report Prep
Run report_prep.
Read audit://report-prep.json. This generates:
- Sequential finding IDs: [C-01], [H-01], [M-01], [L-01], [I-01] by severity
- Pre-filled write-ups: description, impact, PoC reference, recommendation per finding
- Platform-appropriate template: Cantina/Spearbit, Code4rena, Sherlock, or Immunefi format

Use llm=True if LLM_BACKEND is configured — produces polished write-up drafts.

Review:
- Are finding IDs sequential with no gaps?
- Is the template appropriate for the target platform?
- Are all triaged findings included?

### Step 2: Write Finding Write-Ups
For each finding, refine the pre-filled write-up following this structure:
1. **Description** (2-4 sentences): What is wrong, where, why it matters. Impact first.
2. **Impact** (1-3 sentences): What happens if exploited. Quantify where possible.
3. **Proof of Concept**: Reference the PoC from validated-findings.json.
4. **Recommendation** (1-3 bullet points): Specific, actionable fixes.

### Step 3: Write Executive Summary
Draft the executive summary:
- Protocol name, category, chain(s), scope (nSLOC, contracts, commit)
- Finding summary table (severity × count)
- Key risk areas (2-3 paragraphs, grouped by theme)
- Positive observations (1-2 paragraphs on what the protocol does well)
- Trust assumptions

### Step 4: Report Validation
Run report_validation.
Read audit://report-validation.json. Address any failures:
- Missing write-ups for triaged findings
- Severity mismatches between write-up and triaged-findings.json
- Code references pointing to non-existent files/lines
- PoC references that don't match validated-findings.json
- TODO/TBD/FIXME placeholders remaining
- Platform format violations

### Step 5: Generate Final Report
Run report_write.
Read audit://report.json.

Present the final report for my review.

### Summary
1. **Finding Count:** N Critical, N High, N Medium, N Low, N Info
2. **Report Completeness:** All findings have write-ups, PoC references, recommendations
3. **Validation Status:** All checks passed / N issues remaining
4. **Platform Compliance:** Report matches target platform format

If this is the final audit (no remediation phase), the report is complete.
If a fix branch will be provided, recommend Phase 9 (Remediation) after fixes are applied.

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
| `report_prep` | 8A | Finding IDs, pre-filled write-ups, platform template | `report-prep.json` |
| `report_validation` | 8B | Hardening checks, completeness, compliance | `report-validation.json` |
| `report_write` | 8C | Executive summary, polished findings, platform format | `report.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://triaged-findings.json` | Phase 7 | Severity-assigned finding set |
| `audit://validated-findings.json` | Phase 6 | PoC status and economic impact |
| `audit://fingerprint.json` | Phase 1 | Protocol category for executive summary focus |
| `audit://scope.json` | Phase 0 | Scope details for executive summary |
| `audit://coverage-analysis.json` | Phase 3 | Coverage stats for methodology section |
| `audit://recon.json` | Phase 1 | Previous audits and exploit history for context |
| `audit://value-flow.json` | Phase 1 | TVL data for impact quantification |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://report-prep.json` | Finding IDs, pre-filled write-ups, platform template |
| `audit://report-validation.json` | Validation results: completeness, compliance, errors |
| `audit://report.json` | Final polished report |

---

## Platform Formats

| Platform | Key Requirements |
|----------|-----------------|
| **Cantina / Spearbit** | Findings sorted by severity, unique IDs (`[C-01]`), executive summary with scope table and methodology, inline recommendations, Acknowledged/Fixed/Disputed status if remediation data exists |
| **Code4rena** | Separate High and Medium reports, QA report for Low+Info, Gas report separate, each finding: title, impact, PoC, tools used, recommended mitigation |
| **Sherlock** | Individual issues, each self-contained with: summary, vulnerability detail, impact, code snippet, tool used, recommendation. Escalation-ready evidence chain |
| **Immunefi** | Bug report format: asset, severity, vulnerability type. Impact referencing Immunefi's scale. Executable PoC required (not theoretical). In-scope verification |

---

## Writing Quality Checklist

- [ ] Every finding has: description (2-4 sentences), impact (1-3 sentences), PoC reference, recommendation (1-3 bullets)
- [ ] Descriptions lead with impact, then explain the mechanism
- [ ] No filler words ("it should be noted that", "we observed that")
- [ ] No hedging unless genuinely uncertain
- [ ] Code references include exact file paths and line numbers
- [ ] Recommendations are specific enough to implement
- [ ] Severity claims are supported by evidence (PoC, invariant violation)
- [ ] Executive summary finding counts match actual findings
- [ ] No sensitive data (private keys, internal URLs, credentials)


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
