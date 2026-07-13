---
name: phase-7-severity
description: Paste the prompt below into VS Code Agent mode to run severity triage on a target repository. Fill in the repo path on the first line. > **System prompt:** For the full severity framework including calibration heuristics, platform rubrics, attack chain detection, and adaptive severity routing, load [severity-agent.md](severity-agent.md) as the system prompt.
---

# Phase 7 — Severity Triage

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
# Phase 7 — Severity Triage

Paste the prompt below into VS Code Agent mode to run severity triage on a target repository. Fill in the repo path on the first line.

> **System prompt:** For the full severity framework including calibration heuristics, platform rubrics, attack chain detection, and adaptive severity routing, load [severity-agent.md](severity-agent.md) as the system prompt.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 7 (Severity Triage) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 7 artifacts are written to: {output_dir}/p7_severity_triage/

### Step 1: Severity Prep
Run severity_prep.
Read audit://severity-prep.json. For each finding, review:
- Pre-filled severity based on impact classification
- Confidence score (High/Medium/Low) justified by PoC status
- Platform rubric mapping (Immunefi, Code4rena, Sherlock, Spearbit — whichever applies)

Check: does the pre-filled severity match your assessment? Flag disagreements.

### Step 2: Severity Calibration
Run severity_calibration.
Read audit://severity-calibration.json. Review:
- Attack chain detection: are there findings that combine into higher-severity chains?
  (e.g., Medium access control issue + Medium accounting bug = Critical unauthorized theft)
- Condition realism: are attack prerequisites realistic?
  (Flash loan = always realistic; 51% validator control = unlikely)
- Design vs. implementation classification: is this a code bug or a design flaw?

Use llm=True if LLM_BACKEND is configured — improves chain detection and condition analysis.

### Step 3: Severity Triage
Run severity_triage.
Read audit://triaged-findings.json. This is the final severity assignment.

### Step 4: Auditor Review
THIS IS A DECISION POINT. Present the triaged findings for my review.

For each finding, show:
- Finding ID and title
- Pre-filled severity and confidence
- Impact category (direct theft, fund freezing, accounting, DoS, griefing, etc.)
- Likelihood with reasoning
- PoC status (proven, partial, theoretical)
- Chain detection (standalone or part of a chain)
- Any auditor decision points flagged

I will confirm, adjust, or dispute the severity assignments.

### Summary
After my review, present:
1. **Severity Distribution:** N Critical, N High, N Medium, N Low, N Info
2. **Chain Findings:** Any escalation or precondition chains
3. **Consistency Check:** Are similar-impact findings rated the same?
4. **Disputed Ratings:** Findings where rubric and assessment diverge
5. **Admin Trust Dependency:** Findings whose severity changes based on admin trust assumption

Recommend proceeding to Phase 8 (Reporting) with the finalized severity assignments.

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
| `severity_prep` | 7A | Impact pre-fill, confidence scoring, platform rubrics | `severity-prep.json` |
| `severity_calibration` | 7B | Chain detection, condition annotation, design vs implementation | `severity-calibration.json` |
| `severity_triage` | 7C | Final severity judgment preparation | `triaged-findings.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://validated-findings.json` | Phase 6 | Finding set with PoC status |
| `audit://findings.json` | Phase 4 | Original finding details |
| `audit://value-flow.json` | Phase 1 | TVL and token values for impact sizing |
| `audit://fingerprint.json` | Phase 1 | Protocol category for severity floors |
| `audit://coverage-analysis.json` | Phase 3 | Coverage-based confidence adjustment |
| `audit://recon.json` | Phase 1 | Historical exploits for calibration |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://severity-prep.json` | Per-finding pre-filled severity, confidence, rubric mapping |
| `audit://severity-calibration.json` | Chain detection, condition annotation, design vs impl |
| `audit://triaged-findings.json` | Final triaged findings with auditor-ready severity cards |

---

## Quick Severity Reference

| Category | Typical Severity |
|----------|-----------------|
| Direct theft of funds | Critical / High |
| Permanent fund freezing | High / Critical |
| Accounting corruption (value leaks over time) | High / Medium |
| Temporary DoS (recoverable) | Medium / Low |
| Privilege escalation to admin | High / Critical |
| Griefing (loss to others, no profit to attacker) | Medium / Low |
| Value leakage (rounding, fees, MEV) | Medium / Low |
| Best practice violation, no exploit path | Low / Informational |

## Quick Likelihood Reference

| Condition | Likelihood |
|-----------|-----------|
| Permissionless (anyone can trigger) | High |
| Requires flash loan + specific state | Medium-High |
| Requires specific timing (block, epoch) | Medium |
| Requires admin/privileged role | Low (unless admin untrusted) |
| Requires external protocol failure | Low |
| Requires multi-block MEV | Low |

---

## Edge Cases — Always Flag for Auditor

1. **Admin trust assumption unclear** — severity of every admin-dependent finding depends on this
2. **"Known issue" claims** — verify it's actually addressed, not just acknowledged
3. **Theoretical vs. practical** — conditions that have never occurred on-chain
4. **Conflicting rubrics** — platform rubric disagrees with impact assessment
5. **Duplicate across audits** — same issue found before and not fixed


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
