---
name: phase-10-monitoring
description: Paste the prompt below into VS Code Agent mode to stand up post-deployment monitoring, incident response, continuous re-audit, and bug-bounty operation for a deployed target. Fill in the repo path and deployed addresses on the first lines. | Tool | Sub-Phase | Purpose | Output |
---

# Phase 10 — Monitoring

## When to use
- After Phase 9 (Remediation) is complete and the target is deployed on-chain
- When you need to operate post-deployment monitoring, incident response, continuous re-audit, or a bug-bounty program
- Whenever an upgrade, parameter change, or incident re-opens scope on a live deployment

## When NOT to use
- If the target is not yet deployed (there is nothing live to monitor)
- If Phase 9 hasn't produced `remediation.json` (missing the deployed baseline and coverage source)
- For unrelated analysis outside the audit-core workflow

## Inputs required
1. Target repository path (replace `/path/to/target` in the workflow)
2. Deployed addresses to monitor / re-audit against
3. Output directory (default: `./audit-output`)
4. `remediation.json` from Phase 9 (plus `report.json`, `threat-model.json`, `invariants.json`, `value-flow.json`, `scope.json`)

## Workflow

Copy and paste the following prompt into VS Code Agent mode, replacing `/path/to/target` with your actual repository path and filling in the deployed addresses:

```
# Phase 10 — Monitoring

Paste the prompt below into VS Code Agent mode to stand up post-deployment monitoring, incident response, continuous re-audit, and bug-bounty operation for a deployed target. Fill in the repo path and the deployed addresses on the first lines.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output
Deployed addresses: 0x...        (comma-separated; the live deployment to monitor)
Chains: mainnet                  (comma-separated)

Run audit-core Phase 10 (Monitoring) on the deployment above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 10 artifacts are written to: {output_dir}/p10_monitoring/
Phase 10 consumes remediation.json (Phase 9) and produces monitoring.json.

### Step 1: Stand Up Live Monitoring
Run monitoring_setup with the deployed addresses.
Read audit://monitoring.json. This stands up the operated monitor set:

**Monitor coverage (each with a named owner + on-call rotation):**
- Privileged actions (ownership transfer, parameter change, upgrade, role grant)
- Value movements outside the normal distribution
- Oracle deviations beyond a per-block bound
- Invariant violations (solvency / share-accounting / supply)
- Failed transactions on critical paths
- Upgrade / bytecode change on proxy implementation slots

Tooling: Forta, Tenderly alerts, OZ Defender/Sentinel, Chainlink monitor, custom watchers.
Every monitor answers: what fires it, who owns it, what runbook it triggers.

### Step 2: Prepare the Incident-Response Runbook
Run monitor_scaffold.
Verify the five-part runbook is in place and rehearsed:
- Pause drill rehearsed on a fork within the last quarter (record time-to-pause)
- Escalation / contact tree (L1 on-call → L2 IC → L3 pause signers → L4 leads)
- War-room procedure (single incident commander, timestamped incident log)
- On-chain response playbook (pause / whitehat rescue / hotfix upgrade / param freeze / fund freeze) — all pre-simulated on a fork
- Post-incident review loop (feeds Phase 9.4 knowledge capture + Phase 9.5 scanner rules)

### Step 3: Wire the Continuous Re-Audit Loop
Run reaudit_delta against the audited baseline (scope.json commit + remediation.json deployed commit).
For every watched contract, wire a diff trigger and classify each diff to an action:
- No-op → log, continue monitoring
- Isolated logic → diff-aware audit (targeted)
- Value-flow / upgrade-model / new-surface change → re-scope back to Phase 0
- Dependency bump → re-scope dependency review (Phase 1)
Watch the governance/timelock queue, not just executed upgrades, so re-audit happens inside the delay.

### Step 4: Operate the Bug-Bounty Program
Run monitor_finalize.
Match program scope to the live deployment. For each submission:
- Acknowledge (<24h), validate PoC (<72h; critical → incident runbook), payout decision (<7-10d)
- Deduplicate against report.json (known-reported) and remediation.json fixes[] (already-fixed / incomplete-fix)
- Dispute documented trusted-admin behavior against threat-model trust boundaries
- Feed novel valid findings back to Phase 9.4 / 9.5

### Summary
1. **Monitor Coverage:** N monitors, all with owner + on-call
2. **IR Readiness:** pause drill date, measured time-to-pause, escalation tree complete
3. **Re-Audit Triggers:** diff triggers wired to N contracts; open re-audits
4. **Bounty:** scope matched to live deployment, dedup source bound, submissions triaged
5. **Status:** monitoring-active | incident-open | re-audit-triggered | decommissioned

Phase 10 is a loop, not a terminus. Re-enter it on every upgrade and every incident.
A value-flow or upgrade-model diff re-enters Phase 0 (diff-aware audit).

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
Phase 10 — Monitoring: monitoring_setup, monitor_scaffold, reaudit_delta, monitor_finalize
Utility: list_artifacts, list_external_servers, check_external_server_env
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `monitoring_setup` | 10 / 10A | Derive the operated monitor set (coverage, owners, on-call, tools, thresholds) from `remediation.json` | `monitoring.json` |
| `monitor_scaffold` | 10B | Emit runnable monitor scaffolds (Forta / OZ Defender / Tenderly / CI) + the incident-response runbook under `scaffolds/` | `monitoring.json` (+ `scaffolds/`) |
| `monitor_finalize` | 10C | Finalize monitoring: IR-readiness sign-off, bounty triage/SLA, dedup against known/fixed issues | `monitoring.json` |
| `reaudit_delta` | 10.3 | Diff detection against baseline + change classification → re-scope decision | `reaudit-delta.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://remediation.json` | Phase 9 | Monitoring coverage, emergency procedures, deployed baseline, fixes (dedup) |
| `audit://report.json` | Phase 8 | Known findings (bounty dedup source) |
| `audit://threat-model.json` | Phase 2 | Trust boundaries (what to monitor / dispute basis) |
| `audit://invariants.json` | Phase 2 | Invariants turned into live on-chain assertions |
| `audit://scope.json` | Phase 0 | Audited surface baseline for diff detection |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://monitoring.json` | Monitoring plan, incident-response readiness, bug-bounty triage log (written by `monitoring_setup` / `monitor_scaffold` / `monitor_finalize`) |
| `audit://reaudit-delta.json` | Baseline-diff detection + change classification → re-scope decisions (written by `reaudit_delta`) |
| `scaffolds/` | Runnable Forta / OZ Defender / Tenderly / CI monitor files + IR runbook (emitted by `monitor_scaffold`) |

```

## Notes
- Ensure audit-core MCP server is running and accessible.
- Monitoring is an operated activity, not a one-shot report — treat `monitoring.json` as a living artifact.
- Phase 10 is a loop: every upgrade and every incident re-enters it, and value-flow/upgrade diffs re-enter Phase 0.

## Troubleshooting
- If diff detection returns nothing, confirm the baseline commit matches the audited/deployed commit in `remediation.json`.
- If a monitor has no owner, it is not a monitor — assign one before marking `status: monitoring-active`.
- If bounty dedup misfires, verify `report.json` and `remediation.json` are present in the output directory.
