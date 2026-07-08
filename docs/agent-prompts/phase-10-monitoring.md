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
Run monitor_plan with the deployed addresses.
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
Run incident_runbook.
Verify the five-part runbook is in place and rehearsed:
- Pause drill rehearsed on a fork within the last quarter (record time-to-pause)
- Escalation / contact tree (L1 on-call → L2 IC → L3 pause signers → L4 leads)
- War-room procedure (single incident commander, timestamped incident log)
- On-chain response playbook (pause / whitehat rescue / hotfix upgrade / param freeze / fund freeze) — all pre-simulated on a fork
- Post-incident review loop (feeds Phase 9.4 knowledge capture + Phase 9.5 scanner rules)

### Step 3: Wire the Continuous Re-Audit Loop
Run reaudit_trigger against the audited baseline (scope.json commit + remediation.json deployed commit).
For every watched contract, wire a diff trigger and classify each diff to an action:
- No-op → log, continue monitoring
- Isolated logic → diff-aware audit (targeted)
- Value-flow / upgrade-model / new-surface change → re-scope back to Phase 0
- Dependency bump → re-scope dependency review (Phase 1)
Watch the governance/timelock queue, not just executed upgrades, so re-audit happens inside the delay.

### Step 4: Operate the Bug-Bounty Program
Run bounty_triage.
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
Phase 10 — Monitoring: monitor_plan, incident_runbook, reaudit_trigger, bounty_triage
Utility: list_artifacts, list_external_servers, check_external_server_env
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `monitor_plan` | 10A / 10B | Stand up the operated monitor set with owners, on-call, tools, thresholds | `monitoring.json` |
| `incident_runbook` | 10C | Pause drill, escalation tree, war-room, on-chain response playbook, post-incident review | `monitoring.json` |
| `reaudit_trigger` | 10A / 10C | Diff detection against baseline + change classification → re-scope decision | `monitoring.json` |
| `bounty_triage` | 10B | Bounty submission triage, SLA tracking, dedup against known/fixed issues | `monitoring.json` |

---

## Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repo` | Yes | Repository path (audited baseline) |
| `deployed_addresses` | Yes | Live deployment addresses to monitor / re-audit against |
| `chains` | No | Chains the deployment lives on (default: mainnet) |
| `output_dir` | No | Custom output directory |
| `baseline_commit` | No | Audited commit to diff against (default: `remediation.json` deployed commit) |
| `bounty_platform` | No | `immunefi` \| `hackerone` \| `self-hosted` |
| `skip_tools` | No | Skip external tool execution |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://remediation.json` | Phase 9 | Monitoring coverage source, emergency procedures, deployed baseline, fixes (dedup) |
| `audit://report.json` | Phase 8 | Known findings (bounty dedup source) |
| `audit://threat-model.json` | Phase 2 | Trust boundaries (what to monitor / dispute basis) |
| `audit://invariants.json` | Phase 2 | Invariants turned into live on-chain assertions |
| `audit://value-flow.json` | Phase 1 | Custody points and value-movement thresholds |
| `audit://scope.json` | Phase 0 | Audited surface baseline for diff detection |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://monitoring.json` | Monitoring plan, incident-response readiness, continuous re-audit triggers, bug-bounty triage log |

---

## Monitor Coverage Checks

The operated monitor set must cover:

| Monitor | Risk if Missing |
|-------|---------------|
| **Privileged actions** | Governance takeover / silent parameter change goes unseen |
| **Value movements** | Drain-in-progress not detected until funds are gone |
| **Oracle deviations** | Price manipulation exploited before anyone notices |
| **Invariant violations** | Insolvency accrues silently |
| **Failed critical-path txs** | Liveness / DoS failure invisible to the team |
| **Upgrade / bytecode change** | An upgrade reintroduces an audited-away bug with no re-audit |

---

## Incident-Response Readiness

Before declaring the runbook ready:

1. **Pause drill rehearsed** — on a fork, within the last quarter, with measured time-to-pause.
2. **Escalation tree complete** — L1 → L4 with concrete contacts (stored out-of-repo).
3. **On-chain responses pre-simulated** — pause / rescue / hotfix / freeze all fork-tested.
4. **War-room pre-created** — channel and incident-commander role defined, not improvised.
5. **Post-incident loop wired** — reviews feed Phase 9.4 knowledge capture and 9.5 scanner rules.

---

## When To Re-Enter Earlier Phases

| Situation | Re-Enter Phase |
|-----------|-------------|
| Proxy implementation slot changes (new bytecode live) | Phase 1 (storage-layout diff) → Phase 0 (re-scope) |
| Upgrade changes value flow or fee/accounting math | Phase 2 (Threat Modeling) — value flow, then full pipeline on delta |
| New contract / module added to the system | Phase 0 (Scoping) — full re-scope |
| Dependency / oracle / bridge version bump | Phase 1 (Dependency Scan) |
| Incident post-mortem yields a new pattern | Phase 9.4 (Knowledge Capture) + Phase 9.5 (Scanner Rules) |
| Valid novel bounty submission | Phase 9 (Remediation) for the fix; 10.3 if it touches value flow / upgrade model |

---

## Notes
- Ensure audit-core MCP server is running and accessible.
- Monitoring is an operated activity, not a one-shot report — treat `monitoring.json` as a living artifact.
- Phase 10 is a loop: every upgrade and every incident re-enters it.

## Troubleshooting
- If diff detection returns nothing, confirm `baseline_commit` matches the audited/deployed commit in `remediation.json`.
- If a monitor has no owner, it is not a monitor — assign one before marking `status: monitoring-active`.
- If bounty dedup misfires, verify `report.json` and `remediation.json` are present in the output dir.
