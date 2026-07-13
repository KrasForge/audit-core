# Phase Coverage Matrix

Authoritative, code-verified inventory of the 11-phase pipeline (p0–p10): what
each phase ships (modules, MCP tools, CLI subcommands, artifacts) versus what its
`docs/agent-prompts/phase-*.md` playbook documents.

**Headline:** every phase is fully implemented. In 10 of 11 phases the shipped
tool surface is *larger* than the playbook describes — the playbooks name the
load-bearing tools and have drifted behind the code. This doc is the source of
truth for the full surface; the per-phase playbooks remain the driving guides.

Verified against the code on branch `claude/audit-core-remaining-ejglqc`
(≈137 CLI subcommands, ≈139–184 MCP tools depending on gating).

## Summary

| Phase | Modules | MCP tools | CLI | Impl | Playbook |
|---|---|---|---|---|---|
| p0 Scoping | 11 | 10 | 12 | ✅ complete | documents 3 of 10 |
| p1 Fingerprinting | 25 | 30 | 28 | ✅ complete | omits 6 tools (incl. `skeleton`) + stale artifact names |
| p2 Threat Modeling | 17 | 17 | 17 | ✅ complete | omits 2 tools + ~8 stale artifact names |
| p3 Automated Triage | 71 | 63 | ~59 scan + 17 orch | ✅ complete | aligned (intentionally abstracted) |
| p4 Manual Review | 7 | 11 | 11 | ✅ complete | documents 6 of 11 |
| p5 Dynamic Analysis | 18 | 13 | 13 | ✅ complete | documents 3 of 13 (formal/symbolic lane omitted) |
| p6 Exploit Dev | 9 | 9 | 8 | ✅ complete | documents 4 of 9 + stale path |
| p7 Severity Triage | 5 | 5 | 5 | ✅ complete | documents 3 of 5 + stale path |
| p8 Reporting | 8 | 6 | 7 | ✅ complete | documents 3 of 6 (HTML/coverage/disclosure omitted) |
| p9 Remediation | 4 | 5 | 5 | ✅ complete | documents 1 of 5 (9A only) |
| p10 Monitoring | 4 | 4 | 5 | ✅ complete | **named 4 tools that don't exist** (fixed) |

Counts are code-verified. "Playbook" states the drift found during this pass; the
outright-false references (p10 tool names, stale output paths) have been corrected
in the playbooks/orchestrator — the undercounting is recorded here rather than
inflating every playbook's load-bearing-tool list.

## Per-phase detail

### p0 — Scoping · `p0_scoping/`
Establish engagement ground truth before analysis.
- **MCP (10):** `scope_recon`, `provenance_check`, `target_profile`, `effort_estimate`, `deployment_set`, `sbom`, `engagement_terms`, `intake`, `scope_conflicts`, `scope_signoff`. (`multi_target`/`targets` is CLI-only.)
- **Artifacts:** `scope.json`, `provenance.json`, `target-profile.json`, `effort-estimate.json`, `deployment-set.json`, `targets.json`, `sbom.json`, `engagement-terms.json`, `intake.json`, `scope-conflicts.json`, `scope-signoff.json`.
- **Drift:** playbook documents only `scope_recon`/`provenance_check`/`target_profile`; the other 7 tools + `init-address` bootstrap are undocumented. No false references.

### p1 — Fingerprinting · `p1_fingerprinting/`
Framework/ERC/actor/value-flow fingerprint + advanced (bytecode/ABI/selector/structural/similarity) fingerprints, ERC-compliance, composability, arch viz, and the signature-level `skeleton`.
- **MCP (30):** incl. `skeleton`, `environment_setup`, `surface_scan`, `value_flow_scan`, `graph_analysis`, `erc_compliance`, the composability suite (`return_value_assumptions`, `token_compatibility_matrix`, `read_only_reentrancy`, `permit2_scan`, `integration_packs_scan`, `composability_scan`), `fork_delta`, `zk_provenance`.
- **Drift:** 6 undocumented tools (notably `skeleton`, `fork_delta`, `zk_provenance`, `permit2_scan`, `integration_packs_scan`, `composability_scan`); several stale artifact filenames in the playbook — the three arch-viz tools all write `visualizations.json` (not `source-viz.json`/`storage-layout.json`/`bytecode-viz.json`), `return_value_assumptions` writes `composability-assumptions.json`, `token_compatibility_matrix` writes `token-compatibility.json`, and coverage folds into `attack-surface.json`.

### p2 — Threat Modeling · `p2_threat_modeling/`
Trust boundaries, environment/config risk, risk clusters + attack trees, invariants, review lanes, and conditional cross-chain/state-machine/harness analyses; consolidated into `threat-model.json`.
- **MCP (17):** `trust_boundaries`, `boundary_analysis`, `environment_audit`, `threat_tooling`, `review_planning`, `threat_outputs`, `spec_reconstruction`, `adversary_hypotheses`, `checklist`, `vm_semantic_diff`, `state_machine_analysis`, `message_lifecycle_analysis`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `cross_chain_code_scan`, `assumption_liveness_analysis`, `scenario_harness_generator`.
- **Drift:** `adversary_hypotheses` and `checklist` undocumented; ~8 stale artifact filenames — six tools write the shared `threat-model.json` (doc invents per-tool files like `trust-boundaries.json`/`review-plan.json`), and several names differ (`state-machine-analysis.json`, `config-interactions.json`, `oapp-integration-misuse.json`, `cross-chain-code-scan.json`).

### p3 — Automated Triage · `p3_automated_triage/`
Run all static analyzers + **53** source-level `*_scan` detectors, fold into `static-analysis.json`, then dedup/cross-reference/FP-classify into `triage.json`.
- **53 detectors** auto-fold via `scan_all`; 16 orchestration modules (`standard_static_analyzers`, `custom_pattern_matching`, `reentrancy_pass`, `taint`, `known_exploit_matcher`, `cross_referencing`, `fp_classification`, `coverage_analysis`, …).
- **MCP (63):** `set_phase("p3")` splits the scanners into `p3-scan:{core,erc,aa,crypto}` sub-groups; `scan_all` stays visible.
- **Artifacts:** `static-analysis.json`, `triage.json` (+`triage-summary.md`), `coverage-analysis.json`, `known-exploit-matches.json`.
- **Drift:** none material. The playbook intentionally presents 4 wrapper tools (3.1–3.4) and folds the 53 detectors under `standard_static_analyzers`/`scan_all` per the "name only load-bearing tools" policy.

### p4 — Manual Review · `p4_manual_review/`
Automated review-prep + semi-automated workspace + specialized review lanes; records findings/suspicious-sites/exploit-candidates/untested-invariants.
- **MCP (11):** `review_prep`, `review_workspace`, `async_composition`, `lifecycle_review`, `business_logic_review`, `add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`, `add_untested_invariant`, `prepare_finding_proposals`, `apply_finding_proposals`.
- **Drift:** 5 undocumented tools — the 3 review-lane analyzers (`async_composition`, `lifecycle_review`, `business_logic_review`) + the finding-proposal prepare/apply pair — and their artifacts. Documented tools are accurate.

### p5 — Dynamic Analysis · `p5_dynamic_analysis/`
Test-suite prep/analysis, invariant/symbolic/formal harness generation, fuzz+formal tool runs, results aggregation.
- **MCP (13):** `test_prep`, `test_workspace`, `test_results`, `gen_invariants`, `halmos_check`, `certora_prep`, `scribble_arm`, `smtcheck`, `formal_verify`, `mutation_test`, `gas_dos_test`, `incentive_sim`, `fork_test`.
- **Drift:** playbook documents only `test_prep`/`test_workspace`/`test_results`; the entire formal-verification / symbolic / mutation / gas-DoS / fork / incentive-simulation lane (10 tools) is undocumented. `gen-invariants` emits a runnable Foundry invariant suite (backed by `invariant_library.py`).

### p6 — Exploit Development · `p6_exploit_development/`
PoC scaffolds, red-team/compilation validation, quantitative economic modeling, validated-findings set.
- **MCP (9):** `exploit_prep`, `exploit_validation`, `validated_findings`, `economic_modeling`, `profitability_ledger`, `economic_attack_paths`, `exploit_chains`, `prepare_author_fields`, `apply_author_field_proposals`.
- **Drift:** 5 undocumented tools (chained exploits, profitability ledger, economic attack-path search, author-field prepare/apply) + artifacts. **Stale path fixed:** playbook said `p6_exploit_dev/`; real dir is `p6_exploit_development/`.

### p7 — Severity Triage · `p7_severity_triage/`
Impact × likelihood calibration, platform rubrics, chain detection, decision cards.
- **MCP (5):** `severity_prep`, `severity_calibration`, `severity_triage`, `prepare_severity_decisions`, `apply_severity_decisions`.
- **Drift:** the propose/apply severity-decision pair undocumented + its artifacts. **Stale path fixed:** playbook said `p7_severity/`; real dir is `p7_severity_triage/`.

### p8 — Reporting · `p8_reporting/`
Finding IDs + pre-filled write-ups (8A) → validation/compliance hardening (8B) → polished platform report + exec summary (8C); plus coverage dashboard and disclosure/embargo.
- **MCP (6):** `report_prep`, `report_validation`, `report_write`, `prepare_report_writeups`, `apply_report_writeups`, `coverage_dashboard` (+ `disclosure`, tagged 8.6).
- **Rendering/redaction:** HTML report via `render.render_html` (`report.html`/`report.exec.html`/`report.submission.html`, `--html`/`--view`/`--theme`); redaction enforced centrally in `render.py` (both Markdown and HTML paths route through `audit_core.redact`).
- **Drift:** playbook documents only `report_prep`/`report_validation`/`report_write`; coverage dashboard, disclosure/embargo, write-up prepare/apply, CWE/SWC mapping, and the whole HTML/themed/multi-view rendering surface are undocumented.

### p9 — Remediation · `p9_remediation/`
Verify fixes on a fix-branch resolve findings — root-cause fix verification, deployment/upgrade-safety, regression detection, per-finding sign-off; terminal `remediation.json`.
- **MCP (5):** `remediation_check` (9A), `remediation_review` (9B), `remediation_finalize` (9C), `prepare_rootcause_verdicts`, `apply_rootcause_verdicts`.
- **Drift:** playbook documents only 9A (`remediation_check`); the 9B/9C review-and-finalize flow, the root-cause-verdict prepare/apply loop, and 4 of 5 artifacts are undocumented. The documented 9A portion is accurate.

### p10 — Monitoring · `p10_monitoring/`
Post-deployment monitoring, incident-response readiness, continuous re-audit triggers, bug-bounty triage; living `monitoring.json`.
- **MCP (4):** `monitoring_setup` (10 / 10A), `monitor_scaffold` (10B — emits runnable Forta/Defender/Tenderly/CI files under `scaffolds/`), `monitor_finalize` (10C), `reaudit_delta`.
- **Artifacts:** `monitoring.json`, `reaudit-delta.json`.
- **Drift (fixed):** the playbook previously documented four tools that **do not exist in code** (`monitor_plan`, `incident_runbook`, `reaudit_trigger`, `bounty_triage`). Replaced with the real tool names. `incident_runbook_markdown` exists only as an internal helper inside `monitor_scaffold`, not as a standalone tool.

## Method

One verification agent per phase inventoried its `phases/pN_*/` modules, matched
MCP tools by the `Phase N` tag in `mcp_server.py`, matched CLI subcommands via
`cli.py`, and diffed the shipped surface against the phase playbook. Findings were
cross-checked against the on-disk artifact templates under `src/audit_core/json/`
and the runtime output-subdir constants in `cli.py`.
