# The 11 phases

audit-core runs an 11-phase pipeline (p0–p10). Each phase writes typed JSON artifacts
under `audit-output/p{N}_{phase}/` that later phases consume. The automated phases (0–3)
run unattended via `audit-core run`; the later phases prepare structured artifacts for an
agent/auditor to complete. This is the consolidated playbook the Claude Code commands and
subagents follow.

Tool names below are the MCP tool names (`mcp__audit-core__<name>`); each has a matching
CLI subcommand. Every tool no-ops with a `skippedReason` when a required binary is absent.

## p0 — Scoping · `p0_scoping/`
Establish the engagement's ground truth before any analysis: the effective in/out-of-scope
surface, the upgrade/trust model, provenance integrity, and where effort should go.
- **Tools:** `scope_recon`, `provenance_check`, `target_profile`, `effort_estimate`, `deployment_set`, `sbom`, `engagement_terms`, `intake`, `scope_conflicts`, `scope_signoff`.
- **Artifacts:** `scope.json`, `provenance.json`, `target-profile.json`, `effort-estimate.json`, `deployment-set.json`, `sbom.json`, `engagement-terms.json`, `intake.json`, `scope-conflicts.json`, `scope-signoff.json`.
- Provenance red flags (unpinned deps, unreproducible build, deployed-bytecode mismatch) cap how much the rest of the audit can trust the source — surface them loudly.

## p1 — Fingerprinting · `p1_fingerprinting/`
Build a risk-oriented map of the system: framework, ERCs, actors, value flow, dependencies,
architecture, and the signature-level source `skeleton`.
- **Tools:** `environment_setup`, `skeleton`, `surface_scan`, `control_plane_scan`, `value_flow_scan`, `dependency_scan`, `test_scan`, `doc_recon`, `metadata_fingerprint`, `selector_fingerprint`, `abi_fingerprint`, `structural_fingerprint`, `similarity_fingerprint`, `fingerprinting_questions`, `forge_coverage`, `hardhat_coverage`, `source_level_arch_viz`, `storage_layout_viz`, `storage_layout_diff`, `erc_compliance`, `bytecode_arch_viz`, `graph_analysis`, and the composability suite (`return_value_assumptions`, `token_compatibility_matrix`, `read_only_reentrancy`, `permit2_scan`, `integration_packs_scan`, `composability_scan`), plus `fork_delta` and `zk_provenance`.
- **Artifacts:** `fingerprint.json`, `actors.json`, `value-flow.json`, `attack-surface.json`, `graph-analysis.json`, `visualizations.json`, `erc-compliance.json`, `fork-delta.json`, `skeleton.json` (+ `skeleton.md`), and the composability outputs.
- **Read the skeleton first** — it lists every contract/module and every function/modifier signature with bodies elided, the whole control surface at ~10–20% of the tokens. Open full source only where it points you.

## p2 — Threat modeling · `p2_threat_modeling/`
Reason from the fingerprint to *how the system breaks*: trust boundaries, invariants,
attack trees, and risk-prioritised review lanes.
- **Tools:** `trust_boundaries`, `boundary_analysis`, `environment_audit`, `threat_tooling`, `spec_reconstruction`, `review_planning`, `threat_outputs`, `adversary_hypotheses`, `checklist`, `vm_semantic_diff`, `state_machine_analysis`, `message_lifecycle_analysis`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `cross_chain_code_scan`, `assumption_liveness_analysis`, `scenario_harness_generator`.
- **Artifacts:** `threat-model.json` (the consolidation target for trust boundaries, boundary analysis, environment audit, threat tooling, review planning, and threat outputs), `invariants.json`, `checklist.json`, `adversary-hypotheses.json`, plus the conditional cross-chain / state-machine outputs.

## p3 — Automated triage · `p3_automated_triage/`
Run the static analyzers + **55 source-level `*_scan` detectors**, fold everything into
`static-analysis.json`, then dedup / cross-reference / FP-classify into a prioritised queue.
- **Tools:** `standard_static_analyzers`, `scan_all` (runs the curated zero-FP vulnerability passes; the hygiene passes `code-hygiene-scan`/`process-defect-scan` and `vyper-scan` stay standalone), `reentrancy` (pass), `known_exploit_matching`, `coverage_analysis`, `triage_workflow`, plus the 55 individual `*_scan` producers (see [detectors.md](detectors.md)).
- **Artifacts:** `static-analysis.json`, `triage.json` (+ `triage-summary.md`), `coverage-analysis.json`, `known-exploit-matches.json`.
- Under MCP phase gating, `set_phase("p3")` keeps the orchestration tools + `scan_all` visible; the individual scanners live in `p3-scan:{core,erc,aa,crypto}` sub-groups you opt into for a targeted re-run.

## p4 — Manual review · `p4_manual_review/`
The core auditing work: read the prioritised loci, verify each invariant by hand, hunt
business-logic and composition bugs, and record findings.
- **Tools:** `review_prep`, `review_workspace`, `async_composition`, `lifecycle_review`, `business_logic_review`, and the finding recorders `add_finding` / `add_suspicious_site` / `promote_to_exploit_candidate` / `add_untested_invariant` (+ the `prepare_/apply_finding_proposals` bridge).
- **Artifacts:** `review-prep.json`, `review-workspace.json`, `findings.json`, `suspicious-sites.json`, `exploit-candidates.json`, `untested-invariants.json`, and the lane outputs.
- The review plan comes from p2's `review_planning`.

## p5 — Dynamic analysis · `p5_dynamic_analysis/`
Turn the discovered invariants into runnable harnesses, drive the fuzzers/provers, and
triage counterexamples.
- **Tools:** `test_prep`, `test_workspace`, `test_results`, `gen_invariants` (emits a runnable Foundry invariant suite), `halmos_check`, `certora_prep`, `scribble_arm`, `smtcheck`, `formal_verify`, `mutation_test`, `gas_dos_test`, `incentive_sim`, `fork_test`.
- **Artifacts:** `test-prep.json`, `test-workspace.json`, `test-results.json`, plus formal/mutation/gas/fork/incentive outputs.

## p6 — Exploit development · `p6_exploit_development/`
Turn confirmed/dynamic findings into compiling, running PoCs and judge economic viability.
- **Tools:** `exploit_prep` (Foundry PoC scaffolds), `exploit_validation`, `exploit_chains`, `validated_findings`, `economic_modeling`, `economic_attack_paths`, `profitability_ledger` (+ the `prepare_/apply_author_fields` bridge).
- **Artifacts:** `exploit-prep.json`, `exploit-validation.json`, `exploit-chains.json`, `validated-findings.json`, `economic-modeling.json`, `profitability-ledger.json`, `economic-attack-paths.json`.

## p7 — Severity triage · `p7_severity_triage/`
Calibrate each confirmed finding to a defensible, consistent severity. See [severity-model.md](severity-model.md).
- **Tools:** `severity_prep`, `severity_calibration`, `severity_triage` (+ the `prepare_/apply_severity_decisions` bridge).
- **Artifacts:** `severity-prep.json`, `severity-calibration.json`, `triaged-findings.json`.

## p8 — Reporting · `p8_reporting/`
Assemble the client-ready report. See [reporting.md](reporting.md).
- **Tools:** `report_prep`, `report_validation`, `report_write` (`--html`/`--view`/`--theme` for a themed HTML report), `coverage_dashboard`, `disclosure` (+ the `prepare_/apply_report_writeups` bridge).
- **Artifacts:** `report-prep.json`, `report-validation.json`, `report.json` (+ rendered `report.md`/`report.html`), `coverage.json`, `disclosure.json`. Outward-facing output is scrubbed by the redaction guard.

## p9 — Remediation · `p9_remediation/`
Verify that fixes on a fix-branch resolve each finding's root cause, introduce no
regressions, and are upgrade-safe.
- **Tools:** `remediation_check` (diffs the fix-branch vs the audited baseline), `remediation_review`, `remediation_finalize` (+ the `prepare_/apply_rootcause_verdicts` bridge).
- **Artifacts:** `remediation.json`, `remediation-review.json`.

## p10 — Monitoring · `p10_monitoring/`
Stand up post-deployment monitoring, the incident-response runbook, and continuous
re-audit triggers.
- **Tools:** `monitoring_setup`, `monitor_scaffold` (emits runnable Forta/Defender/Tenderly/CI scaffolds + the IR runbook), `monitor_finalize`, `reaudit_delta`.
- **Artifacts:** `monitoring.json`, `reaudit-delta.json`, plus a `scaffolds/` directory.
- Phase 10 is a loop: every upgrade and incident re-enters it; a value-flow or upgrade-model change re-enters Phase 0.
