---
name: start-audit
description: Copy the prompt below into VS Code Agent mode chat to run a full audit pipeline on a target repository. Fill in the repo path on the first line.
---


# Start Audit — User Prompt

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
# Start Audit — User Prompt

Copy the prompt below into VS Code Agent mode chat to run a full audit pipeline on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target

Run a full smart-contract security audit on the repo above using the audit-core MCP tools.

Execute phases 0 through 9 sequentially. After each tool call, read the resulting artifact and summarize key findings before proceeding. Adapt the pipeline based on what you discover — prioritize tools and review lanes according to the protocol category, upgrade model, ERCs detected, and risk cluster distribution.

### Phase 0 — Scoping
1. scope_recon — identify framework, contracts, dependencies, upgrade model
2. provenance_check — verify commit integrity, submodules, build reproducibility
3. target_profile — build target profile: protocol type, attacker objectives, selection criteria
→ Read scope.json, provenance.json, target-profile.json. If provenance shows issues, alert me before continuing.

### Phase 1 — Fingerprinting
4. environment_setup — detect compiler, build system, run build + tests
5. surface_scan — classify protocol, detect ERCs, count nSLOC
→ Read fingerprint.json. Use protocolCategory and upgradeModel to route subsequent tools.
6. control_plane_scan — map privileged roles, auth model
7. value_flow_scan — map token flows, custody, fees, MEV exposure
8. dependency_scan — external dependencies and risks
9. test_scan — existing test suite analysis
10. fingerprinting_questions — attack surface lifecycle, timing, encoding
11. forge_coverage or hardhat_coverage — based on detected framework
12. metadata_fingerprint, selector_fingerprint, abi_fingerprint, structural_fingerprint, similarity_fingerprint — advanced fingerprinting
13. return_value_assumptions — unchecked return values, manipulation-sensitive oracle reads
14. token_compatibility_matrix — per-function weird-token compatibility (fee-on-transfer, rebasing, ERC-777, pausable, blocklist)
15. read_only_reentrancy — view functions returning stale state during callbacks (Curve/Balancer/Euler pattern)
16. erc_compliance — ERC compliance matrix (ERC-4626 rounding, ERC-2612 replay, ERC-4337 validation, ERC-1155 batch)
17. doc_recon — previous audits, exploits, spec-drift, git history
18. source_level_arch_viz, storage_layout_viz, bytecode_arch_viz — architecture visualization
19. storage_layout_diff — diff storage layouts between revisions (if upgradeable)
20. graph_analysis — parse visualization artifacts, extract structural facts
→ Read all Phase 1 artifacts. Summarize: protocol type, upgrade model, ERCs, nSLOC, key risks, coverage baseline, token compatibility, ERC compliance.

### Phase 2 — Threat Modeling
21. trust_boundaries — external calls, privilege, oracles, assembly
22. boundary_analysis — cross-boundary trust paths
23. environment_audit — deployment config, compiler, infra risks
24. threat_tooling — risk clusters, hypotheses, attack trees
25. spec_reconstruction — invariants from code + docs
26. review_planning — lane assignments, ordering
27. threat_outputs — consolidate threat model
→ If bridge/messaging/cross-chain detected, also run:
28. cross_chain_code_scan — cross-chain patterns, config surfaces, OApp features
29. message_lifecycle_analysis — message replay, ordering, duplication edge cases
30. config_interaction_analysis — config surfaces, precedence, era transitions
31. vm_semantic_diff — VM boundary-condition mismatches between chains
32. oapp_integration_misuse_analysis — LayerZero OApp integration misuse (if applicable)
33. assumption_liveness_analysis — weird-condition scenarios, operational failures
→ For any protocol with complex state machines:
34. state_machine_analysis — state enums, transitions, guards, lifecycle risks
→ Generate test harnesses from threat artifacts:
35. scenario_harness_generator — create test harnesses from threat-modeling artifacts
→ Read threat-model.json and invariants.json. Identify top 3 risk clusters. These drive all subsequent prioritization.

### Phase 3 — Automated Triage
36. standard_static_analyzers — Slither + Aderyn + custom patterns + bytecode
37. triage_workflow — sort, dedup, cross-reference, FP classification
38. known_exploit_matching — match against historical DeFi exploits (Euler, Curve, Nomad, Wormhole, etc.)
39. coverage_analysis — line/branch/function coverage gaps
→ Read triage.json, known-exploit-matches.json, and coverage-analysis.json. Cross-reference findings against risk clusters and historical exploits. Promote findings in high-risk areas. Flag coverage gaps in critical contracts.

### Phase 4 — Manual Review Prep
40. review_prep — transfer sites, auth surface, CVEs, upgrade checks
41. review_workspace — accounting equations, diff targets, MEV, fuzz scaffolds
→ Present prioritized review lanes to me. Wait for my input on manual findings before continuing to Phase 5.

### Phase 5 — Dynamic Analysis
42. test_prep — invariant discovery, differential scaffolds
43. test_workspace — handler scaffolds, fuzz campaigns, adversarial mocks
→ Present test plan. After I run tests and confirm results:
44. test_results — aggregate test results

### Phase 6 — Exploit Development
45. exploit_prep — candidates with economics templates
46. exploit_validation — red team checklists, compilation, incentive screens
47. economic_modeling — attack profitability, liquidation cascades, governance cost, MEV sizing, token emission
→ Present exploit candidates. After I validate:
48. validated_findings — assemble validated findings

### Phase 7 — Severity Triage
49. severity_prep — impact pre-fill, confidence scoring
50. severity_calibration — chain detection, condition annotation
51. severity_triage — final severity assignment
→ Present triaged findings for my review.

### Phase 8 — Reporting
52. report_prep — finding IDs, write-ups, template
53. report_validation — hardening, completeness, compliance
54. report_write — executive summary, polished findings

### Phase 9 — Remediation (if fix branch provided)
55. remediation_check — fix verification, deployment readiness

### External MCP Servers
Before starting, run check_external_server_env to see which external servers are available. Use them to enrich the audit:
- github — PR history, commit verification
- etherscan — deployed bytecode cross-reference
- alchemy — live token balances, TVL for economics
- dune — TVL time series, flash loan pool sizes
- duckduckgo — search for related exploits and postmortems
- fetch — retrieve whitepapers and documentation
- tenderly — transaction simulation and trace analysis
- evm — live storage reads, token balances

### Utility
At any point, run list_artifacts to see all pipeline artifacts with their phase, URI, and existence status.

### Rules
- After every tool call, read the artifact and provide a brief summary
- Flag blockers immediately — don't bury them in summaries
- At human-in-the-loop phases (4B, 5C, 6C, 7C, 8C), present your analysis and wait for my input
- If a phase reveals something that changes earlier assumptions, explain what changed and whether to revisit
- Use llm=True on tools that support it (threat_tooling, spec_reconstruction, standard_static_analyzers, triage_workflow, exploit_prep, severity_calibration, report_prep) if LLM_BACKEND is configured
- Never skip a phase without explaining why
- Quantify everything — "3 critical findings" not "several issues"

Start now.
```

---

## Minimal Prompt

For experienced users who don't need step-by-step guidance:

```
Target repo: /path/to/target

Audit the repo above using audit-core MCP tools. Run all phases 0–9 sequentially, read artifacts between steps, adapt based on protocol category and risk clusters. Pause at manual phases (4B, 5C, 6C) for my input. Use external servers if available. Start with check_external_server_env then scope_recon.
```

---

## Single Phase Prompts

Run individual phases when you need to re-run or focus:

### Scoping only
```
Target repo: /path/to/target

Run audit-core scoping on the repo above: scope_recon then provenance_check. Summarize scope.json.
```

### Fingerprinting only
```
Target repo: /path/to/target

Run full audit-core fingerprinting on the repo above: environment_setup, surface_scan, control_plane_scan, value_flow_scan, dependency_scan, test_scan, fingerprinting_questions, forge_coverage, all *_fingerprint tools, doc_recon, all *_viz tools, graph_analysis. Summarize the protocol profile.
```

### Threat modeling only
```
Target repo: /path/to/target

Run audit-core threat modeling on the repo above: trust_boundaries, boundary_analysis, environment_audit, threat_tooling, spec_reconstruction, review_planning, threat_outputs. Identify top risk clusters and invariants.
```

### Static analysis + triage only
```
Target repo: /path/to/target

Run audit-core triage on the repo above: standard_static_analyzers, triage_workflow, coverage_analysis. Cross-reference against threat-model.json risk clusters. Summarize confirmed vs suspicious vs dismissed.
```

### Severity + reporting only
```
Target repo: /path/to/target

Run audit-core severity and reporting on the repo above: severity_prep, severity_calibration, severity_triage, report_prep, report_validation, report_write. Present the final report structure.
```

---

## Output Location

All tools write artifacts to a phase-scoped subdirectory under the output directory. The `output_dir` parameter is optional on every tool call — if omitted, it defaults to `{repo}/audit-output/`.

| Phase | Subdirectory |
|-------|-------------|
| Phase 0 — Scoping | `{output_dir}/p0_scoping/` |
| Phase 1 — Fingerprinting | `{output_dir}/p1_fingerprinting/` |
| Phase 2 — Threat Modeling | `{output_dir}/p2_threat_modeling/` |
| Phase 3 — Automated Triage | `{output_dir}/p3_automated_triage/` |
| Phase 4 — Manual Review | `{output_dir}/p4_manual_review/` |
| Phase 5 — Dynamic Analysis | `{output_dir}/p5_dynamic_analysis/` |
| Phase 6 — Exploit Development | `{output_dir}/p6_exploit_development/` |
| Phase 7 — Severity Triage | `{output_dir}/p7_severity_triage/` |
| Phase 8 — Reporting | `{output_dir}/p8_reporting/` |
| Phase 9 — Remediation | `{output_dir}/p9_remediation/` |

To use a custom output directory, add `Output dir: /custom/output` on the second line of any prompt.

---

## Available Tools (all phases)

The full audit-core MCP server exposes **69 tools** across all phases. For reference, here is the complete inventory:

<details><summary>Full tool inventory (69 tools)</summary>

**Phase 0 — Scoping (3 tools):** `scope_recon`, `provenance_check`, `target_profile`

**Phase 1 — Fingerprinting (24 tools):** `environment_setup`, `surface_scan`, `control_plane_scan`, `value_flow_scan`, `dependency_scan`, `test_scan`, `return_value_assumptions`, `token_compatibility_matrix`, `doc_recon`, `metadata_fingerprint`, `selector_fingerprint`, `abi_fingerprint`, `structural_fingerprint`, `similarity_fingerprint`, `read_only_reentrancy`, `fingerprinting_questions`, `forge_coverage`, `hardhat_coverage`, `source_level_arch_viz`, `storage_layout_viz`, `storage_layout_diff`, `erc_compliance`, `bytecode_arch_viz`, `graph_analysis`

**Phase 2 — Threat Modeling (15 tools):** `trust_boundaries`, `boundary_analysis`, `environment_audit`, `threat_tooling`, `spec_reconstruction`, `review_planning`, `threat_outputs`, `vm_semantic_diff`, `state_machine_analysis`, `message_lifecycle_analysis`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `cross_chain_code_scan`, `assumption_liveness_analysis`, `scenario_harness_generator`

**Phase 3 — Automated Triage (4 tools):** `standard_static_analyzers`, `triage_workflow`, `known_exploit_matching`, `coverage_analysis`

**Phase 4 — Manual Review (6 tools):** `review_prep`, `review_workspace`, `add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`, `add_untested_invariant`

**Phase 5 — Dynamic Analysis (3 tools):** `test_prep`, `test_workspace`, `test_results`

**Phase 6 — Exploit Development (4 tools):** `exploit_prep`, `exploit_validation`, `validated_findings`, `economic_modeling`

**Phase 7 — Severity Triage (3 tools):** `severity_prep`, `severity_calibration`, `severity_triage`

**Phase 8 — Reporting (3 tools):** `report_prep`, `report_validation`, `report_write`

**Phase 9 — Remediation (1 tool):** `remediation_check`

**Utility (3 tools):** `list_artifacts`, `list_external_servers`, `check_external_server_env`

</details>

```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
