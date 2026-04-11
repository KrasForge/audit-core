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
→ Read scope.json and provenance.json. If provenance shows issues, alert me before continuing.

### Phase 1 — Fingerprinting
3. environment_setup — detect compiler, build system, run build + tests
4. surface_scan — classify protocol, detect ERCs, count nSLOC
→ Read fingerprint.json. Use protocolCategory and upgradeModel to route subsequent tools.
5. control_plane_scan — map privileged roles, auth model
6. value_flow_scan — map token flows, custody, fees, MEV exposure
7. dependency_scan — external dependencies and risks
8. test_scan — existing test suite analysis
9. fingerprinting_questions — attack surface lifecycle, timing, encoding
10. forge_coverage or hardhat_coverage — based on detected framework
11. metadata_fingerprint, selector_fingerprint, abi_fingerprint, structural_fingerprint, similarity_fingerprint — advanced fingerprinting
12. doc_recon — previous audits, exploits, spec-drift, git history
13. source_level_arch_viz, storage_layout_viz, bytecode_arch_viz — architecture visualization
14. graph_analysis — parse visualization artifacts, extract structural facts
→ Read all Phase 1 artifacts. Summarize: protocol type, upgrade model, ERCs, nSLOC, key risks, coverage baseline.

### Phase 2 — Threat Modeling
15. trust_boundaries — external calls, privilege, oracles, assembly
16. boundary_analysis — cross-boundary trust paths
17. environment_audit — deployment config, compiler, infra risks
18. threat_tooling — risk clusters, hypotheses, attack trees
19. spec_reconstruction — invariants from code + docs
20. review_planning — lane assignments, ordering
21. threat_outputs — consolidate threat model
→ Read threat-model.json and invariants.json. Identify top 3 risk clusters. These drive all subsequent prioritization.

### Phase 3 — Automated Triage
22. standard_static_analyzers — Slither + Aderyn + custom patterns + bytecode
23. triage_workflow — sort, dedup, cross-reference, FP classification
24. coverage_analysis — line/branch/function coverage gaps
→ Read triage.json and coverage-analysis.json. Cross-reference findings against risk clusters. Promote findings in high-risk areas. Flag coverage gaps in critical contracts.

### Phase 4 — Manual Review Prep
25. review_prep — transfer sites, auth surface, CVEs, upgrade checks
26. review_workspace — accounting equations, diff targets, MEV, fuzz scaffolds
→ Present prioritized review lanes to me. Wait for my input on manual findings before continuing to Phase 5.

### Phase 5 — Dynamic Analysis
27. test_prep — invariant discovery, differential scaffolds
28. test_workspace — handler scaffolds, fuzz campaigns, adversarial mocks
→ Present test plan. After I run tests and confirm results:
29. test_results — aggregate test results

### Phase 6 — Exploit Development
30. exploit_prep — candidates with economics templates
31. exploit_validation — red team checklists, compilation, incentive screens
→ Present exploit candidates. After I validate:
32. validated_findings — assemble validated findings

### Phase 7 — Severity Triage
33. severity_prep — impact pre-fill, confidence scoring
34. severity_calibration — chain detection, condition annotation
35. severity_triage — final severity assignment
→ Present triaged findings for my review.

### Phase 8 — Reporting
36. report_prep — finding IDs, write-ups, template
37. report_validation — hardening, completeness, compliance
38. report_write — executive summary, polished findings

### Phase 9 — Remediation (if fix branch provided)
39. remediation_check — fix verification, deployment readiness

### External MCP Servers
Before starting, run check_external_server_env to see which external servers are available. Use them to enrich the audit:
- github — PR history, commit verification
- etherscan — deployed bytecode cross-reference
- alchemy — live token balances, TVL for economics
- dune — TVL time series, flash loan pool sizes
- duckduckgo — search for related exploits and postmortems
- fetch — retrieve whitepapers and documentation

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
