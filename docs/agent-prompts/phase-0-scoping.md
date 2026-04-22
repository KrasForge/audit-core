# Phase 0 — Scoping

Paste the prompt below into VS Code Agent mode to run scoping on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 0 (Scoping) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 0 artifacts are written to: {output_dir}/p0_scoping/

### Step 1: Scope Recon
Run scope_recon.
Read audit://scope.json. Summarize:
- Framework and build system
- In-scope contracts, total nSLOC
- Detected upgrade model (UUPS, transparent, beacon, diamond, immutable)
- External dependencies and their versions
- Git metadata: branch, commit, remotes

### Step 2: Provenance Check
Run provenance_check.
Read audit://provenance.json. Check for:
- Commit hash mismatch between .git and declared scope
- Modified or unverified vendored dependencies
- Submodule integrity issues
- Build reproducibility: does `forge build` or `hardhat compile` produce deterministic output?

### Step 3: Target Profile
Run target_profile.
Read audit://target-profile.json. Review:
- Auto-detected protocol type and category
- Priority attacker objectives mapped to this protocol type
- Selection criteria for audit focus areas

### Decision Gate
If provenance reveals any of the following, STOP and alert me before continuing:
- Vendored dependency bytecode differs from source
- Submodule pinned to an unexpected commit
- Build output differs from on-chain deployed bytecode (if deployment info provided)
- Git history shows force-pushes or rebases in scope window

If everything is clean, present a scope summary and recommend proceeding to Phase 1 (Fingerprinting).

### External Enrichment (if available)
- Use github MCP to check PR history and recent commits
- Use etherscan MCP to cross-reference deployed bytecode if deployment addresses are known
- Use fetch MCP to retrieve any linked documentation or whitepapers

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

| Tool | Purpose | Output |
|------|---------|--------|
| `scope_recon` | Auto-populate scope from repo: framework, files, deps, upgrade model, git metadata | `scope.json` |
| `provenance_check` | Verify commit integrity, submodules, vendored deps, build reproducibility | `provenance.json` |
| `target_profile` | Build target profile: protocol type, attacker objectives, selection criteria | `target-profile.json` |

---

## Input Artifacts

None — this is the first phase.

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://scope.json` | Framework, in-scope files, dependencies, upgrade model, git metadata |
| `audit://provenance.json` | Commit verification, submodule integrity, build reproducibility |
| `audit://target-profile.json` | Protocol type, attacker objectives, selection criteria |

---

## What To Look For

**scope.json:**
- Is the in-scope file list complete? Cross-check against any provided scope document.
- Is the upgrade model correctly detected? Misclassification here cascades through the entire pipeline.
- Are all dependencies captured? Missing deps mean missing attack surface.

**provenance.json:**
- Any `FAIL` status items are potential supply chain issues.
- Vendored deps that differ from their registry versions could be backdoored or customized — both require investigation.
- Build non-reproducibility may indicate hidden compilation flags or optimizer differences.

---

## Common Issues

1. **Monorepo with multiple projects:** Specify the subdirectory in the repo path to avoid scanning unrelated code.
2. **Missing build artifacts:** If the project hasn't been built yet, `scope_recon` will attempt to build it. If build fails, fix the build before continuing — fingerprinting depends on compiled artifacts.
3. **Private dependencies:** If the project uses private npm/git packages, ensure credentials are available in the environment before running.
