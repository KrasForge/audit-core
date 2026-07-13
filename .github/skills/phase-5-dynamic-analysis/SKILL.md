---
name: phase-5-dynamic-analysis
description: Paste the prompt below into VS Code Agent mode to run dynamic analysis (fuzzing, invariant testing) on a target repository. Fill in the repo path on the first line. | Tool | Sub-Phase | Purpose | Output |
---

# Phase 5 — Dynamic Analysis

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
# Phase 5 — Dynamic Analysis

Paste the prompt below into VS Code Agent mode to run dynamic analysis (fuzzing, invariant testing) on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 5 (Dynamic Analysis) on the repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 5 artifacts are written to: {output_dir}/p5_dynamic_analysis/

### Step 1: Test Prep (Automated)
Run test_prep.
Read audit://test-prep.json. This analyzes:
- Existing test suite: what's tested, what's missing, quality assessment
- Invariant discovery: protocol invariants that should be fuzz-tested
- Differential test scaffolds: contracts with similar logic that can be tested against each other

Summarize:
- How many existing tests? What's the quality baseline?
- Which invariants from Phase 2 (invariants.json) have no corresponding test?
- Which untested invariants from Phase 4 (untested-invariants.json) need fuzz campaigns?
- Are there scenario harnesses from Phase 2 (scenario-harnesses.json) ready to integrate?

### Step 2: Test Workspace (Semi-Automated)
Run test_workspace.
Read audit://test-workspace.json. This generates:
- Handler scaffolds: Foundry/Hardhat invariant test handlers for key protocol operations
- Fuzz campaign configurations: target functions, input ranges, iteration counts
- Adversarial mock contracts: simulated attackers, malicious tokens, re-entrant callbacks

Present the generated test artifacts. Review:
- Are the handler functions targeting the right operations?
- Are fuzz input ranges appropriate? (e.g., amounts should cover dust and max uint)
- Do adversarial mocks cover the attack scenarios from Phase 2?

### Step 3: Human-in-the-Loop Testing
THIS IS A MANUAL PHASE. Wait for my input.

I will:
1. Review and refine the generated fuzz tests
2. Run fuzz campaigns (forge test, hardhat test, or custom scripts)
3. Analyze failures and determine which represent real vulnerabilities
4. Feed results back

### Step 4: Collect Results
After I confirm test results are ready:
Run test_results.
Read audit://test-results.json. This aggregates:
- Test pass/fail summary across all test suites
- Invariant violations found during fuzzing
- Coverage improvement from new tests
- New findings discovered through dynamic analysis

Summarize:
1. **Invariant Violations:** Which invariants broke? What inputs triggered the break?
2. **New Findings:** Bugs found through fuzzing that weren't caught by static analysis
3. **Coverage Delta:** How much did coverage improve from the new fuzz tests?
4. **Suspicious Sites Resolved:** Did any Phase 4 suspicious sites get confirmed or dismissed?
5. **Exploit Candidates:** Any new findings that should be promoted for Phase 6 PoC

Recommend proceeding to Phase 6 (Exploit Development) with the combined finding set from Phase 4 + Phase 5.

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
| `test_prep` | 5A | Existing suite analysis, invariant discovery, differential scaffolds | `test-prep.json` |
| `test_workspace` | 5B | Handler scaffolds, fuzz campaigns, adversarial mocks | `test-workspace.json` |
| `test_results` | 5C | Collect and aggregate test results from all lanes | `test-results.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter |
| `audit://fingerprint.json` | Phase 1 | Framework detection → Foundry vs Hardhat test generation |
| `audit://provenance.json` | Phase 0 | Base branch for differential testing |
| `audit://invariants.json` | Phase 2 | Invariants to test |
| `audit://threat-model.json` | Phase 2 | Attack scenarios to simulate |
| `audit://findings.json` | Phase 4 | Findings to reproduce and extend |
| `audit://untested-invariants.json` | Phase 4 | Invariants flagged during review |
| `audit://suspicious-sites.json` | Phase 4 | Sites to probe with targeted fuzzing |
| `audit://scenario-harnesses.json` | Phase 2 | Generated test harnesses from threat modeling |
| `audit://known-exploit-matches.json` | Phase 3 | Historical exploit patterns to reproduce |
| `audit://erc-compliance.json` | Phase 1 | ERC compliance issues to test |
| `audit://token-compatibility.json` | Phase 1 | Weird-token scenarios to simulate |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://test-prep.json` | Test suite analysis, invariant gaps, differential targets |
| `audit://test-workspace.json` | Generated fuzz tests, handlers, adversarial mocks |
| `audit://test-results.json` | Aggregated results: pass/fail, invariant violations, coverage delta |

---

## Fuzz Campaign Types

### Invariant Fuzzing
Tests protocol-level safety properties across random inputs:
- **Accounting invariants:** `totalAssets() == sum(deposits) - sum(withdrawals)`
- **Access control invariants:** `Only authorized roles can call restricted functions`
- **Conservation invariants:** `Token balances before == token balances after (minus fees)`
- **Monotonicity invariants:** `Share price never decreases (excluding legitimate fees)`

### Differential Fuzzing
Compares two implementations of the same logic:
- Original vs. optimized version
- Solidity vs. assembly implementation
- Pre-upgrade vs. post-upgrade behavior
- Protocol fork vs. its upstream

### Stateful Fuzzing
Sequences of random operations that maintain valid protocol state:
- Deposit → borrow → repay → withdraw (lending)
- Deposit → earn yield → withdraw (vault)
- Swap → add liquidity → swap → remove liquidity (AMM)
- Propose → vote → queue → execute (governance)

### Adversarial Mocking
Simulated malicious actors:
- Re-entrant callback contracts
- Fee-on-transfer / rebasing token mocks
- Malicious oracle returning extreme values
- Front-running bots (transaction ordering attacks)

---

## Protocol-Specific Test Focus

| Category | Priority Test Targets |
|----------|----------------------|
| **Vault / ERC-4626** | Share price monotonicity, inflation attack (first depositor), preview accuracy across ranges, fee-on-transfer token handling |
| **Lending / CDP** | Liquidation threshold boundaries, interest accrual precision, flash loan + borrow atomicity, oracle staleness handling |
| **Bridge / Messaging** | Message replay attempts, nonce gap handling, finality delay simulation, cross-chain call ordering |
| **AMM / DEX** | Sandwich attack simulation, slippage bounds, LP share math across extreme reserves, donation attack |
| **Governance / Timelock** | Flash loan voting, timelock delay enforcement, proposal cancellation edge cases, vote delegation |


```

## Notes
- Ensure audit-core MCP server is running and accessible
- Check that required build dependencies are installed for the target repository
- Monitor tool execution for any errors or timeouts

## Troubleshooting
- If tools fail, verify the target repository is readable and buildable
- Check that output directory has write permissions
- Review Phase 0 scoping results if dependencies or build issues are detected
