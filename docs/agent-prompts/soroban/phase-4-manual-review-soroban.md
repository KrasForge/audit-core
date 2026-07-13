# Phase 4 — Manual Review (Soroban)

Paste the prompt below into VS Code Agent mode to run manual review preparation and conduct findings collection on a Soroban/Stellar Rust target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 4 (Manual Review) on the Soroban repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 4 artifacts are written to: {output_dir}/p4_manual_review/

### Step 1: Review Prep (Automated)
Run review_prep with fingerprint={"framework": "soroban"}.
Read audit://review-prep.json. For Soroban this identifies:
- SEP-41 transfer sites: token::Client.transfer, token::Client.transfer_from, token::Client.burn, token::Client.mint, env.invoke_contract — all locations where value moves
- Auth surface: every `pub fn` entry point scanned for `require_auth()` — which functions have it, which do not, and which Address parameters are authenticated
- WASM upgrade safety: `env.deployer().update_current_contract_wasm(...)` calls checked for an auth gate immediately upstream
- cargo audit CVEs: advisory-database scan for all Cargo.lock dependencies

Do NOT run: Slither, Aderyn, gas pattern scan, delegatecall analysis, selfdestruct checks — these are EVM-only.

Present the prioritized review targets, grouped by the review lanes from Phase 2 (auth-bypass, upgrade-capture, panic-DoS, storage-expiry, cross-contract-trust, invariant-violation, SEP-drift, init-replay).

### Step 2: Review Workspace (Semi-Automated)
Run review_workspace with fingerprint={"framework": "soroban"}.
Read audit://review-workspace.json. For Soroban this generates:
- Accounting equations: relationships involving i128/u128 storage variables — e.g., `token.balance(contract) == sum(deposits) - sum(withdrawals)`; all value is tracked via SEP-41 token balances in ledger storage, not ETH custody
- Diff targets: if a base branch exists, which `pub fn` entry points changed and their risk assessment
- Cross-contract ordering risk: can a sequence of cross-contract calls via `env.invoke_contract` be manipulated by an adversary controlling call order?
- Oracle staleness surface: is `env.ledger().timestamp()` used in comparisons without a staleness bound?
- Fuzz scaffolds: proptest-based Rust starter scaffolds targeting high-risk `pub fn` entry points

MEV surface detection does NOT apply to Soroban — Stellar has no public mempool, no sandwich attacks, no front-running via gas price, and no transaction ordering by fee. Replace MEV review with cross-contract ordering risk and oracle staleness analysis above.

Present the workspace artifacts. I'll use these to guide my manual code review.

### Step 3: Human-in-the-Loop Review
Pause here. Tell the auditor:

> "Review prep and workspace artifacts are ready. Use the tools below to record findings as you manually review the `.rs` source files. Call `add_finding` for confirmed issues, `add_suspicious_site` for anything uncertain, and `add_untested_invariant` for safety properties that lack a test. Tell me when you're done."

Wait for the auditor to complete manual review and signal they are ready to continue.

While the auditor reviews, the following tools are available on demand:

**Record a confirmed finding:**
add_finding(title="...", severity="...", description="...", file="...", line=N, riskCluster="...")

**Record a suspicious code site (not yet confirmed):**
add_suspicious_site(file="...", function="...", reason="...")

**Promote a finding to exploit candidate (ready for Phase 6 PoC):**
promote_to_exploit_candidate(findingId="F-001", title="...", severity="...", attackPath="...")

**Record an untested invariant (should be fuzz-tested in Phase 5):**
add_untested_invariant(description="...", category="...")

Once the auditor signals they are done, read:
- audit://findings.json — all confirmed findings
- audit://suspicious-sites.json — suspicious but unconfirmed sites
- audit://exploit-candidates.json — findings ready for Phase 6 PoC
- audit://untested-invariants.json — invariants to test in Phase 5 with proptest/Kani

Summarize the review output:
1. Total findings by severity
2. Number of suspicious sites pending investigation
3. Exploit candidates ready for Phase 6
4. Untested invariants for Phase 5 fuzzing
5. Coverage of review lanes (which lanes are complete, which need more time)

Recommend proceeding to Phase 5 (Dynamic Analysis) to fuzz untested invariants and probe suspicious sites with proptest, cargo-fuzz, and Kani.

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
| `review_prep` | 4A | SEP-41 transfer sites, auth surface (require_auth), cargo audit CVEs, WASM upgrade check | `review-prep.json` |
| `review_workspace` | 4B | Accounting equations (i128/u128), diff targets, oracle staleness surface, proptest scaffolds | `review-workspace.json` |
| `add_finding` | 4C | Record a manual review finding (auto-generates ID) | `findings.json` |
| `add_suspicious_site` | 4C | Record a suspicious code site for further investigation | `suspicious-sites.json` |
| `promote_to_exploit_candidate` | 4C | Mark a finding as ready for Phase 6 PoC construction | `exploit-candidates.json` |
| `add_untested_invariant` | 4C | Record an invariant with no test coverage for Phase 5 | `untested-invariants.json` |

**Not applicable for Soroban:** Slither, Aderyn, Foundry, Hardhat, MEV surface analysis, gas griefing scan, delegatecall analysis, selfdestruct checks, ERC-20/ERC-721/ERC-4626 specifics — these are EVM-only.

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter |
| `audit://fingerprint.json` | Phase 1 | Framework dispatch (soroban) |
| `audit://value-flow.json` | Phase 1 | Token flow context for review_workspace accounting equations |
| `audit://invariants.json` | Phase 2 | Invariants to verify during review |
| `audit://provenance.json` | Phase 0 | Diff targets if base branch exists |
| `audit://threat-model.json` | Phase 2 | Risk clusters drive lane prioritization |
| `audit://triage.json` | Phase 3 | Confirmed/suspicious findings to verify manually |
| `audit://coverage-analysis.json` | Phase 3 | Zero-coverage `pub fn`s need extra manual attention |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://review-prep.json` | SEP-41 transfer sites, auth surface, cargo audit CVEs, WASM upgrade checks |
| `audit://review-workspace.json` | Accounting equations, diff targets, oracle staleness, proptest scaffolds |
| `audit://findings.json` | All manually confirmed findings with severity and details |
| `audit://suspicious-sites.json` | Code sites flagged for investigation |
| `audit://exploit-candidates.json` | Findings promoted for Phase 6 PoC construction |
| `audit://untested-invariants.json` | Invariants with no test coverage, targeting Phase 5 |

---

## Soroban Review Prep Targets

These are the sites `review_prep` maps for Soroban. Prioritize manual review for all of them.

| Target Category | What Gets Scanned | Risk Cluster |
|----------------|-------------------|-------------|
| `token::Client.*transfer(` | All SEP-41 token transfer call-sites | SEP-drift, invariant-violation |
| `token::Client.*transfer_from(` | Delegated spend paths — verify allowance logic | SEP-drift, auth-bypass |
| `token::Client.*burn(` / `burn_from(` | Token destruction — who authorizes? | Auth-bypass |
| `token::Client.*mint(` | Token minting — admin gate required | Auth-bypass, upgrade-capture |
| `env.invoke_contract(` | Cross-contract calls — is callee address validated? | Cross-contract-trust |
| `pub fn` with no `require_auth` | Every public entry point without auth gate | Auth-bypass |
| `update_current_contract_wasm(` | WASM upgrade — must be admin-only | Upgrade-capture |
| `.persistent().set(` / `.instance().set(` | Storage writes — is caller authenticated upstream? | Auth-bypass, storage-expiry |
| `.temporary().set(` | Temporary storage — should this be persistent? | Storage-expiry |
| `cargo audit` CVEs | Advisory database matches in Cargo.lock dependencies | Dependency risk |

---

## add_finding Parameters

| Parameter | Required | Description |
|-----------|----------|-------------|
| `repo` | Yes | Repository path |
| `title` | Yes | Finding title (concise, descriptive) |
| `severity` | Yes | `critical`, `high`, `medium`, `low`, `info` |
| `description` | Yes | What's wrong, where, why it matters |
| `file` | No | Affected `.rs` file path |
| `line` | No | Affected line number |
| `lane` | No | Review lane this finding belongs to |
| `status` | No | `open` (default), `confirmed`, `disputed` |
| `riskCluster` | No | Risk cluster from Phase 2 threat model |
| `hypothesis` | No | Attack hypothesis this finding validates |
| `needsPoc` | No | Flag for Phase 6 PoC construction |
| `needsFuzz` | No | Flag for Phase 5 proptest/Kani |
| `needsFormal` | No | Flag for Kani formal verification |
| `finding_id` | No | Override auto-generated ID (e.g., `F-001`) |

---

## Review Lane Strategy

Work through review lanes in the order specified by `threat-model.json` (Phase 2). For each lane:

1. **Read the review-prep findings** for that lane's contracts
2. **Check triage results** — are there confirmed/suspicious findings from Phase 3 here?
3. **Review accounting equations** — do the i128/u128 storage balances add up correctly?
4. **Check coverage** — which `pub fn` entry points have zero test coverage?
5. **Manual code review** — trace execution paths in `.rs` files, check edge cases
6. **Record findings** — `add_finding` for confirmed issues, `add_suspicious_site` for maybes
7. **Promote to exploit** — if exploitable, use `promote_to_exploit_candidate`
8. **Note untested invariants** — `add_untested_invariant` for any safety property without a test

---

## Review Lane → Risk Cluster Mapping

| Lane | Risk Cluster | Soroban-Specific Focus |
|------|-------------|----------------------|
| Auth & access control | auth-bypass | Trace every `pub fn` to verify `require_auth()` is called before any ledger write or token transfer |
| Upgrade control | upgrade-capture | Verify all paths to `update_current_contract_wasm` are admin-gated; check multi-sig patterns |
| Cross-contract interactions | cross-contract-trust | Trace every `env.invoke_contract` — is callee loaded from trusted admin storage or passed in by caller? |
| Panic / DoS | panic-DoS | Enumerate reachable `.unwrap()` / `.expect()` / `panic!` paths from each public entry point |
| State management | storage-expiry | Map all persistent keys; verify `extend_ttl` call coverage; check key type correctness (persistent vs. temporary) |
| Business logic | invariant-violation | Test i128/u128 arithmetic edge cases from Phase 2 hypotheses: 0, 1, i128::MAX, i128::MIN+1 |
| Protocol conformance | SEP-drift | Verify transfer/transfer_from/burn/mint signatures match SEP-41 spec; check zero-amount guard |
| Lifecycle | init-replay | Verify initializer writes an `is_initialized` flag to storage and checks it on every call |

---

## Never Auto-Confirm Without Manual Verification

These finding types must always be verified by reading the code, even if the pattern match looks clean:

- Any `pub fn` with no `require_auth` that writes to ledger storage or calls a token client — verify the function is genuinely view-only before dismissing
- `update_current_contract_wasm` without an obvious auth call — check if auth is delegated to an inner helper
- `.unwrap()` or `panic!` in a code path reachable from a public entry point — confirm whether the `Result` can actually fail at runtime
- `env.invoke_contract` where callee address is a function parameter — trace where the caller gets the address from
- Persistent storage key with no `extend_ttl` anywhere in the codebase for that key — confirm the contract does not rely on ledger state surviving past TTL
- Initializer callable more than once — verify the guard logic and what happens to storage on re-initialization
- `cargo audit` CVEs with CVSS ≥ 7.0 in any direct dependency — always read the advisory before dismissing as "unexploitable in this context"

---

## What Makes a Good Soroban Finding

| Quality | Description |
|---------|-------------|
| **Specific** | Exact `.rs` file, function name, line number. Not "might be missing auth somewhere." |
| **Auth trace** | For auth-bypass findings: show the full call chain from the public entry point to the point where `require_auth` is absent or insufficient. |
| **Storage write path** | For storage findings: identify exactly which ledger key is affected (storage type, key expression) and who can reach the write. |
| **Cross-contract chain** | For cross-contract trust findings: trace the `env.invoke_contract` callee address back to its source — argument, admin storage, or hardcoded. |
| **Impact-first** | Lead with what the attacker gains, then explain the mechanism. |
| **Reproducible** | The attack path is clear enough to build a Rust test case or PoC. |
| **Categorized** | Mapped to a risk cluster and review lane. |
| **Actionable** | A developer reading this knows exactly which function to fix and how. |

