# Phase 3 — Automated Triage (Soroban)

Paste the prompt below into VS Code Agent mode to run automated triage on a Soroban/Stellar Rust target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 3 (Automated Triage) on the Soroban repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 3 artifacts are written to: {output_dir}/p3_triage/

### Step 1: Static Analysis
Run standard_static_analyzers.
Read audit://static-analysis.json. For Soroban this dispatches:
- `cargo clippy --workspace --all-targets` — lints: missing `require_auth` patterns, unreachable code, unused results
- `cargo audit` — CVE scan against advisory database for all workspace dependencies
- Semgrep with Rust / Soroban rule sets — custom patterns for auth, panic, storage TTL, integer overflow
- Custom audit-core pattern matching — Soroban-specific bug-class rules (see pattern list below)
- Visualization re-run — call graphs and trait diagrams if not already present in `visualizations.json`

Do NOT run: Slither, Aderyn, sol2uml, forge, hardhat, solhint — these are EVM-only tools.

Use llm=True if LLM_BACKEND is configured — enhances pattern classification for Rust semantics.

Summarize raw findings count by severity and source (clippy / cargo-audit / semgrep / custom).

### Step 2: Triage Workflow
Run triage_workflow.
Read audit://triage.json. The pipeline:
1. Sorts findings by severity and confidence
2. Deduplicates across clippy / semgrep / custom pattern sources
3. Cross-references against threat-model risk clusters from Phase 2
4. Runs FP classification to filter likely false positives (Rust-aware rules)
5. Produces a triaged finding set: confirmed / suspicious / dismissed

Use llm=True if LLM_BACKEND is configured — improves FP classification for Soroban idioms.

For each finding, verify:
- Is the risk cluster assignment correct? (auth-bypass, upgrade-capture, panic-DoS, storage-expiry, cross-contract-trust, invariant-violation, SEP-drift)
- Does the `require_auth` classification make sense? (not all missing-auth patterns are exploitable)
- Are panic/unwrap findings in test-only code paths being correctly dismissed?
- Are findings in `#[cfg(test)]` blocks dismissed automatically?

### Step 3: Coverage Analysis
Run coverage_analysis.
Read audit://coverage-analysis.json. For Soroban this reads the cargo-tarpaulin output collected in Phase 1:
- Line coverage per crate and per `pub fn` entry point
- Zero-coverage `pub fn`s — any public function with 0% coverage is a high-risk manual review target
- Missing test categories:
  - No negative tests for `require_auth` on privileged functions
  - No tests for zero-amount / max-amount / self-transfer edge cases on token ops
  - No tests for storage TTL expiry scenario
  - No tests for integer overflow / boundary inputs

Cross-reference coverage gaps against triage results:
- Findings in zero-coverage `pub fn`s → promote to "confirmed" if currently "suspicious"
- Auth-bypass findings on `pub fn`s with >80% coverage → higher confidence (tests exercise the function but miss the auth path)

### Summary
Present the triage results:
1. **Finding Distribution:** N confirmed, N suspicious, N dismissed (with source breakdown by clippy / cargo-audit / semgrep / custom)
2. **Risk Cluster Mapping:** Which clusters from Phase 2 have the most findings?
3. **Coverage Gaps:** Which `pub fn` entry points have 0% coverage? Which crates are under-tested?
4. **Promoted Findings:** Any findings promoted due to coverage gaps or risk cluster correlation
5. **Top Findings:** Ranked by severity × confidence × risk cluster priority — list all confirmed findings and top suspicious ones

Recommend proceeding to Phase 4 (Manual Review). Highlight which findings and contracts need the most manual attention.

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
| `standard_static_analyzers` | 3.1 | cargo clippy + cargo audit + Semgrep Rust + custom Soroban patterns + viz re-run | `static-analysis.json` |
| `triage_workflow` | 3.2 | Sort → dedup → cross-reference → FP classify → output | `triage.json` |
| `coverage_analysis` | 3.3 | Reads cargo-tarpaulin output from Phase 1, identifies zero-coverage entry points | `coverage-analysis.json` |

**Not applicable for Soroban:** forge coverage, hardhat coverage, Gambit mutation testing, Aderyn, Slither, bytecode EVM analysis — these are EVM-specific.

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter |
| `audit://fingerprint.json` | Phase 1 | Protocol category, framework dispatch |
| `audit://test-scan.json` | Phase 1 | cargo-tarpaulin coverage baseline |
| `audit://threat-model.json` | Phase 2 | Risk clusters for cross-referencing |
| `audit://invariants.json` | Phase 2 | Invariant violations boost finding confidence |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://static-analysis.json` | Raw findings from clippy, cargo-audit, semgrep, custom patterns |
| `audit://triage.json` | Triaged findings: confirmed / suspicious / dismissed |
| `audit://coverage-analysis.json` | Coverage gaps per crate and `pub fn`; zero-coverage entry points |

---

## Soroban Custom Pattern Rules

These patterns are checked by the custom pattern-matching engine. Each maps to a risk cluster from Phase 2.

| Pattern | Cluster | Severity |
|---------|---------|---------|
| `pub fn` with no `require_auth` call in body that writes to storage | Auth bypass | Critical |
| `update_current_contract_wasm` with no preceding `require_auth` | Upgrade capture | Critical |
| `invoke_contract` where callee address comes from function arguments | Cross-contract trust | High |
| `.unwrap()` or `.expect()` outside `#[cfg(test)]` | Panic / DoS | High |
| `.persistent().set(` with no corresponding `extend_ttl` in any code path | Storage expiry | High |
| Arithmetic on user-supplied `i128` / `u128` without bounds check | Panic / DoS | High |
| `env.ledger().timestamp()` used in a comparison without a staleness bound | Invariant violation | Medium |
| SEP-41 `transfer` or `transfer_from` with no zero-amount guard | SEP compliance drift | Medium |
| `#[contractimpl]` function accepting an `Address` arg with no auth on that address | Auth bypass | Medium |
| Initializer function (`initialize`, `init`, `setup`) writing to storage without idempotency guard | Init replay | Medium |
| `soroban-sdk` feature `testutils` enabled in non-dev profile | Misconfiguration | Medium |
| Storage key written with `.temporary().set(` where semantics require persistence | Storage type misuse | Medium |

---

## Never Auto-Dismiss

These finding types must always be reviewed manually, even if the FP classifier flags them:

- Any `pub fn` with no `require_auth` that writes to ledger storage or calls a token client
- `update_current_contract_wasm` without auth (even if the FP classifier says "guarded by modifier")
- `.unwrap()` or `panic!` in a code path reachable from a public entry point (even in helper functions)
- `invoke_contract` where callee is a parameter — regardless of surrounding logic
- Persistent storage key with no `extend_ttl` anywhere in the codebase for that key
- Initializer callable more than once (no `is_initialized` storage guard or equivalent)
- `cargo audit` CVEs with `cvss >= 7.0` in any direct dependency

---

## FP Classification Rules (Soroban-specific)

| Pattern | FP Condition | Action |
|---------|-------------|--------|
| Missing `require_auth` | Function is `view`-only (no storage writes, no transfers) | Dismiss |
| Missing `require_auth` | Auth is delegated to an inner helper that does call `require_auth` — confirmed by call graph | Suspicious (verify helper) |
| `.unwrap()` | Appears only inside `#[cfg(test)]` block | Dismiss |
| `.unwrap()` | On a `Result` that can only fail if the environment is broken (e.g., `env.storage().persistent().get::<_, i128>(...)`) and storage was set by this contract | Suspicious (verify invariant) |
| `invoke_contract` with argument callee | Callee is loaded from admin-controlled storage (not from function args) | Suspicious (verify storage key auth) |
| `extend_ttl` missing | Key is instance storage (auto-extended with contract) | Dismiss |
| `extend_ttl` missing | Key is temporary storage (intentionally ephemeral) | Dismiss |
| Arithmetic panic | Operation uses `checked_add` / `checked_mul` family | Dismiss |

---

## Coverage-Adjusted Triage

| `pub fn` Coverage | Triage Adjustment |
|------------------|-------------------|
| 0% line coverage | Promote one level (suspicious → confirmed) |
| <30% line coverage | Flag as "under-tested — verify manually" |
| >80% line coverage | Higher confidence in the finding (tests exercise the function but miss the bug) |
| No negative test for `require_auth` | Flag as "auth path untested" regardless of overall line coverage |

---

## Risk Cluster → Review Lane Mapping

Use this mapping when recommending Phase 4 manual review priorities:

| Risk Cluster | Primary Lane | Guidance |
|-------------|-------------|---------|
| Auth bypass | Auth & access control | Trace every confirmed auth-bypass finding to its `pub fn` caller chain |
| Upgrade capture | Upgrade control | Inspect all auth gates on `update_current_contract_wasm`; check multi-sig patterns |
| Cross-contract trust | Cross-contract interactions | Trace every `invoke_contract` to verify callee is validated and return value is checked |
| Panic / DoS | Robustness | Enumerate reachable `.unwrap()` paths from each `pub fn` entry point |
| Storage expiry | State management | Map all persistent keys and verify `extend_ttl` call coverage |
| Invariant violation | Business logic | Test arithmetic edge cases from Phase 2 hypotheses |
| SEP compliance drift | Protocol conformance | Test edge cases against the SEP spec table |
| Init replay | Lifecycle | Verify initializer guard and behavior after WASM upgrade |

