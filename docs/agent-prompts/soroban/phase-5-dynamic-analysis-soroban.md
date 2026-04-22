# Phase 5 — Dynamic Analysis (Soroban)

Paste the prompt below into VS Code Agent mode to run dynamic analysis (fuzzing, invariant testing, formal verification) on a Soroban/Stellar Rust target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 5 (Dynamic Analysis) on the Soroban repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 5 artifacts are written to: {output_dir}/p5_dynamic_analysis/

### Step 1: Test Prep (Automated)
Run test_prep with fingerprint={"framework": "soroban"}.
Read audit://test-prep.json. For Soroban this:
- Runs `cargo test --all` to establish a baseline test result (parse_cargo_test_output)
- Runs Kani model checker (`kani --output-format json`) if available — bounded model checking for memory safety and arithmetic invariants
- Generates a SEP-41 differential test scaffold if `ercsDetected` contains `SEP-41` (tests protocol conformance against the spec)

Summarize:
- How many existing cargo tests pass / fail / are ignored?
- Which invariants from Phase 2 (invariants.json) have no corresponding test?
- Which untested invariants from Phase 4 (untested-invariants.json) need proptest / Kani campaigns?
- Are any `pub fn` entry points entirely absent from the test suite?

Do NOT run: forge test, hardhat test, Echidna, Medusa, Gambit — these are EVM-only tools.

### Step 2: Test Workspace (Semi-Automated)
Run test_workspace with fingerprint={"framework": "soroban"}.
Read audit://test-workspace.json. For Soroban this generates:
- **Proptest handler scaffolds:** one `handler_{crate}_proptest.rs` per crate — `proptest! { #[test] fn prop_{fn}(...) }` blocks for each public entry point, testing random i128/Address/bool inputs
- **Fuzz campaign configurations:**
  - `proptest` — always generated; random-input property tests for every `pub fn`
  - `cargo-fuzz` — generated if `cargo-fuzz` is available; byte-level corpus fuzzing
- **Soroban adversarial mocks:**
  - `mock-sep41-token.rs` — SEP-41 `#[contract]` struct with a configurable fee-on-transfer variant; tests whether the protocol correctly handles tokens that deduct fees during transfer
  - `mock-soroban-oracle.rs` — price oracle `#[contract]` struct with a `set_stale_price` method; tests whether the protocol correctly rejects stale oracle data

Review the generated scaffolds:
- Are `proptest` input strategies using appropriate ranges for i128 amounts? (0, 1, i128::MAX, negative bounds)
- Do the adversarial mocks cover the attack scenarios from Phase 2?
- Are the `mock-sep41-token` fee rates parameterized so they can be swept?

### Step 3: Human-in-the-Loop Testing
Pause here. Tell the auditor:

> "Proptest scaffolds and adversarial mocks are ready in the test workspace. Complete the steps below, then tell me when test results are saved and you're ready for Step 4."

Wait for the auditor to complete the campaigns and signal they are ready to continue.

**Auditor actions:**
1. Review and refine the generated proptest scaffolds in the output directory
2. Run the baseline suite and save stdout for auto-collection:
   ```sh
   cargo test --all 2>&1 | tee outputs/<target>/cargo-test-baseline.txt
   ```
3. Run proptest campaigns:
   ```sh
   cargo test -- --test-threads=1 proptest 2>&1 | tee outputs/<target>/proptest-results.txt
   ```
4. Run Kani harnesses if available:
   ```sh
   kani --output-format json 2>&1 | tee outputs/<target>/kani-results.json
   ```
5. Deploy adversarial mocks (`mock-sep41-token`, `mock-soroban-oracle`) and run targeted tests against them
6. Analyze failures — note which represent real vulnerabilities vs. test-environment artefacts

**Important:** All `.txt` and `.json` files saved to the output directory are picked up automatically by `test_results` in Step 4. The parser detects cargo test format by looking for `test result: ok.` / `FAILED` / `ignored` lines.

### Step 4: Collect Results
After I confirm test results are ready:
Run test_results with fingerprint={"framework": "soroban"}.
Read audit://test-results.json. For Soroban this:
- Scans the output directory for `.txt` files (cargo test stdout) and `.json` files (Kani output)
- Parses cargo test output via parse_cargo_test_output — extracts pass/fail/ignore counts and failure details
- Auto-scans the `tests/` directory for additional test modules
- Aggregates invariant violations, arithmetic panics, and auth-rejection failures

Summarize:
1. **Invariant Violations:** Which invariants broke? What inputs triggered the break?
2. **New Findings:** Bugs found through fuzzing that weren't caught by static analysis in Phase 3
3. **Coverage Delta:** How much did coverage improve from the new proptest suites?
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
| `test_prep` | 5A | `cargo test` baseline, Kani invariant discovery, SEP-41 differential scaffold | `test-prep.json` |
| `test_workspace` | 5B | Proptest handler scaffolds, cargo-fuzz / proptest campaign configs, Soroban adversarial mocks | `test-workspace.json` |
| `test_results` | 5C | Collect `.txt` / `.json` results, auto-scan `tests/`, parse cargo test output | `test-results.json` |

**Not applicable for Soroban:** Echidna, Medusa, Foundry invariant tests, forge coverage, Gambit mutation testing, Hardhat, ERC-4626 differential tests — these are EVM-only.

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | Scope filter |
| `audit://fingerprint.json` | Phase 1 | Framework detection → Soroban code paths, SEP-41 detection |
| `audit://provenance.json` | Phase 0 | Base branch for differential testing |
| `audit://invariants.json` | Phase 2 | Invariants to test with proptest / Kani |
| `audit://threat-model.json` | Phase 2 | Attack scenarios to simulate with adversarial mocks |
| `audit://findings.json` | Phase 4 | Findings to reproduce and extend via targeted tests |
| `audit://untested-invariants.json` | Phase 4 | Invariants flagged during manual review |
| `audit://suspicious-sites.json` | Phase 4 | Sites to probe with targeted proptest campaigns |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://test-prep.json` | cargo test baseline, Kani results, invariant gaps, SEP-41 differential targets |
| `audit://test-workspace.json` | Generated proptest scaffolds, campaign configs, adversarial mock Rust source |
| `audit://test-results.json` | Aggregated results: cargo test pass/fail, invariant violations, Kani proof outcomes, coverage delta |

---

## Soroban Fuzz Campaign Types

| Type | Tool | When Used | What It Tests |
|------|------|-----------|---------------|
| **Property testing** | `proptest` | Always generated | Random i128/Address/bool inputs to every `pub fn`; verifies no panic and result consistency |
| **Corpus fuzzing** | `cargo-fuzz` | When `cargo-fuzz` is available | Byte-level mutation of inputs; finds panics, memory issues, and unexpected paths |
| **Formal verification** | `kani` | When `kani` is installed | Bounded model checking for memory safety, absence of arithmetic overflow, and custom `#[kani::proof]` harnesses |
| **Adversarial mock testing** | `mock-sep41-token` + `mock-soroban-oracle` | Always for Soroban | Deploys fee-on-transfer token and stale-price oracle; verifies protocol handles adversarial external contracts |

---

## Adversarial Mock Details

### `mock-sep41-token.rs`
A Soroban `#[contract]` implementing the SEP-41 token interface with an adversarial fee-on-transfer variant.

| Method | Behavior |
|--------|----------|
| Standard `transfer(from, to, amount)` | Normal transfer |
| `set_fee_bps(admin, fee)` | Admin sets fee rate in basis points |
| Fee-on-transfer `transfer(from, to, amount)` | Transfers `amount - fee` to recipient, keeps fee in contract — tests whether calling contract accounts for the delta |

**Test focus:** Does the protocol recompute balance after transfer (checking actual delta) or assume `amount` was received in full? Failure → invariant-violation / SEP-drift finding.

### `mock-soroban-oracle.rs`
A Soroban `#[contract]` implementing a price feed interface with a stale-price injection method.

| Method | Behavior |
|--------|----------|
| `set_price(admin, asset, price)` | Sets current price with current ledger timestamp |
| `set_stale_price(admin, asset, price)` | Sets price with a timestamp in the past (simulates oracle outage) |
| `get_price(asset)` | Returns `(price, timestamp)` |

**Test focus:** Does the protocol check `ledger().timestamp() - oracle_timestamp <= max_staleness`? And what happens when the staleness check fails — does an adequate error path exist, or does the contract continue with an outdated price? Failure → invariant-violation finding.

---

## Protocol-Specific Soroban Test Focus

| Category | Priority Test Scenarios |
|----------|------------------------|
| **SEP-41 tokens** | Zero-amount transfer rejection; self-transfer (from == to); `transfer_from` allowance boundary (exact, over, zero); fee-on-transfer mock interaction — does protocol detect balance delta? |
| **Storage TTL** | `extend_ttl` is called for all persistent keys before they expire; TTL expiry simulation — what happens when a key expires mid-operation? |
| **Ledger timestamp** | Oracle staleness: `ledger().timestamp()` compared to stored price timestamp; test with stale mock oracle; test with timestamp at exactly the staleness bound |
| **Init replay** | Call initializer (`initialize`, `init`, `setup`) twice — verify the second call is rejected; verify rejection happens via storage guard, not just caller check |
| **Arithmetic bounds** | Supply i128 boundary inputs: 0, 1, -1, i128::MAX, i128::MIN, i128::MAX-1; verify no arithmetic panic; verify checked arithmetic is used for user-supplied amounts |
| **`require_auth` negative tests** | Call every privileged `pub fn` without `require_auth` — expect `Error::WasmVm` / auth-failure; call with wrong address — verify rejection |
| **Cross-contract trust** | Call `env.invoke_contract` with adversarial callee address; verify callee is validated against admin-controlled storage before use |
| **Upgrade safety** | Attempt `update_current_contract_wasm` from non-admin address; verify rejection; test WASM hash validation if present |

