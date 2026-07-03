# Phase 2 — Threat Modeling (Soroban)

Paste the prompt below into VS Code Agent mode to run threat modeling on a Soroban/Stellar Rust target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target
Output dir: ./audit-output

Run audit-core Phase 2 (Threat Modeling) on the Soroban repo above.
All tools accept an optional output_dir parameter. Default: {repo}/audit-output/
Phase 2 artifacts are written to: {output_dir}/p2_threat_modeling/

### Step 1: Trust Boundary Mapping
Run trust_boundaries.
Read audit://trust-boundaries.json. Identify:
- Every `require_auth` call-site — which `Address` is being authorized and in which function
- Missing `require_auth` on any `pub fn` that mutates state or transfers value
- `invoke_contract` / `env.invoke_contract` call-sites — can the callee be attacker-controlled?
- `update_current_contract_wasm` — who can call it, is it auth-gated, can it bypass other controls?
- Admin/owner pattern: which storage key holds the admin address, is it settable without auth?
- Cross-contract callback hooks where the contract accepts an address argument and calls back into it

Run boundary_analysis.
Read audit://boundary-analysis.json. Map cross-boundary trust paths:
- Where does caller input flow into a `require_auth`-less state change?
- Where does a cross-contract return value flow into accounting without validation?
- Which `pub fn` entry points lack an auth check on ANY parameter?
- Where do ledger timestamp (`env.ledger().timestamp()`) reads feed into time-lock logic?

### Step 2: Environment & Infrastructure
Run environment_audit.
Read audit://environment-audit.json. Check:
- Soroban SDK version and known CVEs or breaking changes in the version range
- `soroban-sdk` feature flags (e.g., `testutils`) present in non-test builds
- Ledger storage TTL assumptions — does the contract assume data lives forever without `extend_ttl`?
- XLM fee / base-reserve assumptions baked into business logic
- Network-specific behavior: mainnet vs testnet differences in sequence numbers, fee bumps

### Step 3: Risk Clusters & Attack Trees
Run threat_tooling.
Read audit://threat-model.json. Extract Soroban-specific risk clusters:
- **Auth bypass** — missing or bypassable `require_auth` on privileged `pub fn`s
- **Upgrade capture** — unprotected or under-protected `update_current_contract_wasm`
- **Storage expiry** — persistent data silently expiring due to missing `extend_ttl`
- **Panic / DoS** — `.unwrap()`, `.expect()`, `panic!`, or integer overflow (will trap on-ledger)
- **Cross-contract trust** — `invoke_contract` return values used unchecked; callee can be swapped
- **Invariant violation** — arithmetic that breaks protocol invariants (share math, fee accounting)
- **SEP compliance drift** — implementation diverges from the SEP spec in edge cases

For each cluster, construct an attack tree:
- Root: attacker objective (e.g., "steal protocol funds", "freeze contract permanently")
- Children: sub-goals (e.g., "call privileged function without ownership", "fill storage to block TTL extension")
- Leaves: concrete preconditions and on-chain steps

Use llm=True if LLM_BACKEND is configured — this produces richer hypotheses from .rs sources.

### Step 4: Invariant Extraction
Run spec_reconstruction.
Read audit://invariants.json. Catalog Soroban-specific invariants:
- **Auth invariants**: every state-mutating `pub fn` must have a `require_auth` or a documented exception
- **Storage invariants**: all persistent keys written must have a corresponding `extend_ttl` path
- **Arithmetic invariants**: share/token math must not overflow; rounding direction must be consistent
- **SEP invariants**: SEP-41 token interface must handle zero amounts, self-transfers, and allowance edge cases correctly
- **Upgrade invariants**: post-WASM-update storage layout must be compatible with pre-update keys
- **Lifecycle invariants**: initialization must be idempotent or gated so it cannot be called twice

Use llm=True if LLM_BACKEND is configured — this improves extraction from Rustdoc and README specs.

Mark each invariant as: tested / untested / broken (code contradicts the rule).

### Step 5: Review Planning
Run review_planning.
Read audit://review-plan.json. Review the proposed lanes:
- Auth lanes should cover every `pub fn` in scope (not just obviously privileged ones)
- Storage TTL lane should cover all `.persistent().set()` call-sites
- Cross-contract lane should cover every `invoke_contract` and callback pattern
- Upgrade lane covers `update_current_contract_wasm` and any migration logic
- SEP compliance lane covers trait impl completeness and edge-case conformance

### Step 6: Consolidation
Run threat_outputs.
Read audit://threat-model.json (updated). Verify the consolidated model includes:
- All Soroban risk clusters with severity estimates
- All invariants (tested, untested, broken)
- Prioritized attack hypotheses with Soroban-specific prerequisites
- Review lane assignments mapping clusters → `pub fn` entry points

### Summary
Present the threat model:
1. **Top Risk Clusters** — ordered by likelihood × impact; call out any auth-bypass or upgrade-capture risks first
2. **Key Invariants** — the protocol's core safety properties; flag any that are untested or broken
3. **Attack Hypotheses** — most plausible attack scenarios with Soroban-specific prerequisites
4. **Trust Assumptions** — what the protocol assumes (admin is honest, no malicious callee, ledger time is monotone, TTL never expires, etc.)
5. **Review Lanes** — recommended ordering for Phase 4 manual review

Recommend proceeding to Phase 3 (Automated Triage). Highlight which risk clusters should drive triage prioritization.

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
| `trust_boundaries` | 2.1.1 | `require_auth` map, `invoke_contract` sites, WASM upgrade gates | `trust-boundaries.json` |
| `boundary_analysis` | 2.1.2 | Cross-boundary data flows, missing validation paths | `boundary-analysis.json` |
| `environment_audit` | 2.1.3 | SDK version risks, TTL assumptions, XLM fee model | `environment-audit.json` |
| `threat_tooling` | 2.1.4 | Risk clusters, attack trees, attack hypotheses | `threat-model.json` |
| `spec_reconstruction` | 2.3 | Auth/storage/SEP invariants, spec-drift from Rustdoc | `invariants.json` |
| `review_planning` | 2.2 | Review lanes, `pub fn` assignments, risk-ordered queue | `review-plan.json` |
| `threat_outputs` | 2.4 | Consolidated threat model + invariants | `threat-model.json` (updated) |

**Not applicable for Soroban:** EVM-specific threat categories (flash loans, constructor hijacking, `tx.origin`, `delegatecall`, weird-ERC20, EIP-1153 transient storage, L2 sequencer trust).

---

## Input Artifacts

| Artifact | Source |
|----------|--------|
| `audit://fingerprint.json` | Phase 1 — protocol category, SEPs, upgrade model |
| `audit://actors.json` | Phase 1 — `require_auth` boundaries, admin address storage key |
| `audit://value-flow.json` | Phase 1 — `token::Client` paths, `invoke_contract` sites |
| `audit://attack-surface.json` | Phase 1 — lifecycle events, timing, invariant hints |
| `audit://recon.json` | Phase 1 — previous audits, exploits, spec-drift findings |
| `audit://scope.json` | Phase 0 |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://trust-boundaries.json` | `require_auth` map, upgrade gates, cross-contract trust edges |
| `audit://boundary-analysis.json` | Cross-boundary data flows and missing validation |
| `audit://environment-audit.json` | SDK risks, TTL assumptions, infrastructure |
| `audit://threat-model.json` | Risk clusters, attack trees, attack hypotheses |
| `audit://invariants.json` | Auth, storage, SEP, and lifecycle invariants |
| `audit://review-plan.json` | Review lanes and `pub fn` assignments |

---

## Soroban Risk Clusters

| Cluster | Severity Baseline | Key Trigger |
|---------|------------------|-------------|
| **Auth bypass** | Critical | `pub fn` mutation without `require_auth` |
| **Upgrade capture** | Critical | `update_current_contract_wasm` callable by non-admin |
| **Cross-contract trust** | High | `invoke_contract` return value used unchecked, callee is a parameter |
| **Panic / DoS** | High | `.unwrap()` / `panic!` / overflow in public entry point |
| **Storage expiry** | High | Persistent key written without `extend_ttl` in hot path |
| **Invariant violation** | High | Share/fee arithmetic that can produce inconsistent state |
| **SEP compliance drift** | Medium | Edge cases (zero amount, self-transfer, max allowance) diverge from spec |
| **Init replay** | Medium | Initializer callable more than once without an idempotency guard |

---

## Attack Hypothesis Templates

Use these as seeds when `llm=False`. Refine with actual function names from `fingerprint.json` / `actors.json`.

| Hypothesis | Prerequisites | Impact |
|-----------|--------------|--------|
| Direct admin call without ownership | `admin` key missing or predictable, no `require_auth` on setter | Full contract takeover |
| WASM replacement by non-owner | `update_current_contract_wasm` lacks auth check | Replace contract logic, drain funds |
| Storage expiry DoS | Attacker can delay legitimate `extend_ttl` calls; persistent key expires | Contract state lost, locked funds |
| Cross-contract payload injection | Callee address is a parameter; callee is attacker contract | Arbitrary callback, reentrancy-style |
| Overflow-panic DoS via large inputs | No bounds check before arithmetic on user input | Any user can trap the invocation |
| SEP-41 allowance double-spend | Allowance decremented after transfer, not before; race possible | Excess transfer beyond approved amount |
| Init replay after WASM upgrade | Initializer not gated; upgrade resets guard | Re-initialize with attacker-chosen params |

---

## Never Dismiss Without Manual Review

- Any `pub fn` with no `require_auth` call that writes to storage or transfers tokens
- `update_current_contract_wasm` with no auth check (or auth check that can be bypassed)
- `.unwrap()` or `panic!` in a code path reachable from a public entry point
- `invoke_contract` where the callee address is a user-supplied argument
- Persistent storage keys with no `extend_ttl` call anywhere in the codebase
- Initializer functions callable after first deployment

---

## Adaptive Routing by Protocol Category

| Category | Phase 2 Focus |
|----------|--------------|
| **Bridge / Messaging** | Cross-contract trust cluster first; verify source-chain address validation in `invoke_contract` calls; nonce / sequence replay risks |
| **Vault / Liquidity** | Invariant violation cluster first; share price math, rounding direction, deposit/withdraw symmetry, TTL on share records |
| **DEX / AMM** | Price/reserve manipulation via cross-contract deposit; panic DoS via extreme input values |
| **Token / Asset** | SEP-41 compliance cluster; `require_auth` on all transfer/approve/burn entry points; allowance edge cases |
| **Governance** | Upgrade capture cluster; vote weight source validation; proposal lifecycle gating |

