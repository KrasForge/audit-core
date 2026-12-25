# Phase 3 — Automated triage · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **p3 is the one fat phase.** `scan_all` runs the whole *curated* `*_scan` aggregate in one shot — across the **core** scanners below **and** the three specialized subphase skills (`p3-triage-erc`, `p3-triage-aa`, `p3-triage-crypto`). **Default to `scan_all`.** This checklist lists the orchestration tools + the `p3-scan:core` detectors; the specialized domains are gated into `p3-scan:{erc,aa,crypto}` and detailed in their subphase skills. Drop into a single group only for a targeted re-run.

> **`scan_all` is not exhaustive: 9 standalone passes are deliberately outside it**, so the curated aggregate stays zero-false-positive — `code_hygiene_scan`, `conservation_scan`, `effect_scan`, `interval_scan`, `pause_coverage_scan`, `process_defect_scan`, `spec_conformance_scan`, `taint_scan`, `vyper_scan`. They are marked **standalone** in the lists below (here and in the subphase checklists). Each is a separate reconciliation item: run it where its precondition holds, or waive it N/A with a reason. A `scan_all` run does **not** close them in the phase ledger.

## MCP tools (61)

- [ ] `access_scan` — Phase 3.1.9: Access control (unprotected init, tx.origin auth, unguarded setters).
- [ ] `accrual_scan` — Phase 3.1.53: Stale reward/interest accumulator ("sync before mutate").
- [ ] `arithmetic_scan` — Phase 3.1.8: Arithmetic safety (unsafe downcast / truncation).
- [ ] `array_length_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.55: Parallel-array length mismatch.
- [ ] `balance_scan` — Phase 3.1.28: Balance assumption / forced ether (self-balance accounting, strict balance equality).
- [ ] `bridge_scan` — Phase 3.1.17: Cross-chain / bridge safety (untrusted remote, blocking receive).
- [ ] `bytecode_evm_analysis` — Phase 3.1.3 — Bytecode / EVM analysis (Heimdall, Mythril bytecode) folded into static-analysis.json.
- [ ] `callback_auth_scan` — Phase 3.1.54: Receiver-side flash-loan / DEX pool callback authentication.
- [ ] `circomspect_analysis` — Phase 3.1.74 — circomspect over the target's ZK circuits, folded into static-analysis.json.
- [ ] `codeless_call_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.57: Call to a codeless address ("phantom function").
- [ ] `conservation_scan` **standalone — `scan_all` does not run this** — Phase 3.1.61.
- [ ] `context_hazard_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.34: Latent context hazards (immutable in upgradeable, tx.gasprice-dependent logic).
- [ ] `correlate` — Phase 3 — Correlate static-analysis findings against the threat model, declaratively.
- [ ] `coverage_analysis` — Phase 3.3 — Coverage analysis: line/branch/function coverage gaps.
- [ ] `cross_referencing` — Phase 3.2.2 — Cross-reference triaged findings against the threat model → enriched triage.json.
- [ ] `custom_pattern_matching` — Phase 3.1.2 — Custom pattern matching (Semgrep categories, CodeQL, custom Slither detectors) folded into static-analysis.json.
- [ ] `detector_benchmark` — Phase 3.4 — Precision / recall of every source-level detector over the built-in labeled corpus.
- [ ] `dos_scan` — Phase 3.1.11: Denial of service (unbounded state-array loops, calls in loops).
- [ ] `effect_scan` **standalone — `scan_all` does not run this** — Phase 3.1.62.
- [ ] `emergency_scan` — Phase 3.1.21: Emergency stop / pausability (pause without unpause, unprotected pause).
- [ ] `encoding_scan` — Phase 3.1.25: Encoding / assembly safety (encodePacked collision, code-size EOA gate).
- [ ] `ethvalue_scan` — Phase 3.1.23: ETH value accounting (msg.value in loop, locked ether).
- [ ] `fp_classification` — Phase 3.2.3 — False-positive classification → enriched triage.json.
- [ ] `gas_scan` — Phase 3.1.18: Gas / griefing depth (fixed-gas stipend sends, unbounded returndata).
- [ ] `gasparam_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.29: Gas parameter / gas dependence (hardcoded call gas, gasleft branch).
- [ ] `governance_scan` — Phase 3.1.16: Governance / flash-loan (live-balance voting, double execution).
- [ ] `identifier_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.33: Identifier / name safety (state-variable shadowing, confusable homoglyphs).
- [ ] `interval_scan` **standalone — `scan_all` does not run this** — Phase 3.1.60: interval-domain abstract interpretation over arithmetic sites: reports the proven-violable silent (pre-0.8 / unchecked) wraparound sites.
- [ ] `known_exploit_matching` — Phase 3.2 extension — Match pipeline artifacts against known historical DeFi exploits.
- [ ] `l2_scan` — Phase 3.1.52: L2 / rollup execution semantics that generic bridge/oracle passes miss.
- [ ] `lowlevel_scan` — Phase 3.1.13: Low-level call safety (unchecked returns, caller-controlled targets).
- [ ] `mev_scan` — Phase 3.1.12: MEV / ordering (zero minimum-out swaps, block.timestamp deadlines).
- [ ] `monotonicity` — Phase 3.2.7 — Decide per-variable monotonicity over the transition relation.
- [ ] `mythril_analysis` — Phase 3.1.5 — Mythril symbolic execution folded into static-analysis.json.
- [ ] `negative_space` — Phase 3.2.6 — The missing-mechanism family, by negation-as-failure.
- [ ] `oracle_guard_scan` — Phase 3.1.31: Oracle answer validation (chainlink min/max bounds, L2 sequencer uptime).
- [ ] `oracle_scan` — Phase 3.1.7: Oracle safety (stale Chainlink answer, spot-price manipulation).
- [ ] `pause_coverage_scan` **standalone — `scan_all` does not run this** — Phase 3.1.56: Pause coverage.
- [ ] `pragma_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.22: Compiler / pragma safety (floating pragma, pre-0.8 pragma).
- [ ] `proxy_scan` — Phase 3.1.10: Proxy safety (disable-initializers, arbitrary delegatecall, storage gap).
- [ ] `randomness_scan` — Phase 3.1.14: Randomness / time dependence (block-derived entropy, block.number clock).
- [ ] `reentrancy` — Phase 3.1.4 — Read-only and cross-function reentrancy.
- [ ] `rounding_scan` — Phase 3.1.3: Rounding / precision-direction findings.
- [ ] `scan_all` — Phase 3.1.26: Run every source-level detector pass and merge into static-analysis.json.
- [ ] `selfdestruct_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.51: EIP-6780 SELFDESTRUCT semantics.
- [ ] `slippage_scan` — Phase 3.1.12a: spoofable slippage bound (non-zero minimum-out computed in-tx from a manipulable spot/preview read such as getAmountsOut / slot0 / previewRedeem / convertToAssets, instead of a caller parameter or oracle/TWAP).
- [ ] `slot_alias_scan` — Phase 3.1.60: symbolic storage-slot aliasing.
- [ ] `smtcheck` — Phase 3.1.6: Run solc's built-in SMTChecker (CHC/BMC) over the sources.
- [ ] `solql_query` — Phase 3.2.5 — SolQL-lite declarative detectors over the AST fact schema.
- [ ] `spec_conformance_scan` **standalone — `scan_all` does not run this** — Phase 3.1.59.
- [ ] `standard_static_analyzers` — Phase 3.1 — Static analysis: standard analyzers + custom patterns + bytecode + visualization.
- [ ] `storage_copy_scan` — Phase 3.1.73 - Storage copy: a struct copied into memory, mutated, and never written back, so the state change the author wrote is discarded.
- [ ] `storage_scan` — Phase 3.1.24: Storage / memory safety (delete-mapping no-op, uninitialized pointer).
- [ ] `stuck_value_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.58.
- [ ] `taint_scan` **standalone — `scan_all` does not run this** — Phase 3 — Inter-procedural taint (source→sink) over data dependencies.
- [ ] `triage_output` — Phase 3.2.4 — Final triage output: the risk-ordered manual-review queue.
- [ ] `triage_workflow` — Phase 3.2 — Full triage pipeline: workflow → cross-ref → FP classification → output.
- [ ] `unicode_scan` **demoted — not owed; run it only when the question comes up** — Phase 3.1.30: Unicode source safety (Trojan Source bidi controls, invisible characters).
- [ ] `validation_scan` — Phase 3.1.19: Input validation (missing zero-address checks, unbounded approvals).
- [ ] `viz_arch_extraction` — Phase 3.1.4 — Visualization & architecture extraction → visualizations.json.
- [ ] `vrf_scan` — Phase 3.1.14a: Chainlink VRF integration misuse (unauthenticated fulfillRandomWords callback not gated to the coordinator / not inheriting VRFConsumerBaseV2; requestId not bound to a tracked request).

## External binaries this phase invokes (27)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

An entry marked **only when** carries a *target-side* precondition: it is **N/A** unless that condition holds, and it reconciles as N/A for free. Run `tools_report(repo=...)` / `audit-core tools --repo <repo>` and it answers each one against this target instead of leaving it to you.

- [ ] `4naly3er` (4naly3er) — install: `bash scripts/install-audit-toolchains.sh   (clone + npm install + a launcher script)`
- [ ] `aderyn` (Aderyn) — install: `cargo install aderyn   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `c4udit` (c4udit) — install: `go install github.com/byterocket/c4udit@latest`
- [ ] `cargo` (cargo) — install: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- [ ] `cargo-audit` (cargo-audit) — install: `cargo install cargo-audit`
- [ ] `cargo-call-stack` (cargo-call-stack) — install: `cargo install cargo-call-stack`
- [ ] `cargo-tarpaulin` (cargo-tarpaulin) — install: `cargo install cargo-tarpaulin`
- [ ] `circomspect` (circomspect) — **only when:** the target ships ZK circuit sources (`*.circom`) — install: `cargo install circomspect`
- [ ] `codeql` (CodeQL) — install: `download from github.com/github/codeql-cli-binaries`
- [ ] `ethersolve` (Ethersolve) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `git clone https://github.com/SeUniVr/EtherSolve && install -D EtherSolve/artifact/EtherSolve.jar ~/.local/lib/ethersolve/ && printf '#!/bin/sh\nexec java -jar $HOME/.local/lib/ethersolve/EtherSolve.jar "$@"\n' > ~/.local/bin/ethersolve && chmod +x ~/.local/bin/ethersolve`
- [ ] `evm-cfg-builder` (evm-cfg-builder) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `pipx install evm-cfg-builder && pipx inject evm-cfg-builder 'setuptools<81'   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `evmole` (EVMole) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `pip install evmole`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `gambit` (Gambit) — install: `cargo install --git https://github.com/Certora/gambit`
- [ ] `heimdall` (Heimdall) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `curl -L https://get.heimdall.rs | bash && bifrost   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `myth` (Mythril) — install: `pipx install mythril   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `npm` (npm) — install: `install Node.js 18+, npm ships with Node.js`
- [ ] `npx` (Hardhat (npx)) — install: `install Node.js 18+, npx ships with npm`
- [ ] `olympix` (Olympix)
- [ ] `pyrometer` (Pyrometer) — install: `cargo install --git https://github.com/nascentxyz/pyrometer`
- [ ] `semgrep` (Semgrep) — install: `pipx install semgrep   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `solc` (solc SMTChecker) — install: `pipx install solc-select && solc-select install <the version the target's pragma pins>`
- [ ] `solhint` (Solhint) — install: `npm install -g solhint   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `surya` (Surya) — install: `npm install -g surya   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
- [ ] `wake` (Wake) — install: `pipx install eth-wake   (or bash scripts/install-audit-toolchains.sh)`
