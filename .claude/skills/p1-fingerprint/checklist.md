# Phase 1 — Fingerprinting · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p1")` first. **Run every tool below whose precondition the target meets** — route by what the target repo itself shows (framework and build system, contract layout, upgrade model, engagement type, whether an RPC endpoint or client answers are available). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `fingerprint-analyst` · command: `/fingerprint`.

## MCP tools (32)

- [ ] `abi_fingerprint` — Phase 1.3.3 — ABI-level fingerprinting for known vulnerability patterns.
- [ ] `bytecode_arch_viz` — Phase 1.7.3 — Bytecode-level CFGs and decompilation.
- [ ] `composability_scan` — Phase 1.2.6 — Aggregate composability scan.
- [ ] `control_plane_scan` — Phase 1.2.2 — Privileged roles, auth model, access control patterns.
- [ ] `dependency_scan` — Phase 1.2.4 — External dependencies, lifecycle risks, coverage gaps.
- [ ] `doc_recon` — Phase 1.6 — Previous audits, related exploits, spec-drift, git history.
- [ ] `environment_setup` — Phase 1.1 — Detect compiler, build system, test framework, run build + tests.
- [ ] `erc_compliance` — Phase 1 extension — ERC compliance matrix.
- [ ] `fingerprinting_questions` — Phase 1.4 — Attack surface questions: lifecycle, timing, encoding, invariants.
- [ ] `forge_coverage` — Phase 1.5.1 — Forge test coverage analysis.
- [ ] `fork_delta` — Phase 1 — Identify forks of canonical upstreams and diff the delta.
- [ ] `graph_analysis` — Phase 1.7.5 — Parse visualization graphs, extract structural facts, cross-reference.
- [ ] `hardhat_coverage` — Phase 1.5.2 — Hardhat test coverage analysis.
- [ ] `integration_packs_scan` — Phase 1.2.6 — Version-specific integration hazards.
- [ ] `metadata_fingerprint` — Phase 1.3.1 — Compiler metadata fingerprinting per contract.
- [ ] `permit2_scan` — Phase 1.2.6 — Permit2 allowance / signature-transfer exposure.
- [ ] `read_only_reentrancy` — Phase 1.7.6 — Read-only reentrancy surface map.
- [ ] `return_value_assumptions` — Phase 1.2.6 — Detect unchecked/mishandled external-call return values.
- [ ] `selector_fingerprint` — Phase 1.3.2 — Function selector collision & shadow detection.
- [ ] `similarity_fingerprint` — Phase 1.3.5 — Cross-contract similarity detection.
- [ ] `skeleton` — Phase 1 — Signature-level source skeleton: every contract/interface/module with its declarations and function/modifier **signatures + doc comments**, but with the bodies elided to ``{ /* N lines */ }``.
- [ ] `source_level_arch_viz` — Phase 1.7.1 — Call graphs, inheritance graphs, sequence diagrams.
- [ ] `storage_layout_diff` — Phase 1.7.2 extension — Diff two storage layout JSONs for upgrade safety.
- [ ] `storage_layout_viz` — Phase 1.7.2 — Storage layout extraction and upgrade baseline.
- [ ] `storage_slot_map` — Phase 1.7.2 extension — Symbolic storage-slot map (declared + assembly).
- [ ] `structural_fingerprint` — Phase 1.3.4 — AST structural fingerprinting for code similarity.
- [ ] `surface_scan` — Phase 1.2.1 — Protocol category, scope, ERCs, nSLOC, inheritance.
- [ ] `test_scan` — Phase 1.2.5 — Existing test suite analysis, coverage baseline.
- [ ] `token_compatibility_matrix` — Phase 1.2.6 — Per-function token weird-behaviour compatibility matrix.
- [ ] `value_flow_completeness` — Phase 1.2.4 — Negative-space value-flow analysis: what should move but can't.
- [ ] `value_flow_scan` — Phase 1.2.3 — Token surface, custody, fees, MEV exposure.
- [ ] `zk_provenance` — Phase 1.9 — ZK verifier-key / ceremony provenance (taxonomy 16.6).

## External binaries this phase invokes (30)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

An entry marked **only when** carries a *target-side* precondition: it is **N/A** unless that condition holds, and it reconciles as N/A for free. Run `tools_report(repo=...)` / `audit-core tools --repo <repo>` and it answers each one against this target instead of leaving it to you.

- [ ] `aptos` (Aptos CLI (Move)) — install: `curl -fsSL https://aptos.dev/scripts/install_cli.py | python3`
- [ ] `bulloak` (Bulloak) — install: `cargo install bulloak`
- [ ] `cargo` (cargo) — install: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- [ ] `cargo-call-stack` (cargo-call-stack) — install: `cargo install cargo-call-stack`
- [ ] `cargo-contract` (cargo-contract (ink!)) — install: `cargo install --force --locked cargo-contract`
- [ ] `cargo-tarpaulin` (cargo-tarpaulin) — install: `cargo install cargo-tarpaulin`
- [ ] `cast` (cast) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup`
- [ ] `circom` (circom) — **only when:** the target ships ZK circuit sources (`*.circom`) — install: `cargo install --git https://github.com/iden3/circom circom   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `cloc` (cloc) — install: `npm install -g cloc   (fallback for tokei)`
- [ ] `cosmwasm-check` (cosmwasm-check) — install: `cargo install cosmwasm-check`
- [ ] `diffyscan` (Diffyscan) — install: `pipx install git+https://github.com/lidofinance/diffyscan`
- [ ] `ethersolve` (Ethersolve) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `git clone https://github.com/SeUniVr/EtherSolve && install -D EtherSolve/artifact/EtherSolve.jar ~/.local/lib/ethersolve/ && printf '#!/bin/sh\nexec java -jar $HOME/.local/lib/ethersolve/EtherSolve.jar "$@"\n' > ~/.local/bin/ethersolve && chmod +x ~/.local/bin/ethersolve`
- [ ] `evm-cfg-builder` (evm-cfg-builder) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `pipx install evm-cfg-builder && pipx inject evm-cfg-builder 'setuptools<81'   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `evmole` (EVMole) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `pip install evmole`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `git-cliff` (git-cliff) — install: `cargo install git-cliff`
- [ ] `heimdall` (Heimdall) — **only when:** the target ships no source (bytecode-only or unverified deployment) — install: `curl -L https://get.heimdall.rs | bash && bifrost   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `npm` (npm) — install: `install Node.js 18+, npm ships with Node.js`
- [ ] `npx` (Hardhat (npx)) — install: `install Node.js 18+, npx ships with npm`
- [ ] `scarb` (Scarb (Cairo)) — install: `curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `snarkjs` (snarkjs) — **only when:** the target ships ZK circuit sources (`*.circom`) — install: `npm install -g snarkjs   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `sol2seq` (sol2seq)
- [ ] `sol2uml` (sol2uml) — install: `npm install -g sol2uml   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `solidity-code-metrics` (solidity-code-metrics) — install: `npm install -g solidity-code-metrics`
- [ ] `soroban` (Soroban CLI) — install: `cargo install --locked soroban-cli`
- [ ] `stellar` (Stellar CLI) — install: `cargo install --locked stellar-cli`
- [ ] `surya` (Surya) — install: `npm install -g surya   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `tokei` (tokei) — install: `cargo install tokei`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
