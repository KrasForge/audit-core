# Phase 5 — Dynamic analysis · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p5")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `dynamic-analyst` · command: `/dynamic`.

## MCP tools (27)

- [ ] `apply_invariant_repairs` — Phase 5B — write your corrected invariant expressions back (apply step).
- [ ] `bridge_contracts` — Phase 5 — Frame the cross-chain bridge interface as an assume-guarantee pair.
- [ ] `certora_prep` — Phase 5B — Scaffold a Certora CVL spec + conf and run the prover.
- [ ] `concolic_seeds` — Phase 5B.9 — Solve for inputs that cross the branches the fuzzer never reached.
- [ ] `consolidate_invariants` — Phase 5 — Merge every invariant the earlier phases stated into one ranked set.
- [ ] `derive_invariants` — Phase 5 — Derive ranked candidate invariants + harness skeletons from the taxonomy.
- [ ] `differential_harness` — Phase 5B.5 — Weird-token DIFFERENTIAL harness (the comparison oracle).
- [ ] `fork_test` — Phase 5.2 — Fork testing.
- [ ] `formal_verify` — Phase 5B — Run the available EVM formal tools and merge one verdict.
- [ ] `gas_dos_test` — Phase 5.11 — Dynamic gas & DoS testing.
- [ ] `halmos_check` — Phase 5B — Generate and run Halmos symbolic property tests for the protocol.
- [ ] `incentive_sim` — Phase 5D — incentive / agent-strategy simulation (bug class 22).
- [ ] `interface_contracts` — Phase 5 — Pair every recorded assumption with the callee guarantee it needs.
- [ ] `invariant_discharge` — Phase 5 — Statically discharge the #1986-derived invariants with z3.
- [ ] `invariant_kill_rate` — Phase 5.10b — Mutation kill-rate of the GENERATED invariants.
- [ ] `invariant_suite` — Phase 5B — Compile the consolidated invariants into fuzz + formal harnesses.
- [ ] `metamorphic` — Phase 5B.6 — Metamorphic relations (split / order / replay / accrual).
- [ ] `mutation_test` — Phase 5.10 — Mutation testing: measure test-suite adequacy.
- [ ] `prepare_invariant_repairs` — Phase 5B — prepare repair tasks for the invariants solc rejected (prepare step).
- [ ] `reference_differential` — Phase 5.11 — Cross-check the target's arithmetic against an exact reference.
- [ ] `scenario_seeds` — Phase 5B.8 — Compile p2 attack scenarios into fuzz SEED SEQUENCES.
- [ ] `scribble_arm` — Phase 5B — Derive Scribble annotations and run scribble --arm.
- [ ] `temporal_invariants` — Phase 5 — Lower the design-level temporal properties onto the code.
- [ ] `test_prep` — Phase 5A — Test prep: existing suite analysis, invariant discovery, differential scaffolds.
- [ ] `test_results` — Phase 5C — Manual dynamic analysis: collect and aggregate test results from all lanes.
- [ ] `test_workspace` — Phase 5B — Test workspace: handler scaffolds, fuzz campaigns, adversarial mocks.
- [ ] `two_instance_harness` — Phase 5 — Scaffold the two-instance adversarial cross-chain harness.

## External binaries this phase invokes (22)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `anvil` (Anvil) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `ape` (Ape) — install: `pipx install eth-ape`
- [ ] `cargo` (cargo) — install: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- [ ] `cargo-fuzz` (cargo-fuzz) — install: `cargo install cargo-fuzz`
- [ ] `certoraRun` (Certora) — install: `pipx install certora-cli   (needs CERTORAKEY)`
- [ ] `crytic-compile` (crytic-compile) — install: `pipx install crytic-compile   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `echidna` (Echidna) — install: `bash scripts/install-audit-toolchains.sh`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `fuzz-utils` (fuzz-utils) — install: `pipx install fuzz-utils`
- [ ] `gambit` (Gambit) — install: `cargo install --git https://github.com/Certora/gambit`
- [ ] `halmos` (Halmos) — install: `pipx install halmos   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `kani` (Kani) — install: `cargo install --locked kani-verifier && cargo kani setup`
- [ ] `kontrol` (Kontrol) — install: `kup install kontrol`
- [ ] `medusa` (Medusa) — install: `go install github.com/crytic/medusa@latest   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `mutate` (universalmutator) — install: `pipx install universalmutator`
- [ ] `npx` (Hardhat (npx)) — install: `install Node.js 18+, npx ships with npm`
- [ ] `scribble` (Scribble) — install: `npm install -g eth-scribble`
- [ ] `slither-prop` (slither-prop) — install: `pipx install slither-analyzer`
- [ ] `snforge` (snforge (Starknet)) — install: `curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh && snfoundryup`
- [ ] `solc` (solc SMTChecker) — install: `pipx install solc-select && solc-select install <the version the target's pragma pins>`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
- [ ] `vertigo` (Vertigo-rs) — install: `pipx install git+https://github.com/RareSkills/vertigo-rs`
