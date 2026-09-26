# Phase 2 — Threat modeling · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p2")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `threat-modeler` · command: `/threat-model`.

## MCP tools (28)

- [ ] `adversary_hypotheses` — Phase 2.1.7 — Adversary-hypothesis elicitation (class 22.3 / 22.6 / 22.8).
- [ ] `apply_invariant_expressions` — Phase 2E — apply your proposed invariant expressions (MCP apply step).
- [ ] `assumption_liveness_analysis` — Phase 2.9 — Assumption liveness: weird-condition scenarios, operational failures, recovery friction.
- [ ] `attack_scenarios` — Phase 2.1 — Enumerate minimal attack scenarios per attack tree via clingo.
- [ ] `boundary_analysis` — Phase 2.1.2 — Boundary analysis: cross-boundary trust paths and risk surfaces.
- [ ] `checklist` — Phase 2 — Historical-findings checklist localised to the code.
- [ ] `config_interaction_analysis` — Phase 2.7 — Config interaction analysis: config surfaces, precedence, era transitions, in-flight safety.
- [ ] `cross_chain_code_scan` — Phase 2.x — Cross-chain code scan: patterns, config surfaces, OApp features, and bug candidates.
- [ ] `cross_instance_invariants` — Phase 2 — Cross-instance invariant schemas for a multi-instance (cross-chain) target.
- [ ] `design_model_check` — Phase 2.13 — Design-level model checking: extract a protocol model and check it.
- [ ] `economic_attack_paths` — Phase 2.15 — Economic attack-path search (sized multi-step paths).
- [ ] `environment_audit` — Phase 2.1.3 — Environment audit: deployment config, compiler, and infra risks.
- [ ] `expected_policies` — Phase 2.4 — Reconstruct the intended policy from NatSpec + docs into checkable expectations.
- [ ] `message_catalog` — Phase 2 — Typed cross-chain message catalog (srcFn → payload → dstHandler) with delivery semantics.
- [ ] `message_lifecycle_analysis` — Phase 2.6 — Message lifecycle analysis: replay, ordering, and duplication edge cases.
- [ ] `mitigation_cutset` — Phase 2.12 — Minimal mitigation cut-set over the enumerated attack paths.
- [ ] `oapp_integration_misuse_analysis` — Phase 2.8 — OApp integration misuse: hostile OApp scenarios, assumption checks, harness ideas.
- [ ] `prepare_invariant_expressions` — Phase 2E — prepare invariant-expression tasks (MCP prepare step).
- [ ] `privilege_minimization` — Phase 2.13 — Least-privilege minimization over the role/capability model.
- [ ] `review_allocation` — Phase 2.14 — Allocate a finite review budget across the review queue.
- [ ] `review_planning` — Phase 2.2 — Review planning: lane assignments, sub-phase ordering.
- [ ] `scenario_harness_generator` — Phase 2.10 — Scenario harness generator: create test harnesses from prior threat-modeling artifacts.
- [ ] `spec_reconstruction` — Phase 2.3 — Spec reconstruction: invariants, flow specs from code + docs.
- [ ] `state_machine_analysis` — Phase 2.11 — State machine analysis: extract state enums, transitions, guards, and detect lifecycle risks.
- [ ] `threat_outputs` — Phase 2.4 — Threat outputs: final threat-model consolidation.
- [ ] `threat_tooling` — Phase 2.1.4 — Threat tooling: risk clusters, hypotheses, attack trees.
- [ ] `trust_boundaries` — Phase 2.1.1 — Trust boundaries: external calls, privilege, oracles, assembly.
- [ ] `vm_semantic_diff` — Phase 2.5 — VM semantic diff: detect boundary-condition mismatches between chains.

## External binaries this phase invokes (19)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `apalache-mc` (Apalache) — install: `download from github.com/apalache-mc/apalache/releases`
- [ ] `bulloak` (Bulloak) — install: `cargo install bulloak`
- [ ] `certoraRun` (Certora) — install: `pipx install certora-cli   (needs CERTORAKEY)`
- [ ] `echidna` (Echidna) — install: `bash scripts/install-audit-toolchains.sh`
- [ ] `erc20-verifier` (erc20-verifier) — install: `pipx install slither-analyzer   (slither-check-erc)`
- [ ] `halmos` (Halmos) — install: `pipx install halmos   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `ityfuzz` (ityfuzz) — install: `curl -L https://ity.fuzz.land/ | bash && ityfuzzup`
- [ ] `kontrol` (Kontrol) — install: `kup install kontrol`
- [ ] `medusa` (Medusa) — install: `go install github.com/crytic/medusa@latest   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `quint` (Quint) — install: `npm install -g @informalsystems/quint`
- [ ] `scribble` (Scribble) — install: `npm install -g eth-scribble`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `sol2uml` (sol2uml) — install: `npm install -g sol2uml   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `solidity-code-metrics` (solidity-code-metrics) — install: `npm install -g solidity-code-metrics`
- [ ] `soroban` (Soroban CLI) — install: `cargo install --locked soroban-cli`
- [ ] `surya` (Surya) — install: `npm install -g surya   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `tlc` (TLC) — install: `download tla2tools.jar from github.com/tlaplus/tlaplus/releases and wrap it in a tlc launcher script on PATH`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
- [ ] `wake` (Wake) — install: `pipx install eth-wake   (or bash scripts/install-audit-toolchains.sh)`
