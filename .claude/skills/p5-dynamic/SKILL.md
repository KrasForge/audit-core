---
name: p5-dynamic
description: Phase 5 dynamic analysis of a smart-contract audit target — turn the discovered invariants into runnable fuzz/formal harnesses and drive them: invariant fuzzing (Echidna/Medusa/Foundry), formal/symbolic (Halmos/SMTChecker/Certora/Scribble), and mutation/gas-DoS/fork testing. Use when running dynamic analysis, or when you need the exhaustive Phase-5 tool checklist. Drives all three technique families, not just one.
---

# Phase 5 — Dynamic analysis

Turn the derived invariants into runnable harnesses, drive the fuzzers/provers, and triage
the counterexamples into confirmed findings. Seeded by p2 invariants and p4 findings.

## Run

1. `set_phase("p5")`.
2. `test_prep`, `gen_invariants` (emits a runnable Foundry invariant suite), `test_workspace`
   (handlers + adversarial mocks). For a cross-chain / multi-instance target also
   `two_instance_harness` — scaffolds a 2-instance suite + a controllable relayer asserting
   the cross-instance invariants (the reorder/replay Highs a single-instance suite can't reach).
3. Drive **all three** technique families (each no-ops with a `skippedReason` when its
   toolchain is absent):
   - **fuzzing** → Echidna / Medusa via the workspace
   - **symbolic / formal** → `halmos_check`, `smtcheck`, `certora_prep`, `scribble_arm`,
     `formal_verify`
   - **robustness** → `mutation_test`, `gas_dos_test`, `fork_test`, `incentive_sim`
4. `test_results` — aggregate violations, coverage delta, confirmed findings.
5. Delegate to the **`dynamic-analyst`** lead; `/dynamic` drives this flow.

## Completeness

Drive **all three** families, not whichever is easiest — a family is skipped only when its
whole toolchain is missing (which the Phase-0 pre-flight should have installed). See
[`checklist.md`](checklist.md) for the exhaustive p5 tool list (MCP + external binaries with
install hints). Close by reconciling **run / N/A / skipped**. Full playbook:
[`../../../docs/phases.md`](../../../docs/phases.md).
