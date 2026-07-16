---
description: Phase 5 — dynamic analysis: invariant fuzzing, formal/symbolic checks, mutation & fork testing via audit-core
argument-hint: <path-to-target-repo>
---

Run Phase 5 dynamic analysis on the target using the **audit-core** MCP tools, delegating harness authoring and counterexample triage to the `dynamic-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p5_dynamic_analysis/`. Uses the invariants/actors from Phase 2 and the review findings from Phase 4 — run those first for a seeded run.

0. `set_phase("p5")` — narrow the tool surface to this phase.
1. `test_prep` — analyze the existing suite, discover invariants, scaffold differential tests.
2. `gen_invariants` — emit a **runnable** Foundry invariant suite seeded from the protocol's real actors, functions, and discovered invariants (from `p1`/`p2` artifacts). Written under `<repo>/test/audit-core/`.
3. `test_workspace` — handler scaffolds, fuzz campaigns, and adversarial mocks (fee-on-transfer, rebasing, callback, weird-decimal tokens).
4. Run **all three** technique families (not one) — each tool no-ops with a `skippedReason` when its binary is absent, so a family is only skipped when the whole toolchain is missing (which the Phase-0 pre-flight should have installed):
   - **fuzzing** → echidna / medusa via the workspace
   - **symbolic / formal** → `halmos_check`, `smtcheck`, `certora_prep`, `scribble_arm`, `formal_verify`
   - **robustness** → `mutation_test`, `gas_dos_test`, `fork_test`, `incentive_sim`
5. `test_results` — aggregate invariant violations, coverage delta, and dynamically-confirmed findings.

Read `test-prep.json`, `test-workspace.json`, `test-results.json`. Report the invariant violations found (with the breaking sequence), coverage gaps, and any dynamically-confirmed findings, plus which technique families ran vs. skipped for a missing binary. Carry confirmed issues into exploit development (`/exploit`).
