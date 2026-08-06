---
description: Phase 5 — dynamic analysis: invariant fuzzing, formal/symbolic checks, mutation & fork testing via audit-core
argument-hint: <path-to-target-repo>
---

Run Phase 5 dynamic analysis on the target using the **audit-core** MCP tools, delegating harness authoring and counterexample triage to the `dynamic-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p5_dynamic_analysis/`. Uses the invariants/actors from Phase 2 and the review findings from Phase 4 — run those first for a seeded run.

0. `set_phase("p5")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p5-dynamic` skill (or read `.claude/skills/p5-dynamic/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
1. `test_prep` — analyze the existing suite, discover invariants, scaffold differential tests.
2. `temporal_invariants` — lower the Phase 2 design-level temporal properties onto the code (`design-model-check.json`): a safety predicate that binds to public accessors becomes a ground assertion, a liveness/reachability property becomes a handler-maintained aggregate over a bounded horizon. Feeds `consolidate_invariants`, so a property verified on the design is also checked on the implementation.
3. `gen_invariants` — emit a **runnable** Foundry invariant suite seeded from the protocol's real actors, functions, and discovered invariants (from `p1`/`p2` artifacts). Written under `<repo>/test/audit-core/`.
4. `test_workspace` — handler scaffolds, fuzz campaigns, and adversarial mocks (fee-on-transfer, rebasing, callback, weird-decimal tokens).
5. `scenario_seeds` — compile the Phase-2 attack scenarios into ordered **seed sequences** against the generated handler, so the campaign starts from the shapes p2 enumerated rather than a random walk. Run it **before** `differential_harness`, which replays the same sequences against its token mocks. A scenario that could not be lowered is reported with its reason; read those, they are coverage you do not have.
6. Run **all three** technique families (not one) — each tool no-ops with a `skippedReason` when its binary is absent, so a family is only skipped when its whole toolchain is missing (which the Phase-0 pre-flight should have installed):
   - **fuzzing** → the generated suite runs under **Foundry's built-in invariant fuzzer** (`forge test`) as the always-available **baseline** property-fuzzing campaign — it needs only `forge`, none of echidna/medusa/halmos. `echidna` / `medusa` layer on the same handler set for deeper campaigns *when their binaries are present*.
   - **symbolic / formal** → `halmos_check`, `certora_prep`, `scribble_arm`, `formal_verify` (which still drives the SMTChecker engine; the standalone `smtcheck` tool is p3)
   - **robustness** → `mutation_test`, then `invariant_kill_rate` over the *same* mutant plan (it scores the generated invariants, not the target's suite), `gas_dos_test`, `fork_test`, `incentive_sim`
7. `test_results` — **runs the baseline Foundry invariant campaign** (when the target is a Foundry project and `forge` is on PATH) and aggregates invariant violations, coverage delta, and dynamically-confirmed findings.

Read `test-prep.json`, `test-workspace.json`, `test-results.json`. Report the invariant violations found (with the breaking sequence), coverage gaps, and any dynamically-confirmed findings, plus which technique families ran vs. skipped for a missing binary. Carry confirmed issues into exploit development (`/exploit`).

**Do not report "no property-fuzzing campaign" merely because Echidna/Medusa/Halmos are absent.** Foundry's own invariant fuzzer is the baseline campaign and runs on `forge` alone; the missing tools degrade only the *enhancement* campaigns. Only when `forge` itself is absent, or the target is not a Foundry project (so `forge test` cannot compile the suite), is the suite genuinely a scaffold for the team to run.
