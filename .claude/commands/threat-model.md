---
description: Phase 2 — build the threat model (trust boundaries, invariants, attack trees, review lanes) via audit-core
argument-hint: <path-to-target-repo>
---

Build the Phase 2 threat model for the target using the **audit-core** MCP tools, delegating the modeling to the `threat-modeler` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p2_threat_modeling/`. Consumes the Phase 1 fingerprint — run `/fingerprint` first if `p1_fingerprinting/` is empty.

0. `set_phase("p2")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p2-threat-model` skill (or read `.claude/skills/p2-threat-model/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
1. `trust_boundaries` — external call sites, privilege-escalation paths, oracle dependencies, inline assembly.
2. `boundary_analysis` — cross-boundary trust paths and where validation is missing.
3. `environment_audit` — deployment config, compiler/optimizer settings, infrastructure assumptions.
4. `threat_tooling` — risk clusters, attack hypotheses, attack trees → folds into `threat-model.json`.
5. `spec_reconstruction` — invariants (stated / inferred / broken / untested) → `invariants.json`.
6. `review_planning` — review lanes + risk-ordered sequencing (this is the plan `/review` executes) → `threat-model.json`.
7. `checklist` — protocol-specific historical-findings checklist (`checklist.json`).
7b. **The three optimizers, each after the producer it reads.** `mitigation_cutset` after `attack_scenarios` (the smallest guard set that breaks every enumerated path → p9 fix order + the p8 report). `privilege_minimization` after `trust_boundaries` (grants no code-enforced path requires, ranked by blast radius → the p4 access-control lane). `review_allocation` after `review_planning` (`budget_hours`: spend a finite review budget on the highest-risk loci → the p4 lane briefing). Each records `status: skipped` with a reason when its producer wrote nothing, so an empty result is never read as clean.
8. **Conditional lanes** — if the fingerprint shows bridge / messaging / cross-chain: `cross_chain_code_scan`, `message_lifecycle_analysis`, `vm_semantic_diff`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `assumption_liveness_analysis`. If complex state machines: `state_machine_analysis`. Then `scenario_harness_generator` to emit test scenarios.
9. `design_model_check` — the design-level model-checking track: extracts the TLA+/Quint transition system with an adversary from the artefacts above, checks the temporal properties through the quint/apalache-mc/tlc seam, and emits the fairness-independent `AG(EF exit)` reachability verdict (no binary needed, so this half always answers). Counterexamples become Phase 6 PoC seeds; held invariants become Phase 5 `model-verified` seeds via `temporal_invariants`.
10. `threat_outputs` — consolidate everything into the final `threat-model.json`.

Run steps 1–7b and 9 on every target, and **every conditional lane in step 8 whose precondition the fingerprint shows** — don't skip a lane that applies (a cross-chain target runs the full messaging set; a stateful protocol runs `state_machine_analysis`). `set_phase("p2")` + `list_tool_groups` (and the p2 table in `docs/phases.md`) enumerate the full surface. Read `threat-model.json`, `invariants.json`, `checklist.json`. Report the top risk clusters, the core invariants (flag which are **untested**), and the ranked attack hypotheses, plus which conditional lanes ran vs. were N/A for this target. Recommend `/triage`.
Run steps 1–7, 9 and 10 on every target, and **every conditional lane in step 8 whose precondition the fingerprint shows** — don't skip a lane that applies (a cross-chain target runs the full messaging set; a stateful protocol runs `state_machine_analysis`). `set_phase("p2")` + `list_tool_groups` (and the p2 table in `docs/phases.md`) enumerate the full surface. Read `threat-model.json`, `invariants.json`, `checklist.json`. Report the top risk clusters, the core invariants (flag which are **untested**), and the ranked attack hypotheses, plus which conditional lanes ran vs. were N/A for this target. Recommend `/triage`.
