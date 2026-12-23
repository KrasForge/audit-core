---
name: p2-threat-model
description: Phase 2 threat modeling of a smart-contract audit target — trust boundaries and their assumptions, the checkable protocol invariants (flagging untested ones), risk-ranked attack trees, and the review lanes that drive manual review. Use when building the threat model or when you need the exhaustive Phase-2 tool checklist. Runs the core surface plus every conditional lane the fingerprint triggers.
---

# Phase 2 — Threat modeling

Derive the trust boundaries, invariants, attack trees, and risk-prioritised review lanes
that steer the rest of the audit. Consumes the Phase-1 fingerprint.

## Run

1. `set_phase("p2")`.
2. Core: `trust_boundaries`, `boundary_analysis`, `environment_audit`, `threat_tooling`,
   `spec_reconstruction` (invariants), `expected_policies` (intended policy → the p4
   spec-conformance diff), `review_planning` (the plan `/review` executes),
   `checklist`, then `threat_outputs` to consolidate.
3. **Conditional lanes** — fire each whose surface the fingerprint shows: cross-chain /
   messaging (`cross_chain_code_scan`, `message_lifecycle_analysis`, `vm_semantic_diff`,
   `config_interaction_analysis`, `oapp_integration_misuse_analysis`,
   `assumption_liveness_analysis`, then the world model `message_catalog` →
   `cross_instance_invariants` for a multi-instance target), complex state machines
   (`state_machine_analysis`), then `scenario_harness_generator`.
4. `design_model_check` — the design-level model check over what steps 2 and 3
   produced: the transition system, the temporal properties, and the
   fairness-independent `AG(EF exit)` reachability verdict. The reachability half
   needs no binary, so it answers on every machine; the checker half degrades with
   a reason when `logos` is absent. Its counterexamples seed
   Phase 6 and its held invariants seed Phase 5 (through `temporal_invariants`).
5. **Give every invariant a machine-checkable `expression`** —
   `invariant_expressions_prepare` emits one task per invariant that carries only
   prose; write the Solidity and feed it back with `invariant_expressions_apply`.
6. Delegate to the **`threat-modeler`** lead; `/threat-model` drives this flow.

## An invariant without an `expression` is never checked

`spec_reconstruction` writes prose. Phase 5 can only compile an invariant that also
carries a Solidity `expression`, and **nothing used to ask for one**: measured across
ten engagements, 983 invariants carried 2 expressions, so `invariant_suite` encoded
0 of 2705 properties and every fuzz campaign that ran decided nothing. A beautifully
argued invariant with an empty `expression` is a comment.

Two shapes are accepted, and the second is what makes authorization properties
statable at all:

- **Predicate** — a boolean the fuzzer can assert after any call sequence:
  `target.totalSupply() >= target.balanceOf(address(0))`. Prefer this; all three
  engines check it.
- **Scenario** — a `;`-separated statement sequence that drives its own calls and
  ends in an assert: `vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`.
  This is how "only R may call F" gets encoded. Foundry only.

Call through `target`, or cast an instance the fixture supplies
(`MasterDeployer(md).barFee()`) — a free lowercase name like `md` is declared for
you and assigned by the fixture. Name only members that exist. Phase 5 compiles
each expression and **drops the ones that do not build**, recording the compiler's
reason, so a wrong guess costs that one property rather than the suite.

Leave `expression` empty and say why when a property genuinely cannot be stated in
code (it needs an event-log oracle, or quantifies over a domain the fixture cannot
enumerate). That is an honest untested invariant; a broken expression is not.

## Completeness

Run the core tools **plus every conditional lane the fingerprint triggers** — don't skip a
lane that applies. See [`checklist.md`](checklist.md) for the exhaustive p2 tool list. A
lane is skipped only when its surface is genuinely absent from the target (record which and
why); close by reconciling **run / N/A / skipped**. Flag which invariants are **untested**.
Full playbook: [`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

## Phases run in order

One phase at a time, and each finishes before the next begins. The phase-order
gate enforces this at the tool boundary, but only against *skipping* a phase —
it has no notion of a phase being IN PROGRESS in another session, so nothing
stops a later phase opening alongside a running one. Do not recommend or start a
later phase "in parallel" with this one; the parallelism this pipeline wants is
fanning out lanes and specialists WITHIN a phase.

The cost is not theoretical. A p6 that starts before p5 finishes does not fail:
`exploit_prep` declares p5's `test-results.json` with `gate: "degrade"`, so it
self-stamps `degraded`, `degraded` is accounted for, and the phase closes on a
run that never saw p5's counterexamples.

And a waiver is never the way past a phase that has not finished. It is for a
tool that does not apply to this target. Waiving another session's open tools
closes out its in-flight work, and it is not told. (#3590)
