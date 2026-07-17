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
4. Delegate to the **`threat-modeler`** lead; `/threat-model` drives this flow.

## Completeness

Run the core tools **plus every conditional lane the fingerprint triggers** — don't skip a
lane that applies. See [`checklist.md`](checklist.md) for the exhaustive p2 tool list. A
lane is skipped only when its surface is genuinely absent from the target (record which and
why); close by reconciling **run / N/A / skipped**. Flag which invariants are **untested**.
Full playbook: [`../../../docs/phases.md`](../../../docs/phases.md).
