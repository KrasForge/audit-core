# ADR-005: Design-level model-checking track (Quint/TLA+)

Status: **Accepted** · Relates to: #2081 (epic), #2082 to #2089 (children)

## Context

The p3 and p4 detectors reason about *code*. But a whole class of bugs lives at
the **design** level and is temporal or interleaving in nature: funds that can get
permanently stuck, a paused state that can never be cleared, an invariant that
holds under one transaction order but breaks under an adversarial one, a
migration that silently opens an admin-only path. Structural detectors can only
*approximate* these (`stuck_value_scan`, `pause_coverage_scan`, `mev_scan`). A
model checker over the protocol's state machine settles them.

## What landed

| # | Piece |
|---|---|
| #2082 | The **seam**: `modelcheck.driver` runs `quint` / Apalache / TLC and parses pass/violation + counterexample, no-op with a reason when absent. One place owns "is the binary present?". |
| #2083 | Scaffold a Quint model from the p2 state machine: start from the reconstructed machine, not a blank file. |
| #2084 | Temporal property templates that the liveness code-level detectors cannot express: funds-recoverable, no-permanent-lock, no-deadlock. |
| #2085 | A multi-actor / tx-ordering **interleaving** model, design-level MEV, whose counterexample is a front-run/sandwich sequence. |
| #2086 | The model as an **intended-policy oracle** for the spec-conformance lane, a machine-checkable expected-vs-actual for wrong-policy bugs. |
| #2087 | Mine the invariants the model **proves** as high-confidence seeds for `derive_invariants` / SpecIR / p5. |
| #2088 | A counterexample trace turns into a **PoC seed**: the action sequence becomes a Foundry test skeleton for p6. |
| #2089 | Model the **upgrade** as a transition and check invariants survive the migration, the semantic dual of `storage_layout_diff`. |

## Design contract

- **Graceful degradation.** With no checker on PATH the driver no-ops with a
  reason. Every child still produces its spec or scaffold as pure text, so
  modeling artifacts are always generated and only the *verification* step needs
  the binary.
- **Bidirectional with the pipeline.** The track consumes p2 (the state machine)
  and produces into p5 (verified invariant seeds), p6 (PoC seeds), p4 (policy
  oracle, MEV interleavings) and p9 (migration safety). It is a member of the
  pipeline, not a side tool.
- **Counterexamples are first-class.** A violation is never just "false". It is a
  concrete trace that becomes a PoC or a policy divergence.

## Consequences

The temporal and interleaving properties that structural detection can only
approximate become checkable, and a proven design bug arrives with a runnable
scaffold. A machine without a model checker keeps producing every modeling
artifact and simply skips the verify step.
