---
name: p5-dynamic
description: "Phase 5 dynamic analysis of a smart-contract audit target — turn the discovered invariants into runnable fuzz/formal harnesses and drive them: invariant fuzzing (Echidna/Medusa/Foundry), formal/symbolic (Halmos/SMTChecker/Certora/Scribble), and mutation/gas-DoS/fork testing. Use when running dynamic analysis, or when you need the exhaustive Phase-5 tool checklist. Drives all three technique families, not just one."
---

# Phase 5 — Dynamic analysis

Turn the derived invariants into runnable harnesses, drive the fuzzers/provers, and triage
the counterexamples into confirmed findings. Seeded by p2 invariants and p4 findings.

## Run

1. `set_phase("p5")`.
2. `temporal_invariants` — lower the Phase-2 design-level temporal properties onto the
   code, then `consolidate_invariants` so they reach the harness. A property verified on
   the *design* that fails on the *implementation* is the high-value finding this closes
   the loop for; a no-op when `design_model_check` never ran.
3. `test_prep`, `gen_invariants` (emits a runnable Foundry invariant suite), `test_workspace`
   (handlers + adversarial mocks). For a cross-chain / multi-instance target also
   `two_instance_harness` — scaffolds a 2-instance suite + a controllable relayer asserting
   the cross-instance invariants (the reorder/replay Highs a single-instance suite can't reach).
4. Drive **all three** technique families (each no-ops with a `skippedReason` when its
   toolchain is absent):
   - **fuzzing** → Echidna / Medusa via the workspace
   - **symbolic / formal** → `halmos_check`, `certora_prep`, `scribble_arm`,
     `formal_verify`
   - **robustness** → `mutation_test`, `gas_dos_test`, `fork_test`, `incentive_sim`
5. `test_results` — aggregate violations, coverage delta, confirmed findings.
6. Delegate to the **`dynamic-analyst`** lead; `/dynamic` drives this flow.

## Completeness

Drive **all three** families, not whichever is easiest — a family is skipped only when its
whole toolchain is missing (which the Phase-0 pre-flight should have installed). See
[`checklist.md`](checklist.md) for the exhaustive p5 tool list (MCP + external binaries with
install hints). Close by reconciling **run / N/A / skipped**.

**Then reconcile PROPERTIES, because the tool tally does not.** A campaign that ran is not a
campaign that checked anything:

- `gen_invariants` emits a `revert("… not implemented")` stub for every property it cannot
  encode. On a target outside the recognised protocol shapes that can be **all** of them — a
  suite of 17 invariants asserting nothing. Check `encodableInvariants` /
  `derivedInvariants` and the `familyGapSuspected` flag in `test-workspace.json`; when the
  gap is flagged the generated suite is a scaffold, and the properties must be hand-authored
  against the target's real interface or they are simply untested.
- **`0 violations` + `0 provenProperties` means nothing was decided — not that the target is
  clean.** Say "no property was decided", never "no violations found".
- An invariant recorded `unimplemented` is *untested*, not passing.

**Every derived invariant must reach a recorded decision, and the phase now enforces it.**
`consolidate_invariants` registers the invariant set as the denominator; from then on p5
**cannot close** while any of them is undecided. Record each one with `record_property`
(CLI `audit-core record-property --invariant <ID> --state ...`):

| state | means | requires |
|---|---|---|
| `holds` | checked and held | the campaign/test that decided it |
| `violated` | broken | `--evidence`, the counterexample |
| `undecidable` | genuinely could not be decided | `--blocker`, naming what stopped it |

`undecidable` is the honest escape and it is the exact analogue of an N/A tool waiver — a
signed-oracle payload you cannot forge, a fixture that will not stand up. Use it freely and
name the blocker. What is no longer possible is leaving a property silently undecided: that
is an untested property, and a tool tally cannot tell it apart from a checked one. `validate`
reports any undecided invariant as an **error**. (#3733)

Close with a property tally — how many **asserted**, how many **unimplemented**, how many
**decided** — alongside the tool tally. Full playbook:
[`../../../docs/phases.md`](../../../docs/phases.md).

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
