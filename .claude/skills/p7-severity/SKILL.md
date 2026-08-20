---
name: p7-severity
description: Phase 7 severity calibration for a smart-contract audit — assign a defensible, consistent impact × likelihood severity to each confirmed finding using the audit-core severity model and the economic/PoC evidence from earlier phases. Use when calibrating finding severities, or when you need the exhaustive Phase-7 tool checklist. A pure-reasoning phase — no external binaries.
---

# Phase 7 — Severity triage

Assign each confirmed finding a defensible severity (impact × likelihood), using the
severity model and the economic/PoC evidence gathered earlier. Pure reasoning — no external
binaries, so nothing here degrades.

## Run

1. `set_phase("p7")`.
2. `severity_prep` (impact pre-fill, confidence, platform rubrics) → `severity_calibration`
   (chain detection, design-vs-impl) → `severity_triage` (final judgment →
   `triaged-findings.json`) → `prepare_severity_decisions` → propose the final
   severities → `apply_severity_decisions` (writes `finalSeverity`/`justification`
   onto the triaged records).
   **`severity_triage` must run before `prepare_severity_decisions`/`apply_severity_decisions`** —
   apply matches proposals against the finding records `severity_triage` writes into
   `triaged-findings.json`; run before it, every proposal is skipped (the file holds no
   records yet). (#1959)
3. Delegate to the **`severity-analyst`** lead; `/severity` drives this flow.

## Dedup is p7's job, and p8 cannot do it for you

`severity_triage` writes `rootCause` and `duplicateOf` onto every record, and **p8 reports
one write-up per canonical finding** — so a run that leaves `duplicateOf` empty publishes one
report per *candidate* instead of per *bug*. Close the phase by collapsing them:

- Fill `rootCause` on every calibrated record: the mechanism at `file:line`, not the symptom.
- **Normalise near-duplicate `rootCause` strings.** Two records describing the same mechanism
  must carry the *same* canonical text, not two paraphrases — otherwise the cluster count is
  inflated by wording alone.
- Set `duplicateOf` on each non-canonical record to its canonical id. Pick the canonical by
  strength of evidence: a passing PoC over a scaffold, then higher severity, then precision.
- **Link, never delete.** A duplicate carries independent evidence and may match another
  researcher's submission — on a public contest that comparison is the whole game.
- Cluster on **mechanism**, not symptom or wording. Two findings that break the same invariant
  by different mechanisms are *not* duplicates. When unsure, leave them separate and say so:
  over-merging destroys real findings and is worse than under-merging.

**Report the collapse ratio when you close** — "61 High/Medium → 18 canonical findings" — and
name any pair you deliberately did not merge. A phase that closes without that ratio has not
deduplicated, whatever its tool tally says.

**Dispatch `dedup-dispute-analyst` only AFTER `severity_triage` has written records.** It is a
consumer: dispatched early it finds an absent or empty `triaged-findings.json`, dedups nothing,
and returns successfully. On the Datamine run it completed seven minutes in, before the file
existed, and left `duplicateOf` populated on 0 of 180 records — which `validate` passes clean
and no tool tally catches.

## Completeness

Calibrate **every** confirmed finding — none left un-triaged. See [`checklist.md`](checklist.md)
for the exhaustive p7 tool list. Use the platform rubric in force (from p0 scope) and the p6
economic evidence; record the impact × likelihood rationale per finding. Full playbook:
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
