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

## Completeness

Calibrate **every** confirmed finding — none left un-triaged. See [`checklist.md`](checklist.md)
for the exhaustive p7 tool list. Use the platform rubric in force (from p0 scope) and the p6
economic evidence; record the impact × likelihood rationale per finding. Full playbook:
[`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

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
