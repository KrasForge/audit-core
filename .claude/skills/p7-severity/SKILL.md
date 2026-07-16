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
[`../../../docs/phases.md`](../../../docs/phases.md).
