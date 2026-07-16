---
name: p3-triage
description: Phase 3 automated triage of a smart-contract audit target — run the wrapped static analyzers and every applicable source-level *_scan detector, fold them into static-analysis.json, then separate true positives from noise. Use when running static analysis / automated triage on a target, or when you need the exhaustive Phase-3 detector checklist. Defaults to scan_all (every detector), never a hand-picked subset.
---

# Phase 3 — Automated triage

Run the full detector surface over the target, fold everything into
`p3_automated_triage/static-analysis.json`, then triage.

## Run

1. `set_phase("p3")` — keeps the orchestration tools + `scan_all` visible.
2. `standard_static_analyzers` (the wrapped analyzers) **and `scan_all`** — `scan_all` runs
   *every* `*_scan` producer in one shot. **Default to it.** Drop into a
   `p3-scan:{core,erc,aa,crypto}` sub-group for a single scanner only as a targeted *re-run*,
   never as a substitute for the full pass.
3. Read `static-analysis.json`; dedup and cluster by locus.
4. Delegate deep triage to the **`triage-analyst`** lead (true-positive filtering,
   threat-model cross-reference, review-queue ranking); `/triage` drives this flow.

## Completeness

p3 is the one phase where completeness matters most — a scanner is absent from the run
**only** when its binary is missing (it records a `skippedReason` — check the Phase-0
pre-flight / `/doctor` to see if it's installable). See [`checklist.md`](checklist.md) for
the exhaustive detector list. After `scan_all`, confirm every detector ran, and list any
that skipped so none silently sat out. Full playbook:
[`../../../docs/phases.md`](../../../docs/phases.md).
