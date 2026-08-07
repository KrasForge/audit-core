---
name: p3-triage
description: Phase 3 automated triage of a smart-contract audit target — run the wrapped static analyzers and every applicable source-level *_scan detector, fold them into static-analysis.json, then separate true positives from noise. Use when running static analysis / automated triage on a target, or when you need the exhaustive Phase-3 detector checklist. Defaults to scan_all (every detector), never a hand-picked subset.
---

# Phase 3 — Automated triage

Run the full detector surface over the target, fold everything into
`p3_automated_triage/static-analysis.json`, then triage.

## Subphases (match the tool gating)

p3's scanners are gated into sub-groups; the specialized ones are their own subphase skills,
so you can re-run just one domain. The parent (this skill) owns orchestration + the
`p3-scan:core` general detectors:

- [`p3-triage-erc`](../p3-triage-erc/SKILL.md) — ERC & token-standard detectors (`p3-scan:erc`)
- [`p3-triage-aa`](../p3-triage-aa/SKILL.md) — account-abstraction detectors (`p3-scan:aa`)
- [`p3-triage-crypto`](../p3-triage-crypto/SKILL.md) — cryptography & cross-chain detectors (`p3-scan:crypto`)

`scan_all` runs the curated aggregate across all four groups — the subphase skills are for
a targeted re-run of one domain, not a substitute for the full pass.

**`scan_all` is not quite everything.** **Nine** gated detectors are deliberately kept out of
`_PASSES` so the aggregate stays zero-false-positive: `code_hygiene_scan`, `process_defect_scan`, `vyper_scan`, `pause_coverage_scan`, `spec_conformance_scan`, `taint_scan`, `interval_scan`, `conservation_scan` and `effect_scan`.
They are opt-in standalone passes — run each explicitly when its precondition holds, and
record it as run / N/A in the phase reconciliation. Treating `scan_all` as exhaustive is
how they get silently skipped in an audit. (#2571)

This list said **seven** while `scan_all._PASSES` excluded nine, and the two it omitted —
`conservation_scan` and `effect_scan` — had no CLI subcommand and no MCP tool either, so
they were unreachable from a real audit in both directions at once. Both now register as
standalone passes. Keep this count in step with the NOTE in `scan_all.py`; the generated
[`checklist.md`](checklist.md) enumerates the live surface. (#3301)

**`taint_scan` cannot decide anything without sources and sinks.** It reports
`flows: 0` with a `skippedReason` saying an empty result is UNDECIDED, not clean —
record it that way rather than as a clean pass.

## Run

1. `set_phase("p3")` — keeps the orchestration tools + `scan_all` visible.
2. `standard_static_analyzers` (the wrapped analyzers) **and `scan_all`** — `scan_all` runs
   the curated `*_scan` aggregate (core + erc + aa + crypto) in one shot. **Default to it.**
   Then run the nine standalone passes it excludes where they apply: `code_hygiene_scan`, `process_defect_scan`, `vyper_scan`, `pause_coverage_scan`, `spec_conformance_scan`, `taint_scan`, `interval_scan`, `conservation_scan` and `effect_scan`.
   Drop into a `p3-scan:{core,erc,aa,crypto}` sub-group (via its subphase skill) for a
   single domain only as a targeted *re-run*, never as a substitute for the full pass.
3. Read `static-analysis.json`; dedup and cluster by locus.
4. Delegate deep triage to the **`triage-analyst`** lead (true-positive filtering,
   threat-model cross-reference, review-queue ranking); `/triage` drives this flow.

## Completeness

p3 is the one phase where completeness matters most — a scanner is absent from the run
**only** when its binary is missing (it records a `skippedReason` — check the Phase-0
pre-flight / `/doctor` to see if it's installable). The exhaustive detector list spans this
skill's [`checklist.md`](checklist.md) (orchestration + `p3-scan:core`) **plus** the three
subphase checklists (`p3-triage-erc` / `-aa` / `-crypto`); `scan_all` covers all four. After
`scan_all`, confirm every detector ran, and list any that skipped so none silently sat out.
Full playbook: [`../../../docs/phases.md`](../../../docs/phases.md).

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
