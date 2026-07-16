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

`scan_all` runs **every** detector across all four groups — the subphase skills are for a
targeted re-run of one domain, not a substitute for the full pass.

## Run

1. `set_phase("p3")` — keeps the orchestration tools + `scan_all` visible.
2. `standard_static_analyzers` (the wrapped analyzers) **and `scan_all`** — `scan_all` runs
   *every* `*_scan` producer (core + erc + aa + crypto) in one shot. **Default to it.** Drop
   into a `p3-scan:{core,erc,aa,crypto}` sub-group (via its subphase skill) for a single
   domain only as a targeted *re-run*, never as a substitute for the full pass.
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
