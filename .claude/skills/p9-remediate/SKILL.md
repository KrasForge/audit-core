---
name: p9-remediate
description: Phase 9 remediation verification for a smart-contract audit — verify that fixes on a fix-branch actually resolve each finding's root cause (not just the symptom), introduce no regressions or new bugs, and are upgrade/storage-layout safe. Use when verifying fixes on a fix-branch, or when you need the exhaustive Phase-9 tool checklist. Reads the fix diff adversarially.
---

# Phase 9 — Remediation

Verify that fixes on a fix-branch resolve each finding's root cause, introduce no
regressions, and are upgrade-safe. Consumes the p8 report / p7 triaged findings.

## Run

1. `set_phase("p9")`.
2. `remediation_check` (diff fix-branch vs the audited baseline; verify each finding's
   **root cause** is fixed, check deployment/upgrade safety, detect regressions — pass
   `fix_branch` / `base_branch`), `remediation_review` (per-finding adequacy),
   `remediation_finalize` (per-finding sign-off → `remediation.json`).
3. Delegate to the **`remediation-verifier`** lead (with the
   `regression-upgrade-safety-reviewer` specialist); `/remediate` drives this flow.

## Completeness

Verify **every** finding — status one of fixed / partial / mitigated / acknowledged /
disputed, with the commit/diff evidence — none left unchecked. See [`checklist.md`](checklist.md)
for the exhaustive p9 tool list. Read the fix diff adversarially: a fix can introduce a new
bug or a storage-layout/upgrade break. Full playbook:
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
