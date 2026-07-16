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
[`../../../docs/phases.md`](../../../docs/phases.md).
