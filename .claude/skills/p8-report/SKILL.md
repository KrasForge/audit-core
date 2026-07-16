---
name: p8-report
description: Phase 8 reporting for a smart-contract audit — assemble the client-ready report from the pipeline artifacts: executive summary, per-finding write-ups (impact / root cause / PoC / remediation), the calibrated severity table, and the coverage dashboard. Use when assembling the audit report, or when you need the exhaustive Phase-8 tool checklist. Run outward-facing output through the redaction guard first.
---

# Phase 8 — Reporting

Assemble the final report from the pipeline artifacts. Pure reasoning/assembly — no external
binaries.

## Run

1. `set_phase("p8")`.
2. `report_prep` → per-finding write-ups (`prepare_report_writeups` → `apply_report_writeups`)
   → `report_write`, `coverage_dashboard`, `report_validation`.
3. Delegate to the **`report-writer`** lead; `/report` drives this flow.

## Completeness

Cover **every** validated finding with a full write-up (impact / root cause / PoC /
remediation) and reconcile the severity table against p7. **Every finding's write-up must
include its PoC** — the runnable Phase-6 exploit (or, only for a finding where a runnable
exploit is genuinely N/A, its concrete demonstration + the one-line reason). A finding with
no PoC and no recorded N/A reason is unproven and must not be reported — send it back to
`/exploit`, don't ship it. See [`checklist.md`](checklist.md)
for the exhaustive p8 tool list. **Before sharing anything outward, run it through the
redaction guard (`audit_core.redact`)** — reports can carry private RPC URLs, API keys, or
mnemonics from artifacts. Full playbook: [`../../../docs/phases.md`](../../../docs/phases.md).
