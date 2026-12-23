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
3. **Per-finding reports — every High and Medium gets its own report, with its PoC embedded.**
   Two producers, because they cover different sets:
   - **`bug_reports`** writes an Immunefi-structured submission per **submittable** finding —
     one with a *runnable* PoC (`p8_reporting/immunefi/<ID>-<slug>.md`). By design it **omits**
     trusted-admin / conformance / unproven findings that have no runnable exploit, and it
     **skips any finding whose `description` is under three lines** (see `needsArgument` /
     `excludedDetail` in `bug-reports.json`) — expand those to ≥3 self-contained lines and re-run.
   - **`scripts/gen_per_finding_reports.py <target-repo>`** writes a report for **every**
     High/Medium finding regardless of submittability (`p8_reporting/findings/<ID>-<slug>.md`
     + index), reusing the same renderer. This is what guarantees the completeness rule.
   Set each finding's **`poc` field to the real PoC path(s)** (relative to the repo root, e.g.
   `test/exploit/PoCC.t.sol`) so the renderer **inlines the actual exploit source** — a bare
   scaffold path under `audit-output/` will not resolve and renders a "could not be read"
   stub. For a finding where a runnable exploit is genuinely N/A, put its concrete
   demonstration in `poc` (no `*.sol` path) with the one-line N/A reason. Then reconcile the
   `findings/` set against the p7 High/Medium list and confirm **none is missing**.
4. **Write the prose with the [`ste-plain-writing`](../ste-plain-writing/SKILL.md) skill.**
   Invoke it once the write-ups exist, and apply it to the report narrative and per-finding
   text (STE-flavored mode) and to every `## Recommendation` section (strict mode — those are
   procedures). It never touches the inlined PoC: that is evidence, and editing it invalidates
   the proof. Read that skill's **Preserve substance** and **Do not fragment the prose**
   sections before rewriting anything — a rewrite that drops a number, a `file:line`, a caveat
   or a template section is a regression, and chasing the linter's score produces a wall of
   two-line paragraphs that reads worse than the original.
5. Delegate to the **`report-writer`** lead; `/report` drives this flow.

## Completeness

Cover **every** validated finding with a full write-up (impact / root cause / PoC /
remediation) and reconcile the severity table against p7. **Every finding's write-up must
include its PoC** — the runnable Phase-6 exploit (or, only for a finding where a runnable
exploit is genuinely N/A, its concrete demonstration + the one-line reason). A finding with
no PoC and no recorded N/A reason is unproven and must not be reported — send it back to
`/exploit`, don't ship it. See [`checklist.md`](checklist.md)
for the exhaustive p8 tool list. **Before sharing anything outward, run it through the
redaction guard (`audit_core.redact`)** — reports can carry private RPC URLs, API keys, or
mnemonics from artifacts. Full playbook: [`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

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
