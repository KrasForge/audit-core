---
description: Phase 8 — assemble the audit report from the pipeline artifacts via audit-core
argument-hint: <path-to-target-repo>
---

Assemble the Phase 8 audit report for the target, delegating the write-up to the `report-writer` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p8_reporting/`.

0. `set_phase("p8")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p8-report` skill (or read `.claude/skills/p8-report/checklist.md`), the exhaustive generated list of this phase's tools; run against it and reconcile **run / N/A / skipped**.
1. Confirm the upstream artifacts exist: findings (`p4_manual_review/`, `p6_exploit_development/`), calibrated severities (`p7_severity_triage/`). If severities aren't calibrated yet, run `/severity` (the `severity-analyst` subagent) first.
2. **Delegate to the `report-writer` subagent** to generate the report (executive summary, per-finding write-ups with impact / root cause / PoC / remediation, and the calibrated severity table) into `p8_reporting/report.json` and its rendered Markdown. **Every finding's write-up must carry its PoC** — the runnable Phase-6 exploit, or (only where a runnable exploit is genuinely N/A: informational, gas/QA, pure trusted-admin/centralization or design risk) a concrete demonstration + a one-line reason. A finding with neither is unproven — send it back to `/exploit` rather than shipping it. For a client-ready deliverable, `report_write --html` renders themed `report.html` / `report.exec.html` / `report.submission.html`; `coverage_dashboard` and `disclosure` add a coverage summary and embargo plan.
3. Before sharing anything outward, ensure output passed through the redaction guard (`audit_core.redact` — the renderer applies it on both the Markdown and HTML paths) — reports can carry private RPC URLs, keys, or mnemonics pulled from artifacts. Never paste secrets into chat.

Report the final finding table and the path to the rendered report. If a fix-branch exists, recommend `/remediate`.
