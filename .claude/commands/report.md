---
description: Phase 8 — assemble the audit report from the pipeline artifacts via audit-core
argument-hint: <path-to-target-repo>
---

Assemble the Phase 8 audit report for the target, delegating the write-up to the `report-writer` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p8_reporting/`.

1. Confirm the upstream artifacts exist: findings (`p4_manual_review/`, `p6_exploit_development/`), calibrated severities (`p7_severity_triage/`). If severities aren't calibrated yet, run the `severity-analyst` subagent first.
2. **Delegate to the `report-writer` subagent** to generate the report (executive summary, per-finding write-ups with impact / root cause / PoC / remediation, and the severity table) into `p8_reporting/report.json` and its rendered Markdown.
3. Before sharing anything outward, run it through the redaction guard (`audit_core.redact`) — the report can carry private RPC URLs, keys, or mnemonics from artifacts.

Report the final finding table and the path to the rendered report.
