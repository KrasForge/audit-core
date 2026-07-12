# Phase 8C — Report-Writeup Proposals (MCP prepare/apply)

**Artifacts:** `p8_reporting/report-writeup-tasks.json`, `report-writeups-applied.json`
**Engine:** `audit_core.phases.p8_reporting.report_proposals`
**CLI:** `report-writeups-prepare` (`rwup`), `report-writeups-apply` (`rwa`)
**MCP:** `prepare_report_writeups`, `apply_report_writeups`

## Why — and why MCP instead of an LLM API

Report writing has the most authoring work: per-finding prose (title / impact / description / attack scenario / recommendation) and the executive summary / system overview. `recommendation` has no upstream source, and the 8A-drafted `description` was previously dropped before reaching the report. This pass lets the **connected MCP client's model** draft that prose — the framework never calls an LLM API (posture B).

(As part of this, `description` was added to `ReportFinding` and is now carried through `polish_findings`, so a drafted narrative survives into the report.)

## Handshake
1. **`prepare_report_writeup_tasks`** → one task per report finding (severity, classification, affected code, root cause, PoC) plus a `summary` task (report meta + severity mix). No LLM call.
2. The agent drafts the prose, grounded in the affected source.
3. **`apply_report_writeups`** → fills only *blank* prose fields on the matching `report.json` findings (and the executive summary / overview), **never overwriting prose the auditor wrote**. `merge_report` then preserves these on later rebuilds. Requires an existing `report.json` (run `report-write` first). Audit trail in `report-writeups-applied.json`.

## Data model
`ReportWriteupTask` / `ReportWriteupTasks` / `ReportWriteupApplyResult`; the report prose fields live on `ReportFinding`.
