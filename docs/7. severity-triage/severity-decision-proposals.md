# Phase 7C — Severity-Decision Proposals (MCP prepare/apply)

**Artifacts:** `p7_severity_triage/severity-decision-tasks.json`, `severity-decisions-applied.json`
**Engine:** `audit_core.phases.p7_severity_triage.severity_proposals`
**CLI:** `severity-decisions-prepare` (`sdp`), `severity-decisions-apply` (`sda`)
**MCP:** `prepare_severity_decisions`, `apply_severity_decisions`

## Why — and why MCP instead of an LLM API

The final accountable severity is the auditor's call; `assign_severity` only picks a mechanical suggestion (`calibration.severitySuggestion → rubric → typical`), and `finalSeverity` / `justification` are free-form keys the 7C merge preserves for the auditor to add. Notably, 7B already computes an independent `llmSeverity` + `severityReasoning` that 7C never reads. This pass lets the **connected MCP client's model** weigh all the signals and propose a `finalSeverity` + written `justification` — the framework never calls an LLM API (posture B).

## Handshake
1. **`prepare_severity_decision_tasks`** → one task per finding carrying the 7A signals (rubric, typical severity, calibrated confidence, triage pre-fills) and the 7B signals (severity suggestion, `llmSeverity`, `severityReasoning`, chain rationale, warnings). No LLM call.
2. The agent reconciles the signals and proposes `finalSeverity` + `justification`.
3. **`apply_severity_decisions`** → writes those free-form keys onto the matching `triaged-findings.json` records (keyed by `id`), **never overwriting a `finalSeverity` the auditor already set**. Audit trail in `severity-decisions-applied.json`.

The accountable grade stays human — this proposes and justifies it.

## Data model
`SeverityDecisionTask` / `SeverityDecisionTasks` / `SeverityDecisionApplyResult`. `finalSeverity` / `justification` / `overrides` need no model change — they're free keys the 7C merge already carries.
