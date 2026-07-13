# Reporting

Phase 8 turns the pipeline's artifacts into a client-ready report. It presents the
findings the pipeline confirmed — it does not invent them.

## Structure

1. **Executive summary** — the protocol in a paragraph, scope, methodology, and the
   headline result (counts by severity, overall risk posture).
2. **Findings**, ordered by severity. For each: title, severity + confidence, affected
   `file:line`, **impact**, **root cause**, **proof of concept** (or "no PoC — <what's
   missing>"), and **concrete remediation**.
3. **Severity table** and an appendix listing the tools run — and any that degraded or were
   skipped, so coverage is stated honestly.

## Rules

- Every claim traces to an artifact or cited code — no unsupported assertions. If a finding
  lacks a PoC, say so plainly rather than overstating it.
- Write remediations as specific, actionable changes, not "consider reviewing".
- Be honest about coverage: name the phases/tools that were skipped and what that leaves
  unexamined.

## Rendering

`report_write` produces `report.json` and rendered Markdown. Pass `--html` for a
self-contained, themed HTML report with audience-tailored views
(`--view full|exec|submission`, `--theme …`) — `report.html`, `report.exec.html`,
`report.submission.html`. `coverage_dashboard` adds a coverage summary; `disclosure` plans
responsible disclosure / embargo.

## Redaction — before anything leaves the machine

Reports and disclosure packages can carry private RPC URLs, API keys, or seed mnemonics
pulled from artifacts. The renderer routes both the Markdown and HTML paths through the
redaction guard (`audit_core.redact`). Verify nothing sensitive slipped through
(especially in embedded PoCs and tool logs), and never paste secrets into chat or a
report.

## Integration

`export_sarif` maps the triaged findings to SARIF 2.1.0 (`findings.sarif`) for GitHub code
scanning, VS Code, and CI annotations.
