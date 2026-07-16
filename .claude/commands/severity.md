---
description: Phase 7 — calibrate finding severities (impact × likelihood, platform rubrics) via audit-core
argument-hint: <path-to-target-repo>
---

Calibrate Phase 7 severities for the confirmed findings using the **audit-core** MCP tools, delegating the judgement to the `severity-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p7_severity_triage/`. Consumes the validated findings and economic evidence from Phases 4–6.

0. `set_phase("p7")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p7-severity` skill (or read `.claude/skills/p7-severity/checklist.md`), the exhaustive generated list of this phase's tools; run against it and reconcile **run / N/A / skipped**.
1. `severity_prep` — impact categorisation, confidence scoring, platform-rubric prefill, duplicate-likelihood.
2. `severity_calibration` — impact × likelihood, chain-severity for exploit chains, condition annotation, design-vs-implementation flagging, and payout bands.
3. **Delegate to the `severity-analyst` subagent** to assign a defensible, consistent severity to each confirmed finding, using the economic/PoC evidence gathered in Phases 5–6 and the audit-core severity model.
4. `severity_triage` — merge the calibrated severities into `triaged-findings.json`.

Read `severity-calibration.json`, `triaged-findings.json`. Report the finding table by calibrated severity (impact × likelihood, with the rationale for anything borderline). Recommend `/report`.
