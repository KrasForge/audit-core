---
description: Phase 10 — stand up post-deployment monitoring, IR runbook, and re-audit triggers via audit-core
argument-hint: <path-to-target-repo>
---

Stand up Phase 10 monitoring for a **deployed** target using the **audit-core** MCP tools, delegating the monitor/IR/re-audit design to the `monitoring-engineer` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Also ask for the **deployed addresses** and **chains** to monitor. Output: `audit-output/p10_monitoring/`. Consumes `remediation.json` (Phase 9) as the deployed baseline and coverage source.

0. `set_phase("p10")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p10-monitor` skill (or read `.claude/skills/p10-monitor/checklist.md`), the exhaustive generated list of this phase's tools; run against it and reconcile **run / N/A / skipped**.
1. `monitoring_setup` — derive the operated monitor set (coverage, named owners, on-call rotation, tools, thresholds) from `remediation.json`. Coverage should include privileged actions, abnormal value movements, oracle deviations, invariant violations, failed critical-path txs, and proxy/bytecode changes.
2. `monitor_scaffold` — emit runnable monitor scaffolds (Forta / OZ Defender / Tenderly / CI) plus the incident-response runbook under a `scaffolds/` directory.
3. `reaudit_delta` — wire diff-detection against the audited baseline (the `scope.json` commit vs the deployed commit) and classify each change → re-scope decision (no-op / targeted diff-audit / full re-scope). Watch the governance/timelock queue, not just executed upgrades.
4. `monitor_finalize` — incident-response-readiness sign-off + bug-bounty triage/SLA → finalizes `monitoring.json`.

Read `monitoring.json` and `reaudit-delta.json`. Report the monitor coverage (every monitor must have an owner), the IR readiness (pause drill, escalation tree), and any re-audit triggers. **Phase 10 is a loop, not a terminus** — re-enter it on every upgrade and every incident; a value-flow or upgrade-model change re-enters Phase 0.
