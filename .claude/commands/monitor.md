---
description: Phase 10 — stand up post-deployment monitoring, IR runbook, and re-audit triggers via audit-core
argument-hint: <path-to-target-repo>
---

Stand up Phase 10 monitoring for a **deployed** target using the **audit-core** MCP tools, delegating the monitor/IR/re-audit design to the `monitoring-engineer` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Also ask for the **deployed addresses** and **chains** to monitor. Output: `audit-output/p10_monitoring/`. Consumes `remediation.json` (Phase 9) as the deployed baseline and coverage source.

0. `set_phase("p10")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p10-monitor` skill (or read `.claude/skills/p10-monitor/checklist.md`), the exhaustive generated list of this phase's tools; run against it and reconcile **run / N/A / skipped**.
1. `monitoring_setup` — derive the operated monitor set (coverage, named owners, on-call rotation, tools, thresholds) from `remediation.json`. Coverage should include privileged actions, abnormal value movements, oracle deviations, invariant violations, failed critical-path txs, and proxy/bytecode changes.
2. `invariant_monitor`, then `exploit_monitor`, then `monitor_compile` — lower the audit's own work into live monitors: each p2 invariant becomes a per-block check firing on its violation, each demonstrated p6 exploit becomes the correlated event sequence that is its on-chain signature, and both compile to Forta / OZ Defender / Tenderly configs. Read `monitor-patterns.json` `skipped`: a prose-only invariant is a monitoring coverage gap to raise, not an absent one.
3. `monitor_scaffold` — emit runnable monitor scaffolds (Forta / OZ Defender / Tenderly / CI) plus the incident-response runbook under a `scaffolds/` directory. It also writes each compiled config from step 2 as a deployable file.
4. `reaudit_delta` — wire diff-detection against the audited baseline (the `scope.json` commit vs the deployed commit) and classify each change → re-scope decision (no-op / targeted diff-audit / full re-scope). Its `trigger` holds that decision and the exact command: run `/review-diff …` or `/audit … --mode pr-diff --base … --head …` as given; on `blocked`, fix what its reason names first. Watch the governance/timelock queue, not just executed upgrades.
5. `monitor_finalize` — incident-response-readiness sign-off + bug-bounty triage/SLA → finalizes `monitoring.json`.

Read `monitoring.json` and `reaudit-delta.json`. Report the monitor coverage (every monitor must have an owner), the IR readiness (pause drill, escalation tree), and any re-audit triggers. **Phase 10 is a loop, not a terminus** — re-enter it on every upgrade and every incident; a value-flow or upgrade-model change re-enters Phase 0.
