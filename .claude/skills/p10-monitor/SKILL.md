---
name: p10-monitor
description: Phase 10 monitoring for a deployed smart-contract target — stand up the post-deployment monitor set, the incident-response runbook, and the continuous re-audit triggers that diff on-chain changes against the audited baseline. Use when setting up monitoring / IR / re-audit triggers for a deployed target, or when you need the exhaustive Phase-10 tool checklist. Phase 10 is a loop, not a terminus.
---

# Phase 10 — Monitoring

Stand up post-deployment monitoring, the IR runbook, and re-audit triggers for a **deployed**
target. Consumes `remediation.json` (p9) as the deployed baseline.

## Run

1. `set_phase("p10")`. Ask for the **deployed addresses** and **chains** to monitor.
2. `monitoring_setup` (derive the monitor set — coverage, owners, thresholds),
   `monitor_scaffold` (runnable Forta / OZ Defender / Tenderly / CI scaffolds + IR runbook),
   `reaudit_delta` (diff on-chain changes vs the audited baseline → re-scope decision),
   `monitor_finalize` (IR-readiness sign-off → `monitoring.json`).
3. Delegate to the **`monitoring-engineer`** lead (monitoring / IR-runbook / re-audit-trigger
   specialists); `/monitor` drives this flow.

## Completeness

Cover **every** critical surface — privileged actions, abnormal value movements, oracle
deviations, invariant violations, failed critical-path txs, proxy/bytecode changes — and
give every monitor an owner. See [`checklist.md`](checklist.md) for the exhaustive p10 tool
list. **Phase 10 is a loop:** re-enter on every upgrade and incident; a value-flow or
upgrade-model change re-enters Phase 0. Full playbook:
[`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md).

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
