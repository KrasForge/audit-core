---
description: Emit the incident-response runbook (pause drill, escalation tree, war-room, pre-simulated on-chain responses) + monitor scaffolds, without running all of Phase 10 (audit-core monitor_scaffold)
argument-hint: <path-to-target-repo>
---

Emit the incident-response runbook and runnable monitor scaffolds for a **deployed** target using the **audit-core** MCP tools, delegating to the `ir-runbook-engineer` specialist — without running the rest of Phase 10.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p10_monitoring/scaffolds/` (the emitted stubs) plus the `MonitorScaffold` records folded into `monitoring.json`. The scaffolder threads the p8 `report.json` in, so the configs are stamped with the real deployment addresses when it exists.

0. `set_phase("p10")` — narrow the tool surface to this phase.
1. `monitor_scaffold` — emit runnable monitor scaffolds (Forta / OZ Defender / Tenderly / CI) **plus the IR runbook** under `scaffolds/`.

The load-bearing deliverable is the **five-part IR runbook** — flag any response that isn't reachable or rehearsed:
- **Pause drill** — a reachable pause, rehearsed on a fork, with a measured time-to-pause (a pausable contract with no reachable unpause is its own finding).
- **Escalation tree** — L1 on-call → L2 incident commander → L3 pause signers → L4 leads, with concrete out-of-repo contacts.
- **War-room procedure** — single incident commander, timestamped incident log, comms channel pre-created.
- **Pre-simulated on-chain responses** — pause / whitehat-rescue / hotfix-upgrade / param-freeze / fund-freeze, each rehearsed on a fork.

Report the output directory (`audit-output/p10_monitoring/scaffolds/`), the emitted scaffolds, and the IR-runbook readiness. Scaffolds are **operator-edited stubs**, not deployed infra — run outward-facing output through the redaction guard before sharing.
