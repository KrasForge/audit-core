# Phase 10 — Monitoring · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p10")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `monitoring-engineer` · command: `/monitor`.

## MCP tools (8)

- [ ] `exploit_monitor` — Phase 10.7 — Lower each demonstrated p6 exploit to a detection pattern.
- [ ] `invariant_monitor` — Phase 10.6 — Lower each p2 invariant to a runtime monitor pattern.
- [ ] `monitor_compile` — Phase 10.8 — Compile the monitor patterns to Forta / Defender / Tenderly.
- [ ] `monitor_finalize` — Phase 10C — Populate ownership, incident response, bug bounty, thresholds → monitoring.json.
- [ ] `monitor_placement` — Phase 10.9 — Choose the monitor set that covers the most value under a budget.
- [ ] `monitor_scaffold` — Phase 10B — Emit runnable monitoring scaffolds (Forta / Defender / Tenderly / CI) under scaffolds/.
- [ ] `monitoring_setup` — Phase 10 — Post-deployment monitoring, incident response & continuous audit.
- [ ] `reaudit_delta` — Phase 10 — Incremental re-audit delta: diff a *baseline* findings set against the current findings, scoped to the git diff (``since``..``until``) and its reverse-dependency closure → reaudit-delta.json.

## External binaries this phase invokes (0)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

_(none — pure reasoning/reporting phase; no external binary to install)_
