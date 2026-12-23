# Phase 7 — Severity triage · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p7")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `severity-analyst` · command: `/severity`.

## MCP tools (7)

- [ ] `apply_severity_decisions` — Phase 7C — apply your proposed final severities (MCP apply step).
- [ ] `economic_optimum` — Phase 7D — Optimal attack portfolio under a capital budget, via Logos.
- [ ] `exploit_frontier` — Phase 7E — Pareto frontier over the exploit set (profit, capital, detectability).
- [ ] `prepare_severity_decisions` — Phase 7C — prepare severity-decision tasks (MCP prepare step).
- [ ] `severity_calibration` — Phase 7B — Severity calibration: chain detection, condition annotation, design vs impl.
- [ ] `severity_prep` — Phase 7A — Severity prep: impact pre-fill, confidence scoring, platform rubrics.
- [ ] `severity_triage` — Phase 7C — Severity triage: final severity judgment → triaged-findings.json.

## External binaries this phase invokes (2)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `logos` (Logos) — install: `uv tool install git+https://github.com/KrasForge/Logos`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
