# Phase 8 — Reporting · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p8")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `report-writer` · command: `/report`.

## MCP tools (8)

- [ ] `apply_report_writeups` — Phase 8C — apply your drafted report prose (MCP apply step).
- [ ] `bug_reports` — Phase 8D — one Immunefi-structured submission per PoC-backed finding.
- [ ] `coverage_dashboard` — Phase 8 — Coverage dashboard (#1296): merge the siloed static / coverage / manual / fuzz / mutation / monitor / invariant signals into one per-contract matrix → coverage.json.
- [ ] `disclosure` — Phase 8.6 — Disclosure & embargo plan.
- [ ] `prepare_report_writeups` — Phase 8C — prepare report-writeup tasks (MCP prepare step).
- [ ] `report_prep` — Phase 8A — Report prep: finding IDs, pre-filled write-ups, platform template.
- [ ] `report_validation` — Phase 8B — Report validation: hardening checks, completeness, packaging, compliance, disputes.
- [ ] `report_write` — Phase 8C — Report writing: exec summary, polished findings, platform format, disputes.

## External binaries this phase invokes (0)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

_(none — pure reasoning/reporting phase; no external binary to install)_
