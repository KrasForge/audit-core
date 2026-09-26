# Phase 9 — Remediation · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p9")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `remediation-verifier` · command: `/remediate`.

## MCP tools (6)

- [ ] `apply_rootcause_verdicts` — Phase 9 — apply your fix-review verdicts (MCP apply step).
- [ ] `autofix_patch` — Phase 9.6 — Mechanical remediations as unified diffs, emitted not applied.
- [ ] `prepare_rootcause_verdicts` — Phase 9 — prepare fix-review tasks (MCP prepare step).
- [ ] `remediation_check` — Phase 9A — Remediation verification: fix verification, deployment, operational readiness.
- [ ] `remediation_finalize` — Phase 9C — Finalise remediation: per-finding status, residual risk, sign-off → remediation.json.
- [ ] `remediation_review` — Phase 9B — Semi-automated fix-diff review: classify fixes, regression risk, incomplete fixes.

## External binaries this phase invokes (2)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `cast` (cast) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
