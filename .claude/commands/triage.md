---
description: Phase 3 — run automated static-analysis triage and fold findings into static-analysis.json
argument-hint: <path-to-target-repo>
---

Run Phase 3 automated triage on the target using the **audit-core** MCP tools, then delegate deep analysis to the `triage-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p3_automated_triage/static-analysis.json`.

0. `set_phase("p3")` — keeps the orchestration tools + `scan_all` visible. (The 72 individual `*_scan` detectors are gated into `p3-scan:{core,erc,aa,crypto}` sub-groups; opt into one with `set_phase("p3-scan:core")` only for a targeted single-scanner re-run.) Then **load this phase's checklist** — invoke the `p3-triage` skill (plus the `p3-triage-erc` / `p3-triage-aa` / `p3-triage-crypto` subphase skills where their surface applies), or read `.claude/skills/p3-triage/checklist.md`; `scan_all` should cover every detector on it, so reconcile **run / skipped** against the checklist after the pass.
1. Run the wrapped static analyzers (`standard_static_analyzers`) **and every source-level detector pass** — this phase is the one where completeness matters most. **Default to `scan_all`**, which runs *every* `*_scan` producer in one shot; only drop to a sub-group's targeted scanners (`oracle_scan`, `reentrancy`, `access_scan`, `arithmetic_scan`, `proxy_scan`, `mev_scan`, …) for a focused *re-run* after `scan_all`, never as a substitute for it. Each folds into `static-analysis.json`; a scanner whose binary is missing degrades gracefully (records a `skippedReason`) — that's the only reason a detector should be absent from the run.
1b. Run the two **declarative** passes, which are deliberately outside `scan_all` so the curated sweep stays zero-false-positive: `solql_query` (SolQL-lite queries over the AST fact schema, every finding carrying the facts its rule fired on) and `negative_space` (the missing-mechanism family by negation-as-failure: stuck value, permanent lock, dead write, uninitialized read, unguarded sink, missing staleness check, unpausable mutation). Both fold their rows into `static-analysis.json`, and both ship as review leads at low confidence rather than confirmed vulns. Run `value_flow_completeness` (p1) first, or `negative_space` reports a deliberate burn as a stuck value and records that in `coverageLimitation`.
2. Read `static-analysis.json`. Deduplicate and cluster by locus.
3. **Delegate to the `triage-analyst` subagent** to separate true positives from noise, cross-reference against the threat model (`p2_threat_modeling/`), and prioritise the review queue.

Report the finding counts by detector/severity and the top candidate issues to carry into manual review (`/review`). Confirm `scan_all` ran every detector — list any that skipped for a missing binary (from the Phase-0 pre-flight / `/doctor`) so no detector silently sat out.
