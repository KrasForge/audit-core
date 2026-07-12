---
description: Phase 3 — run automated static-analysis triage and fold findings into static-analysis.json
argument-hint: <path-to-target-repo>
---

Run Phase 3 automated triage on the target using the **audit-core** MCP tools, then delegate deep analysis to the `triage-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p3_automated_triage/static-analysis.json`.

1. Run the wrapped static analyzers (`standard_static_analyzers`) and the source-level detector passes. Use `scan_all` to run every source-level `*-scan` producer in one shot, or run targeted scanners (`oracle_scan`, `reentrancy`, `access_scan`, `arithmetic_scan`, `proxy_scan`, `mev_scan`, …) when you already know the risk areas from fingerprinting. Each folds into `static-analysis.json`; missing binaries degrade gracefully.
2. Read `static-analysis.json`. Deduplicate and cluster by locus.
3. **Delegate to the `triage-analyst` subagent** to separate true positives from noise, cross-reference against the threat model (`p2_threat_modeling/`), and prioritise the review queue.

Report the finding counts by detector/severity and the top candidate issues to carry into manual review (`/review`).
