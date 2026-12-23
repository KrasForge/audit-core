---
description: Phase 1 — fingerprint a target (framework, ERCs, actors, value flow, attack surface, source skeleton) via audit-core
argument-hint: <path-to-target-repo>
---

Fingerprint the target for a smart-contract audit using the **audit-core** MCP tools, delegating the synthesis to the `fingerprint-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p1_fingerprinting/`.

0. `set_phase("p1")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p1-fingerprint` skill (or read `.claude/skills/p1-fingerprint/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
1. `environment_setup` — detect compiler / build system / test framework; build and run the existing tests.
2. `skeleton` — then **read `audit-output/p1_fingerprinting/skeleton.md` before opening any source**. It lists every contract/module, its declarations, and every function/modifier signature with the body elided to `{ /* N lines */ }` — the whole control surface at ~10–20% of the raw-source tokens. Orient here first; open a function's full body from the real source only when you actually need it. (Solidity + the Rust/Cairo/Move/Sway/Aiken/TON-FunC/Tact packs are supported.)
3. `surface_scan` — protocol category, ERCs, nSLOC, inheritance, scope classification. Then route by what you find:
   - **access/privilege** → `control_plane_scan`
   - **value-moving** → `value_flow_scan`, `token_compatibility_matrix`, `read_only_reentrancy`, `composability_scan` (+ `permit2_scan`, `integration_packs_scan` when relevant)
   - **upgradeable** → `storage_layout_viz` (and `storage_layout_diff` for an upgrade), `erc_compliance`
   - **deps/coverage** → `dependency_scan`, `test_scan`, `forge_coverage` / `hardhat_coverage`
   - **structure/lineage** → `graph_analysis`, `selector_fingerprint`, `similarity_fingerprint`, and `fork_delta` (is this a fork of a known base? the bug usually lives in the diff)

Run **every** branch whose precondition the target meets — the bullets are routing, not a menu to pick one from: a value-moving upgradeable protocol with ERCs runs the value, upgradeable, *and* deps/structure branches, not just one. `set_phase("p1")` + `list_tool_groups` (and the p1 table in `openwiki/pipeline/phases.md`) show the full surface. Read the artifacts (`fingerprint.json`, `actors.json`, `value-flow.json`, `attack-surface.json`, `graph-analysis.json`, …). Every tool degrades gracefully when a binary is missing — note skips, don't stop. Close the phase by reconciling: which p1 tools ran, which were N/A (why), which skipped (missing binary).

Report: protocol category, upgrade model, ERCs detected, the actor/role map, the value-flow surface (custody, fees, MEV), and whether it's a fork of a known upstream. Recommend the next phase (`/threat-model`).
