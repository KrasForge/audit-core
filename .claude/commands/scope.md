---
description: Phase 0 — scope a target repo (framework, contracts, upgrade model, provenance) via audit-core
argument-hint: <path-to-target-repo>
---

Scope the target repo for a smart-contract audit using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p0_scoping/`.

1. `scope_recon` — framework, contracts, dependencies, upgrade model.
2. `provenance_check` — commit integrity, submodules, build reproducibility.
3. `target_profile` — protocol type, attacker objectives, in/out-of-scope selection.

Read `scope.json`, `provenance.json`, `target-profile.json`. Report: the protocol category, upgrade model, contract/nSLOC count, and any **provenance integrity issues** (surface these prominently — they change how much the rest of the audit can trust the source). Then recommend the next phase (`/audit` for the full pipeline, or `/triage` to jump to static analysis).
