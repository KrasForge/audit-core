---
description: Phase 0 — scope a target repo (framework, contracts, upgrade model, provenance) via audit-core
argument-hint: <path-to-target-repo>
---

Scope the target repo for a smart-contract audit using the **audit-core** MCP tools, delegating the scope/provenance judgement to the `scope-analyst` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/p0_scoping/`.

0. `set_phase("p0")` — narrow the tool surface to this phase.
0.0 **Establish the engagement source first.** Get the **bounty competition link** (the contest/bounty page on Cantina / Code4rena / Sherlock / Immunefi / CodeHawks). If `$ARGUMENTS` is a competition URL rather than a local path, treat it as this link. Then resolve the **GitHub repo link** *if available* — fetch the competition page (the `fetch` / web-search MCP tools) and read the in-scope repository from it; clone it to get the local target. Record both with `engagement_source(repo, competition_url=…, repo_url=…)` — it detects the platform and writes a `source` block into `scope.json`. `repo_url` is optional ("if available"); omit it when the page exposes no repo yet.
1. `scope_recon` — framework, contracts, dependencies, upgrade model (preserves the `source` block recorded in 0.0).
2. `provenance_check` — commit integrity, submodules, build reproducibility.
3. `target_profile` — protocol type, attacker objectives, in/out-of-scope selection.
4. Optional for a formal engagement: `effort_estimate`, `sbom`, `deployment_set`, `engagement_terms`, `intake`, `scope_conflicts`, `scope_signoff`.

Read `scope.json`, `provenance.json`, `target-profile.json`. Report: the engagement source (competition link + platform + resolved repo), the protocol category, upgrade model, contract/nSLOC count, and any **provenance integrity issues** — surface these prominently, they change how much the rest of the audit can trust the source. Then recommend the next phase (`/fingerprint`, or `/audit` for the full adaptive pipeline).
