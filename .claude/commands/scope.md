---
description: Phase 0 — scope a target from a bounty competition link and/or a GitHub repo link via audit-core
argument-hint: <competition-link | github-link> [github-link]
---

Scope the target for a smart-contract audit using the **audit-core** MCP tools, delegating the scope/provenance judgement to the `scope-analyst` subagent.

**Arguments:** $ARGUMENTS (ask if empty). Output: `audit-output/p0_scoping/`.

0. `set_phase("p0")` — narrow the tool surface to this phase.
0.0 **Verify the tool environment is properly installed (pre-flight).** Before any scoping work, confirm the pipeline can actually run:
   - `tools_report` — probes the ~40 optional external analysis binaries (Slither, Aderyn, Mythril, Foundry/forge, Echidna, Medusa, Halmos, Heimdall, semgrep, …) and returns a ✓/✗ table grouped by phase. Present it grouped by phase with a one-line per-phase summary and call out **load-bearing** gaps (a missing Slither/Aderyn thins triage; missing Foundry/Echidna/Medusa/Halmos thins dynamic analysis).
   - `check_external_server_env` — confirms the external data-source MCP servers (Etherscan, GitHub, …) have their required env vars set; report any that are missing keys and will simply not connect.
   - For a **non-EVM** target, also run the pack's `<pack>-doctor` (see `/pack-audit`).

   Every audit-core tool degrades gracefully when its binary is absent, so a gap doesn't break the run — this step sets expectations and lets the user install anything load-bearing *before* the audit starts, rather than discovering a silently-degraded phase later. Surface the gaps prominently; if a load-bearing tool is missing, note the install hint from the report and let the user decide whether to install it before continuing.
0.1 **Establish the engagement source.** Classify each argument and establish the target:
   - a **competition link** (host `cantina.xyz` / `code4rena.com` / `sherlock.xyz` / `immunefi.com` / `codehawks.cyfrin.io` / …) → fetch the page (`fetch` / web-search MCP tools) to read the in-scope repository and clone it; `competition_url` = the link, `repo_url` = the resolved repo (omit if none exposed yet);
   - a **`github.com` link** → clone it directly; `repo_url` = the link, `competition_url` empty;
   - **both** → use each directly (still read the competition page for scope/severity context). A local path is accepted for either.

   Then `engagement_source(repo, competition_url=…, repo_url=…)` — at least one link is required — detects the platform and writes a `source` block into `scope.json`.
1. `scope_recon` — framework, contracts, dependencies, upgrade model (preserves the `source` block recorded in 0.1).
2. `provenance_check` — commit integrity, submodules, build reproducibility.
3. `target_profile` — protocol type, attacker objectives, in/out-of-scope selection.
4. Optional for a formal engagement: `effort_estimate`, `sbom`, `deployment_set`, `engagement_terms`, `intake`, `scope_conflicts`, `scope_signoff`.

Read `scope.json`, `provenance.json`, `target-profile.json`. Report: the engagement source (competition link + platform + resolved repo), the protocol category, upgrade model, contract/nSLOC count, and any **provenance integrity issues** — surface these prominently, they change how much the rest of the audit can trust the source. Then recommend the next phase (`/fingerprint`, or `/audit` for the full adaptive pipeline).
