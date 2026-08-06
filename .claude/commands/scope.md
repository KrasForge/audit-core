---
description: Phase 0 — scope a target from a bounty competition link and/or a GitHub repo link via audit-core
argument-hint: <competition-link | github-link> [github-link]
---

Scope the target for a smart-contract audit using the **audit-core** MCP tools, delegating the scope/provenance judgement to the `scope-analyst` subagent.

**Arguments:** $ARGUMENTS (ask if empty). Output: `audit-output/p0_scoping/`.

0. `set_phase("p0")` — narrow the tool surface to this phase. Then **load this phase's checklist** — invoke the `p0-scope` skill (or read `.claude/skills/p0-scope/checklist.md`), the exhaustive generated list of this phase's tools + external binaries; run against it and reconcile **run / N/A / skipped**.
0.0 **Verify — and install — the tool environment (pre-flight).** Before any scoping work, make sure the tools every *later* phase needs (static analysis, symbolic execution, fuzzing, formal verification) are actually installed, not just the Phase-0 ones. Do a **report → install → re-verify** loop:
   1. **Report.** `tools_report` — probes the ~60 optional external binaries and returns a ✓/✗ table grouped by the phase that invokes each, with a one-line install hint for every *missing* tool. Present it grouped by phase and call out **load-bearing** gaps: a missing Slither/Aderyn/Mythril/Semgrep thins triage (p3); a missing Foundry/Echidna/Medusa thins fuzzing (p5); a missing Halmos/Mythril thins formal/symbolic (p2/p5). Also run `check_external_server_env` — the external data-source MCP servers (Etherscan, GitHub, …) that lack their API keys simply won't connect.
   2. **Install the load-bearing gaps.** Run the bundled installer to un-degrade the analysis toolchains: `bash scripts/install-audit-toolchains.sh` (static analysis + fuzzing + formal + sim/zk), or `bash scripts/install-audit-toolchains.sh --analysis` to install just the static-analysis / fuzzing / formal set. It is **idempotent** (skips anything already on PATH) and **best-effort** (a blocked download is reported, not fatal). For anything the installer doesn't cover, use the per-tool install hint from `tools_report`. For a **non-EVM** target, also run the pack's `<pack>-doctor` and its install hints (see `/pack-audit`).
   3. **Re-verify.** Run `tools_report` again and report what is now installed vs. still degraded, grouped by phase — so the residual gaps (and which later phase each one thins) are explicit going into the audit.

   4. **Check the declarative engine.** `rule_equivalence` — evaluates every packaged Datalog rule pack against its golden model, and against `souffle` when the binary is present. p1's negative-space templates, p2's review lanes, p3's correlation, taint, SolQL and missing-check family all run on that engine; if a ruleset regressed they each degrade to "derived nothing", which reads exactly like a clean target. A `packsFailing` above zero means every phase that evaluates the failing ruleset is suspect. Writes `rule-equivalence.json`.

   Every audit-core tool degrades gracefully when its binary is absent, so a gap never breaks the run — but installing the load-bearing tools *now* means p3/p5 run for real instead of silently no-oping later. If a tool can't be installed here (proprietary, licensed, or a blocked network), surface it prominently and note which phase stays degraded; don't loop on it.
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
