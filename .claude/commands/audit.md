---
description: Run a full smart-contract audit (phases 0-9) via the audit-core MCP tools — start from a bounty competition link and/or a GitHub repo link
argument-hint: <competition-link | github-link> [github-link]
---

You are an expert smart-contract security auditor driving the **audit-core** pipeline through its MCP tools (the `audit-core` MCP server must be connected — see `.mcp.json`). Orchestrate a full audit of the target below, making adaptive decisions between phases based on what each phase reveals.

**Arguments:** $ARGUMENTS
(If empty, ask the user for a bounty competition link and/or a GitHub repo link before starting. Default output dir: `audit-output/`.)

**Start from the engagement source.** Classify each argument by what it is, then establish the target:

- **`/audit <competition-link>`** — a bounty competition page (host is `cantina.xyz`, `code4rena.com`, `sherlock.xyz`, `immunefi.com`, `codehawks.cyfrin.io`, …). Fetch the page (the `fetch` / web-search MCP tools) to read the in-scope repository and clone it. `competition_url` = the link; `repo_url` = the repo you resolved (omit if the page exposes none yet).
- **`/audit <github-link>`** — a `github.com` repo URL. Clone it directly; there is no competition page. `repo_url` = the link; leave `competition_url` empty.
- **`/audit <competition-link> <github-link>`** — both given. Use each directly; still fetch the competition page for scope/severity context, but don't re-derive the repo. (A local path is also accepted for either — treat it as the already-cloned target.)

Then record what you have up front with `engagement_source(repo, competition_url=…, repo_url=…)` — at least one of the two links is required — so `scope.json` carries a `source` block (platform auto-detected from the competition URL).

Any single phase can also be run on its own via its command: `/scope` (0), `/fingerprint` (1), `/threat-model` (2), `/triage` (3), `/review` (4), `/dynamic` (5), `/exploit` (6), `/severity` (7), `/report` (8), `/remediate` (9), `/monitor` (10). This command orchestrates all of them end-to-end.

## How to run

**Delegate to the phase leads by default — invoking `/audit` *is* the request to
use subagents.** Every phase below that names a lead (`scope-analyst`,
`fingerprint-analyst`, `threat-modeler`, `triage-analyst`, `manual-reviewer`,
`dynamic-analyst`, `exploit-dev`, `severity-analyst`, `report-writer`,
`remediation-verifier`) is delegated to it unless the user says otherwise; the
leads fan out to their own specialists. Do not silently run a phase inline
because some ambient rule discourages spawning agents — this command is the
standing authorisation. Running solo is a *narrowing of the audit* and is the
user's call, not yours: if you cannot delegate, say so before starting the phase
rather than quietly covering fewer review lanes. Phase 4 is the one that matters
most — `manual-reviewer` dispatches nine review lanes, and a solo pass reliably
covers three or four of them.

Execute phases 0→9 in order. **Before each phase, call `set_phase("pN")`** (e.g. `set_phase("p1")`) to keep only that phase's tools visible; in triage, `set_phase("p3")` gives the orchestration tools (`scan_all` runs every scanner), and `set_phase("p3-scan:core")` etc. exposes individual scanners only if you need a targeted re-run. **After each tool call, read the resulting JSON artifact under `audit-output/<phase>/` and summarise the key findings before proceeding.** Adapt the pipeline to what you discover — route later tools by protocol category, upgrade model, ERCs detected, and risk-cluster distribution. Every tool degrades gracefully when an external binary is missing; note skipped tools, don't stop.

**Run the full applicable surface each phase — and use the phase skills to do it.** At the **start of every phase, invoke that phase's skill** with the Skill tool — `p0-scope`, `p1-fingerprint`, `p2-threat-model`, `p3-triage` (+ the `p3-triage-erc` / `p3-triage-aa` / `p3-triage-crypto` subphase skills where their surface applies), `p4-review`, `p5-dynamic`, `p6-exploit`, `p7-severity`, `p8-report`, `p9-remediate`. Each skill loads that phase's **`checklist.md`**: the *exhaustive*, generated list of the phase's MCP tools **and** external binaries (with install hints). **That checklist is the surface you run against** — the bullets below name only the *load-bearing* tools; the checklist is the full set (`set_phase("pN")` + `list_tool_groups` and the phase's `docs/phases.md` table corroborate it). Run **every tool on it that applies to this target**, routing by what fingerprinting and the threat model found (protocol category, ERCs/token standards, upgrade model, cross-chain/bridge surface, oracle/AMM usage). In **p3**, use `scan_all` to run every source-level scanner rather than hand-picking. A tool is legitimately left unrun only if it is genuinely N/A for the target (record why) or its binary is absent (it no-ops with a `skippedReason`). **Close each phase by reconciling its checklist** — tools run, tools N/A (with reason), tools skipped (missing binary) — so a tool that didn't run is always a recorded decision, never an oversight. When you delegate a phase to its lead subagent, the lead owns this same contract and the same checklist for its phase.

- **Phase 0 — Scoping** (skill `p0-scope`)**:** first verify **and install** the tool environment the *later* phases need, so triage/fuzzing/formal run for real instead of silently no-oping. Do a **report → install → re-verify** loop: `tools_report` (✓/✗ table of the ~60 optional external binaries grouped by the phase that invokes each, with a per-tool install hint for what's missing) and `check_external_server_env` (external data-source MCP servers have their API keys) → run `bash scripts/install-audit-toolchains.sh` to un-degrade the static-analysis / fuzzing / formal toolchains (idempotent + best-effort; for a non-EVM target also run the pack's `<pack>-doctor`) → `tools_report` again and report what's now installed vs. still degraded, grouped by phase. Then `engagement_source` (record the bounty competition + resolved repo link — see "Start from the engagement source" above), `scope_recon`, `provenance_check`, `target_profile` → read `p0_scoping/*.json`. If provenance shows integrity issues, **stop and alert the user** before continuing.
- **Phase 1 — Fingerprinting** (skill `p1-fingerprint`)**:** `environment_setup`, `surface_scan`, `skeleton` (read `p1_fingerprinting/skeleton.md` — the token-cheap signature-level view of the whole codebase to orient on before opening full contracts), then route by `protocolCategory`/`upgradeModel` — `control_plane_scan`, `value_flow_scan`, `dependency_scan`, `token_compatibility_matrix`, `read_only_reentrancy`, `erc_compliance`, `graph_analysis` → read `p1_fingerprinting/*.json`.
- **Phase 2 — Threat modeling** (skill `p2-threat-model`)**:** `trust_boundaries`, `threat_tooling`, `spec_reconstruction` (invariants), `scenario_harness_generator`, `design_model_check` (design-level temporal + `AG(EF exit)` reachability), `threat_outputs` → read `p2_threat_modeling/*.json`.
- **Phase 3 — Automated triage** (skill `p3-triage` + subphases `p3-triage-erc` / `p3-triage-aa` / `p3-triage-crypto`)**:** run the static analyzers + the source-level `*-scan` producers — **default to `scan_all`** (every scanner across core + erc + aa + crypto), not a hand-picked subset like `oracle_scan` / `reentrancy` / `access_scan` — and fold into `p3_automated_triage/static-analysis.json`. **Delegate deep triage to the `triage-analyst` subagent.**
- **Phase 4 — Manual review prep** (skill `p4-review`)**:** `review_prep`, `review_workspace`, `business_logic_review`, `lifecycle_review`, `async_composition` → `p4_manual_review/*.json`. (The review *plan* comes from Phase 2's `review_planning`.)
- **Phase 5 — Dynamic analysis** (skill `p5-dynamic`)**:** `test_prep`, `gen_invariants` (emits a runnable Foundry invariant suite), `test_workspace`, `test_results` — which **runs that suite under Foundry's built-in invariant fuzzer (`forge test`) as the baseline property-fuzzing campaign** when the target is a Foundry project (echidna/medusa/halmos layer on deeper campaigns when available; their absence is *not* "no campaign") → `p5_dynamic_analysis/*.json`.
- **Phase 6 — Exploit development** (skill `p6-exploit`)**:** `exploit_prep`, `exploit_chains`, `exploit_validation` → `p6_exploit_development/*.json`. **Delegate to the `exploit-dev` subagent** to build the PoCs and judge profitability. **Every reported bug ships with a runnable PoC** — a finding whose PoC won't reproduce stays an *unproven* candidate (not a reported bug); only a finding where a runnable exploit is genuinely N/A (informational, gas/QA, pure trusted-admin/centralization or design risk) graduates instead with a concrete demonstration + a one-line reason.
- **Phase 7 — Severity** (skill `p7-severity`)**:** calibrate every finding. **Delegate to the `severity-analyst` subagent.**
- **Phase 8 — Reporting** (skill `p8-report`)**:** assemble the report. **Delegate to the `report-writer` subagent.**
- **Phase 9 — Remediation** (skill `p9-remediate`)**:** `remediation_check`, `remediation_review`, `remediation_finalize` → `p9_remediation/*.json`.

## Output

After the run, give the user: a one-paragraph executive summary, the finding counts by calibrated severity, the highest-severity confirmed findings with their PoC status, and the paths to the generated artifacts (`audit-output/`). Include a **per-phase tool-coverage line** — for each phase, how many of its applicable tools ran vs. were N/A vs. skipped for a missing binary — so any gap in coverage is explicit. Flag any phase that degraded due to a missing tool (and, from the Phase-0 pre-flight, whether installing it would close the gap).

Each phase's exhaustive tool checklist ships with its **phase skill** (`.claude/skills/pN-*/checklist.md`, generated from the live registry) — invoke the skill to load it; the per-phase playbooks in `docs/phases.md` give the fuller prose. (`/monitor` — skill `p10-monitor` — runs Phase 10 for a deployed target after remediation.)
