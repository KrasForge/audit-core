# CLAUDE.md

Guidance for Claude Code working in — and driving audits with — this repo.
For build-system / code-style / testing details see **`AGENTS.md`**; this file
focuses on how to *use* audit-core from Claude Code.

## What this is

`audit-core` is an 11-phase smart-contract security pipeline (scoping →
fingerprinting → threat-modeling → triage → manual review → dynamic analysis →
exploit dev → severity → reporting → remediation → monitoring). It wraps 30+
external tools and exposes the whole pipeline two ways: a CLI (`audit-core`) and
an **MCP server** (`audit-core-mcp`, 219 tools) designed to be driven by an
LLM agent — i.e. Claude Code. The framework itself makes no LLM API calls; *you*
are the reasoning layer that sequences the tools and interprets the artifacts.

## Driving an audit from Claude Code

The `audit-core` MCP server is wired in **`.mcp.json`** (approve it on first run).
Setup is automatic: a **SessionStart hook** in `.claude/settings.json` ensures the
`mcp` dependency is installed, and the server command self-bootstraps if not — so
it connects on a fresh container without a manual `pip install`. `.claude/settings.json`
also **pre-approves the audit tool surface** (`mcp__audit-core__*`, the external
data-source MCP servers, and the audit Bash toolchain) so a run isn't interrupted
by permission prompts. Once connected, its tools appear as `mcp__audit-core__*`.
Then use the slash commands:

| Command | Phase | What it does |
|---|---|---|
| `/audit <repo>` | 0–10 | Full adaptive pipeline (delegates to the subagents below) |
| `/scope <repo>` | 0 | Tooling pre-flight, framework, contracts, upgrade model, provenance |
| `/fingerprint <repo>` | 1 | Framework/ERCs/actors/value-flow + the source `skeleton` |
| `/threat-model <repo>` | 2 | Trust boundaries, invariants, attack trees, review lanes |
| `/triage <repo>` | 3 | Run static analyzers + `*-scan` producers, then triage |
| `/review <repo>` | 4 | Perform the manual-review lanes; record findings |
| `/dynamic <repo>` | 5 | Invariant fuzzing, formal/symbolic, mutation & fork testing |
| `/exploit <repo>` | 6 | PoC scaffolds, red-team validation, economic modeling |
| `/severity <repo>` | 7 | Calibrate impact × likelihood (delegates to `severity-analyst`) |
| `/report <repo>` | 8 | Assemble the client-ready report |
| `/remediate <repo>` | 9 | Verify fixes on a fix-branch resolve the findings |
| `/monitor <repo>` | 10 | Post-deployment monitoring, IR runbook, re-audit triggers |

Each per-phase command starts with `set_phase("pN")` so only that phase's tools
are visible; `/audit` orchestrates the whole sequence.

**Phase skills carry the completeness checklist.** Each phase is also a **Skill**
(`.claude/skills/p0-scope` … `p10-monitor`) — thin, auto-triggered on phase intent,
and shipping a **`checklist.md`**: the *exhaustive* list of that phase's tools (MCP
tools + the external binaries it invokes, with install hints) so you run the full
applicable surface, not a hand-picked few, and reconcile **run / N/A / skipped** to
close the phase. Those checklists are **generated** from the live registry by
`.claude/skills/_generate_phase_checklists.py` (guarded by
`tests/test_phase_checklists.py`) — never hand-edited; re-run the generator after
changing the tool surface. **`/audit` and each per-phase `/command` invoke the phase
skill at the start of the phase** (via the Skill tool) to load its `checklist.md`, then
run the phase against that list — that's how the completeness contract is enforced in a
run, not just described. The skill delegates execution to the phase lead.

**Phase 3 is split into subphase skills matching the scan gating.** The parent
`p3-triage` holds orchestration + `scan_all` + the `p3-scan:core` detectors; the three
specialized scan sub-groups are their own subphase skills — `p3-triage-erc`
(`p3-scan:erc`), `p3-triage-aa` (`p3-scan:aa`), `p3-triage-crypto` (`p3-scan:crypto`).
`scan_all` still runs every detector across all four groups; the subphase skills exist for
a targeted re-run of one domain (`set_phase("p3-scan:erc")`, …).

**Start every audit from the engagement source.** An audit begins from a
**bounty competition link** (the contest/bounty page on Cantina / Code4rena /
Sherlock / Immunefi / CodeHawks), a **GitHub repo link**, or both — so
`/audit` (and `/scope`) accept `<competition-link>`, `<github-link>`, or
`<competition-link> <github-link>`. Given only a competition link, fetch the
page (the `fetch` / web-search MCP servers) to read the in-scope repository and
clone it; given only a repo link, clone it directly. Record what you have with
the Phase-0.0 `engagement_source` tool (CLI `engagement-source`) — at least one
link is required: it detects the platform from the competition URL and writes a
`source` block into `scope.json`. `scope_recon` preserves that block, and
`intake` surfaces both URLs in its questionnaire, so the provenance of *how* the
target was found travels with the audit.

**Cross-cutting commands** (not tied to one phase):

| Command | What it does |
|---|---|
| `/pack-audit <ecosystem> <repo>` | Full audit for a **non-EVM** target (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano) via the pack `<pack>-*` CLI → `pack_bridge` → reused p7–p10 pipeline |
| `/doctor` | ✓/✗ table of installed external tools, grouped by phase (`tools_report`) — run first |
| `/fork-delta <repo>` | "The bug lives in the diff" — detect the fork base and rank the modified code (`fork_delta`) |
| `/review-diff <repo> <base> [head]` | PR-native diff review — run the curated detectors over a diff's changed Solidity (+ reverse-import closure), hunk-anchor findings to changed lines (`review_diff`); ships a `pr-review` GitHub Action that posts them as inline PR comments |
| `/sarif <repo>` | Export findings as SARIF 2.1.0 for GitHub code scanning / CI (`export_sarif`) |
| `/validate <repo>` | Check artifact schemas + cross-phase integrity (`validate`) |

Specialized **subagents** (in `.claude/agents/`) give every phase a specialist
team: a per-phase **lead** that coordinates several **domain specialists** it
fans out to (in parallel where independent) and synthesizes. For example the
Phase 4 lead `manual-reviewer` fans out to eight review-lane specialists
(`access-control-reviewer`, `accounting-reviewer`, `oracle-pricing-reviewer`,
`reentrancy-composition-reviewer`, `upgradeability-reviewer`,
`cross-chain-reviewer`, `mev-ordering-reviewer`, `business-logic-reviewer`);
Phase 1 `fingerprint-analyst` → value-flow / access-model / dependency /
fork-lineage; Phase 2 `threat-modeler` → trust-boundary / invariant / attack-tree;
Phase 5 `dynamic-analyst` → harness / fuzzing / formal / mutation-coverage;
Phase 6 `exploit-dev` → poc-author / chain-composer / economic-viability. The
`/audit` orchestrator and per-phase commands delegate to the leads; you can also
invoke any specialist directly. Each lead's `## Specialists` section names its team.

The exhaustive per-phase tool lists and playbooks are consolidated in
**`docs/phases.md`**. Consult it when you need the full tool set for a phase; the
slash commands intentionally name only the load-bearing tools.

## Working with the tool surface

- **231 MCP tools + 230 core CLI subcommands** (plus per-ecosystem pack
  subcommands; 370 counting packs). Pick the *phase* by where you are, then within
  that phase run the **full applicable surface** — don't hand-pick a favourite few.
  Every source-level detector is a `*_scan` MCP tool / `*-scan` CLI subcommand
  that folds into `p3_automated_triage/static-analysis.json`; `scan_all` runs
  them all at once.
- **Completeness contract — run every tool that applies, each phase.** The slash
  commands and the tables above name only the *load-bearing* tools; each phase
  exposes more. Enumerate a phase's full set with `set_phase("pN")` +
  `list_tool_groups` (and the phase's tool table in `docs/phases.md`) and run
  **every tool whose precondition the target meets** — route by protocol category,
  ERCs/token standards, upgrade model, cross-chain/bridge surface, oracle/AMM
  usage (what p1/p2 found). For p3 that means `scan_all`, not a hand-picked subset.
  A tool is left unrun only if it is genuinely N/A (record why) or its binary is
  absent (auto-`skippedReason`). Close each phase by reconciling its surface —
  run / N/A / skipped — so a tool that didn't run is a recorded decision, not an
  oversight. Each lead subagent owns this contract for its phase.
- **The completeness contract is enforced, not just described — the phase-order
  gate.** Every tool call (CLI *and* MCP) is recorded in
  `audit-output/phase-ledger.json`, and **no phase-N tool runs while an earlier
  phase still has an unaccounted tool**. Accounted means ran, skipped (binary
  absent), degraded (ran on an incomplete upstream — it counts, and `validate`
  still refuses to call it clean), or **waived**: recorded N/A for this target
  *with a reason*. When a call is refused you get the open list and the two ways
  past it:
  - `phase_status(repo)` / `audit-core phase-status <repo>` — what each phase
    still owes;
  - `phase_waive(repo, phase="p2", tool="<name>|*", reason="...")` /
    `audit-core phase-waive <repo> --phase p2 --tool <name> --reason "..."` —
    the honest close-out for a tool this target has no surface for.

  `scan_all` accounts for all 69 p3 detectors in one call. `audit-core run`
  sweeps p0–p3 and records each step, leaving open exactly the human-input p0
  producers it never runs (`engagement-source`, `intake`, `engagement-terms`,
  `scope-signoff`, `build-targets`) — run or waive those before phase 4.
  Escape hatches, for a deliberate partial run: `--allow-open-phases` (one
  command) and `AUDIT_CORE_PHASE_GATE=off` (the whole feature). Neither closes a
  phase, and neither suppresses a degrade stamp.
- **Phase gating (keep the surface small).** The MCP server tags every tool by
  phase; call **`set_phase("p3")`** (or `p0`..`p10`, `core`, `all`) to narrow the
  visible set to the phase you're in — p3 drops the 231-tool surface to 31, and the
  69 individual scanners split into `p3-scan:{core,erc,aa,crypto}` sub-groups you
  opt into only for targeted re-runs (`scan_all` stays visible). `list_tool_groups`
  shows the groups; nothing is removed, it's one `set_phase` away. You can also
  start the server pre-gated with `--phase p3` / `AUDIT_CORE_MCP_PHASES=p3`.
- **Terse returns (save context) — ON by default in this repo.** Every tool
  writes its artifact to disk *and* returns a result. `.mcp.json` sets
  `AUDIT_CORE_MCP_TERSE=1`, so tools return a compact digest (counts + the
  `audit://<name>` resource URI) instead of echoing the full JSON — read the full
  artifact via that resource only when you need finding-level detail. This is a
  big win over a multi-phase run. To get full JSON inline instead, call
  **`set_verbosity("full")`** (per session) or drop the env var from `.mcp.json`.
- **Fan out to subagents to keep the main thread lean (biggest token lever).**
  The per-phase specialist teams in `.claude/agents/` do the reading-heavy work
  in their own isolated contexts and return only a concise synthesis — delegate a
  reading-heavy phase to its lead rather than pulling every artifact into the main
  thread. Read only the specific `audit://<name>` resource you actually need, not
  a whole phase's output. (Procedural specialists run at `effort: medium`; the
  bug-hunting review lanes keep full reasoning — don't downgrade those.) Each
  subagent is **scoped to least-privilege `tools:`** — read/search plus its
  audit-core surface, and nothing else: no external MCP servers, no `Edit`/
  `Write` unless it authors code, no on-chain/GitHub write, the subagent-spawn
  tool (`Agent`) only on the leads that fan out. That's for safety and focus, **not** tokens — MCP schemas
  load on demand, so unused ones were never in the prompt prefix anyway.
  The audit-core half of that grant is coarse on the leads and fine on the
  specialists: a **lead holds the whole `mcp__audit-core` server** (it sequences
  a phase, and `set_phase` is what narrows what it actually sees at runtime),
  while each **domain specialist is granted only the named
  `mcp__audit-core__*` tools it needs**.
- **Read the skeleton before the source (save code-reading tokens).** The p1
  **`skeleton`** tool (CLI `skeleton`, or `mcp__audit-core__skeleton`) emits
  `p1_fingerprinting/skeleton.md` — every contract/module, its declarations, and
  every function/modifier **signature with the body elided** to `{ /* N lines */ }`,
  i.e. the whole control surface at ~10-20% of the raw-source tokens. Read it to
  orient (what exists, what calls what, which functions to review) and open a
  function's *full* body from the real source only when you actually need it.
  Covers Solidity plus the brace-based packs (Rust, Cairo, Move, Sway, Aiken,
  TON FunC + Tact).
- **Ecosystem packs** (non-EVM) are self-contained under `src/audit_core/<pack>/`
  and expose `<pack>-*` subcommands (Solana, Cairo, Move, CosmWasm, ink!,
  Soroban, Stylus, Sway, TON, Cardano, rust_wasm) — fingerprint, detect,
  threat-model, exploit-gen, dynamic, and (where tooling exists) SAST / interface
  parsing / fuzz-gen. Route to a pack when the target isn't Solidity.
- **Graceful degradation is the contract**: every tool no-ops with a
  `skippedReason` when its binary is absent. A skipped tool is normal, not a
  failure — surface it, keep going.
- **Every reported finding ships with a PoC**: a bug is not reported until it is
  *demonstrated*. An exploitable finding carries a runnable PoC — a Foundry test
  that compiles and whose assertion holds for the right reason (built in Phase 6;
  a finding isn't "validated" until its PoC reproduces). Only findings where a
  runnable exploit is genuinely N/A (informational, gas/QA, pure
  trusted-admin/centralization or design risk) may ship without one — and each
  still carries a concrete demonstration (a minimal reproducing test or a precise
  step-by-step scenario) plus a one-line reason a runnable exploit doesn't apply.
  **"I couldn't build the PoC" is *unproven*, not a carve-out** — it stays a
  candidate, not a reported bug.

## Artifacts

All output lands under `audit-output/p{N}_{phase}/` as `.json` (+ rendered
`.md`). Later phases consume earlier artifacts, so **read the artifact after each
tool call** before deciding the next step. Default output dir is `audit-output/`
in the target repo, not the cwd.

## Report prose — the `ste-plain-writing` skill

Report narrative is written with the **`ste-plain-writing`** skill
(`.claude/skills/ste-plain-writing/`), vendored from
[Ryuketsukami/ste-plain-writing](https://github.com/Ryuketsukami/ste-plain-writing)
(MIT) with audit-core scoping and a linter fix. Phase 8 invokes it; the
`report-writer` lead owns applying it.

- **Strict mode** for procedures — `## Recommendation` sections, p9 remediation
  steps, p10 IR runbooks, and the `skippedReason` / `coverageLimitation` /
  `error` strings someone reads under pressure to decide whether a phase ran.
- **STE-flavored mode** for `report.md`, per-finding narrative, PR text, `docs/`.
- **Never** for Solidity or Python source, identifiers, command syntax, or
  **this repo's code comments** — audit-core's causal comment style ("this used
  to X, which hid Y, so now W (#NNNN)") is the most valuable thing in the
  codebase, and STE strips exactly that.
- **Never** compress a calibrated hedge. "A C4 judge could reasonably invalidate
  this as trusted-admin" is long *and* correct.
- Lint with
  `python3 .claude/skills/ste-plain-writing/scripts/ste_lint.py <file>`, but the
  score is a **diagnostic, never a target**: it penalises long paragraphs and
  long sentences, so fragmenting is the cheapest way to lower it. Measured on
  this repo's own reports, the draft that scored −74% tripled the paragraph
  count and read worse than the one that scored −49%. The vendored copy strips
  inlined code before scoring; upstream does not, which made a finding with an
  inlined PoC score 13.85 against a true prose score of 6.00.

## Before sharing anything outward

Reports and disclosure packages can carry private RPC URLs, API keys, or seed
mnemonics pulled from artifacts. Run outward-facing output through the redaction
guard (`audit_core.redact`) first. Never paste secrets into chat or a report.

## Gotchas

1. The MCP server needs `src/` on `PYTHONPATH` (set in `.mcp.json`) or an
   editable install (`pip install -e .`).
2. External data-source MCP servers (Etherscan, GitHub, …) in `.mcp.json` need
   API keys in the environment; without them they simply don't connect. The full
   20-server config used in VS Code is in `.vscode/mcp.json`.
3. Tests mock external tools heavily; real tool runs need the binaries installed
   (`audit-core tools` / `<pack>-doctor` reports what's available). `audit-core
   doctor` is a *different* command — the cross-artefact consistency linter over
   a run's artefacts — and says nothing about which binaries are installed.
