# Driving audit-core with Claude Code

The repo ships a complete Claude Code configuration.

## Setup

- **`.mcp.json`** wires the `audit-core` MCP server (terse by default via
  `AUDIT_CORE_MCP_TERSE=1`, and self-bootstrapping the `mcp` dependency so it connects on
  a fresh container) plus the external data-source servers.
- **`.claude/settings.json`** pre-approves the audit tool surface (`mcp__audit-core__*`,
  the external MCP servers, and the audit Bash toolchain) so a run isn't interrupted by
  permission prompts, and a SessionStart hook ensures the dependency is installed.
- **`CLAUDE.md`** is the working guide for an agent driving an audit here.

## Slash commands (22)

**Per-phase (12)** — each opens with `set_phase("pN")` and delegates to that phase's lead
subagent:

| Command | Phase |
|---|---|
| `/audit` | 0–10 — full adaptive pipeline (orchestrates all phases) |
| `/scope` | 0 |
| `/fingerprint` | 1 |
| `/threat-model` | 2 |
| `/triage` | 3 |
| `/review` | 4 |
| `/dynamic` | 5 |
| `/exploit` | 6 |
| `/severity` | 7 |
| `/report` | 8 |
| `/remediate` | 9 |
| `/monitor` | 10 |

**Cross-cutting (10):**

| Command | What it does |
|---|---|
| `/pack-audit <ecosystem> <repo>` | Full audit for a non-EVM target (see [ecosystem-packs.md](ecosystem-packs.md)) |
| `/doctor` | ✓/✗ table of installed external tools, grouped by phase |
| `/check-env [repo]` | ✓/✗ readiness of the external data-source MCP servers (are their API keys set?) — pairs with `/doctor` |
| `/fork-delta` | Detect the fork base and rank the modified code |
| `/review-diff <repo> <base> [head]` | PR-native diff review: curated detectors over a diff's changed Solidity (+ reverse-import closure), findings hunk-anchored to changed lines; ships a `pr-review` GitHub Action that posts them as inline PR comments |
| `/known-exploits <repo>` | Match the audit's findings against a corpus of historical DeFi exploits, surfacing the analog incident |
| `/reaudit-delta <repo>` | Incremental re-audit against the audited baseline: bucket findings, classify each change → re-scope decision |
| `/ir-runbook <repo>` | Emit the incident-response runbook + monitor scaffolds without running all of Phase 10 |
| `/sarif` | Export findings as SARIF 2.1.0 for GitHub code scanning / CI |
| `/validate` | Check artifact schemas + cross-phase integrity |

## Skills (8) — model-triggered

`SKILL.md` capabilities under `.claude/skills/`, auto-invoked when a request matches their
`description` (unlike the typed slash commands above). Two flavors — **authoring** skills that
extend audit-core, and **workflow/safety** skills:

| Skill | Use when |
|---|---|
| `add-detector` | adding a source-level `*_scan` Phase-3 detector (ships a scaffold script) |
| `add-mcp-tool` | adding a non-detector MCP tool + mirrored CLI subcommand (CLI ↔ MCP parity) |
| `add-pack` | adding a non-EVM ecosystem / language pack |
| `add-subagent` | adding a Phase-N subagent (review lane / analyst / lead) + its slash command |
| `add-external-tool` | wrapping a new external analyzer binary under the graceful-degradation contract |
| `diff-security-review` | security-reviewing a PR / diff of changed Solidity |
| `redact` | before sharing any artifact outward — scrub secrets via the mandatory redaction guard |
| `sync-references` | after adding/removing a tool / subcommand / artifact — regenerate the reference docs + counts |

## Subagents (40) — a specialist team per phase

Each phase has a **lead** subagent that fans out (in parallel where independent) to
**domain specialists** and synthesizes their results. All 40 are scoped to
least-privilege `tools:` — an analysis/review agent has no external-server, on-chain, or
file-write access; only the code-authoring agents get `Edit`/`Write`, and only the leads
get the subagent-spawn (`Agent`) tool to fan out to their specialists (nested subagents
require Claude Code v2.1.172+).

| Phase | Lead → specialists |
|---|---|
| 0 | `scope-analyst` → provenance-analyst |
| 1 | `fingerprint-analyst` → value-flow / access-model / dependency / fork-lineage |
| 2 | `threat-modeler` → trust-boundary-mapper / invariant-deriver / attack-tree-builder |
| 3 | `triage-analyst` → threat-xref-prioritizer |
| 4 | `manual-reviewer` → **8 review lanes**: access-control, accounting, oracle-pricing, reentrancy-composition, upgradeability, cross-chain, mev-ordering, business-logic |
| 5 | `dynamic-analyst` → invariant-harness-engineer / fuzzing-engineer / formal-verifier / mutation-coverage-analyst |
| 6 | `exploit-dev` → poc-author / exploit-chain-composer / economic-viability-modeler |
| 7 | `severity-analyst` → dedup-dispute-analyst |
| 8 | `report-writer` → disclosure-redaction-reviewer |
| 9 | `remediation-verifier` → regression-upgrade-safety-reviewer |
| 10 | `monitoring-engineer` → ir-runbook-engineer / reaudit-trigger-analyst |

The per-phase commands and subagents follow the consolidated playbook in
[phases.md](phases.md). Procedural specialists run at `effort: medium`; the bug-hunting
review lanes keep full reasoning.

## Token discipline

Fan out to subagents to keep the main thread lean — the specialist teams do the
reading-heavy work in isolated contexts and return a concise synthesis. Read only the
specific `audit://<name>` resource you need, not a whole phase's output. Terse returns and
the skeleton are on by default. Note: restricting a subagent's `tools:` is
capability-scoping, not a token saving — MCP schemas load on demand.
