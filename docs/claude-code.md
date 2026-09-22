# Driving audit-core with Claude Code

The repo ships a complete Claude Code configuration.

## Setup

- **`.mcp.json`** wires the `audit-core` MCP server, terse by default via
  `AUDIT_CORE_MCP_TERSE=1`, and self-bootstraps the `mcp` dependency so the
  server connects on a fresh container. It also wires the external data-source
  servers.
- **`.claude/settings.json`** pre-approves the audit tool surface
  (`mcp__audit-core__*`, the external MCP servers, and the audit Bash toolchain)
  so a permission prompt does not interrupt a run. A SessionStart hook makes sure
  the dependency is installed.
- **`CLAUDE.md`** is the working guide for an agent driving an audit here.

## Slash commands (19)

**Per-phase (12).** Each opens with `set_phase("pN")` and delegates to that phase's lead
subagent:

| Command | Phase |
|---|---|
| `/audit` | 0 to 10: full adaptive pipeline (orchestrates all phases) |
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

**Cross-cutting (7):**

| Command | What it does |
|---|---|
| `/deploy-audit <repo> [competition-url] [--ref ref] [--worker worker-01]` | Reserve an existing GCP Spot worker, stage immutable audit-core/target revisions on its persistent disk, and launch the full `/audit` pipeline through headless Claude Code |
| `/pack-audit <ecosystem> <repo>` | Full audit for a non-EVM target (see [ecosystem-packs.md](ecosystem-packs.md)) |
| `/doctor` | ✓/✗ table of installed external tools, grouped by phase |
| `/fork-delta` | Detect the fork base and rank the modified code |
| `/review-diff <repo> <base> [head]` | PR-native diff review: curated detectors over a diff's changed Solidity (+ reverse-import closure), findings hunk-anchored to changed lines; ships a `pr-review` GitHub Action that posts them as inline PR comments |
| `/sarif` | Export findings as SARIF 2.1.0 for GitHub code scanning / CI |
| `/validate` | Check artifact schemas + cross-phase integrity |

## Subagents (40): a specialist team per phase

Each phase has a lead subagent that fans out to domain specialists, in
parallel where they are independent, and synthesizes their results. All 40 are
scoped to least-privilege `tools:`. An analysis or review agent has no
external-server, on-chain or file-write access, and only the code-authoring
agents get `Edit`/`Write`. Nested subagents require Claude Code v2.1.172+.

The one capability **every** agent holds is `Agent` plus
`record_tool_defect`, so any of them can reach `tool-debugger` (below). It was
leads-only, and the effect was that the agents who actually hit a framework bug
— the specialists, reading the artifact a broken tool produced — could only
report it upward as prose. `Agent` is all-or-nothing, so the narrowing is by
instruction: a non-lead's brief says `tool-debugger` is the only agent it may
spawn.

| Phase | Lead to specialists |
|---|---|
| 0 | `scope-analyst` to provenance-analyst |
| 1 | `fingerprint-analyst` to value-flow / access-model / dependency / fork-lineage |
| 2 | `threat-modeler` to trust-boundary-mapper / invariant-deriver / attack-tree-builder |
| 3 | `triage-analyst` to threat-xref-prioritizer |
| 4 | `manual-reviewer` to **10 review lanes**: access-control, accounting, oracle-pricing, reentrancy-composition, upgradeability, cross-chain, mev-ordering, business-logic, spec-conformance, account-abstraction |
| 5 | `dynamic-analyst` to invariant-harness-engineer / fuzzing-engineer / formal-verifier / mutation-coverage-analyst |
| 6 | `exploit-dev` to poc-author / exploit-chain-composer / economic-viability-modeler |
| 7 | `severity-analyst` to dedup-dispute-analyst |
| 8 | `report-writer` to disclosure-redaction-reviewer |
| 9 | `remediation-verifier` to regression-upgrade-safety-reviewer |
| 10 | `monitoring-engineer` to ir-runbook-engineer / reaudit-trigger-analyst |
| any | **`tool-debugger`** — callable by every agent, for a bug in audit-core itself |

The per-phase commands and subagents follow the consolidated playbook in
[phases.md](phases.md). Procedural specialists run at `effort: medium`; the bug-hunting
review lanes keep full reasoning.

### `tool-debugger`: fixing audit-core mid-run

An audit routinely finds bugs in audit-core, not just in the target. Any agent
can spawn `tool-debugger` with the tool name, the output verbatim, and the
target evidence that contradicts it; it reproduces the defect, patches the
framework, re-runs the corrected tool and records the change, and the audit
continues on the corrected artefact.

Two constraints do the safety work:

* **Only a `framework-defect` verdict may change code.** A narrow detector
  reporting nothing is usually right, and loosening one so an expected finding
  appears would trade a precision tool for noise on every future audit. A
  report that turns out to describe the target is recorded `target-property`
  with no edit, and `validate` reports a non-defect verdict that changed source
  as an error.
* **The re-run goes through the CLI, never back through MCP.** The server
  imported audit-core at startup, so a source edit has not changed the code it
  executes; calling the tool again re-runs the defect. `record_tool_defect`
  returns the `python -m audit_core.cli …` argv for a fresh interpreter, and
  flags that the server itself is now stale for every other tool until it is
  restarted.

`tool-defects.json` carries the result — both framework revisions, the
regression test, and every artefact the fix invalidated — and Phase 8 states
"this audit's artifacts were produced by more than one version of audit-core"
in `coverageLimitations`.

## Token discipline

Fan out to subagents to keep the main thread lean. The specialist teams do the
reading-heavy work in isolated contexts and return a concise synthesis. Read only
the specific `audit://<name>` resource you need, not a whole phase's output.
Terse returns and the skeleton are on by default. Note that restricting a
subagent's `tools:` is capability-scoping, not a token saving, because MCP
schemas load on demand.
