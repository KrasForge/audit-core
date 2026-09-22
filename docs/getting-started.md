# Getting started

`audit-core` is an 11-phase smart-contract security pipeline exposed three ways:
a CLI (`audit-core`, 268 core subcommands), an MCP server
(`audit-core-mcp`, 239 tools) for driving from an LLM agent, and a ready-made
Claude Code integration. The framework is the tooling and data layer. The
reasoning layer (you, or an agent) sequences the tools and interprets the
artifacts, and audit-core itself makes no LLM API calls.

---

## Prerequisites

- **Python 3.11+** (3.11 / 3.12 / 3.13 are supported).
- The only hard runtime dependency is `mcp` (`>=1.0.0`). Everything else is
  optional and degrades gracefully.
- **Optional external analysis tools** (Slither, Foundry, Echidna, Halmos, …)
  and external MCP data sources (Etherscan, GitHub, …) enrich the run when
  present, but none is required. See [external-tools.md](external-tools.md).

---

## Install

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
pip install -e .
```

This installs the two console scripts declared in `pyproject.toml`:

| Script | Entry point | What it is |
|---|---|---|
| `audit-core` | `audit_core.cli:main` | The CLI (268 subcommands) |
| `audit-core-mcp` | `audit_core.mcp_server:main` | The MCP server (239 tools) |

**Optional extras:**

```bash
pip install -e ".[dev]"   # + pytest, pytest-cov, ruff, mypy, pyyaml (for development)
pip install -e ".[sim]"   # + nashpy, radcad (economic-simulation enrichment; pulls numpy/scipy)
```

**Editable install + `PYTHONPATH`.** The `-e` (editable) install is what lets
the MCP server import the local `audit_core` package. If a system-package
conflict blocks it, the server still runs from a source checkout with `src/` on
the path:

```bash
pip install --ignore-installed 'mcp>=1.0.0'
PYTHONPATH=src python -m audit_core.mcp_server --output-dir audit-output
```

This is exactly what the shipped `.mcp.json` does. It self-bootstraps `mcp` and
sets `PYTHONPATH=src`, so a fresh container needs no manual `pip install`.

### Verify what's installed

```bash
audit-core tools          # ✓/✗ table of optional external tools, grouped by category + phase
audit-core tools --json   # same, machine-readable
```

Everything degrades gracefully, so a mostly-✗ table just means a leaner run and
nothing breaks. `scripts/install-audit-toolchains.sh` installs the common ones:
Foundry, Echidna, the economic-sim extras and so on. See
[external-tools.md](external-tools.md) for the full inventory.

> `audit-core tools` reports tool availability. Do not confuse it with
> `audit-core doctor`, which is a separate cross-artefact consistency linter
> that checks a *completed run* for contract and id-join integrity.

### Configure API keys (optional)

You need these only for the external MCP data sources: verified source, on-chain
state, and web search. Copy the template and fill in what you need:

```bash
cp .env.example .env
# edit .env, then:
set -a && source .env && set +a      # or: use direnv
```

The common keys are `ETHERSCAN_API_KEY`, `GITHUB_TOKEN` and `ALCHEMY_API_KEY`,
plus the `*_RPC_URL` endpoints. A server without its key simply does not connect,
and the pipeline runs regardless. Full table in
[external-tools.md](external-tools.md#env--api-keys).

---

## Run an audit: three ways

### 1. CLI

Each phase is a subcommand, and artifacts land under `audit-output/p{N}_{phase}/`.

```bash
audit-core init ./target             # scaffold the audit-output/ tree
audit-core scope-recon ./target      # p0: framework, contracts, upgrade model, provenance
audit-core skeleton ./target         # p1: signature-level source map (read this first, token-cheap)
audit-core surface-scan ./target     # p1: protocol category, ERCs, actors, nSLOC
audit-core scan-all ./target         # p3: every source-level detector → static-analysis.json
audit-core run ./target              # the automated sweep, phases 0→3 end-to-end
audit-core validate ./target         # check artifact schemas + cross-phase integrity
audit-core doctor ./target           # cross-artefact consistency linter (exits non-zero on 🔴)
```

The later phases (manual review, exploit dev, severity, reporting, remediation
and monitoring) are agent-driven or human-driven, and the CLI prepares
structured artifacts for you to complete. The exhaustive per-phase command
playbooks are in [phases.md](phases.md).

### 2. MCP server

Run the server and connect any MCP client. The same pipeline appears as 190
tools named `mcp__audit-core__*`.

```bash
audit-core-mcp --output-dir audit-output    # or: python -m audit_core.mcp_server
```

**Keep the tool surface small.** The server tags every tool by phase, so gate it
to the phase you are in:

```bash
audit-core-mcp --phase p3                    # start pre-gated to phase 3
AUDIT_CORE_MCP_PHASES=p3 audit-core-mcp      # same, via env var
```

At runtime, the always-visible control tools do the rest:

| Tool | Effect |
|---|---|
| `set_phase("p3")` | Narrow the visible set to a phase (`p0`..`p10`, `core`, `all`, or a `p3-scan:*` sub-group) |
| `list_tool_groups` | Show the phase groups and which are active |
| `set_verbosity("full")` | Switch off terse returns for the session |

**Terse returns** (`--terse` / `AUDIT_CORE_MCP_TERSE=1`, on by default in this
repo's `.mcp.json`): every tool writes its artifact to disk and returns a compact
digest plus an `audit://<name>` resource URI instead of echoing the full JSON.
Read the full artifact through that URI only when you need finding-level detail.
See [tool-surface.md](tool-surface.md).

### 3. Claude Code

The repo ships a complete, ready-to-run configuration:

- **`.mcp.json`** wires the `audit-core` server (terse by default, and
  self-bootstrapping the `mcp` dependency) alongside the external data-source
  servers: etherscan, github, evm, blockscout, selectors, fetch, context7 and
  duckduckgo.
- **`.claude/settings.json`** runs a SessionStart hook that makes sure the
  `mcp` dependency is installed, and pre-approves the audit tool surface
  (`mcp__audit-core__*`, the data-source servers, and the audit Bash toolchain)
  so a permission prompt does not interrupt a run.

Approve the MCP server on first run, then drive with slash commands:

```
/doctor                      # what external tools are installed (runs tools_report). Run FIRST
/audit ./target              # full adaptive pipeline (phases 0→10), delegating to subagents
/deploy-audit https://github.com/org/repo  # launch /audit on an existing GCP Spot worker
audit-core deploy-audit https://github.com/org/repo  # CLI equivalent (headless Claude)
/scope ./target              # a single phase (also /fingerprint, /threat-model, /triage, …)
/pack-audit cairo ./target   # a non-EVM target (Solana, Cairo, Move, CosmWasm, …)
```

Each per-phase command narrows the surface with `set_phase` and delegates to a
specialist subagent team. The full command and subagent reference is in
[claude-code.md](claude-code.md).

---

## Your first audit

The fastest path, in Claude Code:

1. **`/doctor`**: see how much of each phase will actually execute rather than
   degrade. A missing Slither or Aderyn thins triage. A missing Foundry, Echidna,
   Medusa or Halmos thins dynamic analysis. Nothing breaks; this just sets
   expectations.
2. **`/audit ./target`**: the orchestrator runs the adaptive pipeline end to
   end, fanning out to the per-phase specialist subagents and reading each
   artifact before it decides the next step. Or run a single phase first
   (`/scope ./target`) to get oriented.
3. Read the artifacts under `audit-output/` (below), or let the subagents
   summarize them back to you.

If you prefer the raw CLI, this is the equivalent bare-metal sweep:

```bash
audit-core init ./target
audit-core run ./target        # automated phases 0→3
audit-core validate ./target   # confirm schema + cross-phase integrity
audit-core tools               # what would have upgraded the run
```

---

## Where output goes

Everything is written under one directory, one subdirectory per phase. By
default that is `<repo>-audit-output/`, **beside** the target repo rather than
inside it, and not the current directory. Outside the repo, a producer that
walks the target for sources cannot reach audit-core's own artifacts (#3509):

```
<repo>-audit-output/
├── p0_scoping/
├── p1_fingerprinting/        # skeleton.md, attack-surface.json, …
├── p2_threat_modeling/
├── p3_automated_triage/      # static-analysis.json, triage.json
├── p4_manual_review/         # findings.json
├── p5_dynamic_analysis/      # test-results.json
├── p6_exploit_development/   # validated-findings.json
├── p7_severity_triage/       # triaged-findings.json
├── p8_reporting/             # report.json (+ rendered report.md)
├── p9_remediation/           # remediation.json
└── p10_monitoring/
```

Artifacts are typed JSON plus rendered Markdown. **Later phases consume earlier
artifacts**, so read the artifact after each step before you decide the next. The
full artifact map, covering who produces and consumes what, is in
[phases.md](phases.md).

---

## Common gotchas

1. **`PYTHONPATH` / editable install.** The MCP server must be able to import
   `audit_core`. Use `pip install -e .`, or put `src/` on `PYTHONPATH`. The
   shipped `.mcp.json` sets `PYTHONPATH=src`. Without one of these,
   `python -m audit_core.mcp_server` will not find the package.
2. **Output directory default.** It is `<repo>-audit-output/`, a sibling of the
   target repo — not inside it, and not your cwd. Pass `--output-dir` to move
   it. An in-repo `audit-output/` that already holds a run keeps being used, so
   an audit in progress does not relocate.
3. **External MCP auth.** Data-source servers such as Etherscan and GitHub need
   their API keys in the environment (`.env`), and without them they do not
   connect. The hosted `blockscout` HTTP server must be authorized interactively
   in the MCP client. None of this blocks the offline-first pipeline.
4. **Mocked tests vs. real binaries.** The test suite mocks external tools
   heavily (`python -m pytest tests/`), so tests pass without any tool installed.
   A *real* run invokes a tool only if its binary is on `PATH`. Check with
   `audit-core tools` or `/doctor`.
5. **`tools` vs `doctor`.** `audit-core tools` reports external-tool
   availability. `audit-core doctor` is the cross-artefact consistency linter on
   a completed run. The `/doctor` slash command runs the *availability* report
   (`tools_report`).

---

## See also

- [external-tools.md](external-tools.md), the wrapped binaries + external MCP data sources
- [tool-surface.md](tool-surface.md), the CLI + MCP surfaces, phase gating, terse returns
- [phases.md](phases.md), the 11 phases, their tools, and the artifact flow
- [claude-code.md](claude-code.md), the slash commands and specialist subagents
- [ecosystem-packs.md](ecosystem-packs.md), non-EVM targets (`/pack-audit`)
- [architecture.md](architecture.md), the engine + pack model and reasoning-layer boundary
