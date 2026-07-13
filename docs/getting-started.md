# Getting started

## Install

Requires Python 3.11+. The only hard runtime dependency is `mcp`.

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
pip install -e .
```

This installs the `audit-core` (CLI) and `audit-core-mcp` (MCP server) console scripts.
If a system-package conflict blocks the editable install, `pip install --ignore-installed 'mcp>=1.0.0'`
plus `PYTHONPATH=src` is enough to run the server (`python -m audit_core.mcp_server`).

Check what external analysis tools are available — everything degrades gracefully when a
binary is missing:

```bash
audit-core doctor
```

See [external-tools.md](external-tools.md) for the full list and
`scripts/install-audit-toolchains.sh` to install the common ones.

## Run an audit — three ways

### 1. CLI

Each phase is a subcommand; artifacts land under `audit-output/p{N}_{phase}/`.

```bash
audit-core scope-recon ./target      # p0: framework, contracts, upgrade model
audit-core skeleton ./target         # p1: signature-level source map (read this first)
audit-core surface-scan ./target     # p1: protocol category, ERCs, nSLOC
audit-core scan-all ./target         # p3: every source-level detector → static-analysis.json
audit-core run ./target              # the automated sweep, phases 0→3
audit-core validate ./target         # check artifact schemas + cross-phase integrity
```

Later phases (manual review, exploit dev, severity, reporting) are agent/human-driven —
they prepare structured artifacts for you to complete. See [phases.md](phases.md).

### 2. MCP server

Run the server and connect an MCP client; the same pipeline appears as ~180 tools
named `mcp__audit-core__*`.

```bash
audit-core-mcp --output-dir audit-output
# narrow the surface to one phase at startup:
audit-core-mcp --phase p3
```

Keep the surface and context small with `set_phase("pN")` and terse returns
(on by default in this repo's `.mcp.json`). See [tool-surface.md](tool-surface.md).

### 3. Claude Code

The repo ships a complete configuration. `.mcp.json` wires the server (terse by default,
self-bootstrapping the `mcp` dep), and `.claude/settings.json` pre-approves the audit
tool surface and installs the dependency on session start. Then drive with slash commands:

```
/doctor              # what external tools are installed
/audit ./target      # full adaptive pipeline (0→10), delegating to subagents
/scope ./target      # a single phase
/pack-audit cairo ./target   # a non-EVM target
```

Full command and subagent reference: [claude-code.md](claude-code.md).

## Where output goes

Everything is written under `audit-output/` (in the target repo by default), one
subdirectory per phase. Artifacts are typed JSON (plus rendered Markdown); read the
artifact after each step before deciding the next. The artifact map is in
[phases.md](phases.md).
