# audit-core documentation

`audit-core` is an 11-phase smart-contract security pipeline that wraps 30+ external
tools and exposes them via a CLI, an MCP server (~180 tools), and a Claude Code
integration. The framework is the tooling/data layer; an LLM agent is the reasoning
layer that sequences the tools and interprets the artifacts.

## Start here

- **[Getting started](getting-started.md)** — install and run your first audit (CLI, MCP, or Claude Code).
- **[Architecture](architecture.md)** — the engine + ecosystem-pack model and how artifacts flow between phases.

## Core reference

| Doc | What it covers |
|---|---|
| [The 11 phases](phases.md) | Every phase (p0–p10): purpose, key tools, and the artifacts it writes |
| [Tool surface](tool-surface.md) | The CLI and MCP surfaces; phase gating, terse returns, and the source skeleton |
| [Detectors](detectors.md) | The 54 source-level `*_scan` passes, grouped by bug family |
| [External tools](external-tools.md) | The optional binaries the pipeline orchestrates, by phase |
| [Severity model](severity-model.md) | The impact × likelihood calibration rubric |
| [Reporting](reporting.md) | Report assembly, redaction, and disclosure |

## Ecosystems

- **[Ecosystem packs](ecosystem-packs.md)** — the 10 non-EVM targets (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano), their subcommands, and `pack_bridge`.

## Driving it with an agent

- **[Claude Code](claude-code.md)** — the shipped `.mcp.json` + `.claude/` configuration: 17 slash commands and 40 specialist subagents, plus the token/permission setup.

The exhaustive per-phase playbooks an agent follows are consolidated in
[phases.md](phases.md); the Claude Code commands and subagents point there.
