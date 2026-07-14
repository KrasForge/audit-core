# audit-core documentation

`audit-core` is an 11-phase smart-contract security pipeline that wraps 30+ external
tools and exposes them via a CLI (196 core subcommands), an MCP server (194 tools),
and a Claude Code integration. The framework is the tooling/data layer; an LLM agent
is the reasoning layer that sequences the tools and interprets the artifacts — the
framework itself makes **no** LLM API calls.

## Start here

- **[Getting started](getting-started.md)** — prerequisites, install, and running your first audit three ways (CLI, MCP server, Claude Code).
- **[Architecture](architecture.md)** — the engine + ecosystem-pack model, the module map, the artifact flow, and the reasoning-layer boundary.

## Core reference

| Doc | What it covers |
|---|---|
| [The 11 phases](phases.md) | Every phase (p0–p10): purpose, key tools, the artifacts it consumes/writes, and its subagent team |
| [Tool surface](tool-surface.md) | The CLI (196 core subcommands) and MCP (194 tools) surfaces; phase gating, terse returns, and the source skeleton |
| [Detectors](detectors.md) | The 58 source-level `*_scan` passes, grouped by bug family, with their emitted shapes and severities |
| [External tools](external-tools.md) | The 30+ optional binaries the pipeline orchestrates, by phase, and the graceful-degradation contract |
| [Severity model](severity-model.md) | The impact × likelihood calibration ladder, confidence model, and platform rubrics |
| [Reporting](reporting.md) | Report assembly, markdown/HTML rendering, SARIF export, and the outward-facing redaction guard |

## Ecosystems

- **[Ecosystem packs](ecosystem-packs.md)** — 10 non-EVM ecosystems (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano) plus a generic `rust_wasm` pack — 11 in all — their `<pack>-*` subcommands, wrapped analyzers, and `pack_bridge` into the shared p7–p10 pipeline.

## Driving it with an agent

- **[Claude Code](claude-code.md)** — the shipped `.mcp.json` + `.claude/` configuration: 18 slash commands and 40 specialist subagents, plus the token/permission setup.

The exhaustive per-phase playbooks an agent follows are consolidated in
[phases.md](phases.md); the Claude Code commands and subagents point there.
