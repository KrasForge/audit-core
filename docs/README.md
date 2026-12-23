# audit-core documentation

`audit-core` is an 11-phase smart-contract security pipeline. It wraps 30+ external
tools and exposes them through a CLI (277 core subcommands), an MCP server (278 tools),
and a Claude Code integration. The framework is the tooling and data layer. An LLM agent
is the reasoning layer that sequences the tools and interprets the artifacts, and the
framework itself makes no generative-model calls.

## Start here

- **[Getting started](getting-started.md)**. Prerequisites, install, and running your first audit three ways (CLI, MCP server, Claude Code).
- **[Architecture](architecture.md)**. The engine + ecosystem-pack model, the module map, the artifact flow, and the reasoning-layer boundary.
- **[Glossary](glossary.md)**. The framework and smart-contract-security terms used throughout these docs.
- **[Jev integration](jev-integration.md)**. Survey and proposal: the ~240 per-phase decision points a non-generative typed-decision model could answer, what it must never override, and the tiered roadmap.

## Core reference

| Doc | What it covers |
|---|---|
| [The 11 phases](phases.md) | Every phase (p0–p10): purpose, inputs/outputs, key tools, the artifacts it consumes/writes, and its subagent team, with a **deep-dive page per phase** under [`phases/`](phases/p0-scoping.md) |
| [Tool surface](tool-surface.md) | The CLI (277 core subcommands) and MCP (278 tools) surfaces; phase gating, terse returns, and the source skeleton |
| [CLI reference](cli-reference.md) | Every `audit-core` subcommand (core + pack), grouped by phase, with args and examples |
| [MCP reference](mcp-reference.md) | Every `mcp__audit-core__*` tool, grouped by its phase gate, with the gating/terse knobs |
| [What v2 guarantees](hardening.md) | The proof gate, fail-closed `apply` steps, the sandbox, engagement modes, Logos, and the offline runner |
| [Artifacts](artifacts.md) | The typed JSON artifacts each phase writes under `audit-output/pN_*/`, field by field |
| [Detectors](detectors.md) | The 74 source-level `*_scan` passes, grouped by bug family, with their emitted shapes and severities |
| [Bug taxonomy](bug-taxonomy.md) | The bug *classes* audit-core covers, grouped into 21 families (anchored on DASP-10), each mapped to how it is caught across the pipeline: detector, review lane, dynamic/formal, economic |
| [External tools](external-tools.md) | The 30+ optional binaries the pipeline orchestrates, by phase, and the graceful-degradation contract |
| [Severity model](severity-model.md) | The impact × likelihood calibration ladder, confidence model, and platform rubrics |
| [Validation benchmark](validation-benchmark.md) | The 4-target contest validation, why calibration (not detection) is the recall bottleneck, and the regression fixtures |
| [Reporting](reporting.md) | Report assembly, markdown/HTML rendering, SARIF export, and the outward-facing redaction guard |
| [Configuration](configuration.md) | Environment variables, `.mcp.json`, `.claude/settings.json`, phase gating, terse mode, and output location |

## Ecosystems

- **[Ecosystem packs](ecosystem-packs.md)**: 10 non-EVM ecosystems (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano) plus a generic `rust_wasm` pack (11 in all), their `<pack>-*` subcommands, wrapped analyzers, and `pack_bridge` into the shared p7–p10 pipeline.

## Driving it with an agent

- **[Claude Code](claude-code.md)**. The shipped `.mcp.json` + `.claude/` configuration: 18 slash commands and 40 specialist subagents, plus the token/permission setup.
- **[Subagents](subagents.md)**. The full specialist-team catalog: each phase's lead and the domain specialists it fans out to, with roles and least-privilege tool scopes.

## Contributing & help

- **[Contributing](contributing.md)**. Dev setup, the test/ruff gate, the graceful-degradation contract, and how to add a detector, external tool, MCP tool, ecosystem pack, or subagent.
- **[Troubleshooting](troubleshooting.md)**. Problem, cause, fix for install/import, MCP connection, missing tools, empty artifacts, terse output, and packs, plus an FAQ.

The exhaustive per-phase playbooks an agent follows are consolidated in
[phases.md](phases.md). The Claude Code commands and subagents point there.
