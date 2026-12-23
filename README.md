# audit-core

**End-to-end smart-contract security automation, from scoping to post-deployment monitoring.**

```
scope → fingerprint → threat-model → triage → review → dynamic → exploit → severity → report → remediate → monitor
```

`audit-core` automates the mechanical work of a smart-contract audit. Point it at a
repo and it drives an 11-phase pipeline that produces structured JSON artifacts at
every stage: scope, fingerprint, threat model, static-analysis triage, manual-review
prep, dynamic analysis, exploit development, severity calibration, reporting,
remediation verification, and monitoring.

The framework makes **no generative-model calls itself**. It is the tooling and data
layer. An LLM agent (Claude Code, Copilot, a custom agent) is the reasoning layer that
sequences the tools and interprets the artifacts. A non-generative model, one that
returns a typed label or probability over state the framework supplies, is an
external tool like any other: opt-in, keyed by an env var, and skipped with a
`skippedReason` when the key is absent. audit-core exposes the whole pipeline three ways:

- a **CLI** (`audit-core`) with 275 CLI subcommands, plus per-ecosystem pack subcommands;
- an **MCP server** (`audit-core-mcp`) with 276 MCP tools, designed to be driven by an agent;
- a **Claude Code integration** with 18 slash commands + 40 specialist subagents (see below).

Every external tool is **optional**: a subcommand no-ops with a `skippedReason` when its
binary is absent, so the pipeline runs on a bare machine and gets richer as you install
tools. Run `audit-core doctor` to see what is available.

## Highlights

- **11-phase methodology** (p0–p10), each writing typed JSON artifacts that later phases consume.
- **74 source-level detectors** (`*_scan`) folding into `static-analysis.json`, spanning oracle/pricing, arithmetic, access control, reentrancy, MEV (incl. spoofable on-chain-computed slippage bounds), randomness (block-entropy and Chainlink VRF integration misuse), upgradeability, cross-chain, L2/rollup semantics, account-abstraction, reward/interest accounting (stale sync-before-mutate accumulators), ERC-compliance, EIP-6780 SELFDESTRUCT semantics, unicode/Trojan-source, and more. `scan_all` runs 64 of them together as a zero-false-positive sweep (the informational hygiene passes, `taint-scan` and `vyper-scan` stay standalone).
- **Composability detection**: read-only reentrancy maps, hook/callback inventory, token-compatibility matrix, approval-exposure graph, ERC-compliance behavioral diffs, and reentrancy-lock-scope analysis (cross-function/cross-contract gaps, TSTORE-bypass).
- **Proof before publication**: a finding is validated only when its PoC passes, survives a cheatcode linter and fails with the attack removed. Target code runs in a sandbox without a network. See [what v2 guarantees](docs/hardening.md).
- **10 non-EVM ecosystem packs** (Solana, Cairo, Move, CosmWasm, ink!, Soroban, Stylus, Sway, TON, Cardano) plus a generic `rust_wasm` pack (11 in all), each with fingerprint / threat-model / detect / exploit-gen (and dynamic/prove/fuzz where tooling exists), bridged into the reused p7–p10 pipeline.
- **Agent-native** uses phase-based tool gating (`set_phase`) to keep the surface small, terse returns (a compact digest + an `audit://` resource URI instead of full JSON), and a signature-level source `skeleton` so an agent reads the whole control surface at ~10–20% of the raw-source tokens.
- **Fork-delta** detects a fork's canonical upstream and ranks the modified code first ("the bug lives in the diff").
- **Integrations** include SARIF 2.1.0 export for GitHub code scanning / CI, a `pr-review` GitHub Action that posts diff-scoped findings as inline PR comments (`review-diff`), a themed HTML report, diff-aware (`--since`) audits, and a redaction guard for outward-facing output.

## Install

Requires Python 3.11+. The only hard dependency is `mcp`.

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
pip install -e .
audit-core doctor        # report which external tools are installed
```

External analysis tools (Slither, Aderyn, Foundry, Echidna, Medusa, Halmos, …) are all
optional. See [docs/external-tools.md](docs/external-tools.md). The bundled
`scripts/install-audit-toolchains.sh` installs the common ones.

## Quick start

**CLI** runs a phase (or the automated sweep):

```bash
audit-core scope-recon ./target        # phase 0
audit-core skeleton ./target           # the token-cheap source map
audit-core scan-all ./target           # every source-level detector → static-analysis.json
audit-core run ./target                # the automated phases 0→3 end-to-end
```

**MCP server** exposes the pipeline to an agent:

```bash
audit-core-mcp --output-dir audit-output      # or: python -m audit_core.mcp_server
```

**Claude Code**: the repo ships a ready configuration (`.mcp.json` + `.claude/`).
Open it in Claude Code and drive the audit with slash commands:

```
/doctor                 # what's installed
/audit ./target         # full adaptive pipeline (delegates to the subagents)
/pack-audit cairo ./t   # a non-EVM target
```

See [docs/claude-code.md](docs/claude-code.md) for the full command + subagent surface.

## Output

All artifacts land under `<repo>-audit-output/p{N}_{phase}/` as `.json` (plus rendered
`.md`) — beside the target repo, not inside it, so a source walk of the target cannot
reach audit-core's own output. `--output-dir` overrides it.
Later phases consume earlier artifacts, so the pipeline is resumable and inspectable at
every step. The typed data model lives in
[`src/audit_core/models.py`](src/audit_core/models.py); the per-phase artifact map is in
[docs/phases.md](docs/phases.md).

## Documentation

Start at the **[documentation index](docs/README.md)**. Highlights:

- [Getting started](docs/getting-started.md), install, first audit (CLI / MCP / Claude Code)
- [Architecture](docs/architecture.md), the engine + pack model, artifact flow
- [The 11 phases](docs/phases.md), purpose, tools, and artifacts per phase
- [Tool surface](docs/tool-surface.md), [CLI reference](docs/cli-reference.md), [MCP reference](docs/mcp-reference.md), the command/tool surfaces
- [Artifacts](docs/artifacts.md), the typed JSON schema every phase writes
- [Claude Code](docs/claude-code.md), [Subagents](docs/subagents.md), the 18 commands + 40-subagent roster
- [What v2 guarantees](docs/hardening.md), the proof gate, the sandbox, modes and the offline runner
- [Ecosystem packs](docs/ecosystem-packs.md), the non-EVM targets (separate `audit-packs` repository)
- [Detectors](docs/detectors.md), the 74 source-level passes
- [Configuration](docs/configuration.md), [Contributing](docs/contributing.md), [Troubleshooting](docs/troubleshooting.md), [Glossary](docs/glossary.md)
- [Severity model](docs/severity-model.md), [Reporting](docs/reporting.md), [External tools](docs/external-tools.md)

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

## License

[MIT](LICENSE): Copyright (c) 2026 KrasForge.
