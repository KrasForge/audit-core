# Tool surface

audit-core exposes one pipeline through two front-ends: a CLI (`audit-core`)
and an MCP server (`audit-core-mcp`). They are parallel skins over the same
phase modules: every MCP tool calls the same orchestrator function as the
matching CLI subcommand, so a result is identical whichever way you drive it.
The surface is large by design, so **do not enumerate it. Pick by phase.**

| Surface | Handle | Size | Driven by |
|---|---|---|---|
| CLI | `audit-core <subcommand>` | **272 core subcommands** (425 with the 11 packs; 602 counting aliases + packs) | humans, CI, `subprocess` |
| MCP | `mcp__audit-core__<tool>` | **272 tools** | an LLM agent (Claude Code) |

The two headline counts, `272 CLI subcommands` and `272 MCP tools`, are not
hand-maintained. `tests/test_readme_counts.py` recomputes them by introspecting
the registered surface, and fails CI if the README or AGENTS numbers drift.

---

## The CLI

The `audit-core` console script (equivalently `python -m audit_core.cli`) is a
single argparse parser built in `cli.py::build_parser`. Every subcommand takes a
target repo and writes JSON (+ rendered Markdown) under the output directory:

```bash
audit-core <subcommand> ./target [--output-dir DIR] [--skip-tools]
```

Common flags:

| Flag | Scope | Effect |
|---|---|---|
| `--output-dir DIR` | most subcommands | Where artifacts land (default `<repo>-audit-output`, beside the repo) |
| `--skip-tools` | tool-wrapping subcommands | Skip external-binary invocations; emit the artifact with a `skippedReason` |
| `--markdown` / `--md` | global (pre-subcommand) | Also write a human-readable `.md` next to each JSON artifact |
| `--config PATH` | global (pre-subcommand) | Load `.audit-core.toml` defaults (default: `./.audit-core.toml` if present) |

Subcommand families:

- **Per-phase producers**, one or more subcommands per phase (`scope-recon`,
  `surface-scan`, `trust-boundaries`, `triage-workflow`, `severity-triage`,
  `report-write`, …). Most carry a short alias (`vf` = `value-flow-scan`,
  `tb` = `trust-boundaries`). Aliases point at the same subparser object, so they
  do not inflate the command count.
- **Source-level detectors**, the `*-scan` subcommands (§ *Detectors & parity*).
- **Cross-cutting**, not tied to one phase:

  | Subcommand | What it does |
  |---|---|
  | `deploy-audit` | Validate a remote target request and run the checked-in `/deploy-audit` workflow through headless Claude Code (`deploy_audit.py`) |
  | `run` | Automated 0-to-3 sweep in dependency order (`run_pipeline.py`), validating between phase groups |
  | `doctor` | Cross-artifact consistency linter (`doctor.py`) |
  | `tools` | External-tool availability, grouped by phase (`tools_report.py`) |
  | `validate` | Artifact schema + cross-phase integrity (`validate.py`) |
  | `manifest` | (Re)generate the reproducible `run-manifest.json` (`manifest.py`) |
  | `sarif` | Export findings as SARIF 2.1.0 (`sarif.py`) |
  | `fork-delta` | Detect the fork base and rank the modified code (`lineage.py`) |
  | `review-diff` | PR-native diff review, hunk-anchored findings (`review_diff.py`) |
  | `reaudit-delta` | Incremental re-audit scoped to what changed (`reaudit_delta.py`) |
  | `pack-bridge` | Fold a non-EVM pack's findings into the shared p7-p10 pipeline (`pack_bridge.py`) |
  | `skeleton` | Signature-level source skeleton (§ *The skeleton*) |
  | `init` | Scaffold a blank audit-output tree |

- **Ecosystem packs**: each non-EVM pack registers `<pack>-*` subcommands
  (`solana-fingerprint`, `solana-detect`, `solana-threat-model`,
  `solana-exploit-gen`, `solana-dynamic`, `ton-misti`, `rust-wasm-clippy`, …).
  `_register_language_packs` registers the packs, and they are excluded from the
  core count (`build_parser(include_packs=False)`). With the 11 packs the
  surface is 425 subcommands. See [ecosystem-packs.md](ecosystem-packs.md).

Redaction is a module (`audit_core.redact`), not a subcommand. The renderer
applies it automatically, and any outward-facing path can use it.

---

## The MCP server

`audit-core-mcp` (or `python -m audit_core.mcp_server`) is a FastMCP server that
registers 221 tools named `mcp__audit-core__*`, one per CLI subcommand,
calling the same orchestrator functions. Start it with an output dir and,
optionally, pre-gated / pre-terse:

```bash
audit-core-mcp --output-dir ./target/audit-output [--phase p3] [--terse]
```

Startup selectors (also settable per session, see below):

| Startup | Env var | Effect |
|---|---|---|
| `--output-dir DIR` | none | Root for artifact resources (`audit://…`) |
| `--phase p3` | `AUDIT_CORE_MCP_PHASES=p3` | Pre-gate the visible tool set to a phase |
| `--terse` | `AUDIT_CORE_MCP_TERSE=1` | Start in terse-return mode |

The server needs `src/` on `PYTHONPATH` (set in `.mcp.json`) or an editable
install (`pip install -e .`).

Three controls keep an agent-driven, multi-phase run efficient: phase gating
(fewer tools in the prompt), terse returns (less artifact JSON echoed back),
and the skeleton (fewer code-reading tokens).

### Phase gating: keep the surface small

Every tool is tagged into a group by the `Phase N` marker in its docstring
(`mcp_phases.group_for`): one group per phase (`p0`..`p10`), plus a `core` group
for the always-visible utilities. Phase 3 is the one fat phase. Its 73
source-level `*_scan` producers split by vulnerability domain into four
**`p3-scan:*` sub-groups**, so `p3` itself stays a small orchestration set:

| Sub-group | Domain it buckets |
|---|---|
| `p3-scan:core` | General Solidity vuln classes (access, arithmetic, oracle, DoS, MEV, storage, …) |
| `p3-scan:erc` | Token / vault / permit standards (ERC-20, 4626/7540, Permit2, xERC20, NFT, 777, …) |
| `p3-scan:aa` | Account-abstraction & smart accounts (4337, 6900/7579, 7702, Safe modules, …) |
| `p3-scan:crypto` | Precompiles / ZK / cross-chain / hooks / restaking / intents, plus EVM-opcode semantics (EIP-1153, EIP-4844) |

Call `set_phase(<selector>)` to narrow the live tool registry to a phase.
The selector is comma/space-separated and accepts a phase (`p0`..`p10`), a
sub-group (`p3-scan:erc`, or `p3-scan` for all four), `core`, or `all` to ungate:

```text
set_phase("p3")           → p3 orchestration + core  (the 73 scanners hide)
set_phase("p3-scan:erc")  → just the ERC-family scanners + core
set_phase("p1,p2")        → two phases at once
set_phase("all")          → restore the full 272-tool surface
```

Semantics:

- **Opt-in.** With no phase selected the full set is exposed, which is the
  unchanged behaviour.
- **Nothing is deleted.** A hidden tool is one `set_phase` away, and the client
  is notified (`tools/list_changed`).
- **`core` is always on**, so `set_phase`, `set_verbosity`, `list_tool_groups`,
  `list_artifacts`, `validate`, and the other cross-phase utilities never strand.
- **`scan_all` lives in `p3`, not `p3-scan`** (its name ends `_all`, not `_scan`),
  so it stays visible under `set_phase("p3")` and still runs every scanner.

`list_tool_groups` prints every group with its tool count and marks the active
ones. The same gating happens at startup from `--phase` / `AUDIT_CORE_MCP_PHASES`
(`mcp_phases.parse_phase_selector`).

### Terse returns: save context

Every tool **writes its artifact to disk and returns a result.** Returning the
whole artifact each time is expensive over a long run, because every scan
re-returns the same `static-analysis.json` in full. In terse mode a tool
returns a compact envelope instead:

```json
{ "summary": { …counts, list-lengths, "_findingsTotal": N… },
  "resource": "audit://static-analysis.json",
  "artifact": "p3_automated_triage/static-analysis.json" }
```

`_digest` keeps scalars, collapses lists to their length and nested dicts to a
key count, and rolls up `runs[].findings` into `_findingsTotal`. Read the full
artifact via its `audit://<name>` resource **only when you need finding-level
detail.**

- **`set_verbosity("terse")` / `set_verbosity("full")`** toggles it per session.
- **`AUDIT_CORE_MCP_TERSE=1`** (set in this repo's `.mcp.json`) / `--terse` starts
  terse. Default is `full` (unchanged behaviour) when nothing sets it.

### The skeleton: save code-reading tokens

The Phase-1 `skeleton` tool (CLI `skeleton`, MCP `mcp__audit-core__skeleton`)
emits `p1_fingerprinting/skeleton.md` (+ `.json`): every contract / interface /
library / module, its declarations (state, events, errors, structs, enums,
traits), and every function / modifier signature with its doc comment, but
with each body elided to `{ /* N lines */ }`. That is the whole control surface
at about 10-20% of the raw-source tokens. Orient on it (what exists, what calls
what, what to review), then open a specific function's full body from source only
when you actually review it. It is a light brace-matcher, not a compiler. It
covers Solidity plus the brace-based packs: Rust (Solana/CosmWasm/ink!/Soroban/Stylus),
Cairo, Move, Sway, Aiken, and TON (FunC + Tact). Other sources pass through
unchanged.

---

## Graceful degradation

audit-core is offline-first and orchestrates about 40 *optional* external
binaries. Every tool no-ops with a `skippedReason` rather than failing when
its binary is absent, or when you run with `--skip-tools`. The shared guard is
`runner.tool_envelope` / `tool_skip_reason`, so the wording is uniform:
`"slither not found on PATH"`, `"skipped (--skip-tools)"`. A subprocess that
times out or cannot execute is captured the same way, as return code 124 or 127,
rather than aborting the phase.

A skipped tool is normal, not a failure, so surface it and keep going. Two
reports make the environment legible:

- **`audit-core doctor` / MCP `tools_report`**, a ✓/✗ table of installed tools,
  grouped by phase, so you know how much of each phase will actually run.
- **`run-manifest.json`**, records each optional tool as `present` or
  `degraded`, so you can always tell "empty" apart from "clean, but no scanner
  ran".

---

## Reading artifacts

Artifacts are plain JSON under `audit-output/p{N}_{phase}/`, readable directly on
disk, and also exposed by the MCP server as resources at `audit://<name>`
(e.g. `audit://fingerprint.json`, `audit://static-analysis.json`). The
`_ARTIFACT_MAP` in `mcp_server.py` maps each name to its phase directory and file.

- **`list_artifacts`** enumerates every known artifact with its phase,
  description, `audit://` URI, and whether it exists yet.
- An MCP client reads a resource's contents by its URI, through the
  `ReadMcpResource` tool in Claude Code. In terse mode this is the deliberate
  second step: the tool call returns the digest and URI, and you read the
  resource only when you need the detail.

---

## Detectors & the CLI/MCP parity guarantee

The 73 source-level detectors are the `*_scan` producers that fold their
findings into `p3_automated_triage/static-analysis.json`. `scan_all` runs 60 of
them together as a zero-false-positive sweep. See
[detectors.md](detectors.md) for the family-by-family list.

The scan surface is kept in lockstep across the two front-ends by two tables and
two guard tests:

| Where | Table | Registers |
|---|---|---|
| `cli.py` | `_SCAN_SPECS` feeds `_register_scan_subcommands` | the `*-scan` CLI subcommands |
| `mcp_server.py` | `_SCAN_TOOL_SPECS` feeds `_register_scan_tool` | the `*_scan` MCP tools |

- **`tests/test_cli_mcp_scan_parity.py`** recomputes both sets from the live
  registries and fails if any `*-scan` subcommand lacks its `*_scan` MCP tool, or
  the reverse. CLI names are dash-cased and MCP names snake-cased, so both are
  normalized before comparison. This is the guard that catches a scan added on
  one side only.
- **`tests/test_readme_counts.py`** holds the README/AGENTS `272 CLI subcommands`
  / `272 MCP tools` headline numbers to the introspected surface.

Because both counters introspect what is actually registered rather than source
literals, table-driven registration cannot make the docs understate the surface.

---

See [architecture.md](architecture.md) for how the two front-ends sit over the
shared phase modules, [phases.md](phases.md) for the per-phase tool sets and
playbooks, and [claude-code.md](claude-code.md) for the shipped agent
configuration.
