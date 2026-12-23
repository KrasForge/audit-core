# Troubleshooting

Problem, cause, then fix for the failure modes you actually hit running `audit-core`
(install/import, the MCP server, external data sources, skipped tools, missing
artifacts, terse output, non-EVM packs, and redaction), plus a short FAQ. This
complements the *Common gotchas* list in
[getting started](getting-started.md#common-gotchas); the entries here go deeper
and add the ones that only show up mid-run.

Every entry gives the **Symptom** (what you see), the **Cause**, then the **Fix** (concrete
commands). Start with the quick index, then jump to the section.

## Quick index

| Symptom | Section |
|---|---|
| `ModuleNotFoundError: No module named 'audit_core'` | [Install & import](#install--import) |
| `audit-core: command not found` | [Install & import](#install--import) |
| Wrong Python / `mcp` not found | [Install & import](#install--import) |
| MCP server never connects; no `mcp__audit-core__*` tools | [MCP server will not connect](#mcp-server-wont-connect-or-tools-are-missing) |
| A tool I used yesterday is gone | [MCP server will not connect](#mcp-server-wont-connect-or-tools-are-missing) (phase gating) |
| Etherscan / GitHub / evm tools absent | [External data sources](#external-data-source-servers-arent-connecting) |
| A tool returned `skippedReason` / "did nothing" | [Skipped tools](#a-tool-did-nothing-or-returned-a-skippedreason) |
| No artifacts / later phase has nothing to read | [Missing or empty artifacts](#missing-or-empty-artifacts) |
| Tool returned a digest, not full JSON | [Terse output](#terse-output--wheres-the-full-json) |
| Non-EVM target (Solana, Cairo, Move, …) | [Non-EVM pack targets](#non-evm-pack-targets) |
| About to share a report / worried about secrets | [Secrets & redaction](#secrets--redaction) |

---

## Install & import

### `ModuleNotFoundError: No module named 'audit_core'`

**Symptom.** Running `python -m audit_core.mcp_server` (or the MCP server via a
client) fails with `ModuleNotFoundError: No module named 'audit_core'`.

**Cause.** The interpreter cannot import the package. `audit_core` lives under
`src/`, so it is importable only via an **editable install** (`pip install -e .`)
or with **`src/` on `PYTHONPATH`**. This is the single most common setup failure.

**Fix.** Either install editable, or set the path for a source checkout:

```bash
pip install -e .                                  # preferred: registers the package + console scripts
# or, if a system-package conflict blocks the editable install:
PYTHONPATH=src python -m audit_core.mcp_server --output-dir audit-output
```

The shipped [`.mcp.json`](../.mcp.json) already sets `PYTHONPATH=src` in the
server env and self-bootstraps the dependency, so a fresh container needs neither
step done by hand. See
[MCP server will not connect](#mcp-server-wont-connect-or-tools-are-missing). For the
full env-var story see [configuration](configuration.md).

### `audit-core: command not found`

**Symptom.** The `audit-core` / `audit-core-mcp` console scripts are not on
`PATH`.

**Cause.** The two entry points (`audit_core.cli:main`,
`audit_core.mcp_server:main`) are created by the install step. Without
`pip install -e .` they do not exist.

**Fix.** Install the package, or invoke the modules directly:

```bash
pip install -e .                          # creates `audit-core` + `audit-core-mcp`
# or bypass the scripts entirely:
PYTHONPATH=src python -m audit_core.cli --help
PYTHONPATH=src python -m audit_core.mcp_server --output-dir audit-output
```

### `ModuleNotFoundError: No module named 'mcp'`

**Symptom.** The CLI works but the MCP server aborts importing `mcp`.

**Cause.** `mcp>=2.4,<3` is the one hard runtime dependency; everything else
degrades gracefully. A bare interpreter does not have it.

**Fix.**

```bash
pip install -e .                          # pulls in mcp>=2.4,<3
# or, if the editable install is blocked:
pip install --ignore-installed 'mcp>=2.4,<3'
```

(This is exactly the fallback chain the `.mcp.json` server command runs for you.)

### `ModuleNotFoundError: No module named 'mcp.server.mcpserver'`

**Symptom.** The server exits on startup (the client reports
`CONNECTION_CLOSED`) and stderr ends in this error.

**Cause.** The environment has `mcp` 1.x. The server uses version 2 of the SDK, and
`mcp.server.mcpserver`, which `mcp_server.py` imports, does not exist in 1.x.

**Fix.** Install a 2.x release, then reconnect:

```bash
pip install -e .                          # resolves mcp>=2.4,<3
# or, if the editable install is blocked:
pip install --ignore-installed 'mcp>=2.4,<3'
```

The shipped `.mcp.json` command and SessionStart hook do this for you: they
probe `import mcp.server.mcpserver`, so a 1.x install triggers the reinstall.

### Wrong Python version

**Symptom.** Install or import fails with a syntax/version error, or
`requires-python` rejects the interpreter.

**Cause.** `audit-core` requires **Python 3.11+** (3.11 / 3.12 / 3.13). Older
interpreters are unsupported.

**Fix.** Check and switch:

```bash
python3 --version                         # must be >= 3.11
python3.11 -m pip install -e .            # pin an explicit interpreter if the default is older
```

### Dev / sim extras missing (`pytest`, `ruff`, `nashpy`, …)

**Symptom.** `pytest`/`ruff`/`mypy` not found when developing, or Phase 5/6
economic enrichment stays scaffold-only.

**Cause.** Those live in optional extras, not the base install.

**Fix.**

```bash
pip install -e ".[dev]"    # pytest, pytest-cov, ruff, mypy, pyyaml
pip install -e ".[sim]"    # nashpy, radcad (economic-simulation enrichment; pulls numpy/scipy)
```

The `[sim]` extra un-degrades a *reasoning-enrichment* path, not a hard
requirement. See the degradation notes in [external tools](external-tools.md).

---

## MCP server won't connect, or tools are missing

### The server never connects / no `mcp__audit-core__*` tools appear

**Symptom.** In Claude Code (or another MCP client) the `audit-core` server shows
as disconnected, or none of its tools are callable.

**Cause.** Usually one of: the server in [`.mcp.json`](../.mcp.json) was never
**approved**; the interpreter cannot import `audit_core` (no `PYTHONPATH`/editable
install); or the `mcp` dependency is not installed in the server's environment.

**Fix.**

1. **Approve the server.** On first run the client prompts to trust the
   `audit-core` MCP server declared in `.mcp.json`. Approve it. If you declined,
   re-approve via the client's MCP settings.
2. **Trust the self-bootstrap.** The server command self-installs its dependency
   and sets the path, so a fresh container needs no manual `pip install`:

   ```bash
   # the .mcp.json command, verbatim:
   python3 -c 'import mcp.server.mcpserver' 2>/dev/null \
     || python3 -m pip install -e . -q 2>/dev/null \
     || python3 -m pip install -q --ignore-installed 'mcp>=2.4,<3'
   exec python3 -m audit_core.mcp_server --output-dir audit-output
   # env: PYTHONPATH=src, AUDIT_CORE_MCP_TERSE=1
   ```

3. **SessionStart hook.** `.claude/settings.json` runs a **SessionStart hook**
   that pre-warms the same import (`PYTHONPATH=src python3 -c 'import mcp.server.mcpserver,
   audit_core'`, falling back to `pip install`). If it failed (e.g. no network on
   first boot), run the bootstrap above by hand once, then reconnect.
4. **Confirm tools loaded.** Ask the client to list tools, or call a
   zero-arg control tool such as `list_tool_groups` / `list_artifacts`. If those
   answer, the server is up.

More on the wiring: [MCP reference](mcp-reference.md) and
[configuration](configuration.md).

### "A tool I was just using disappeared" (phase gating)

**Symptom.** A tool that worked earlier is no longer visible/callable, e.g. an
individual `*_scan` vanished after you moved phases.

**Cause.** **This is almost always phase gating, not a bug.** The server tags
every tool by phase and only exposes the active set. Calling `set_phase("p3")`
narrows the 276-tool surface to 45, and folds the 74 individual scanners into
`p3-scan:{core,erc,aa,crypto}` sub-groups you opt into on demand. Starting the
server with `--phase p3` or `AUDIT_CORE_MCP_PHASES=p3` does the same up front.
Nothing is removed. It is one `set_phase` away.

**Fix.**

```text
list_tool_groups            # see the phase groups and which are active
set_phase("all")            # reveal every tool again
set_phase("p3")             # re-narrow to a phase (p0..p10, core, all)
set_phase("p3-scan:erc")    # opt into a scanner sub-group for a targeted re-run
```

`scan_all` and the control tools (`set_phase`, `set_verbosity`,
`list_tool_groups`) stay visible in every phase. Full gating model:
[tool surface](tool-surface.md).

### The server started but pre-gated to the wrong phase

**Symptom.** Only a handful of tools are visible from the first connection.

**Cause.** The server was launched with `--phase pN` or
`AUDIT_CORE_MCP_PHASES=pN` set in the environment.

**Fix.** Unset the env var (or drop the flag) and restart, or just widen at
runtime with `set_phase("all")`.

---

## External data-source servers aren't connecting

### Etherscan / GitHub / evm / blockscout tools are absent

**Symptom.** The `audit-core` tools work, but the companion MCP data sources
(`mcp__etherscan__*`, `mcp__github__*`, on-chain reads, verified source) never
appear or silently return nothing.

**Cause.** Those servers are separate from audit-core and each reads an API key
from the environment. **Without its key a server simply does not connect: no
error, it just is not there.** `etherscan` needs `ETHERSCAN_API_KEY`; `github`
needs `GITHUB_TOKEN` (mapped to `GITHUB_PERSONAL_ACCESS_TOKEN` in
[`.mcp.json`](../.mcp.json)). Keyless servers (`evm`, `selectors`, `fetch`,
`context7`, `duckduckgo`) connect without keys. `blockscout` is a hosted HTTP
server that must be **authorized interactively** in the client. It cannot
complete OAuth non-interactively.

**Fix.** Put the keys in the environment before launching the client:

```bash
cp .env.example .env
# edit .env: ETHERSCAN_API_KEY=..., GITHUB_TOKEN=..., ALCHEMY_API_KEY=..., *_RPC_URL=...
set -a && source .env && set +a          # or use direnv
```

Then confirm from inside the session. audit-core ships an introspection pair:

```text
check_external_server_env   # which servers have their required env vars set
list_external_servers       # the full tiered catalogue of complementary servers
```

None of this blocks the pipeline: audit-core's own phases are offline-first and
never depend on these servers. Server inventory and every key:
[external tools](external-tools.md#external-mcp-data-sources) and
[configuration](configuration.md).

---

## A tool "did nothing" or returned a `skippedReason`

**Symptom.** A scan/analysis tool returns immediately with a `skippedReason`
(e.g. `"slither not found on PATH"`), an empty payload, or a `degraded=true`
flag.

**Cause.** **This is the graceful-degradation contract, not a failure.**
audit-core wraps 60+ external binaries but bundles none of them. Every
external-tool path is `PATH`-guarded: when the binary is absent the wrapper
no-ops, names what was missing in `skippedReason`, sets `degraded=true`, and the
run continues. A skipped tool means a leaner run, not a broken one.

Note the *"skipped" ≠ "clean"* rule: an empty artifact with `degraded=false` is a
genuine clean pass; a skipped tool sets `degraded=true` so "unknown" is never
reported as "clean". The degraded-tracked artifacts are
`p3_automated_triage/static-analysis.json`, `.../triage.json`,
`p5_dynamic_analysis/test-results.json`, and
`p9_remediation/remediation-review.json`.

**Fix.** See what is installed, then install what you want to un-degrade:

```bash
audit-core tools                 # ✓/✗ availability table, grouped by category + phase
audit-core tools --json          # machine-readable {tools[], phaseSummary[], available, total}
# in Claude Code: /doctor   (runs the tools_report MCP tool, same registry)
bash scripts/install-audit-toolchains.sh   # installs the common load-bearing binaries
```

Installing a tool upgrades its gated path in place. The next time that phase
runs, the degraded result becomes a real one, no reconfiguration.

> **Do not confuse `tools` with `doctor`.** `audit-core tools` (CLI) /
> `tools_report` (MCP) / `/doctor` (slash) report **external-tool availability**.
> `audit-core doctor` (CLI) is a *different* command: a **cross-artefact
> consistency linter** that checks a *completed run* for producer-to-consumer
> breaks and exits non-zero on a 🔴. If you want "what is installed", you want
> `audit-core tools`. Full contract: [external tools](external-tools.md).

---

## Missing or empty artifacts

### A later phase has nothing to read

**Symptom.** A phase tool errors or produces an empty result because an upstream
artifact (`static-analysis.json`, `findings.json`, …) is missing.

**Cause.** **Later phases consume earlier artifacts.** If the earlier phase never
ran (or wrote to a *different* output directory), the consumer finds nothing.

**Fix.** Run the missing upstream phase first, then re-run the consumer. Read the
artifact after each step before deciding the next:

```bash
audit-core run ./target          # the automated sweep, phases 0→3 end-to-end
audit-core validate ./target     # check artifact schemas + cross-phase integrity
```

```text
list_artifacts                   # (MCP) enumerate what's been produced so far
validate                         # (MCP) same schema + cross-phase integrity check
```

### Output landed somewhere unexpected / nothing under my cwd

**Symptom.** You look for `audit-output/` in your current directory and it is not
there.

**Cause.** The default output dir is **`<repo>-audit-output/`, a sibling of the
target repo** — not your cwd, and not inside the target either. It moved out of
the repo in #3509: `state_machine_analysis` was walking the repo for sources,
reaching `audit-output/…/flattened/*.sol` that an earlier phase had written, and
reporting p1's own output as target state machines. Outside the repo, no
producer can reach it however it walks. The MCP server in `.mcp.json` is
launched with an explicit `--output-dir audit-output` relative to the target,
which still wins.

**Fix.** Look beside the target, or relocate output explicitly:

```bash
ls ./target-audit-output/                        # default location
audit-core scope-recon ./target --output-dir /abs/path/out   # CLI: relocate
# MCP: pass --output-dir when launching audit-core-mcp
```

An in-repo `audit-output/` that already holds a run keeps being used, so an
audit in progress does not relocate under you.

Output tree (one directory per phase): `p0_scoping/`, `p1_fingerprinting/`,
`p2_threat_modeling/`, `p3_automated_triage/`, `p4_manual_review/`,
`p5_dynamic_analysis/`, `p6_exploit_development/`, `p7_severity_triage/`,
`p8_reporting/`, `p9_remediation/`, `p10_monitoring/`. Full producer/consumer map
in [getting started](getting-started.md#where-output-goes).

### An artifact is empty and I can't tell if that's clean or skipped

**Symptom.** A JSON artifact has no findings and you are unsure whether the target
is clean or the tool was skipped.

**Cause.** Empty is ambiguous unless you read the `degraded` flag (see the
[skipped-tools](#a-tool-did-nothing-or-returned-a-skippedreason) section).

**Fix.** `degraded=false` + empty = clean pass; `degraded=true` = something was
skipped. Run `audit-core doctor ./target` (the consistency linter) to flag any
artifact that is empty *and* `degraded=false` as ambiguous (🟡).

---

## Terse output / "where's the full JSON?"

**Symptom.** An MCP tool returns a compact digest (counts + an
`audit://<name>` URI) instead of the full artifact JSON you expected.

**Cause.** **Terse returns are on by default in this repo.** `.mcp.json` sets
`AUDIT_CORE_MCP_TERSE=1`. Every tool writes its full artifact to disk *and*
returns a short digest, to save context across a multi-phase run.

**Fix.** Read the full artifact only when you need finding-level detail:

```text
# read the resource the digest points at:
audit://static-analysis            # (open the audit://<name> URI from the digest)
# or switch the whole session to full inline JSON:
set_verbosity("full")
```

You can also drop `AUDIT_CORE_MCP_TERSE` from `.mcp.json` to default to full
output, or read the artifact straight off disk under `audit-output/pN_*/`. More
in [tool surface](tool-surface.md) and [configuration](configuration.md).

---

## Non-EVM pack targets

**Symptom.** You point the EVM pipeline at a Solana / Cairo / Move / CosmWasm /
ink! / Soroban / Stylus / Sway / TON / Cardano program and the Solidity-oriented
tools skip or find nothing meaningful.

**Cause.** Those ecosystems have their own self-contained packs. The Solidity
detectors do not apply. Each pack exposes `<pack>-*` subcommands through the main
`audit-core` CLI.

**Fix.** Route to the pack, or use the cross-cutting slash command:

```bash
audit-core solana-doctor              # what's installed for this pack (per-pack availability)
audit-core solana-detect ./program    # pack detectors
# in Claude Code:
/pack-audit solana ./program          # full pack audit → pack_bridge → reused p7–p10 pipeline
```

Every pack ships its own `<pack>-doctor` (`audit-core cairo-doctor`,
`audit-core move-doctor`, …). Pack details and coverage:
[ecosystem-packs.md](ecosystem-packs.md).

---

## Secrets & redaction

**Symptom.** You are about to paste an artifact, report, or PoC into chat, a
ticket, or a client deliverable and it may contain an RPC URL, API key, or seed
mnemonic pulled from `.env` or on-chain tooling.

**Cause.** Artifacts and disclosure packages can carry secrets verbatim. Pasting
them outward leaks credentials.

**Fix.** **Never paste raw artifacts outward.** Run outward-facing output through
the fail-closed redaction guard first:

```python
from audit_core.redact import redact, redact_obj, contains_secret

contains_secret(text)     # True iff the text still contains a secret. Gate before publishing
redact(text)              # scrub one string; secrets masked as [REDACTED]
redact_obj(artifact)      # recurse dict/list/tuple, scrubbing every string leaf (keys preserved)
```

The report and disclosure paths already route through `redact_obj`, and the
Phase 8 `disclosure-redaction-reviewer` hand-scans PoCs/logs as a backstop,
but anything you copy out manually is on you. Details:
[reporting](reporting.md).

---

## FAQ

**Does audit-core call an LLM / an API?**
Not a generative one. The framework is the tooling and data layer; it makes **no**
generative-model calls. *You* (or the driving agent) are the reasoning layer that
sequences tools and interprets artifacts. It does call an external API when a tool
is keyed for one (Etherscan, a hosted analyzer, a non-generative typed-decision
model), always opt-in and skipped with a `skippedReason` when the key is absent.

**CLI or MCP: which do I use?**
Same pipeline, two front-ends. The **CLI** (`audit-core`, 275 subcommands) is for
scripting and the automated sweep (`audit-core run`). The **MCP server**
(`audit-core-mcp`, 276 tools) is for driving from an LLM agent like Claude Code,
which sequences tools and reads artifacts. In Claude Code you drive the MCP
surface through slash commands ([Claude Code](claude-code.md)).

**How do I see every tool for a phase?**
Gate the server to it: `set_phase("p3")` narrows the visible set; `list_tool_groups`
shows the groups. The exhaustive per-phase tool lists live in `docs/phases.md`
and [tool surface](tool-surface.md).

**How do I run just one phase?**
CLI: run that phase's subcommand (`audit-core scope-recon ./target`). Claude Code:
the per-phase slash command (`/scope`, `/fingerprint`, `/triage`, …), each of
which calls `set_phase("pN")` first so only that phase's tools are visible.
`/audit` orchestrates the whole sequence.

**Which external tools do I actually need?**
None are required. The pipeline is offline-first and degrades gracefully. Run
`audit-core tools` (or `/doctor`) to see what is installed and what each missing
binary would upgrade. See [external tools](external-tools.md).

**A tool returned `skippedReason`: is my run broken?**
No. That is the graceful-degradation contract: the binary is not on `PATH`, the
tool no-oped, and the run continues. Install it if you want that path to run.
See [skipped tools](#a-tool-did-nothing-or-returned-a-skippedreason).

**`audit-core tools` vs `audit-core doctor`?**
`tools` = external-tool **availability** (also `tools_report` / `/doctor`).
`doctor` = a **cross-artefact consistency linter** over a completed run. Different
commands, easily confused.

**My tools vanished mid-session: why?**
Phase gating. Call `set_phase("all")` to reveal everything, or `list_tool_groups`
to see what is active. Nothing is ever removed, only hidden.

## See also

- [getting started](getting-started.md) covers install and the three ways to run it
- [configuration](configuration.md) covers env vars, `.mcp.json`, and phase/verbosity flags
- [external tools](external-tools.md) covers wrapped binaries and external MCP data sources
- [tool surface](tool-surface.md) covers CLI and MCP surfaces, phase gating, and terse returns
- [MCP reference](mcp-reference.md) covers the MCP server, its control tools, and resources
- [Claude Code](claude-code.md) covers slash commands and specialist subagents
- [reporting](reporting.md) covers report assembly and the redaction guard
