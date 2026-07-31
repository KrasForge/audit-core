# Configuration

Every configuration knob in `audit-core` — environment variables, the shipped
MCP wiring, the Claude Code permission surface, the runtime gating/verbosity
switches, the output location, and the `pyproject.toml` packaging. This page is
the reference for *what* each knob is and *where* it lives; for how to install
and run see [getting started](getting-started.md), for the external binaries and
MCP data sources see [external tools](external-tools.md), and for the full
treatment of the MCP server's runtime behaviour see [MCP reference](mcp-reference.md).

The framework is offline-first: **nothing here is required**. Missing keys mean
an external data-source server simply doesn't connect; missing binaries mean a
wrapped tool no-ops. The pipeline runs regardless.

---

## Environment variables

### Data-source keys (`.env.example`)

Copy the template and fill only what you need:

```bash
cp .env.example .env
set -a && source .env && set +a       # or: cp .env.example .envrc && direnv allow
```

| Var | Purpose | Required? |
|---|---|---|
| `ALCHEMY_API_KEY` | Alchemy key; interpolated into the `*_RPC_URL` defaults below and read by the `alchemy` MCP server | Optional — public RPC otherwise |
| `ETH_RPC_URL` | Ethereum mainnet RPC (default `https://eth-mainnet.g.alchemy.com/v2/${ALCHEMY_API_KEY}`); mapped to the `evm` server's `RPC_PROVIDER_URL` | Optional |
| `ARB_RPC_URL` | Arbitrum mainnet RPC (Alchemy default) | Optional |
| `BASE_RPC_URL` | Base mainnet RPC (Alchemy default) | Optional |
| `OPT_RPC_URL` | Optimism mainnet RPC (Alchemy default) | Optional |
| `POLYGON_RPC_URL` | Polygon mainnet RPC (Alchemy default) | Optional |
| `ETHERSCAN_API_KEY` | Block-explorer key; read by the `etherscan` server (verified source, ABI, deployment tx, compiler settings) | Optional — no verified-source lookups without it |
| `TENDERLY_API_KEY` | Tenderly simulation / debugger | Optional |
| `TENDERLY_ACCOUNT_SLUG` | Tenderly account slug | Optional |
| `TENDERLY_PROJECT_SLUG` | Tenderly project slug | Optional |
| `GITHUB_TOKEN` | GitHub PAT; passed to the `github` server as `GITHUB_PERSONAL_ACCESS_TOKEN` (Phase 0.2 provenance, Phase 9 remediation) | Optional |
| `DUNE_API_KEY` | Dune analytics (Phase 6A exploit economics) | Optional |
| `SOLANA_RPC_URL` | Solana RPC for the `solana` server | Optional — falls back to public RPC |
| `GOPLUS_APP_KEY` | GoPlus token/address/approval risk | Optional — keyless free tier works |
| `GOPLUS_APP_SECRET` | GoPlus secret (set with the key for higher limits) | Optional |
| `GITLAB_TOKEN` | GitLab PAT for the `gitlab` server (GitLab-hosted targets, Phase 0.2 provenance) | Optional |
| `WALLET_PRIVATE_KEY` | Signing key for the `evm` server — **only** set when write operations are needed | Optional / discouraged |

Servers that read no key connect keyless (`selectors`, `fetch`, `context7`,
`duckduckgo`, and `mcp-ddg` for ecosystem recon). The full per-server key table
lives in [external tools](external-tools.md#env--api-keys); this table is the
authoritative `.env.example` inventory.

> **Secrets never leave the machine in cleartext.** `.env` and any RPC URL / key
> / seed mnemonic pulled into an artifact must pass through the redaction guard
> (`audit_core.redact`) before any report or disclosure package goes outward —
> see [reporting](reporting.md).

### MCP server env vars

Set on the `audit-core` server process itself (in `.mcp.json` / `.vscode/mcp.json`,
or exported before launching `audit-core-mcp`):

| Var | Purpose | Default in this repo |
|---|---|---|
| `PYTHONPATH` | Must include `src/` so the server can `import audit_core` without an editable install | `src` (`.mcp.json`); `${workspaceFolder}/src` (`.vscode/mcp.json`) |
| `AUDIT_CORE_MCP_TERSE` | `1` → tools return a compact digest + `audit://<name>` resource URI instead of full JSON | `1` (on) |
| `AUDIT_CORE_MCP_PHASES` | Pre-gate the visible tool set to one or more phases at startup (e.g. `p3`) | unset (all phases visible) |

---

## Running the target's own code (the untrusted-build gate)

Several tools build or test the audit target: Phase 1 `environment_setup` and the
coverage runners, Phase 2 `run_pytm`, Phase 5 `test_results`. All of them execute
**the target's** code — `forge test`/`vm.ffi`, `npm` postinstall,
`hardhat.config.js`, `build.rs` — so they share one policy, in
`audit_core.untrusted`.

**The gate is about isolation, not permission.** Where this host can confine the
target's code, it runs confined and nothing prompts you. Consent is required only
for the case that actually needs a human: running that code with nothing between
it and your host.

| Host | `AUDIT_CORE_ALLOW_UNTRUSTED_BUILD` | Result |
|---|---|---|
| `bwrap` / `sandbox-exec` installed | unset | **runs, isolated** (bwrap profile, egress kept only where a tool needs it) |
| no sandbox backend | unset | **refused** — the artifact records why, and `buildSuccess=false` / `0 tests` are stamped UNKNOWN, not clean |
| no sandbox backend | `1` | runs **unisolated**; the artifact says so explicitly |
| either | `0` / `off` / `never` | refused unconditionally |

Install `bubblewrap` to get the isolated path on Linux. Either way the child gets
an allowlisted, secret-free environment (`runner.child_env`), a process-group kill
boundary, and resource caps.

### Fork endpoints and prover keys

`child_env` builds every child's environment by allowlist, so a credential reaches
only the tool that *declares* it. Two are declared:

| Constant | Variables | Declared by |
|---|---|---|
| `runner.FORK_ENV` | `ALCHEMY_KEY`, `ALCHEMY_API_KEY`, `INFURA_*`, `ETH_RPC_URL`, `MAINNET_RPC_URL`, `FORK_URL`, `FORK_RPC_URL`, `FOUNDRY_ETH_RPC_URL`, `ARCHIVE_NODE_URL`, `QUICKNODE_URL` | the p1/p5 suite + coverage runners |
| `runner.PROVER_ENV` | `CERTORAKEY` | `certora_spec` |

Set whichever your target's fork tests read. Without one, a fork-based suite aborts
in `before all` — Phase 5 detects that and marks the run `degraded` rather than
counting the aborts as test failures, and `existingSuiteResults.credentialsExposed`
records (by name, never value) what the target's own test code was handed.

`AUDIT_CORE_ENV_PASSTHROUGH=A,B` widens the allowlist for a run;
`AUDIT_CORE_ENV_INHERIT=1` restores full inheritance as a last resort.

> **Why it works this way.** The gate used to ask for consent and then run the
> build with full ambient authority anyway, because `AUDIT_CORE_SANDBOX` defaults
> to `off` and no build call site requested isolation. Refusing without an opt-in
> also pushed operators to run the same build *by hand outside the framework* —
> no env allowlist, no kill boundary, no caps, no sandbox — so the gate moved the
> untrusted build from the more-controlled path to the less-controlled one. And
> only two phases ever consulted it, so advancing to Phase 5 bypassed it entirely.

---

## `.mcp.json` — the shipped Claude Code config

The portable, team-shareable wiring Claude Code loads on first run (approve it
once). It defines the `audit-core` server plus eight external data-source servers.

### The `audit-core` server

```jsonc
"audit-core": {
  "command": "bash",
  "args": ["-c",
    "python3 -c 'import mcp' 2>/dev/null || python3 -m pip install -e . -q 2>/dev/null || python3 -m pip install -q --ignore-installed 'mcp>=1.0.0'; exec python3 -m audit_core.mcp_server --output-dir audit-output"],
  "env": { "PYTHONPATH": "src", "AUDIT_CORE_MCP_TERSE": "1" }
}
```

- **Self-bootstrapping** — the `bash -c` prelude installs the `mcp` dependency
  (tries an editable install of this repo, then a bare `mcp>=1.0.0`) if it isn't
  importable, so a fresh container connects with no manual `pip install`.
- Launches `python3 -m audit_core.mcp_server` with `--output-dir audit-output`
  and `PYTHONPATH=src`, terse returns on.

### External data-source servers (wired here)

| Server | Command | Env / auth |
|---|---|---|
| `fetch` | `uvx mcp-server-fetch` | keyless |
| `selectors` | `npx -y sourcify-4byte-mcp@1.0.1` | keyless |
| `evm` | `npx -y @mcpdotdirect/evm-mcp-server@2.0.4` | RPC URL (from `.env`) |
| `context7` | `npx -y @upstash/context7-mcp@3.2.3` | keyless |
| `duckduckgo` | `npx -y duckduckgo-mcp-server@0.1.2` | keyless |
| `blockscout` | HTTP `https://mcp.blockscout.com/mcp` | OAuth in client |
| `etherscan` | `npx -y mcp-etherscan-server@1.1.2` | `ETHERSCAN_API_KEY` |
| `github` | `npx -y @modelcontextprotocol/server-github@2025.4.8` | `GITHUB_TOKEN` → `GITHUB_PERSONAL_ACCESS_TOKEN` |

Package versions are pinned so a supply-chain change doesn't land silently on
`npx -y`. **A server whose key is absent from the environment simply doesn't
connect** — no error, the pipeline continues. `blockscout` is a remote HTTP
server and must be authorized interactively in the MCP client (it can't complete
OAuth non-interactively).

---

## `.vscode/mcp.json` — the fuller VS Code set

A superset for VS Code that pins **~20 servers**: the nine from `.mcp.json`
(`audit-core`, `github`, `etherscan`, `selectors`, `fetch`, `evm`, `duckduckgo`,
`context7`, `blockscout`) **plus** `starknet`, `solana` (`SOLANA_RPC_URL`),
`sqlite-kb` (a local `audit-output/knowledge-base.db`), `alchemy`
(`ALCHEMY_API_KEY`), `defillama`, `gitlab` (`GITLAB_TOKEN`), `safe`, `goplus`
(`GOPLUS_APP_KEY` / `GOPLUS_APP_SECRET`), `coingecko`, `solodit`, and `stellar`.

Key differences from `.mcp.json`:

- **`type: "stdio"`** declared explicitly on every server.
- The `audit-core` server runs `python3 -m audit_core.mcp_server` **directly**
  (no self-bootstrap prelude), reads secrets via **`envFile: ${workspaceFolder}/.env`**,
  and sets `PYTHONPATH=${workspaceFolder}/src`, `--output-dir ${workspaceFolder}/audit-output`.
- Secrets are injected with per-server `${env:VAR}` scoping (least privilege).
- **Machine-specific overrides** (Flatpak launchers, local-clone servers like
  tenderly/dune, extra keys) belong in a **gitignored `.vscode/mcp.local.json`**
  — copy this file and adapt.

The in-code catalogue (`list_external_servers` / `check_external_server_env`)
covers a wider ~30-server tiered set; see [external tools](external-tools.md).

---

## `.claude/settings.json` — hook + permission surface

### SessionStart hook

Runs once when a Claude Code session starts, ensuring the `mcp` dependency (and
the `audit_core` package) is importable before the server connects:

```bash
cd "$CLAUDE_PROJECT_DIR" && { PYTHONPATH=src python3 -c 'import mcp, audit_core' 2>/dev/null \
  || python3 -m pip install -e . -q 2>/dev/null \
  || python3 -m pip install -q --ignore-installed 'mcp>=1.0.0'; }
```

This is the belt-and-suspenders companion to the `.mcp.json` server prelude: if
the import check passes it's a no-op; otherwise it self-bootstraps (editable
install first, then a bare `mcp>=1.0.0`).

### Pre-approved permission surface

`permissions.allow` pre-authorizes the whole audit tool surface so a multi-phase
run isn't interrupted by permission prompts (`deny` is empty). Three groups:

1. **audit-core MCP tools** — `mcp__audit-core__*` (all 195 pipeline tools).
2. **External data-source servers** — `mcp__fetch__*`, `mcp__selectors__*`,
   `mcp__evm__*`, `mcp__context7__*`, `mcp__duckduckgo__*`, `mcp__blockscout__*`,
   `mcp__etherscan__*`, `mcp__github__*` (matching the `.mcp.json` servers).
3. **The audit Bash toolchain** — `Bash(<tool>:*)` for every wrapped binary and
   supporting command, so the wrappers can shell out uninterrupted. Coverage
   spans:
   - *Static / bytecode / viz:* `slither`, `aderyn`, `wake`, `solhint`, `myth`,
     `semgrep`, `4naly3er`, `c4udit`, `pyrometer`, `olympix`, `codeql`,
     `heimdall`, `panoramix`, `ethpector`, `evmole`, `evm-cfg-builder`,
     `ethersolve`, `erever`, `surya`, `sol2uml`, `sol2seq`, `solgraph`,
     `ethersplay`.
   - *Dynamic / formal:* `forge`, `anvil`, `cast`, `echidna`, `medusa`,
     `ityfuzz`, `halmos`, `kontrol`, `kani`, `scribble`, `gambit`, `bulloak`,
     `fuzz-utils`, `invcon-plus`, `invsol`, `trace2inv`, `foundryup`.
   - *Packs (non-EVM):* `cargo`, `cargo-audit`, `cargo-call-stack`,
     `cargo-contract`, `cargo-fuzz`, `cargo-tarpaulin`, `scarb`, `snforge`,
     `soroban`, `stellar`, `aptos`, `sui`, `anchor`, `aiken`, `func`, `tact`,
     `cosmwasm-check`.
   - *Solidity toolchain + utilities:* `solc`, `solc-select`, `cloc`, `tokei`,
     `osv-scanner`, `diffyscan`, `erc20-verifier`, `stride-gpt`, `git`,
     `git-cliff`, `curl`, `rg`, `python3`/`python`, `pip`, `pytest`, `npm`,
     `npx`, `yarn`, `uvx`, `mkdir`, `cp`, `mv`, and `audit-core` /
     `audit-core-mcp` themselves.

Approving these here is a convenience for an unattended run; it does not grant
anything the tools couldn't otherwise do with an interactive approval.

---

## Runtime knobs (MCP server)

Both are covered in depth in [MCP reference](mcp-reference.md); the switches:

### Phase gating (keep the surface small)

The server tags every tool by phase. Narrow the visible set to the phase you're
in — p3 drops the 230-tool surface to 30, and the 69 individual scanners collapse
into `p3-scan:{core,erc,aa,crypto}` sub-groups you opt into only for targeted re-runs.

| Mechanism | Where | Example |
|---|---|---|
| `set_phase(...)` | runtime tool | `set_phase("p3")` — `p0`..`p10`, `core`, `all`, or a `p3-scan:*` sub-group |
| `--phase` | CLI flag | `audit-core-mcp --phase p3` |
| `AUDIT_CORE_MCP_PHASES` | env var | `AUDIT_CORE_MCP_PHASES=p3 audit-core-mcp` |
| `list_tool_groups` | runtime tool | show the phase groups and which are active |

Nothing is removed — a gated-out tool is one `set_phase` away.

### Terse returns & verbosity

| Mechanism | Where | Effect |
|---|---|---|
| `AUDIT_CORE_MCP_TERSE=1` | env var (**on** in `.mcp.json`) | tools return a compact digest + `audit://<name>` URI instead of full JSON |
| `--terse` | CLI flag | same, per launch |
| `set_verbosity("full")` | runtime tool | switch terse off for the session — echo full JSON inline |

Read the full artifact via its `audit://<name>` resource URI only when you need
finding-level detail.

---

## Output location

All artifacts land under **`audit-output/`** — **in the target repo by default**,
not the current working directory — one typed-JSON (plus rendered `.md`)
subdirectory per phase (`p0_scoping/`, `p1_fingerprinting/`, …,
`p10_monitoring/`).

Override the base directory with `--output-dir`:

- **MCP:** `audit-core-mcp --output-dir <dir>` (the shipped configs pass
  `audit-output` / `${workspaceFolder}/audit-output`).
- **CLI:** the phase subcommands take the target repo path and default their
  output to `<target>/audit-output/`.

Later phases consume earlier artifacts, so read the artifact after each step.
The full artifact map is in [phases.md](phases.md).

---

## `pyproject.toml` — packaging

| Field | Value |
|---|---|
| Build backend | `hatchling` |
| `name` / `version` | `audit-core` / `0.1.0` |
| `requires-python` | `>=3.11` (3.11 / 3.12 / 3.13 supported) |
| Runtime `dependencies` | `mcp>=1.0.0` — the only hard dependency |

### Optional dependency groups

```bash
pip install -e ".[dev]"   # development
pip install -e ".[sim]"   # economic-simulation enrichment
```

| Group | Packages | Purpose |
|---|---|---|
| `dev` | `pytest>=7.0,<10`, `pytest-cov>=4.0`, `ruff>=0.5,<1.0`, `mypy>=1.8,<2.0`, `pyyaml>=6.0` | Test / lint / type tooling (upper bounds guard CI against breaking majors) |
| `sim` | `nashpy>=0.0.35`, `radcad>=0.8.0` | Import-guarded economic-sim paths (Phase 5D equilibrium solver, Phase 6D radCAD sweeps); kept out of base deps since `nashpy` pulls numpy/scipy |

Without `sim`, the equilibrium solver falls back to its pure-Python path and the
radCAD runner stays scaffold-only — the run doesn't fail. The installer script
(`scripts/install-audit-toolchains.sh`) also un-degrades these; see
[external tools](external-tools.md).

### Entry-point scripts

Declared under `[project.scripts]` — installed onto `PATH` by `pip install -e .`:

| Script | Entry point | What it is |
|---|---|---|
| `audit-core` | `audit_core.cli:main` | The CLI (229 core subcommands) |
| `audit-core-mcp` | `audit_core.mcp_server:main` | The MCP server (219 tools) |

Config for the dev tools also lives in `pyproject.toml`: `[tool.pytest.ini_options]`
(`testpaths = ["tests"]`), `[tool.coverage.report]` (`fail_under = 85`),
`[tool.ruff]` (`line-length = 100`, `target-version = "py311"`) and `[tool.ruff.lint]`
(`select = ["E","W","F","I","B","C4","UP"]`, `ignore = ["E501"]`), and
`[tool.mypy]` (`python_version = "3.11"`, `ignore_missing_imports = true`).

---

## See also

- [getting started](getting-started.md) — install and run the three ways
- [external tools](external-tools.md) — wrapped binaries + external MCP data sources, the full key table
- [tool surface](tool-surface.md) — the CLI + MCP surfaces, phase gating, terse returns
- [MCP reference](mcp-reference.md) — the MCP server's runtime behaviour in depth
- [Claude Code](claude-code.md) — the slash commands and specialist subagents
- [reporting](reporting.md) — outward-facing redaction before anything is shared
