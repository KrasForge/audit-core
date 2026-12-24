# External tools

<!-- BEGIN GENERATED: external-tools-intro (do not edit; see .claude/skills/sync-references/generate_external_tools.py) -->

`audit-core` orchestrates 65 industry analysis tools but bundles none of them.
Every wrapped binary is optional: the framework is offline-first and its own
phases never require an external tool to be present. When a tool is missing
the wrapping subcommand no-ops with a `skippedReason` and the run keeps going,
so audit-core works on a bare machine and gets richer as you install tools.

<!-- END GENERATED: external-tools-intro -->

This page is the authoritative inventory (the source of truth is
`src/audit_core/tools_report.py`), the graceful-degradation contract, how to
check what is installed, the installer script, and the external MCP data
sources the driving agent can call alongside the pipeline.

---

## Checking availability

Three equivalent front-ends read the same registry and report a ✓/✗ table:

| How | Command | Backed by |
|---|---|---|
| CLI | `audit-core tools` (add `--json` for machine output) | `audit_core.tools_report.format_report` / `report_dict` |
| MCP | `tools_report` | same |
| Claude Code | `/doctor` (runs the `tools_report` MCP tool) | same |

```bash
audit-core tools          # ✓/✗ table grouped by category, then by phase
audit-core tools --json   # structured: {tools[], phaseSummary[], available, total}
```

The report opens with the **platform** it measured on (`linux-aarch64`, …),
groups every tool by category, shows the binary probed on `PATH`, the phases
that invoke it, and (for every *missing* tool) a one-line `install:` hint (empty
only for proprietary / license-gated / manual-download tools). It then repeats
the ✓/✗ marks **grouped by the phase that invokes each** — the view the Phase-0
pre-flight reconciles against — and closes with a grand total
(`Total: X/N external tools installed`). The install hint is what makes the
Phase-0 pre-flight *actionable*: it tells you how to un-degrade each gap, not
just that it exists. In the `--json` / MCP payload the same hint rides each
tool record as an `install` field.

**A gap this architecture cannot close is marked as such.** Release-binary
tools are published per `(os, machine)` pair, so on a non-x86_64 host a bare ✗
conflates "never requested", "install failed" and "no build exists for this
machine" — and only the last cannot be fixed by re-running the installer. The
installer probes the arch-specific asset URLs, records what it observed
(`$XDG_STATE_HOME/audit-core/toolchain-install.json`, overridable with
`AUDIT_CORE_TOOLCHAIN_REPORT`), and `audit-core tools` reads it back: such a
tool prints an `unavailable:` line **instead of** an install hint, and the
report closes with a `No build for <platform>:` roll-up. Nothing is asserted
about anyone's release pipeline — a tool the installer never attempted stays a
plain ✗. See [#3328](https://github.com/KrasForge/audit-core/issues/3328).

> **Naming gotcha: `tools` vs `doctor`.** The external-tool availability report
> is `audit-core **tools**` (CLI) / `tools_report` (MCP) / `/doctor` (slash
> command). `audit-core **doctor**` is a *different* command: a cross-artefact
> consistency linter (`audit_core.doctor`) that checks a completed run for
> producer-to-consumer contract breaks, broken id-joins, dead output, and
> degraded-vs-clean ambiguity, exiting non-zero on a 🔴. Do not confuse the two.
> For a non-EVM target also run the pack's `<pack>-doctor` (see
> [ecosystem-packs.md](ecosystem-packs.md)).

---

## The graceful-degradation contract

Every external-tool path is import- and `PATH`-guarded in code (via
`audit_core.runner.which`). The contract:

1. **A missing binary is normal, not a failure.** The tool no-ops and returns a
   `skippedReason` naming what was absent. Surface it and keep going.
2. **"Skipped" must never read as "clean."** Artefacts that can be empty for
   either reason carry a `degraded` flag. An empty payload with `degraded=false`
   is a genuine clean pass; a skipped tool sets `degraded=true`. `audit-core
   doctor` flags any artefact that is empty *and* `degraded=false` as ambiguous
   (🟡) so "unknown" is never silently reported as "clean". The degraded-tracked
   artefacts are `p3_automated_triage/static-analysis.json`,
   `p3_automated_triage/triage.json`, `p5_dynamic_analysis/test-results.json`,
   and `p9_remediation/remediation-review.json`.
3. **Installing a tool upgrades a gated path in place:** no reconfiguration.
   A degraded ("unknown" / scaffold-only) result becomes a real run the next
   time the phase runs.

Phases 7 (severity), 8 (reporting) and 10 (monitoring) invoke no
external binaries. They are pure reasoning/reporting phases and never degrade.

---

<!-- BEGIN GENERATED: external-tools-registry (do not edit; see .claude/skills/sync-references/generate_external_tools.py) -->

## The registry, by category

The categories and phase wiring below are exactly those in
`tools_report.py::TOOLS` — this section is generated from that registry, so a
tool added or removed there updates this page by regeneration rather than by
hand. Phase numbers map to the pipeline (`0`=scoping … `9`=remediation); a
tool listed for several phases is reused across them.

### Static analysis (11)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Slither | `slither` | 1, 2, 3, 4 | The workhorse Solidity static-analysis detector suite + printers |
| Aderyn | `aderyn` | 3 | Rust-based Solidity AST static analyzer |
| Wake | `wake` | 2, 3 | Python framework static detectors and printers |
| Solhint | `solhint` | 3 | Solidity linter (style + security rules) |
| Mythril | `myth` | 3 | Symbolic-execution bug finder over EVM bytecode |
| Semgrep | `semgrep` | 3 | Pattern-based static analysis (custom Solidity rules) |
| 4naly3er | `4naly3er` | 3 | Gas + QA/security report generator (needs a launcher: no `bin` entry, writes `report.md`) |
| c4udit | `c4udit` | 3 | Fast gas/QA detector (Code4rena-style) |
| Pyrometer | `pyrometer` | 3 | Data-flow / value-range analysis for Solidity |
| Olympix | `olympix` | 3 | AI-assisted vulnerability detection |
| CodeQL | `codeql` | 3 | Semantic code-query engine (data-flow queries) |

### Bytecode (4)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Heimdall | `heimdall` | 1, 3 | EVM bytecode decompiler / analysis toolkit |
| EVMole | `evmole` | 1, 3 | Function-selector and ABI extraction from bytecode |
| evm-cfg-builder | `evm-cfg-builder` | 1, 3 | Control-flow-graph recovery from bytecode |
| Ethersolve | `ethersolve` | 1, 3 | CFG + opcode-level bytecode analysis |

> **Only when the target ships no source (bytecode-only or unverified
> deployment).** Heimdall, EVMole, evm-cfg-builder, Ethersolve carry that
> precondition, so on any other target they reconcile as N/A rather than as a
> gap. `audit-core tools --repo <repo>` answers it per target.

### Visualization (3)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| sol2uml | `sol2uml` | 1, 2 | UML class diagrams from Solidity source |
| Surya | `surya` | 1, 2, 3 | Call graphs, inheritance graphs, function summaries |
| sol2seq | `sol2seq` | 1 | Sequence diagrams from Solidity call flows |

> Ethersplay was removed: it is a Binary Ninja plugin, not a PATH binary.
> Solgraph was removed: unmaintained since 2022 and it crashes at module load
> on any current Node, so no install could make it run.

### Dynamic / fuzzing (9)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Foundry (forge) | `forge` | 0, 1, 3, 4, 5, 6 | Compile / test / invariant-fuzz / fork harness, the runtime backbone |
| crytic-compile | `crytic-compile` | 5 | Compiler driver echidna and medusa build the target with |
| Echidna | `echidna` | 2, 5 | Property-based fuzzer |
| Anvil | `anvil` | 5, 6 | Local EVM / mainnet-fork node behind the posture-B fork harness |
| Medusa | `medusa` | 2, 5 | Parallelized, coverage-guided fuzzer |
| fuzz-utils | `fuzz-utils` | 5 | Generate Foundry unit tests from fuzzer corpora |
| ityfuzz | `ityfuzz` | 2 | Snapshot-based hybrid (concolic) fuzzer |
| slither-prop | `slither-prop` | 5 | Auto-generate ERC property tests for Echidna |
| Ape | `ape` | 5 | Python smart-contract testing / dev framework |

> InvCon+, InvSol and Trace2Inv were removed: academic research code with no
> install path. Their technique, Daikon-style dynamic invariant mining over
> real transaction histories, is implemented in-tree instead
> (`logic/absint/invariant_synth`), so the capability is owned, not shelled
> out.

### Formal verification (7)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Halmos | `halmos` | 2, 5 | Symbolic-execution bounded prover over Foundry tests |
| Certora | `certoraRun` | 2, 5 | Commercial formal verification (CVL specs) |
| Kontrol | `kontrol` | 2, 5 | K/KEVM symbolic testing of Foundry tests |
| Kani | `kani` | 5 | Rust model checker (CBMC-backed) for Rust/Wasm packs |
| Scribble | `scribble` | 2, 5 | Spec-annotation to runtime-assertion instrumentation |
| solc SMTChecker | `solc` | 3, 5 | solc's built-in SMT-based model checker |
| Logos | `logos` | 0, 2, 7 | Solver for `design-model-check`, `mitigation-cutset`, `economic-optimum`, `exploit-frontier` and the Soufflé arm of `rule-equivalence` |

> Logos solves what is not about smart contracts, and is part of the same
> system: install it with audit-core. Without it `design-model-check` still
> writes the model, the properties and the AG(EF exit) verdicts,
> `rule-equivalence` still checks the goldens, and the cut set, the frontier
> and the portfolio are skipped with a reason.

### Economic simulation (1)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Chora | `chora` | 6 | Bad debt over many blocks for `chora-sweep` |

### ZK circuits & trusted setup (3)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| circom | `circom` | 1 | Circom circuit compiler: recompiles the circuit to an r1cs so the verifying key can be regenerated |
| circomspect | `circomspect` | 3 | Circom circuit linter: unconstrained/under-constrained signals, non-strict Num2Bits, unconstrained LessThan and division |
| snarkjs | `snarkjs` | 1 | Groth16/Plonk setup + verifying-key export and `zkey verify` for the trusted-setup ceremony |

> **Only when the target ships ZK circuit sources (`*.circom`).** circom,
> circomspect, snarkjs carry that precondition, so on any other target they
> reconcile as N/A rather than as a gap. `audit-core tools --repo <repo>`
> answers it per target.

> circom and snarkjs are a set, not alternatives: `zk_provenance` gates on
> `all(which(t) ...)`, so installing one of the two leaves the harness exactly
> as degraded as installing neither, with `vkMatch` and `ceremonyVerified`
> both left `unknown`. Both entries reconcile to N/A on a target that ships no
> `*.circom`.

### Metrics (3)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| tokei | `tokei` | 1 | Fast lines-of-code counter (the primary; one pass, every language) |
| cloc | `cloc` | 1 | Lines-of-code counter, the fallback used only when tokei is absent |
| solidity-code-metrics | `solidity-code-metrics` | 1, 2 | Solidity complexity / nSLOC report |

### Threat modeling (1)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| erc20-verifier | `erc20-verifier` | 2 | Formal ERC-20 compliance verifier (Slither-based) |

> Generic threat-modeling tools (Threagile, Threatspec, STRIDE-GPT) and the
> Horus research tool were removed: STRIDE/DFD models map poorly to DeFi bug
> classes, none is an invokable PATH binary, and STRIDE-GPT duplicated the
> driving agent's own reasoning. SC-appropriate threat modeling is the in-tree
> p2 modules plus the comprehension aids (Slither printers, Surya, sol2uml).

### Coverage / mutation (4)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Gambit | `gambit` | 3, 5 | Solidity mutation generator (Certora) |
| Vertigo-rs | `vertigo` | 5 | Solidity mutation-testing engine (mutate + re-run the suite) |
| universalmutator | `mutate` | 5 | Language-agnostic regexp-driven mutant generator |
| cargo-tarpaulin | `cargo-tarpaulin` | 1, 3 | Rust code-coverage (pack targets) |

### Dependencies (3)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| cargo-audit | `cargo-audit` | 3, 4 | RustSec advisory scan of Cargo dependencies |
| osv-scanner | `osv-scanner` | 4 | OSV vulnerability scan of dependencies |
| Diffyscan | `diffyscan` | 0, 1 | Compare deployed bytecode against source / verified code |

### Toolchain: EVM + non-EVM packs (15)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| cast | `cast` | 0, 1, 9 | Foundry's EVM RPC / ABI / encoding swiss-army CLI |
| Hardhat (npx) | `npx` | 0, 1, 3, 5 | Hardhat compile / test / coverage driver (Node) |
| npm | `npm` | 1, 3, 4 | Node package manager behind `npm audit` and the WhatsABI runner |
| Bulloak | `bulloak` | 1, 2 | Branching-Tree-Technique test scaffolder |
| git-cliff | `git-cliff` | 1 | Changelog / commit-history generation |
| cargo | `cargo` | 0, 1, 3, 5 | Rust build / test driver (pack targets) |
| cargo-call-stack | `cargo-call-stack` | 1, 3 | Static stack-usage / call-graph analysis (Rust) |
| cargo-fuzz | `cargo-fuzz` | 5 | libFuzzer-based Rust fuzzing |
| Scarb (Cairo) | `scarb` | 1 | Cairo package manager / build |
| snforge (Starknet) | `snforge` | 5 | Starknet Foundry test runner |
| Soroban CLI | `soroban` | 1, 2 | Soroban contract build / inspect |
| Stellar CLI | `stellar` | 0, 1 | Stellar / Soroban CLI |
| Aptos CLI (Move) | `aptos` | 1 | Move build / test (Aptos) |
| cargo-contract (ink!) | `cargo-contract` | 1 | ink! contract build tooling |
| cosmwasm-check | `cosmwasm-check` | 1 | Validate CosmWasm Wasm artifacts |

### Decision model (1)

| Tool | Binary | Phases | Role |
|---|---|---|---|
| Jev | `typesafe` | 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 | Typed-decision model (Noul / Choice / Score) over function state; off until TYPESAFE_API_KEY is set |

**65 tools in all.** `audit-core tools` probes every one of them and reports
the same categories, phases and counts; the two cannot disagree because both
read `tools_report.py::TOOLS`.

<!-- END GENERATED: external-tools-registry -->

**Source-level detectors are not in this table.** The 74 `*_scan` passes that
fold into `p3_automated_triage/static-analysis.json` are pure-Python and always
run. They are documented in [detectors.md](detectors.md), not here.

---

## Installing the toolchains

The pipeline runs without any of these, but the bundled installer un-degrades
the most load-bearing gated paths, the static-analysis, fuzzing, formal,
bytecode, and visualization toolchains the *later* phases need, which is exactly
what the Phase-0 pre-flight installs:

```bash
bash scripts/install-audit-toolchains.sh            # all of the below
bash scripts/install-audit-toolchains.sh --analysis # static + fuzzing + formal + bytecode + viz
bash scripts/install-audit-toolchains.sh --pip-only # just the Python (pip) static/formal/sim tools
```

It is idempotent (skips anything already on `PATH`), best-effort (a blocked
download is reported, not fatal) and **architecture-aware**: it reads
`uname -s` / `uname -m` up front, prints the platform it resolved, and every
prebuilt release asset it fetches names *that* architecture. It also writes a
per-tool verdict (`present` / `installed` / `failed` / `skipped` /
`no-build-for-arch`) that `audit-core tools` reads back, so a gap this machine
cannot close is not shown as a plain ✗.

What each toolchain un-degrades:

| Toolchain | Phase | Acquired via | Un-degrades |
|---|---|---|---|
| `slither` (+ `slither-prop`, `slither-check-erc`) | 1/3/4 | pipx/pip (`slither-analyzer`) | The workhorse static-analysis triage detectors |
| `myth` (Mythril) | 3 | pipx/pip (`mythril`) | Symbolic-execution triage **and** the formal/symbolic path |
| `semgrep` | 3 | pipx/pip (`semgrep`) | Pattern-based static analysis |
| `wake` | 3 | pipx/pip (`eth-wake`) | Python-framework static detectors |
| `solhint` | 3 | npm (`solhint`) | Solidity security/style lint |
| `aderyn` | 3 | cargo (`aderyn`) | Rust-based AST static analysis |
| `halmos` | 2/5 | pipx/pip (`halmos`) | Symbolic formal-verification harnesses |
| Foundry (`forge`/`anvil`/`cast`) | 0/1/3/4/5/6 | `foundryup`, else cargo source build | Compile / invariant-fuzz / fork harness, the runtime backbone (+ posture-B fork-validation) |
| `echidna` | 2/5 | GitHub release binary (per-arch) | Property / economic harness fuzzing |
| `medusa` | 2/5 | `go install`, else release | Coverage-guided invariant fuzzing |
| `evm-cfg-builder` | 1/3 | pipx/pip | CFG recovery for verified-source-less targets |
| `evmole` | 1/3 | npm | Function-selector & ABI extraction from bytecode |
| `heimdall` | 1/3 | `get.heimdall.rs` (bifrost) | EVM bytecode decompiler / analysis toolkit |
| `sol2uml`, `surya` | 1/3 | npm | UML / call-and-inheritance graphs |
| `sol2seq` | 1 | pipx/pip | Sequence diagrams from Solidity call flows |
| `nashpy`, `radcad` | 5/6 | pip (`audit-core[sim]`) | Equilibrium mixed-strategy enrichment + radCAD economic sweeps (else pure-Python verdict / scaffold-only) |
| `circom` + `snarkjs` | 1 | cargo (source) + npm | zk-provenance VK reproduction + ceremony verification (needs **both**) |

Anything the installer does not cover (proprietary, licensed, or a niche tool)
carries its own `install:` hint in the `tools_report` / `/doctor` output.

**Non-x86_64 hosts.** `echidna` is the only prebuilt release binary this script
downloads itself; `foundryup` and `bifrost` (heimdall) select their own asset
from `uname`, `go install` and every `cargo install` compile for the host, and
the pip/npm tools are architecture-neutral. On aarch64 the script therefore runs
to completion and installs everything with a build for that platform. Whatever
it could not get is recorded with the reason it could not, so
`audit-core tools` can say `no linux-aarch64 release asset published` instead of
sending you round the install loop again.

The Python enrichment is also installable directly as the optional extra:

```bash
pip install -e ".[sim]"   # nashpy + radcad (pulls numpy/scipy)
```

**Required network hosts.** Either Foundry acquisition path still needs `solc`
from `binaries.soliditylang.org` at build *and* run time (svm-rs-builds /
harness compilation); if that host is blocked, `forge` cannot build or run and
posture-B validation stays degraded regardless. Recent Foundry has an MSRV of
`rustc >= 1.95`. Run `rustup update stable` if a source build rejects an older
toolchain.

---

## External MCP data sources

When audit-core runs as an MCP server, the driving agent (e.g. Claude Code)
can call other MCP servers directly for on-chain data, web search, verified
source, and knowledge lookup. These complement the pipeline. Audit-core's own
phases stay fully offline-first and never depend on them.

### Wired in this repo's `.mcp.json` (the default Claude Code config)

| Server | Package | Env vars | Role |
|---|---|---|---|
| `audit-core` | (this repo) | `PYTHONPATH=src`, `AUDIT_CORE_MCP_TERSE=1` | The pipeline itself (see [mcp-reference.md](mcp-reference.md) for the tool count) |
| `etherscan` | `mcp-etherscan-server` | `ETHERSCAN_API_KEY` | Verified source, ABI, deployment tx, compiler settings |
| `github` | `@modelcontextprotocol/server-github` | `GITHUB_TOKEN` mapped to `GITHUB_PERSONAL_ACCESS_TOKEN` | PR diffs, commit history, CI status, file contents |
| `evm` | `@mcpdotdirect/evm-mcp-server` | none (RPC URL) | Direct EVM RPC: `eth_getCode`, storage reads, traces |
| `blockscout` | hosted HTTP (`mcp.blockscout.com/mcp`) | OAuth authorize in client | Explorer verification, bytecode-DB similarity, L2/alt-L1 coverage |
| `selectors` | `sourcify-4byte-mcp` | none | 4-byte / selector + event-topic decode |
| `fetch` | `mcp-server-fetch` (uvx) | none | Web-page fetch: audit reports, whitepapers, docs |
| `context7` | `@upstash/context7-mcp` | none | Up-to-date library/framework/SDK docs (OZ, Solmate, LayerZero, …) |
| `duckduckgo` | `duckduckgo-mcp-server` | none | Web search: exploit history, CVE lookup, protocol intel |

Servers without an env var connect keyless; those with one simply do not connect
until the key is in the environment. `blockscout` is a remote HTTP server and
must be authorized in the MCP client (it cannot complete OAuth non-interactively).

### The fuller VS Code set (`.vscode/mcp.json`)

The team-shareable VS Code config pins ~20 servers: the nine above plus
`starknet`, `solana` (`SOLANA_RPC_URL`), `alchemy` (`ALCHEMY_API_KEY`),
`gitlab` (`GITLAB_TOKEN`), `goplus` (`GOPLUS_APP_KEY`/`GOPLUS_APP_SECRET`),
`safe`, `coingecko`, `defillama`, `solodit`, `stellar`, and a local
`sqlite-kb` knowledge base. Package versions are pinned so a supply-chain change
does not land silently on `npx -y`; machine-specific overrides belong in a
gitignored `.vscode/mcp.local.json`.

### The in-code catalogue (`list_external_servers` / `check_external_server_env`)

audit-core also ships a curated 6-tier catalogue of ~50 complementary servers
(essential to niche/conditional), introspectable from the agent without leaving
the session:

```text
list_external_servers            # the full tiered catalogue (filter by tier / engagement_type / phase)
check_external_server_env        # which servers have their required env vars set
```

Tier 1 (essential) is `github`, `etherscan`, `fetch`; higher tiers add on-chain
providers (`alchemy`, `tenderly`, `dune`, `thegraph`), verification/decompilers
(`sourcify`, `blockscout`, `dedaub`), knowledge/incident sources (`solodit`,
`rekt`, `immunefi`, `forta`), pricing/liquidity (`coingecko`, `defillama`,
`dexscreener`), token-safety & supply-chain (`goplus` token/honeypot/approval
screening; `depsdev` per-dependency advisories + OpenSSF Scorecard over the
SBOM), and ecosystem-specific RPC (`stellar`, `safe`, `chainlink`).

**Convention: a provider whose API is a plain REST GET is `"routing": "fetch"`,
not a package.** The agent hits its endpoints through the always-wired `fetch`
server, so there is nothing to install. That covers `openchain`, `defillama`,
`coingecko`, `depsdev`, `chainlink`, `pyth`, the cross-chain scanners
(`layerzeroscan`, `wormholescan`, `axelarscan`, `l2beat`), and the
verification / explorer / multisig / non-EVM-REST providers `sourcify`,
`blockscout`, `safe`, `goplus`, `aptos`, and `cosmos`: 18 of the ~50 in all. A
dedicated package is reserved for what genuinely needs one: JSON-RPC nodes
(`evm`, `alchemy`, `solana`, `starknet`, `sui`), GraphQL (`thegraph`, `forta`,
`tally`), signed / JWT auth (`flashbots`, `defender`), stateful or trace-rich
APIs (`dune`, `tenderly`, `phalcon`, `dedaub`), scrape-structured sources
(`ddg`, `rekt`, `immunefi`, `solodit`), the local `sqlite-kb`, and the official
typed servers (`github`, `gitlab`, `context7`). A few fetch-routed providers
(`blockscout`, `safe`, `goplus`) also keep an optional richer package in
`.vscode/mcp.json` for higher rate limits. The registry recommends the
zero-install path; the package is there if you want it.

`list_external_servers` is **phase-gated the same way the internal tools are**:
each server declares the phases it serves, so it follows the active `set_phase`
selection by default (after `set_phase("p3")` you see only the p3-relevant
servers) and takes an explicit `phase="p0".."p10"` (or `"all"`) override.
Cross-cutting servers are always shown, mirroring the always-on `core` group.

### Env / API keys

Copy `.env.example` to `.env` and fill what you need
(`cp .env.example .env`, then `set -a && source .env && set +a`). The keys the
wired servers read:

| Var | Used by | Needed? |
|---|---|---|
| `ETHERSCAN_API_KEY` | etherscan | For verified-source / ABI lookups |
| `GITHUB_TOKEN` | github | For provenance / PR / remediation |
| `ALCHEMY_API_KEY` | alchemy, RPC URLs | For enhanced RPC (else public RPC) |
| `ETH_RPC_URL` / `ARB_/BASE_/OPT_/POLYGON_RPC_URL` | evm | Chain RPC endpoints |
| `TENDERLY_API_KEY` / `TENDERLY_ACCOUNT_SLUG` / `TENDERLY_PROJECT_SLUG` | tenderly | Simulation / debugger |
| `DUNE_API_KEY` | dune | Exploit-economics analytics |
| `SOLANA_RPC_URL` | solana | Optional (falls back to public RPC) |
| `GOPLUS_APP_KEY` / `GOPLUS_APP_SECRET` | goplus | Optional (keyless free tier works) |
| `GITLAB_TOKEN` | gitlab | GitLab-hosted targets |
| `WALLET_PRIVATE_KEY` | evm | Only for write operations |

> **Before sharing anything outward:** reports and disclosure packages can carry
> private RPC URLs, API keys, or seed mnemonics pulled from artifacts. Run
> outward-facing output through the redaction guard (`audit_core.redact`) first.
> See [reporting.md](reporting.md).

---

## See also

- [getting-started.md](getting-started.md), install and run the three ways
- [detectors.md](detectors.md), the 74 source-level `*_scan` passes (60 in `scan_all`, 7 opt-in)
- [tool-surface.md](tool-surface.md), the CLI + MCP surfaces and phase gating
- [ecosystem-packs.md](ecosystem-packs.md), non-EVM packs and their `<pack>-doctor`
- [phases.md](phases.md), per-phase tool playbooks
