# MCP Servers for Smart Contract Auditing

Model Context Protocol (MCP) servers that provide useful capabilities to LLM agents operating within the audit pipeline. These are for **data fetching** and **knowledge retrieval** — not for wrapping deterministic CLI tools.

---

## Per-Phase Server Docs

### Tier 1 — Add First

| Phase | Server | Doc |
|---|---|---|
| 0.2 Provenance | mcp-github | [0.2.2 mcp-github](0.%20scoping/0.2.2%20mcp-github.md) |
| 1.3.1 Metadata | mcp-etherscan | [1.3.1.9 mcp-etherscan](1.%20fingerprinting/1.3.1.9%20mcp-etherscan.md) |
| 1.6.3 Spec-Drift | mcp-fetch | [1.6.3.1 mcp-fetch](1.%20fingerprinting/1.6.3.1%20mcp-fetch.md) |

### Tier 2 — High Value Once Tier 1 Works

| Phase | Server | Doc |
|---|---|---|
| 1.3.4 Structural | mcp-evm | [1.3.4.17 mcp-evm](1.%20fingerprinting/1.3.4.17%20mcp-evm.md) |
| 1.6.2 Ecosystem | mcp-brave-search | [1.6.2.3 mcp-brave-search](1.%20fingerprinting/1.6.2.3%20mcp-brave-search.md) |
| 1.2.3 Value-Flow | mcp-alchemy | [1.2.3.1 mcp-alchemy](1.%20fingerprinting/1.2.3.1%20mcp-alchemy.md) |
| 4.1 Value-Flow | mcp-tenderly | [4.1.1 tenderly](4.%20manual-review/4C/4.1.1%20tenderly.md) |

### Tier 3 — Nice to Have

| Phase | Server | Doc |
|---|---|---|
| 6A Exploit Prep | mcp-dune | [6A.6 mcp-dune](6.%20exploit-development/6A/6A.6%20mcp-dune.md) |
| 3.2.2 Cross-Ref | mcp-sqlite (knowledge base) | [3.2.2.2 mcp-sqlite-kb](3.%20automated-triage/3.2.2.2%20mcp-sqlite-kb.md) |
| 2.3 / 4.4 Docs | mcp-context7 | — |
| 9.1 Remediation | mcp-github (remediation) | [9.1.1 mcp-github-remediation](9.%20remediation/9.1.1%20mcp-github-remediation.md) |

### Tier 4 — Extended Coverage

| Phase | Server | Routing | Doc |
|---|---|---|---|
| 1.3.1 Metadata | mcp-sourcify | standalone | [1.3.1.10 mcp-sourcify](1.%20fingerprinting/1.3.1.10%20mcp-sourcify.md) |
| 1.3.1 Metadata | mcp-blockscout | standalone | [1.3.1.11 mcp-blockscout](1.%20fingerprinting/1.3.1.11%20mcp-blockscout.md) |
| 1.3.2 Selectors | mcp-openchain | via mcp-fetch | [1.3.2.14 mcp-openchain](1.%20fingerprinting/1.3.2.14%20mcp-openchain.md) |
| 0.1 / 1.6.2 Ecosystem | mcp-defillama | via mcp-fetch | [1.6.2.4 mcp-defillama](1.%20fingerprinting/1.6.2.4%20mcp-defillama.md) |
| 3 / 4.3 Triage | mcp-forta | standalone | [3.2.2.3 mcp-forta](3.%20automated-triage/3.2.2.3%20mcp-forta.md) |
| 0.2 Provenance | mcp-gitlab | standalone | [0.2.3 mcp-gitlab](0.%20scoping/0.2.3%20mcp-gitlab.md) |
| 4.1 Protocol Data | mcp-thegraph | standalone | — |
| 7 Severity Pricing | mcp-coingecko | via mcp-fetch | — |

### Tier 5 — Domain-Specific Enrichment

| Phase | Server | Routing | Doc |
|---|---|---|---|
| 1.6.1 Previous Audits | mcp-solodit | standalone | [1.6.1.3 mcp-solodit](1.%20fingerprinting/1.6.1.3%20mcp-solodit.md) |
| 4.4 Ext Dependencies | mcp-safe | standalone | [4.4.7 mcp-safe](4.%20manual-review/4C/4.4.7%20mcp-safe.md) |
| 4.12 MEV Review | mcp-mev | standalone | [4.12.8 mcp-mev](4.%20manual-review/4C/4.12.8%20mcp-mev.md) |
| 4.3 / 9.2 Auth & Deploy | mcp-defender | standalone | [4.3.5 mcp-defender](4.%20manual-review/4C/4.3.5%20mcp-defender.md) |
| 4.1 Value-Flow | mcp-phalcon | standalone | [4.1.11 mcp-phalcon](4.%20manual-review/4C/4.1.11%20mcp-phalcon.md) |
| 1.3.4 / 4.3 Bytecode | mcp-dedaub | standalone | [1.3.4.18 mcp-dedaub](1.%20fingerprinting/1.3.4.18%20mcp-dedaub.md) |
| 7 / 8 Severity & Report | mcp-immunefi | standalone | [7C/7.3.1 mcp-immunefi](7.%20severity-triage/7C/7.3.1%20mcp-immunefi.md) |
| 1.6 Recon | mcp-rekt | standalone | [1.6.2.5 mcp-rekt](1.%20fingerprinting/1.6.2.5%20mcp-rekt.md) |
| 9.3 Ops Readiness | mcp-chainlink | via mcp-fetch | [9.3.3 mcp-chainlink](9.%20remediation/9.3.3%20mcp-chainlink.md) |
| 1.3 / 4.1 Soroban | mcp-stellar | standalone | — |

### Tier 6 — Niche / Conditional

| Phase | Server | Routing | Doc |
|---|---|---|---|
| 6A / 7 Liquidity | mcp-dexscreener | via mcp-fetch | — |
| 6A / 7 Liquidity | mcp-geckoterminal | via mcp-fetch | — |
| 6A / 7 Swap Routing | mcp-1inch | standalone | — |
| 4.3 Approvals | mcp-revokecash | standalone | — |
| 4.12 MEV / Block Building | mcp-flashbots | standalone | — |
| 4.8 Cross-Chain | mcp-layerzeroscan | via mcp-fetch | — |
| 4.8 Cross-Chain | mcp-wormholescan | via mcp-fetch | — |
| 4.8 Cross-Chain | mcp-axelarscan | via mcp-fetch | — |
| 4.3 / 4.7 Governance | mcp-tally | standalone | — |
| 4.4 Oracle (Pyth) | mcp-pyth | via mcp-fetch | — |
| 4.4 Oracle (Chronicle) | mcp-chronicle | standalone | — |
| 4.4 Oracle (RedStone) | mcp-redstone | standalone | — |
| 0.1 / 4.4 L2 Risk | mcp-l2beat | via mcp-fetch | — |
| 1.3 / 4.1 Starknet | mcp-starknet | standalone | — |
| 1.3 / 4.1 Sui | mcp-sui | standalone | — |
| 1.3 / 4.1 Aptos | mcp-aptos | standalone | — |
| 4.4 / 4.8 Cosmos | mcp-cosmos | standalone | — |
| 1.3 / 4.1 Solana | mcp-solana | standalone | — |
| 7 / 9.3 Compliance | mcp-chainalysis | standalone | — |

### Routing Decision

| Route | Criteria | Servers |
|---|---|---|
| **via mcp-fetch** | Simple REST GET, JSON response, no auth, no pagination, infrequent use | mcp-defillama, mcp-openchain, mcp-chainlink, mcp-coingecko, mcp-dexscreener, mcp-geckoterminal, mcp-layerzeroscan, mcp-wormholescan, mcp-axelarscan, mcp-pyth, mcp-l2beat |
| **standalone** | Auth required, pagination, GraphQL, multi-step flows, large responses, or used in every audit | everything else |

### Operational Metadata

Every `_EXTERNAL_SERVERS` entry now carries two optional fields:

| Field | Type | Purpose |
|---|---|---|
| `rateLimit` | `{"requests": N, "window": "second\|minute\|hour"}` or `None` | Documented rate limit for the underlying API. `None` = unknown or no hard cap. |
| `fallbacks` | `list[str]` | Server names to try when this server is unavailable or rate-limited. Order = preference. |

#### Fallback Chains

```
etherscan ──► sourcify ──► blockscout
github   ──► gitlab
alchemy  ──► evm
evm      ──► alchemy
tenderly ──► phalcon
phalcon  ──► tenderly
solodit  ──► rekt
rekt     ──► solodit, ddg
thegraph ──► alchemy, evm
coingecko ──► defillama
dexscreener ──► geckoterminal
geckoterminal ──► dexscreener
flashbots ──► mev
revokecash ──► evm
pyth     ──► chainlink
chronicle ──► chainlink
redstone ──► chainlink
aptos    ──► sui
gitlab   ──► github
sourcify ──► etherscan, blockscout
blockscout ──► etherscan, sourcify
```

#### Known Rate Limits

| Server | Limit | Plan |
|---|---|---|
| etherscan | 5 req/sec | free |
| github | 5000 req/hr | PAT |
| alchemy | 330 req/sec | growth |
| tenderly | 1500 req/min | pro |
| dune | 1 req/sec | free |
| gitlab | 2000 req/min | PAT |
| thegraph | 1000 req/min | gateway |
| coingecko | 30 req/min | free |
| dexscreener | 300 req/min | free |
| geckoterminal | 30 req/min | free |
| 1inch | 10 req/sec | API key |
| tally | 100 req/min | API key |
| chainalysis | 100 req/min | enterprise |

---

## What NOT to Wrap as MCP

Deterministic CLI tools with good JSON output are better served by subprocess calls:

| Tool | Reason subprocess is better |
|---|---|
| **Slither** | `--json -` gives structured JSON to stdout. No state, no auth, no connection management. |
| **Aderyn** | `--output json` writes JSON file. Same reasoning. |
| **Mythril** | `-o json` gives JSON to stdout. |
| **Semgrep** | `--json` gives JSON to stdout. |
| **Foundry (forge)** | CLI is the right interface. Build/test/coverage are local, stateless operations. |
| **Echidna / Medusa** | Local execution, file-based output. |

**The rule:** MCPs are for stateful remote services (auth, rate limits, connection management) and dynamic agent-driven queries. If the pipeline already knows exactly which tool to call and how to parse its output, MCP adds latency and failure modes for zero new capability.

---

## MCP Pipeline Plan

For the plan to expose audit-core itself as an MCP server, see [mcp-pipeline.md](mcp-pipeline.md).

---

## Wired lineup (reconciled 2026-07)

The tier tables above are the **planned universe**. The list below is what is
**actually wired today** in [`.vscode/mcp.json`](../.vscode/mcp.json) — a
portable, team-shareable config: package versions are **pinned** (so a
supply-chain change can't land silently on `npx -y`), and secrets are passed per
server via **scoped `env`** (least privilege) rather than sourcing the whole
`.env` into every process. The audit-core server itself, which legitimately uses
the full keyring, loads it via `envFile`.

| Wired server | Package (pinned) | Notes |
|---|---|---|
| audit-core | `python -m audit_core.mcp_server` | own pipeline; `envFile: .env` |
| github | `@modelcontextprotocol/server-github@2025.4.8` | scoped `GITHUB_TOKEN` |
| etherscan | `mcp-etherscan-server@1.1.2` | scoped `ETHERSCAN_API_KEY` — see V2 note below |
| **selectors** | `sourcify-4byte-mcp@1.0.1` | **added** — decode function/error/event selectors (keyless); the openchain/4byte gap |
| fetch | `mcp-server-fetch` (uvx) | REST router for the "via mcp-fetch" servers |
| evm | `@mcpdotdirect/evm-mcp-server@2.0.4` | canonical mcpdotdirect package |
| **starknet** | `@mcpdotdirect/starknet-mcp-server@1.0.3` | **added** — Cairo/Starknet targets (same vendor as `evm`) |
| **solana** | `soliris-mcp@0.6.1` | **added** — Solana security (rug/scam signals, holder concentration, bundle analysis); optional `SOLANA_RPC_URL` |
| duckduckgo | `duckduckgo-mcp-server@0.1.2` | sole web search (keyless) — see search note |
| sqlite-kb | `mcp-server-sqlite@0.0.2` | `audit-output/knowledge-base.db` |
| alchemy | `@alchemy/mcp-server@0.3.0` | scoped `ALCHEMY_API_KEY` |
| context7 | `@upstash/context7-mcp@3.2.3` | library/docs lookup |
| defillama | `mcp-defillama@1.0.0` | TVL / yields |
| gitlab | `mcp-gitlab@1.0.1` | scoped `GITLAB_TOKEN` |
| safe | `mcp-safe@1.0.0` | multisig/ops |
| **goplus** | `goplus-mcp@1.0.1` | **added** — GoPlus Security API (token/address/approval risk); free tier, optional `GOPLUS_APP_KEY`/`_SECRET` |
| coingecko | `@coingecko/coingecko-mcp@6.0.1` | price data |
| solodit | `@marchev/claudit@0.1.19` | 50k+ audit findings — see Solodit note |
| stellar | `stellar-mcp@0.0.11` | Soroban targets |
| blockscout | `https://mcp.blockscout.com/mcp` (http) | third-party hosted; read-only enrichment |

### Reconciliation decisions

- **Added `starknet`** (`@mcpdotdirect/starknet-mcp-server`) — audit-core has a
  full Cairo backend but wired zero Starknet data. Same vendor as the `evm`
  server, verified on npm.
- **Consolidated web search to one.** `brave-search` was dropped (no
  `BRAVE_API_KEY` in `.env.example`, so it couldn't authenticate) in favour of
  keyless `duckduckgo`. To prefer Brave for quality, add `BRAVE_API_KEY` and
  swap it back in your local override.
- **`tenderly` and `dune` moved to the local override.** Neither is published to
  npm — the previous config pointed at local clones under a developer's home
  directory. They can't live in a portable committed file, so they now belong in
  `.vscode/mcp.local.json` (see below). Tenderly's fallback is `phalcon` per the
  chains above.
- **Pinned every package** and **scoped every secret** — see the two bullets at
  the top of this section.

### Local overrides — `.vscode/mcp.local.json` (gitignored)

Machine-specific wiring stays out of the shared repo: Flatpak launchers,
`~/.nvm` sourcing, local-clone servers (`tenderly`, `dune`), or extra keys.
Copy the committed config and adapt it; the file is gitignored. VS Code reads
`.vscode/mcp.json`; point it at your override, or merge the entries you need.

### Still not wired — and exactly why (2026-07)

A deeper sweep (npm search API + web + GitHub `package.json`) resolved most of the
earlier "verify" list. The three that resolved to real, pinnable, data-oriented
npm packages — `sourcify-4byte-mcp` (selectors), `soliris-mcp` (Solana), and
`goplus-mcp` — are now **wired** above. The rest remain out, each for a concrete
reason:

| Capability | Phase | Why it's still not wired |
|---|---|---|
| **Sourcify** (source verification) | 1.3.1 | Real MCP servers exist (`soyrubio/mcp-sourcify`, `stetsing/sourcify-mcp`) but are **GitHub-only** — declared npm names aren't published, so they can't be version-pinned via `npx`. Reach Sourcify via `fetch` (clean REST API v2), or build one into the local override. (The wired `selectors` server covers 4byte decoding — a *different* capability.) |
| **Dedaub decompiler** (unverified bytecode) | 1.3.4 | **No MCP exists** — Dedaub ships a Decompiler *API* (subscription for programmatic use) and a free web UI, but no server. Reach the API via `fetch`, or run the open-source `heimdall` decompiler in-tree as a subprocess (per "What NOT to Wrap"). |
| **Known-exploit DB** (`rekt` / `immunefi`) | 1.6 | **No dedicated MCP** — de.fi's REKT DB (3000+ incidents) is a web database with no server. The wired `goplus` covers live token/address risk; reach REKT-style history via `fetch`. Prime future RAG source (#1647). |
| **DeFi risk aggregator** (`@alike001/defi-risk-mcp`) | 4.x | Exists on npm but is **0.1.1** and **hard-requires** keys you don't have (`BRAVE_SEARCH_API_KEY`, `INDEX_NETWORK_KEY`) while re-wrapping alchemy/etherscan/tenderly already wired — it would error on startup. Revisit when it matures. |
| **Etherscan V2 (72+ chains)** | 1.3.1 | `dennisonbertram/mcp-etherscan-server` covers 72+ chains on the V2 API but is **GitHub-sourced**, not npm. The wired `mcp-etherscan-server@1.1.2` works with a V2 key for mainnet; wire the 72-chain one via the local override once built. |
| **Official Cyfrin Solodit** | 1.6.1 | Cyfrin opened the Solodit API to agents in 2026, but no *official* npm MCP exists — the wired `@marchev/claudit` (community) remains the pragmatic wrapper. Swap when an official server ships. |

> **Not wired on purpose:** MCPs that wrap Slither / Aderyn / Foundry — e.g. the
> "Solidity Audit" servers `athena-mcp`, `smartguard-mcp`. They exist on npm, but
> audit-core runs those analyzers deterministically in-tree — see
> [What NOT to Wrap as MCP](#what-not-to-wrap-as-mcp).

---

## Configuration Examples for Tier 1-5 MCP Servers

The authoritative, working configuration is [`.vscode/mcp.json`](../.vscode/mcp.json)
(summarised in the wired-lineup table above). The block below shows the same
**portable, pinned, scoped** shape for a few representative servers — usable with
Roo Code, Claude Desktop, or any MCP-compatible host. Note the packages are the
**real** published ones; earlier drafts of this doc referenced
`@modelcontextprotocol/server-etherscan|-evm|-alchemy|-tenderly`, which do **not
exist**.

### Roo Code Configuration

Create or update `.roo/mcp-servers.json` in your workspace:

```json
{
  "mcpServers": {
    "audit-core": {
      "command": "python3",
      "args": ["-m", "audit_core.mcp_server", "--output-dir", "${workspaceFolder}/audit-output"],
      "env": {
        "PYTHONPATH": "${workspaceFolder}/src"
      }
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_TOKEN}"
      }
    },
    "etherscan": {
      "command": "npx",
      "args": ["-y", "mcp-etherscan-server@1.1.2"],
      "env": {
        "ETHERSCAN_API_KEY": "${env:ETHERSCAN_API_KEY}"
      }
    },
    "fetch": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    },
    "evm": {
      "command": "npx",
      "args": ["-y", "@mcpdotdirect/evm-mcp-server@2.0.4"]
    },
    "starknet": {
      "command": "npx",
      "args": ["-y", "@mcpdotdirect/starknet-mcp-server@1.0.3"]
    },
    "alchemy": {
      "command": "npx",
      "args": ["-y", "@alchemy/mcp-server@0.3.0"],
      "env": {
        "ALCHEMY_API_KEY": "${env:ALCHEMY_API_KEY}"
      }
    }
  }
}
```

### Complete Configuration File

A complete configuration file with all Tier 1-5 MCP servers is available at `.roo/all-mcp-servers.json` in this repository. It includes configurations for:

- **Tier 1**: mcp-github, mcp-etherscan, mcp-fetch
- **Tier 2**: mcp-evm, mcp-brave-search, mcp-alchemy, mcp-tenderly
- **Tier 3**: mcp-dune, mcp-sqlite, mcp-context7, mcp-github (remediation)
- **Tier 4**: mcp-sourcify, mcp-blockscout, mcp-openchain, mcp-defillama, mcp-forta, mcp-gitlab, mcp-thegraph, mcp-coingecko
- **Tier 5**: mcp-solodit, mcp-safe, mcp-mev, mcp-defender, mcp-phalcon, mcp-dedaub, mcp-immunefi, mcp-rekt, mcp-chainlink, mcp-stellar

### Installation Requirements

Most MCP servers require Node.js and can be installed via npm:

```bash
# Run via npx, pinned (recommended — this is how .vscode/mcp.json wires them)
npx -y @modelcontextprotocol/server-github@2025.4.8
npx -y mcp-etherscan-server@1.1.2
npx -y @mcpdotdirect/starknet-mcp-server@1.0.3
# ... etc; Python servers run via uvx (e.g. uvx mcp-server-fetch)
```

### Environment Variables

Set the following environment variables for authenticated servers:

```bash
# GitHub
export GITHUB_TOKEN=your_personal_access_token

# Etherscan
export ETHERSCAN_API_KEY=your_etherscan_api_key

# Alchemy
export ALCHEMY_API_KEY=your_alchemy_api_key

# Tenderly
export TENDERLY_ACCESS_TOKEN=your_tenderly_token
export TENDERLY_ACCOUNT=your_account
export TENDERLY_PROJECT=your_project

# Brave Search
export BRAVE_API_KEY=your_brave_api_key

# Dune
export DUNE_API_KEY=your_dune_api_key

# Forta
export FORTA_API_KEY=your_forta_api_key

# GitLab
export GITLAB_TOKEN=your_gitlab_token

# Defender
export DEFENDER_API_KEY=your_defender_key
export DEFENDER_API_SECRET=your_defender_secret

# Chainalysis
export CHAINALYSIS_API_KEY=your_chainalysis_key
```

### Testing MCP Servers

Test individual servers with:

```bash
# Test via npx
npx @modelcontextprotocol/server-github

# Test with audit-core integration
python -m audit_core.mcp_server --help
```

### Integration with Audit-Core

Once configured, these MCP servers will be available to audit-core through the MCP tooling interface. The audit-core pipeline automatically detects and uses available MCP servers based on the routing decisions documented in the tables above.

For detailed setup instructions, see [mcp-pipeline.md](mcp-pipeline.md).
