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

## Configuration Examples for Tier 1-5 MCP Servers

Below are configuration examples for all MCP servers listed in Tiers 1-5. These configurations can be used with Roo Code, Claude Desktop, or any MCP-compatible host.

### Roo Code Configuration

Create or update `.roo/mcp-servers.json` in your workspace:

```json
{
  "mcpServers": {
    "audit-core": {
      "command": "python",
      "args": ["-m", "audit_core.mcp_server"],
      "env": {
        "PYTHONPATH": "${workspaceFolder}/src"
      }
    },
    "mcp-github": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_TOKEN}"
      }
    },
    "mcp-etherscan": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-etherscan"],
      "env": {
        "ETHERSCAN_API_KEY": "${env:ETHERSCAN_API_KEY}"
      }
    },
    "mcp-fetch": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-fetch"]
    },
    "mcp-evm": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-evm"]
    },
    "mcp-brave-search": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-brave-search"],
      "env": {
        "BRAVE_API_KEY": "${env:BRAVE_API_KEY}"
      }
    },
    "mcp-alchemy": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-alchemy"],
      "env": {
        "ALCHEMY_API_KEY": "${env:ALCHEMY_API_KEY}"
      }
    },
    "mcp-tenderly": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-tenderly"],
      "env": {
        "TENDERLY_ACCESS_TOKEN": "${env:TENDERLY_ACCESS_TOKEN}",
        "TENDERLY_ACCOUNT": "${env:TENDERLY_ACCOUNT}",
        "TENDERLY_PROJECT": "${env:TENDERLY_PROJECT}"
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
# Install individual servers
npm install -g @modelcontextprotocol/server-github
npm install -g @modelcontextprotocol/server-etherscan
# ... etc

# Or run via npx (recommended for configuration)
npx @modelcontextprotocol/server-github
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

For detailed setup instructions, see [add-audit-core-mcp.md](add-audit-core-mcp.md).
