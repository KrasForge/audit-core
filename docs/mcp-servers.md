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

### Tier 3 — Nice to Have

| Phase | Server | Doc |
|---|---|---|
| 6A Exploit Prep | mcp-dune | [6A.6 mcp-dune](6.%20exploit-development/6A/6A.6%20mcp-dune.md) |
| 3.2.2 Cross-Ref | mcp-sqlite (knowledge base) | [3.2.2.2 mcp-sqlite-kb](3.%20automated-triage/3.2.2.2%20mcp-sqlite-kb.md) |
| 9.1 Remediation | mcp-github (remediation) | [9.1.1 mcp-github-remediation](9.%20remediation/9.1.1%20mcp-github-remediation.md) |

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
