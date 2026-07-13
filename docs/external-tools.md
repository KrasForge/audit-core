# External tools

audit-core orchestrates 30+ industry tools but bundles none of them. Every one is
optional — a subcommand no-ops with a `skippedReason` when its binary is absent, so the
pipeline runs on a bare machine and gets richer as you install tools.

Check availability at any time:

```bash
audit-core doctor          # ✓/✗ table grouped by phase   (MCP: tools_report)
```

`scripts/install-audit-toolchains.sh` installs the common ones (Foundry, Slither, …).

## By category

| Category | Tools |
|---|---|
| Static analysis | Slither, Aderyn, Wake, Solhint, Mythril, Semgrep |
| AI-assisted static | Olympix |
| Bytecode | Heimdall, Panoramix, Ethpector, EVMole, evm-cfg-builder, Ethersolve |
| Visualization | sol2uml, Surya, Solgraph, Ethersplay |
| Dynamic | Foundry (forge/cast/anvil), Echidna, Medusa, fuzz-utils |
| Formal / symbolic | Halmos, Certora, Scribble, SMTChecker, Kani |
| Metrics | tokei, cloc, solidity-code-metrics |
| Mutation / coverage | Gambit, forge coverage, cargo-tarpaulin |
| Threat modeling | Threagile, Threatspec, STRIDE-GPT |
| Rust / Wasm packs | cargo, cargo-audit, cargo-contract, clippy, cargo-fuzz, proptest |
| Ecosystem toolchains | anchor, scarb + snforge (Cairo), aptos/sui move, cosmwasm-check, soroban/stellar, aiken |

## External MCP data sources

When run as an MCP server alongside others, audit-core's pipeline can be complemented by
data-source servers the agent calls directly. This repo's `.mcp.json` wires: **etherscan,
github, evm, blockscout, selectors (4byte), fetch, context7, duckduckgo**. They need API
keys in the environment where applicable; without them they simply don't connect.

These are used by the driving agent (e.g. to fetch verified source or on-chain state),
not by audit-core's own phases — the phases are fully offline-first.
