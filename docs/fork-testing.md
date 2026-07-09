# Fork Testing (Phase 5.2)

`audit-core fork-test <repo>` (alias `ft`) scaffolds a **mainnet-fork test
harness** and enumerates the fork scenarios worth running. Integration bugs — a
protocol that passes against mocks but breaks against the *real* oracle, router,
or token — only surface against forked on-chain state; the pipeline otherwise
leans on the target's own suite.

## What it produces

Reads the engagement's on-chain context — `scope.json` chains/addresses, the
optional `deployment-set.json` (proxy→impl pairs), and `value-flow.json`
integrations (oracle risks, token surface, accounting model) — and emits:

- **Bound addresses** — each in-scope address with an inferred role (oracle,
  router, token, proxy, impl, integration).
- **Fork scenarios**, derived from the signals present:
  - `oracle-staleness` — read the live oracle at the fork block; assert the protocol rejects a stale/deviating answer.
  - `liquidation-at-real-price` — drive a position to the real liquidation threshold at forked prices.
  - `proxy-upgrade` — fork the live proxy and exercise an upgrade to the audited implementation.
  - `integration-drift` — call the real external integrations; assert behaviour matches the mocks.
- A **Foundry fork harness** (`fork-harness/ForkHarness.t.sol`) with
  `vm.createSelectFork`, the bound addresses as constants, and a test stub per
  scenario.

## Determinism

RPC URL and block number are **inputs** (`--rpc-url`, `--fork-block`) — the pass
makes no live calls, so a run is reproducible. The harness reads `FORK_RPC_URL`
from the environment at runtime and is a no-op without it. A CI fork run can drop
`fork-results.json` next to the artefact to flip `status` to `run`.

## Output

`p5_dynamic_analysis/fork-testing.json` (`ForkTesting`): `chains`,
`boundAddresses[]`, `scenarios[]`, `rpcRequired`, and `harnessScaffoldPath`.

## CLI / MCP

- CLI: `audit-core fork-test <repo>` (`ft`), `--rpc-url`, `--fork-block`,
  `--deployment-set`, `--value-flow`, `--skip-tools`, `--markdown`, `--output-dir`.
- MCP tool: `fork_test`.
