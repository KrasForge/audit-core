# Optional toolchains — un-degrading the gated analysis paths

audit-core runs with a lean base install (`mcp` only). Several analysis paths
call **external toolchains** and are deliberately *gated*: when the tool is
absent the path degrades to a safe, honest result — `"unknown"` (never
`"clean"`) for provenance/validation, the pure-Python verdict for the
equilibrium solver, or scaffold-only for the sweep runners. Nothing breaks; you
just get a weaker verdict. Installing the toolchain upgrades the path to a real
run.

## What each toolchain enables

| Toolchain | Install via | Gated path it un-degrades | Degraded behaviour without it |
|---|---|---|---|
| **nashpy** | `pip` (`[sim]` extra) | Phase-5D equilibrium solver — mixed-strategy enrichment (22.1/22.9) | pure-Python IESDS + pure-strategy Nash verdict (authoritative either way) |
| **radcad** | `pip` (`[sim]` extra) | Phase-6D.7 economic parameter-sweep **runner** | sweep is scaffolded but not executed |
| **snarkjs** | `npm -g` | Phase-1 `zk-provenance` ceremony verification | ceremony step skipped |
| **circom** | `cargo` (build from source) | Phase-1 `zk-provenance` VK **reproduction** (needs **circom + snarkjs** together) | `vkMatch = "unknown"`, `degraded = true` |
| **foundry** (`forge`/`anvil`) | `foundryup` | Phase-5D posture-B **fork-validation** of surfaced incentive strategies | `forkValidation = "unknown"`, `degraded = true` |
| **echidna** | GitHub release binary | property / economic-race harness fuzzing | harness is scaffolded but not fuzzed |

> `cast` (Foundry) is also used by the profitability-ledger estimators and
> several detectors for on-chain reads; it ships with Foundry and degrades to
> config/default values (at lower confidence) when absent.

## Install

One script installs everything that your network policy allows, idempotently,
and reports what stayed degraded:

```bash
bash scripts/install-audit-toolchains.sh          # everything reachable
bash scripts/install-audit-toolchains.sh --pip-only   # just nashpy + radcad
```

Or piecemeal:

```bash
pip install "audit-core[sim]"                     # nashpy + radcad (PyPI)
npm install -g snarkjs                            # snarkjs
cargo install --path <circom-src>/circom          # circom (from source)
curl -L https://foundry.paradigm.xyz | bash && foundryup   # forge/anvil/cast
# echidna: download the latest crytic/echidna linux release binary onto PATH
```

## Wiring into a Claude Code / CI environment

- **Claude Code on the web:** add `scripts/install-audit-toolchains.sh` (or the
  individual installs) to the environment's **setup script** so every session
  starts with the toolchains present. See
  https://code.claude.com/docs/en/claude-code-on-the-web.
- **CI:** the `sim-enrichment` job in `.github/workflows/ci.yml` installs the
  `[sim]` extra so the nashpy/radCAD branches are exercised. The heavy binaries
  (foundry/echidna/circom) are intentionally left out of CI — they only run
  against a real target, not in unit tests, and their download hosts are often
  network-restricted. Install them on the audit machine for real runs.

## Network note

The pip (PyPI), npm (registry.npmjs.org) and cargo (crates.io) registries are
commonly reachable even under a restrictive egress policy, so **nashpy, radcad
and snarkjs usually install anywhere**. The Foundry installer host
(`foundry.paradigm.xyz`) and GitHub release/clone endpoints (for `circom` and
`echidna`) are more often blocked; if so, those three paths stay gracefully
degraded until the binaries are provided by the environment's base image.
