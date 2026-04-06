# Phase 1.5 — Fingerprint Output Template

> Subphase Reference | Parent: Phase 1 — Environment Setup & Repo Fingerprinting
> Author: Ilja | Version 1.0 | Last Updated: April 2026

---

This is the aggregation point for all Phase 1 work. Fill before starting any manual review or scanner work.

### Inputs

| JSON | What It Provides |
|---|---|
| `scope.json` | Engagement metadata, chains, base actor/dependency lists |
| `provenance.json` | Commit verification, vendored dep status |
| `environment.json` | Framework, compiler, build status, test results, coverage |
| `recon.json` | Previous audits, related exploits, spec-drift sources |
| 1.2 / 1.3 pass data | Raw fingerprinting pass outputs |
| 1.4 question answers | Structured answers to the 20 fingerprinting questions |

### Output → `fingerprint.json` + `actors.json` + `value-flow.json` + `attack-surface.json`

The primary structured outputs of Phase 1. Consumed by:
- **2.1** — threat modeling (`actors.json`: actors, trust boundaries; `attack-surface.json`: dependencies, async boundaries; `fingerprint.json`: composition model)
- **2.2** — review planning (`fingerprint.json`: category; `attack-surface.json`: risk contracts, untested paths; `actors.json`: actors)
- **3.1** — static analysis (`fingerprint.json`: category; `attack-surface.json`: dependency types)
- **4.x** — manual review lanes (`value-flow.json`: accounting model, value custody; `actors.json`: auth model; `attack-surface.json`: dependencies)
- **5.x** — dynamic analysis (`attack-surface.json`: invariants; `fingerprint.json`: composition model)

```json
{
  "protocol": "",
  "category": "",
  "chains": [],
  "scope": {
    "contracts": [],
    "nsloc": 0,
    "sourceContracts": 0,
    "dependencyContracts": 0,
    "testContracts": 0
  },
  "compiler": {
    "versions": [],
    "optimizer": { "enabled": false, "runs": 0 },
    "viaIR": false
  },
  "upgradeModel": "",
  "ercsDetected": [],
  "assemblyUsed": false,
  "compositionModel": "",
  "unusualPatterns": [],
  "specialistModule": "",
  "notes": ""
}
```

## Markdown Template — `fingerprint.md`

Human-readable version of the same data.

```
Protocol:           [name]
Category:           [vault / lending / bridge / AMM / governance / staking / ...]
Chain(s):           [ethereum / arbitrum / optimism / ...]
Scope:              [N contracts, ~N nSLOC]
Framework:          [Foundry / Hardhat / mixed]
Compiler:           [solc version(s), optimizer, viaIR]
Upgrade model:      [UUPS / transparent / beacon / diamond / immutable]

Key actors:
  owner:            [EOA / multisig / timelock] — [powers: ...]
  timelock:         [delay: Nh] — [powers: ...]
  keeper:           [permissioned / permissionless] — [powers: ...]
  [other actors]:   [...]

Value custody:
  Direct:           [contracts holding tokens: ...]
  External:         [tokens in Aave/strategies/adapters: ...]
  Accounting-only:  [state vars representing value: ...]

External deps:      [Chainlink / LayerZero / Aave / Uniswap / ...]
Async boundaries:   [queue / bridge messages / epochs / governance / ...]
Composition model:  [hooks / callbacks / strategies / plugins / ...]
Accounting model:   [shares / indices / snapshots / rebasing / ...]
Auth model:         [roles / timelock / governance / single owner / ...]

Test coverage:
  Highest:          [contract: N%]
  Zero:             [contract, contract, ...]
  Critical untested: [yield pipeline / staking vault / settlement / ...]

Top 3 risk contracts:
  1. [contract] — [why]
  2. [contract] — [why]
  3. [contract] — [why]

Top hypothesis:     [one sentence: "I think X can be exploited via Y"]
Least likely bugs:  [bug families to deprioritize]
Specialist module:  [vault/lending / bridge / ZK / governance / ...]
```
