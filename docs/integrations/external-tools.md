---
type: integration
title: External tools
description: Which optional analyzers, fuzzers and provers audit-core can use, how to install and check them, and what happens when one is missing or broken.
tags: [external-tools, installation, slither, foundry, doctor]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T23:59:36.718Z
sources:
  - id: openwiki-source-d64af08cf94cf29729306f9b
    resource: repo://scripts/install-audit-toolchains.sh
  - id: openwiki-source-c31ab1efa948136b0a832724
    resource: repo://src/audit_core/cli.py
  - id: openwiki-source-abeb47318a4e708357f40469
    resource: repo://src/audit_core/config.py
  - id: openwiki-source-c0b0715c0dba5de6f69cb32d
    resource: repo://src/audit_core/runner_doctor.py
  - id: openwiki-source-9975aed53c49d75de17f9e83
    resource: repo://src/audit_core/runner.py
  - id: openwiki-source-78cd114052d68545a8c82326
    resource: repo://src/audit_core/tools_report.py
generated: { by: "claude-code", at: "2026-12-23T23:59:36.718Z" }
---

# External tools

audit-core works without a single external program. Each one you install turns an "unknown" into an answer. The [source-level detectors](../pipeline/detectors.md) and most of the maps need none.

## What to install first

```bash
bash scripts/install-audit-toolchains.sh              # everything it supports
bash scripts/install-audit-toolchains.sh --pip-only   # Python tools only
bash scripts/install-audit-toolchains.sh --analysis   # static analysis, fuzzing, provers
audit-core tools --repo ./target                      # what works, and what this target needs
```

The script skips what is already there and goes on when a download fails. It selects files for your processor and records why a tool is missing.

If you install by hand, begin with **Foundry** and **Slither**. Without Foundry no exploit can run, and then nothing EVM can be [validated](../pipeline/proof-and-sandbox.md#a-finding-needs-a-proof). Then add Aderyn, Halmos, and Echidna or Medusa. The two fuzzers also need `crytic-compile`.

## The tools

| Category | Tools | Used in |
|---|---|---|
| Static analysis | Slither, Aderyn, Wake, Solhint, Mythril, Semgrep, 4naly3er, c4udit, Pyrometer, Olympix, CodeQL | p3 |
| Dynamic | Foundry, Anvil, crytic-compile, Echidna, Medusa, ityfuzz, fuzz-utils, slither-prop, Ape | p5, p6 |
| Formal verification | Halmos, Certora, Kontrol, Kani, Scribble, solc SMTChecker, Logos | p5 |
| Bytecode | Heimdall, EVMole, evm-cfg-builder, Ethersolve | p1, p3 |
| Coverage and mutation | Gambit, Vertigo-rs, universalmutator, cargo-tarpaulin | p5 |
| Visualization | sol2uml, Surya, sol2seq | p1 |
| Dependencies | cargo-audit, osv-scanner, Diffyscan | p0, p1 |
| Zero knowledge | circom, circomspect, snarkjs | p1, p3 |
| Metrics | tokei, cloc, solidity-code-metrics | p0 |
| Threat modeling | erc20-verifier | p2 |
| Economic simulation | [Chora](../pipeline/phases.md#bad-debt-over-many-blocks) | p6 |
| Decision model | [Jev](jev.md) | all |

A further group holds the toolchains of other ecosystems and helpers such as cast, npm and cargo. The exact list with an installation hint for each is what `audit-core tools` prints.

## Is it really working?

`audit-core tools` starts each program instead of only looking for it. A program that is installed and crashes is reported as broken. `--fast` looks only at the path.

With `--repo` it also says what this target needs. The bytecode tools, for example, apply only when there is no source.

Do not confuse it with two similar commands:

| Command | Checks |
|---|---|
| `audit-core tools` | The programs on this machine |
| `audit-core doctor <output>` | A finished [run](../architecture/artifacts.md#checking-a-run) |
| `audit-core runner-doctor` | A runner image: every tool it promises must do a small real job. A missing tool is an error there |

## When a tool is missing

Nothing crashes. The step writes a `skippedReason`, the ledger notes `skipped`, and the report lists it under the limits of coverage. The phase can be closed.

A tool that started and failed is different. Its error is kept, and a step whose analyzers all failed stays open. Repair the tool or waive the step with a reason. `record-tool-defect` keeps the symptom and the diagnosis.

Each tool has a time limit, and its memory is limited too. If it needs more, the system ends the tool and not the pipeline. `AUDIT_CORE_MEM_LIMIT_MB` sets another limit, and `0` removes it.

All programs that run the target's code do so in the [sandbox](../pipeline/proof-and-sandbox.md#the-sandbox).

## Choosing tools for a project

`.audit-core.toml` in the target can restrict them:

```toml
[tools]
allow = ["slither", "aderyn"]   # only these
deny  = ["mythril"]             # never this one; stronger than allow
```
