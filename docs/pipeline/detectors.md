---
type: concept
title: Source-level detectors
description: The Phase 3 detector family, its shared interface, how scan_all runs it, how precision is protected and measured, and which bug classes are covered.
tags: [detectors, scan-all, static-analysis, bug-classes, precision]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-d20f36112a11430ce395d2c3
    resource: repo://src/audit_core/attribution.py
  - id: openwiki-source-ced26e4f93d2ddfc8de32d44
    resource: repo://src/audit_core/phases/p3_automated_triage/_sa_merge.py
  - id: openwiki-source-c05c58144c7158ad76998f99
    resource: repo://src/audit_core/phases/p3_automated_triage/effect_scan.py
  - id: openwiki-source-3aab6e5eb4643627014257ba
    resource: repo://src/audit_core/phases/p3_automated_triage/interval_scan.py
  - id: openwiki-source-c1c3e5f2cffbf2421252dfee
    resource: repo://src/audit_core/phases/p3_automated_triage/oracle_scan.py
  - id: openwiki-source-59eef034dce580d3cec6b12a
    resource: repo://src/audit_core/phases/p3_automated_triage/scan_all.py
  - id: openwiki-source-d2ac4a3e379282d62af87280
    resource: repo://src/audit_core/release_benchmark.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Source-level detectors

audit-core has 74 source-level detectors. Each is a small Python module that reads source text and reports one family of bugs that general analyzers miss. They need no compiler and no external program, so they run on every machine and also on code that does not build.

They complement Slither, Aderyn and the other [external tools](../integrations/external-tools.md). All results land in the same file.

## One interface

Every module `<name>_scan.py` in `phases/p3_automated_triage/` offers the same functions:

| Function | Job |
|---|---|
| `scan_findings(sources)` | The pure core. It takes pairs of path and text and returns findings |
| `scan_repo(repo)` | Collects the sources and calls the core |
| `fold_into_static_analysis(existing, findings)` | Adds one row for this detector to `static-analysis.json` |

Before matching, `strip_noncode` blanks comments and strings but keeps positions and line numbers. A keyword in a comment is therefore no hit.

## Running them

```bash
audit-core scan-all ./target        # the curated set
audit-core oracle-scan ./target     # one detector
```

`scan_all` collects the sources once and gives them to every pass. A pass that crashes on strange input is logged and gives an empty row. The others go on.

**An empty row needs a second look.** A pass that saw no file decided nothing. Its row says that it analysed no files and is undecided.

## Curated, standalone, demoted

`scan_all` is meant to be quiet on correct code. A detector that reports style, needs other input, or proves something instead of reporting it does not belong there. These are the standalone passes; [the phases page](phases.md#p3-automated-triage) names them.

`audit-core attribution` measures which detectors earn their place. It takes finished audits and asks how often a detector had pointed near a finding that survived. It compares that with chance, because a detector that marks every third line is near everything. `pragma_scan` was demoted this way. It still runs by name.

A detector that has never fired is not judged. The standard it looks for was simply not in use.

## Bug classes

| Class | Examples of detectors | What they look for |
|---|---|---|
| Oracles and prices | `oracle_scan`, `oracle_guard_scan`, `vrf_scan` | Stale prices, spot prices that a flash loan can move, unchecked confidence or fees of pull oracles |
| Arithmetic and rounding | `arithmetic_scan`, `rounding_scan`, `interval_scan` | Narrowing casts, rounding in the user's favour, possible overflow |
| Accounting | `accrual_scan`, `vault_scan`, `async_vault_scan`, `conservation_scan` | Share inflation, rewards that are not updated first, value from nothing |
| Access control | `access_scan`, `callback_auth_scan`, `governance_scan` | Missing guards, callbacks anyone may call |
| Calls and ordering | `effect_scan`, `lowlevel_scan`, `codeless_call_scan`, `mev_scan`, `slippage_scan` | State written after a call, ignored results, missing price limits |
| Upgrades and storage | `proxy_scan`, `storage_scan`, `slot_alias_scan`, `transient_scan` | Open initializers, storage collisions, copies that are never written back |
| Tokens | `erc20_scan`, `token_scan`, `erc777_scan`, `nft_scan`, `permit_scan` | Fee-taking tokens, missing return values, hooks |
| Signatures | `signature_scan`, `account_sig_scan`, `erc3009_scan`, `erc2771_scan` | Replay, missing chain id, forged sender |
| Smart accounts | `aa_scan`, `aa_ext_scan`, `modular_account_scan`, `eip7702_scan`, `safe_module_scan` | Validation and module mistakes |
| Cross-chain and L2 | `bridge_scan`, `xerc20_scan`, `l2_scan`, `blob_scan` | Unchecked messages, differences between chains |
| Cryptography | `circom_scan`, `fiat_shamir_scan`, `precompile_crypto_scan` | Under-constrained circuits, weak transcripts |
| Availability | `dos_scan`, `gas_scan`, `stuck_value_scan`, `emergency_scan` | Unbounded loops, funds without a way out, pause mistakes |
| Restaking and intents | `restaking_scan`, `intent_scan`, `attested_settlement_scan` | Slashing and settlement assumptions |
| Source tricks | `unicode_scan`, `identifier_scan` | Text that reads differently from what it does |

Reentrancy has its own tool, `reentrancy`, because it needs the call graph. `solql_query` runs the same kind of question as [rules](../architecture/logic-layer.md#rules).

Business logic has no pattern. It is found in [review](phases.md#p4-manual-review) and with invariants. The invariant rules in `invariant_derivation.dl` use the same families: the features of a contract select the properties to test.

Other languages have detectors in their [packs](../integrations/ecosystem-packs.md).

## Measuring

- **Tests.** Each detector has a vulnerable and a safe example. The vulnerable one must be reported and the safe one must not.
- **Benchmark.** `benchmarks/` runs the detectors on real contests with known bugs and compares each release with the last.
- **Limits.** A match in the benchmark means that a detector pointed at the place, not that it described the bug.

To add one, follow [Adding a source-level detector](../development/contributing.md#adding-a-source-level-detector).
