---
type: integration
title: Ecosystem packs
description: How audit-core audits non-EVM code through separately installed packs, what a pack provides, and why a pack finding needs an execution receipt.
tags: [packs, solana, cairo, move, receipts, bridge]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-c31ab1efa948136b0a832724
    resource: repo://src/audit_core/cli.py
  - id: openwiki-source-2c4b65c4713d22dd8ffbf428
    resource: repo://src/audit_core/pack_api.py
  - id: openwiki-source-d0307bf916fb9ea8f66bd909
    resource: repo://src/audit_core/pack_bridge.py
  - id: openwiki-source-06d0b3f609a126c56135df73
    resource: repo://src/audit_core/pack_receipt.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Ecosystem packs

The core understands Solidity. Other languages come from packs in a separate repository, [audit-packs](https://github.com/KrasForge/audit-packs). A pack supplies the first half of an audit for its ecosystem. The second half, severity to monitoring, is the same as for Solidity.

## Installing one

```bash
pip install -e ../audit-packs     # next to the installed audit-core
audit-core solana-run ./program   # the pack's own commands appear
```

| Tier | Packs |
|---|---|
| Active | solana, cairo, move, circom, cosmwasm, soroban, stylus, rust_wasm |
| Cold | ton, sway, ink, cardano |

Cold packs are kept working but not extended.

The core never imports a pack by name. It finds installed packs through the entry point group `audit_core.packs`. Each registers one `PackDescriptor` with its name, folder, commands and proof runners. A pack for another version of the bridge contract (`PACK_BRIDGE_API`, now `v1`) is refused. If a pack is known but not installed, the message says so, and does not look like a spelling mistake.

## What a pack does

| Command | Phase | Result |
|---|---|---|
| `<pack>-doctor` | | Which of the ecosystem's tools are present |
| `<pack>-fingerprint` | p1 | Interface, entry points, identifiers |
| `<pack>-threat-model` | p2 | Actors, boundaries, invariants |
| `<pack>-detect` | p3, p4 | `findings.json` from its own detectors |
| `<pack>-exploit-gen` | p6 | Test scaffolds for the findings |
| `<pack>-run` | | All of these, then the bridge |

Then the shared phases take over:

```bash
audit-core pack-bridge solana --program ./program      # findings enter p6 as candidates
audit-core pack-verify solana --program ./program \
    --finding solana-001 --poc tests/drain.rs --test drains_vault
```

In Claude Code, `/pack-audit` drives the whole sequence.

## Receipts

A detector hit in a pack is a **candidate**, like a hit in Solidity. It becomes a validated finding only with an execution receipt from `pack-verify`, which runs the named test.

A receipt binds three things:

- **the finding**, by id and by content, because ids can move to another bug when a detector changes
- **the test's source**, by SHA-256, so a later edit makes the receipt invalid
- **the captured output**, by SHA-256

When the receipt is used, the output is read again and judged again with the pack's own patterns. The stored word "passed" is not believed.

A receipt is evidence and not a signature. Someone who can write the output folder can also forge the log. If you do not trust the folder, run `pack-verify` again.

A finding without a possible exploit needs a [carve-out](../pipeline/proof-and-sandbox.md#carve-outs), as in Solidity.

## Shared with the core

The parser behind `skeleton` works by braces, so it also reads Rust, Cairo, Move, Sway and similar languages. `circom_scan` and `vyper_scan` belong to the core.

To write a pack, see [Adding an ecosystem pack](../development/contributing.md#adding-an-ecosystem-pack).
