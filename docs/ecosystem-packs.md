# Ecosystem packs (non-EVM)

Beyond EVM/Solidity, audit-core ships 10 self-contained ecosystem packs. Each supplies
its own fingerprinting, vulnerability taxonomy, detectors, and (where tooling exists)
dynamic analysis / provers — then bridges its findings into the reused p7–p10
severity → report → remediation → monitoring pipeline.

| Ecosystem | Pack prefix | Verbs available |
|---|---|---|
| Solana / Anchor | `solana-` | doctor, fingerprint, threat-model, detect, exploit-gen, dynamic |
| Cairo / Starknet | `cairo-` | + prove |
| Move (Aptos/Sui) | `move-` | + prove, fuzz-gen |
| CosmWasm | `cosmwasm-` | doctor, fingerprint, threat-model, detect, exploit-gen |
| ink! | `ink-` | doctor, fingerprint, threat-model, detect, exploit-gen |
| Soroban / Stellar | `soroban-` | + dynamic, fuzz-gen |
| Arbitrum Stylus | `stylus-` | + dynamic, fuzz-gen |
| Fuel / Sway | `sway-` | + prove, dynamic |
| TON (FunC + Tact) | `ton-` | + dynamic |
| Cardano / Aiken | `cardano-` | + prove, fuzz-gen, dynamic |

A shared `rust_wasm` support module factors out cargo build orchestration, `cargo-audit`,
and clippy-based SAST for the Rust→Wasm packs (Solana, CosmWasm, ink!, Soroban, Stylus).

## Running a pack audit

The pack steps are **CLI subcommands** (`<pack>-<verb>`), not MCP tools:

```bash
audit-core cairo-doctor ./target        # what pack tooling is installed
audit-core cairo-fingerprint ./target   # parse interface/IDL/modules, identifiers
audit-core cairo-threat-model ./target
audit-core cairo-detect ./target        # → audit-output/cairo/findings.json
audit-core cairo-exploit-gen ./target   # PoC scaffolds
audit-core cairo-prove ./target         # where supported
```

Then bridge and continue on the reused pipeline. `pack_bridge` (an MCP tool) normalises
`<pack>/findings.json` into `p6_exploit_development/validated-findings.json`, which the
p7 severity prep consumes:

```
pack_bridge(pack="cairo", repo="./target")   →  then /severity, /report, /remediate, /monitor
```

In Claude Code this whole flow is one command: **`/pack-audit <ecosystem> <repo>`**.

Notes:
- ink! and CosmWasm have thin upstream security tooling; those packs lean more on custom
  detectors and methodology than on wrapping third-party analyzers.
- The signature-level `skeleton` covers the brace-based packs (Rust, Cairo, Move, Sway,
  Aiken, TON FunC + Tact), so you can orient on a non-EVM target the same way.
