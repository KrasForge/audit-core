# Ecosystem packs (non-EVM)

Beyond EVM/Solidity, audit-core ships 10 self-contained ecosystem packs (plus a generic
`rust_wasm` pack, below). Each supplies its own fingerprinting, vulnerability taxonomy,
detectors, and — where real tooling exists — dynamic analysis, formal proofs, and wrapped
third-party analyzers, then bridges its findings into the reused p7–p10
severity → report → remediation → monitoring pipeline.

Every pack shares a common core — **`doctor` · `fingerprint` · `threat-model` · `detect` ·
`exploit-gen`** (plus `init` / `build` / `run` / `taxonomy` plumbing). This table lists each
pack's analysis capabilities *beyond* that core:

| Ecosystem | Prefix | Interface parse | Dynamic | Formal / proof | Third-party analyzers |
|---|---|---|---|---|---|
| Solana / Anchor     | `solana-`    | IDL       | `dynamic`, `trident-gen`      | `kani`  | sec3, soteria, cargo-audit |
| Cairo / Starknet    | `cairo-`     | ABI       | `dynamic`, `snforge-gen`      | `prove` | caracal, amarna |
| Move (Aptos/Sui)    | `move-`      | —         | `fuzz`, `fuzz-gen`            | `prove` | move-analyzer |
| CosmWasm            | `cosmwasm-`  | schema    | `multitest`, `multitest-gen` | `kani`  | cosmwasm-check, cargo-audit |
| ink!                | `ink-`       | metadata  | `drink`, `drink-gen`         | `kani`  | scout, cargo-audit |
| Soroban / Stellar   | `soroban-`   | spec      | `dynamic`, `fuzz-gen`        | `kani`  | scout, cargo-audit |
| Arbitrum Stylus     | `stylus-`    | ABI       | `dynamic`, `fuzz-gen`        | `kani`  | clippy, cargo-audit |
| Fuel / Sway         | `sway-`      | ABI       | `dynamic`                    | `prove` | cargo-audit |
| TON (FunC + Tact)   | `ton-`       | ABI       | `dynamic`, `sandbox-gen`     | —       | misti, npm-audit |
| Cardano / Aiken     | `cardano-`   | blueprint | `dynamic`, `fuzz-gen`        | `prove` | aiken check |
| Rust→Wasm (generic) | `rust-wasm-` | —         | `dynamic`, `fuzz-gen`        | `kani`  | clippy, cargo-audit |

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
- **Source-level vs peripheral analyzers.** `caracal`, `amarna`, `scout`, `sec3`, `soteria`,
  `cosmwasm-check`, `move-analyzer`, and `misti` (TON) inspect the *contract source*;
  `cargo-audit` / `npm-audit` scan dependency advisories, `clippy` is a general Rust linter,
  and `aiken check` type-checks and runs the project's own tests. Sway and Cardano have no
  mature source-level *security* analyzer to wrap, so they lean on their custom detectors
  plus property proofs.
- **`rust_wasm` is both a shared module and a standalone pack.** It factors out cargo build
  orchestration, `cargo-audit`, and clippy SAST for the Rust→Wasm packs (Solana, CosmWasm,
  ink!, Soroban, Stylus), *and* exposes its own `rust-wasm-*` surface (fingerprint → detect →
  threat-model → exploit-gen → kani → dynamic → fuzz-gen) for generic Rust→Wasm contracts
  outside those ecosystems.
- The signature-level `skeleton` covers the brace-based packs (Rust, Cairo, Move, Sway,
  Aiken, TON FunC + Tact), so you can orient on a non-EVM target the same way.
