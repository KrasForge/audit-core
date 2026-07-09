# Solana / Anchor pack

The Solana pack is the pilot non-EVM ecosystem for audit-core. It is a
self-contained module tree under `src/audit_core/solana/` that reuses the audit
methodology while supplying its own fingerprinting, taxonomy, detectors, tool
integrations, and dynamic analysis. It is deliberately seamed from the EVM
phases so it can later move behind the domain-pack interface without a rewrite
(see `domain-pack-architecture.md` and `multi-ecosystem-roadmap.md`).

## Supported inputs

- An Anchor workspace or a bare Solana program directory (Rust source).
- An Anchor IDL (`target/idl/*.json`, `idl/*.json`, or a path passed with
  `--idl`). Instructions, accounts, and discriminators are read from the IDL
  when present and derived from source otherwise.
- Non-Anchor native programs: a best-effort layout recovery still produces a
  partial fingerprint.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `solana-init [output]` | Scaffold the `solana/` output tree with blank artefact templates. |
| `solana-fingerprint <program>` | Parse IDL + source into `fingerprint.json` (program id, instructions, accounts, PDAs, constraints, discriminators, crates). |
| `solana-detect <program>` | Run the static detectors into `findings.json`. |
| `solana-doctor` | Report which pack tools are available on PATH. |
| `solana-build <program>` | Build with `anchor build` / `cargo build-sbf`; capture IDL and `.so`. |
| `solana-cargo-audit <program>` | Run cargo-audit; fold RustSec advisories into findings. |
| `solana-sec3 <program>` | Run Sec3 X-ray; normalise findings onto the taxonomy. |
| `solana-soteria <program>` | Run Soteria; normalise findings onto the taxonomy. |
| `solana-trident-gen <program>` | Generate a Trident invariant-fuzz harness from the IDL. |
| `solana-dynamic <program> --tool anchor/trident` | Run dynamic analysis; ingest violations into `dynamic.json`. |
| `solana-taxonomy` | List the vulnerability taxonomy. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent, so a run never hard-fails on a missing dependency.

## Artefacts

Written under `<output>/solana/`:

- `scope.json` - protocol, cluster, program ids, in/out of scope.
- `fingerprint.json` - program id, instructions, accounts, types, PDAs,
  constraints, instruction/account discriminators, crate dependencies.
- `findings.json` - detector findings with per-severity counts.
- Tool artefacts: `cargo-audit.json`, `sec3-xray.json`, `soteria.json`,
  `dynamic.json`.

These are registered with the `validate` engine: a clean tree passes, and
corrupted shapes (bad severity, non-object finding entries, container swaps) are
flagged.

## Tools

Wrapped external tools, each behind a `ToolSpec` visible to `solana-doctor`:

- `anchor`, `cargo-build-sbf` - build orchestration.
- `cargo-audit` - RustSec advisory scanning (shared Rust-family wrapper).
- `sec3-xray`, `soteria` - static analyzers (L3X / radar can be added the same
  way).
- `trident` - coverage-guided invariant fuzzing.

## Taxonomy and detectors

The pack registers ten Solana bug classes and one static detector for each:

| Category | Detector |
|---|---|
| missing-signer-check | flags an authority account not required to sign |
| missing-owner-check | flags a raw account with no owner/address constraint |
| account-type-confusion | flags manual deserialization without a discriminator check |
| arbitrary-cpi | flags a CPI to an unchecked target program |
| pda-seed-handling | flags static-only seeds and caller-chosen bumps |
| rent-and-revival | flags init_if_needed and unsafe manual close |
| duplicate-mutable-accounts | flags same-type mutable accounts with no distinctness check |
| sysvar-spoofing | flags a raw sysvar with no address check |
| unchecked-math | flags unguarded amount arithmetic (shared overflow scan) |
| missing-constraint | flags a mutable account not linked to its signer |
| oracle-validation | flags a Pyth/Switchboard price read with no staleness/confidence check |
| arithmetic-cast | flags a lossy `as` numeric cast on an amount-like value |
| access-control | flags a state-mutating account set with no authorization gate |
| upgrade-authority | flags a retained upgrade authority or an unversioned migration |
| reentrancy | flags a state write after a CPI (checks-effects-interactions violation) |
| dos-griefing | flags an unbounded loop over caller-supplied accounts |
| rounding-direction | flags amount division with no explicit rounding direction |
| vault-share-accounting | flags shares minted from a raw ratio (inflation attack) |
| signature-safety | flags a signature verified without a nonce/replay guard |
| token-compatibility | flags hardcoded decimals ignoring Token-2022 extensions |
| input-validation | flags remaining_accounts indexed without a bounds/constraint check |
| emergency-pause | flags a value-moving handler with no pause/guardian path |
| native-value-accounting | flags raw lamports used as an invariant (force-fundable) |
| mev-ordering | flags a swap handler with no min-out/slippage or deadline |
| governance-flashloan | flags voting power read from a flash-loanable spot balance |

Findings from the static detectors, the wrapped tools, and dynamic analysis all
share one `Finding` shape and fold into the same triage flow.

## Engine vs. Solana-pack boundary (seam note)

This is the boundary the later pack extraction generalizes from two concrete
examples (EVM + Solana). Nothing below the line is EVM-specific; nothing above
it is imported by the EVM phases.

Reused from the engine (unchanged by the pack):

- the audit methodology and its phase ordering,
- the `validate` template-shape engine (the pack registers its artefacts with
  it; it did not fork it),
- the process/runner utilities (`audit_core.runner`),
- the CLI entry point (the pack attaches with one `register()` call).

Provided by the pack (the domain layer):

- fingerprinting: `idl.py`, `source.py`, `fingerprint.py`,
- taxonomy: `taxonomy.py`,
- detectors: `detectors.py` (contract + registry) and `checks/`,
- tools: `toolspec.py` and `integrations/`,
- dynamic analysis: `dynamic/`,
- artefact templates: `templates/` and `artefacts.py`.

Shared with the other Rust-family packs (CosmWasm, ink!), not EVM:

- `audit_core.rust_wasm` (cargo orchestration, cargo-audit, overflow scan,
  crate fingerprinting). Solana consumes it; the module carries no
  Solana-specific logic.

The acceptance test for the eventual pack refactor is that adding ecosystems
after Solana touches zero engine files. The lists above are what "engine" and
"pack" resolve to for this first non-EVM example.
