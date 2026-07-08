# ink! pack

The ink! pack audits ink! contracts: Rust plus the ink! macro framework,
compiled to Wasm on Substrate's pallet-contracts. It is the smallest of the
supported ecosystems and has the least-mature security tooling, so the pack
leans on methodology and custom detectors more than on wrapping analyzers. It is
a self-contained module tree under `src/audit_core/ink/`, seamed from the EVM
phases and attached to the CLI with a single `register()` call. ink! is part of
the Rust -> Wasm sub-family, so it shares `audit_core.rust_wasm` (cargo-audit,
overflow analysis, crate fingerprinting) with the Solana and CosmWasm packs.

## Supported inputs

- An ink! contract crate (a directory of Rust sources).
- A `.contract` metadata bundle (`target/ink/*.contract` or a path passed with
  `--metadata`); messages, constructors, events, and the code hash are read from
  the bundle when present and from the source scan otherwise.

## Commands

| Command | Purpose |
|---|---|
| `ink-init [output]` | Scaffold the `ink/` output tree with blank artefact templates. |
| `ink-fingerprint <contract>` | Parse `.contract` + source into `fingerprint.json` (code hash, messages, constructors, selectors, events). |
| `ink-detect <contract>` | Run the static detectors into `findings.json`. |
| `ink-doctor` | Report which pack tools are available on PATH. |
| `ink-build <contract>` | Build with cargo-contract (.contract bundle, Wasm). |
| `ink-cargo-audit <contract>` | Run cargo-audit; fold RustSec advisories into findings. |
| `ink-drink-gen <contract>` | Generate a drink! scenario + invariant harness from the metadata. |
| `ink-drink <contract>` | Run the drink! tests; ingest violations into `drink.json`. |
| `ink-taxonomy` | List the vulnerability taxonomy. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent.

## Artefacts

Written under `<output>/ink/`:

- `scope.json` - protocol, chain, contracts, code hashes.
- `fingerprint.json` - code hash, messages and constructors with blake2
  selectors, events, crate dependencies.
- `findings.json` - detector findings with per-severity counts.
- Tool artefacts: `cargo-audit.json`, `drink.json`.

These are registered with the `validate` engine (a clean tree passes; corrupted
shapes flag).

## Tools

Behind a `ToolSpec` visible to `ink-doctor`:

- `cargo-contract` - build (.contract bundle, Wasm).
- `cargo-audit` - RustSec advisory scanning (shared Rust-family wrapper).
- `drink` - session-based scenario / invariant testing (runs under cargo test).

## The selector

An ink! message or constructor selector is the first four bytes of
`blake2b-256` over the message identifier (a trait message is namespaced as
`Trait::message`). It is not the 4-byte EVM keccak selector; the pack derives it
with stdlib blake2b and it matches cargo-contract's metadata selectors.

## Taxonomy and detectors

| Category | Detector |
|---|---|
| cross-contract-reentrancy | storage write after a cross-contract call with no guard |
| integer-overflow | unchecked amount arithmetic (release overflow-checks off) |
| missing-access-control | privileged #[ink(message)] with no caller/owner check |
| storage-exhaustion | iterating an unbounded storage collection / uncapped growth |
| unchecked-call-result | cross-contract call result discarded via let _ = ... |
| oracle-validation | oracle/price read with no staleness or confidence check |
| arithmetic-precision | narrowing integer cast (as u8/u16/u32/u64) that may truncate |
| caller-authorization | value-moving message with no caller authorization check |
| upgrade-authority | set_code_hash reachable with no owner/admin gate |
| external-call-ordering | balances updated after a native transfer (interaction before effect) |
| dos-griefing | fallible external effect inside a loop traps the whole tx |
| rounding-direction | division with no rounding-direction guard (may favor the user) |
| vault-share-accounting | shares derived from the raw vault balance (inflation attack) |
| signature-safety | signature verified without nonce/domain binding (replayable) |
| token-compatibility | hardcoded token decimals (non-18-decimal PSP22 mis-scaled) |
| input-validation | AccountId parameter stored without a zero-address check |
| emergency-pause | withdrawal gated by a pause switch (pause can brick exits) |
| native-value-accounting | payable message ignores transferred_value() (unaccounted funds) |
| mev-ordering | swap with no min-output/slippage bound or deadline |
| governance-flashloan | voting power from spot balance rather than a snapshot/lock |

Findings from the detectors, cargo-audit, and the drink! run all share one
`Finding` shape and fold into the same triage flow. Because ink! tooling is
thin, the detectors carry more of the weight here than in the other packs, and
`Mapping` (not `Vec`) is the recommended pattern the storage-exhaustion detector
nudges toward.
