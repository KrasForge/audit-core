# Soroban / Stellar pack

The Soroban pack brings the audit methodology to Stellar's Soroban smart
contracts. It is a self-contained module tree under `src/audit_core/soroban/`
that supplies its own fingerprinting, taxonomy, detector registry, tool doctor,
and artefact templates. Soroban contracts are Rust compiled to Wasm, so the pack
is modelled on the generic `rust_wasm` and `solana` packs — the closest existing
templates. It is deliberately seamed from the EVM phases so it can later move
behind the domain-pack interface without a rewrite (see
`domain-pack-architecture.md` and `multi-ecosystem-roadmap.md`).

This is the pack **scaffold**: it fingerprints, runs an (empty) detect pass, and
validates. The concrete static detectors are a follow-up — the detector registry
starts empty on purpose.

## Supported inputs

- A Soroban contract crate or a Cargo workspace (Rust source). The source scan
  recognises `#[contract]` types, `#[contractimpl]` blocks, `require_auth`
  sites, tiered `env.storage()` usage, upgrade and cross-contract calls.
- No external tools are required; the fingerprint degrades gracefully on a
  non-Soroban directory to a partial artefact.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `soroban-init [output]` | Scaffold the `soroban/` output tree with blank artefact templates. |
| `soroban-fingerprint <program>` | Scan source into `fingerprint.json` (contracts, exported functions, storage tiers, auth usage, `soroban-sdk` version, events, upgradeability). |
| `soroban-detect <program>` | Run the static detectors into `findings.json` (empty until the detector follow-up lands). |
| `soroban-taxonomy` | List the Soroban vulnerability taxonomy. |
| `soroban-doctor` | Report which pack tools are available on PATH. |

## Artefacts

Written under `<output>/soroban/`:

- `scope.json` - protocol, network, contract ids, in/out of scope.
- `fingerprint.json` - contract type name(s), exported `#[contractimpl]`
  functions (with per-function `hasEnv` / `requiresAuth`), storage tiers used,
  `require_auth` usage, `soroban-sdk` version, events, upgradeability flags,
  cross-contract call count, crate dependencies.
- `findings.json` - detector findings with per-severity counts (`findings`,
  `detectorsRun`, `toolsRun`, `counts`).

These share the seamed-pack `findings.json` shape validated by the shared
`_check_pack` engine (bad severity, non-object finding entries, container swaps
are flagged).

## Taxonomy

The scaffold registers this starter set of Soroban bug classes; detectors will
reference these ids so findings carry a stable category tag.

| Category | Severity | Summary |
|---|---|---|
| missing-require-auth | high | State/value change on behalf of an address without `require_auth` / `require_auth_for_args`. |
| storage-ttl-archival | medium | Persistent/temporary storage written without extending TTL, so an entry can expire or archive. |
| unchecked-arithmetic | medium | Amount/balance arithmetic without checked / saturating handling. |
| unsafe-cross-contract | high | Cross-contract call to a caller-controlled / unvalidated contract id, or unchecked return value. |
| upgrade-authority | high | `update_current_contract_wasm` reachable without an auth gate, or an unversioned migration. |
| admin-access-control | high | Privileged function with no admin identity check. |
| input-validation | medium | External arguments used without bounds / non-zero / self-transfer validation. |

## Tools

Wrapped external tools, each behind a `ToolSpec` visible to `soroban-doctor`:

- `stellar` - build/deploy/inspect Soroban contracts (Stellar CLI).
- `cargo` - build the contract Wasm and run the Rust toolchain.
- `kani` - bounded model checking of contract invariants.

Each degrades gracefully when the binary is absent, so a run never hard-fails on
a missing dependency.

## Engine vs. Soroban-pack boundary (seam note)

Nothing below the line is EVM-specific; nothing above it is imported by the EVM
phases. The pack attaches to the CLI with one `register()` call at the pack seam
in `src/audit_core/cli.py`; removing that call removes the whole pack.

Reused from the engine (unchanged by the pack):

- the audit methodology and its phase ordering,
- the `validate` seamed-pack shape engine (`_check_pack`),
- the process/runner utilities (`audit_core.runner`),
- the CLI entry point.

Provided by the pack (the domain layer):

- fingerprinting: `source.py`, `fingerprint.py`,
- taxonomy: `taxonomy.py`,
- detectors: `detectors.py` (contract + registry) and `checks/`,
- tools: `toolspec.py`,
- artefact templates: `templates/` and `artefacts.py`.

Shared with the other Rust-family packs (Solana, CosmWasm, ink!), not EVM:

- `audit_core.rust_wasm` (crate fingerprinting). Soroban consumes it; the module
  carries no Soroban-specific logic.
