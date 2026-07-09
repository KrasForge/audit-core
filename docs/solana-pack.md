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
| `solana-threat-model <program>` | Build the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `solana-exploit-gen <program>` | Turn findings into Anchor/TS exploit PoC stubs (`solana/exploits/*.ts`) and an `exploit-prep.json` manifest. |
| `solana-doctor` | Report which pack tools are available on PATH. |
| `solana-build <program>` | Build with `anchor build` / `cargo build-sbf`; capture IDL and `.so`. |
| `solana-cargo-audit <program>` | Run cargo-audit; fold RustSec advisories into findings. |
| `solana-sec3 <program>` | Run Sec3 X-ray; normalise findings onto the taxonomy. |
| `solana-soteria <program>` | Run Soteria; normalise findings onto the taxonomy. |
| `solana-trident-gen <program>` | Generate a Trident invariant-fuzz harness from the IDL. |
| `solana-dynamic <program> --tool anchor/trident` | Run dynamic analysis; ingest violations into `dynamic.json`. |
| `solana-taxonomy` | List the vulnerability taxonomy. |
| `solana-run <program>` | Run the whole pack pipeline in one command (see below). |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent, so a run never hard-fails on a missing dependency.

## Artefacts

Written under `<output>/solana/`:

- `scope.json` - protocol, cluster, program ids, in/out of scope.
- `fingerprint.json` - program id, instructions, accounts, types, PDAs,
  constraints, instruction/account discriminators, crate dependencies.
- `threat-model.json` - p2 threat model: actors, trust boundaries, invariants,
  environment assumptions (see below).
- `findings.json` - detector findings with per-severity counts.
- `exploit-prep.json` - p6 exploit-PoC candidates and the paths of the Anchor/TS
  stubs generated under `solana/exploits/` (see below).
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

## One-command run (`solana-run`)

`audit-core solana-run <program> [--idl PATH] [--output-dir DIR] [--skip-tools]`
runs the entire Solana pack pipeline over a program in a single invocation,
reusing the exact same underlying functions as the individual subcommands. In
order it:

1. initialises the `<output>/solana/` output tree (blank artefact templates),
2. fingerprints the program → `fingerprint.json`,
3. builds the p2 threat model → `threat-model.json`,
4. runs the static detectors → `findings.json`,
5. generates the p6 exploit-PoC stubs → `exploit-prep.json` (+ `solana/exploits/`),
6. runs the Kani prover from the p2 invariants → `kani.json` (+ `solana/kani/`),
7. bridges the findings into the engine → `p6_exploit_development/validated-findings.json`.

Each step is wrapped independently: a failure in one phase is logged and the
pipeline continues, so one command always produces the full artefact set it can.
The output directory is resolved the same way as every other command
(`<program>/audit-output` by default, overridable with `--output-dir`) and all
pack artefacts are written under `<output>/solana/`.

Tool-backed steps degrade gracefully: `--skip-tools` is on by default so the run
is source-only and never hard-fails on a missing binary (e.g. `cargo kani`); the
Kani harnesses are still written even when the prover is absent. On completion it
prints a summary: the artefacts written, finding counts by severity, and which
pack tools are available on PATH (as reported by `solana-doctor`).

## Threat modeling (p2)

`solana-threat-model <program>` produces `threat-model.json`, the Solana
manifestation of the EVM phase-2 threat-modeling outputs. It is seeded from the
fingerprint (the parsed `#[derive(Accounts)]` structs, instructions, PDAs, and
crates) plus a light raw-source scan, so it degrades gracefully on native
programs and needs no external tools. The artefact has four sections:

- **Actors** - the parties that hold privilege in the account model:
  transaction signers (one per `Signer` / `is_signer` slot), the fee payer,
  PDA authorities (recovered from `has_one` / constraint links), the program
  upgrade authority, and - when SPL / Token-2022 usage is detected - the mint
  and freeze authorities.
- **Trust boundaries** - external code / data the program trusts: CPI target
  program ids (`cpi-targets`, seeded from `Program<>` slots and `invoke`
  sites), sysvars, `remaining_accounts`, the SPL / Token-2022 token program,
  and Pyth / Switchboard oracle programs. Boundaries beyond `cpi-targets` are
  emitted only when the fingerprint / source shows the program crosses them.
- **Invariants** - the properties an exploit must break, each
  `{"id", "statement", "category", "severity"}` with the `category` a
  `solana/taxonomy.py` id and the `severity` taken from that category (single
  source of truth with the detector that would falsify it). The core set is
  lamport conservation across an instruction (`native-value-accounting`),
  account-owner integrity (`missing-owner-check`), discriminator / type
  soundness (`account-type-confusion`), PDA-derivation determinism
  (`pda-seed-handling`), no duplicate-mutable aliasing
  (`duplicate-mutable-accounts`), and vault supply = Σ balances
  (`vault-share-accounting`); oracle-freshness and Token-2022 invariants are
  added when those boundaries are present.
- **Assumptions** - the environment assumptions the invariants rely on (signer
  verification, owner checks, canonical bumps, and - conditionally - token
  program identity and oracle freshness).

This mirrors the EVM p2 `threat-model.json` shape so the same downstream triage
consumes both ecosystems.

## Exploit development (p6)

`solana-exploit-gen <program>` produces `exploit-prep.json`, the Solana
manifestation of the EVM phase-6 automated exploit prep (which turns findings
into Foundry test skeletons). It ingests the pack's detector findings and, for
each distinct taxonomy category present, emits a runnable **Anchor / TypeScript**
proof-of-concept test *stub* under `solana/exploits/`.

- **Findings source** - the `findings` array is read from
  `<output>/solana/findings.json` when that artefact exists, and otherwise
  recomputed by running the static detectors, so the step works standalone
  (`solana-detect` first is optional but recommended). A caller can also pass a
  findings list directly.
- **Candidates** - findings are collapsed to one candidate per category, keyed
  off the highest-severity instance; `findingCount` keeps the tally. Each
  candidate records its `id` (`SOL-EXP-NNN`), category/severity, the
  representative detector, source location and instruction, an exploit
  `classification`, and the relative `stub` path.
- **Stubs** - each stub is keyed off the finding category via a playbook table:
  e.g. `missing-signer-check` scaffolds a call to the guarded instruction
  *without* the required signer, and `vault-share-accounting` scaffolds the
  first-depositor / share-inflation sequence. Categories without a tailored
  playbook fall back to a generic scaffold seeded from the taxonomy summary, so
  every category yields a usable starting point. The stubs are deliberately not
  runnable end-to-end - they `assert.fail` until the clearly-marked `// TODO`
  fill-ins (state setup, attack steps, exploit assertion) are completed, exactly
  like the EVM PoC skeletons. A `solana-program-test` / LiteSVM harness can be
  dropped in the same directory for a Rust-side reproduction.

The `exploit-prep.json` payload carries fingerprint provenance
(`program` / `framework` / `programId`), the `harness` id (`anchor-ts`), the
candidate list, the `generated` stub paths, and per-severity `counts`.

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

## Formal verification — Kani (p5)

`audit-core solana-kani <program>` generates Kani proof harnesses from the p2
`threat-model.json` invariants into `solana/kani.json` (+ harnesses under
`solana/kani/`) via the shared `audit_core.rust_wasm.kani` generator. See
[rust-wasm-pack.md](rust-wasm-pack.md) for the full description.
