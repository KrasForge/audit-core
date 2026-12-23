# Ecosystem packs (non-EVM)

`audit-core`'s 11-phase pipeline is Solidity and EVM-native, but the framework is an
engine + packs design. When the target is not Solidity, an ecosystem pack
supplies the language-specific front half of the audit (fingerprint, threat-model,
detect, exploit-gen, dynamic and prove) and then hands its findings to the *reused*
p7 to p10 back half of severity, report, remediation and monitoring. Route to a pack
whenever the target is not EVM or Solidity, and keep `/audit` for Solidity.

The packs live in their own repository, `audit-packs`, and appear on the `audit-core` CLI once it is
installed next to audit-core. There are 12 packs, each self-contained and each
exposing a family of `<pack>-*` CLI subcommands:

| Pack | Prefix | Language / framework | Chain(s) |
|---|---|---|---|
| Solana / Anchor      | `solana-`    | Rust + Anchor              | Solana |
| Cairo / Starknet     | `cairo-`     | Cairo 1 (+ Cairo 0)        | Starknet |
| Move (Aptos + Sui)   | `move-`      | Move                       | Aptos, Sui |
| CosmWasm             | `cosmwasm-`  | Rust + CosmWasm            | Cosmos SDK chains |
| ink!                 | `ink-`       | Rust + ink!                | Substrate / Polkadot |
| Soroban / Stellar    | `soroban-`   | Rust + Soroban SDK         | Stellar |
| Arbitrum Stylus      | `stylus-`    | Rust + Stylus SDK          | Arbitrum (WASM) |
| Fuel / Sway          | `sway-`      | Sway                       | Fuel (FuelVM) |
| TON                  | `ton-`       | FunC + Tact                | TON |
| Cardano / Aiken      | `cardano-`   | Aiken                      | Cardano (Plutus / UTxO) |
| Rust to Wasm (generic)| `rust-wasm-` | Rust to Wasm              | any Rust/Wasm contract |
| Circom (ZK circuits) | `circom-`    | Circom                     | any chain (the circuit, not the verifier) |

## The engine + packs model

Every pack is built from the same seams, so all 11 share a **common verb vocabulary**.
Learn it once and it transfers across ecosystems.

| Verb | Phase | What it does |
|---|---|---|
| `<pack>-doctor`        | none | Report which pack toolchains are installed on `PATH` (run first) |
| `<pack>-init`          | none | Scaffold the pack's `audit-output/<pack>/` artefact tree |
| `<pack>-fingerprint`   | p1 | Parse the interface (IDL/ABI/schema/spec/…), entry points, program identifiers, writes `fingerprint.json` |
| `<pack>-threat-model`  | p2 | Pack vuln taxonomy + actors, trust boundaries, invariants, writes `threat-model.json` |
| `<pack>-detect`        | p3/p4 | Run the pack's own source detectors, writes `findings.json` |
| `<pack>-exploit-gen`   | p6 | Emit PoC/exploit scaffolds for the flagged findings, writes `exploit-prep.json` |
| `<pack>-<dynamic>`     | p5 | Run the pack's dynamic layer (fuzz / scenario / sandbox tests) |
| `<pack>-<prove>`       | p5 | Discharge the p2 invariants (Kani BMC, Move Prover, or property harnesses) |
| `<pack>-taxonomy`      | none | List the pack's vulnerability taxonomy |
| `<pack>-run`           | 1–6 | One-command pipeline: fingerprint, then threat-model, then detect, then exploit-gen, then prove, then bridge |
| `<pack>-build`         | none | Build the target with its native toolchain (`anchor`, `scarb`, `forc`, `aiken`, …) |

On top of that core, each pack registers wrapped external tools as their own verbs,
such as `solana-sec3`, `cairo-caracal` and `ton-misti`, plus any pack-specific interface
parser (`soroban-spec`, `stylus-abi`, `cardano-blueprint`, …). The pack surface is
about 14 verbs per pack, roughly 150 across all 11.

Two invariants hold everywhere:

- **Graceful degradation is the contract.** Every wrapped binary is optional. A missing
  tool yields a structured `skipped` or `ran:false` result with a reason, never a crash,
  and `<pack>-doctor` tells you up front what will run and what will degrade.
- **Findings bridge into the shared pipeline.** Each pack's `detect` writes a flat
  `<pack>/findings.json`, and `pack_bridge` normalises it into the engine's
  `validated-findings.json` shape. Pack findings therefore flow unchanged through p7
  severity, p8 report, p9 remediation and p10 monitoring. See
  [below](#how-pack_bridge-feeds-the-shared-pipeline).

The framework makes **no generative-model calls**. As with the EVM pipeline, *you* (Claude Code)
sequence the pack verbs and interpret the artefacts.

## Capability matrix

Rows are the 12 packs. Columns are the analysis capabilities beyond the `init`, `build`,
`doctor` and `taxonomy` plumbing. Legend: **✓** real or present, **~** thin (a scaffold or stub), **none** absent. Detector counts are the number of registered source
detectors, verified against each pack's detector registry and equal to its taxonomy size.

| Pack | Finger­print | Own detectors | External SAST wrapped | Threat model | Exploit-gen | Dynamic | Fuzz-gen | Prove / formal |
|---|:--:|:--:|---|:--:|:--:|---|:--:|---|
| **solana**   | ✓ (IDL)       | **26** | `sec3` (X-ray) + `soteria` | ✓ | ✓ | `solana-dynamic` (anchor/Trident) | `trident-gen` | ✓ Kani (BMC) |
| **cairo**    | ✓ (ABI)       | **23** | `caracal` + `amarna` | ✓ | ✓ | `cairo-dynamic` (snforge) | `snforge-gen` | ✓ `cairo-prove` (snforge property) |
| **move**     | ✓ (modules)   | **23** | `move-analyzer` | ✓ | ✓ | `move-fuzz` (test harness) | `fuzz-gen` | ✓ Move Prover (`move-prove` / `move-prover`) |
| **cosmwasm** | ✓ (schema)    | **23** | `cosmwasm-check` | ✓ | ✓ | `cosmwasm-multitest` (cw-multi-test) | `multitest-gen` | ✓ Kani (BMC) |
| **ink**      | ✓ (metadata)  | **24** | `scout` (cargo-scout-audit) | ✓ | ✓ | `ink-drink` (drink!) | `drink-gen` | ✓ Kani (BMC) |
| **soroban**  | ✓ (spec)      | **24** | `scout` | ✓ | ✓ | `soroban-dynamic` (cargo test/fuzz) | `fuzz-gen` | ✓ Kani (BMC) |
| **stylus**   | ✓ (ABI)       | **24** | `clippy` | ✓ | ✓ | `stylus-dynamic` (cargo test) | `fuzz-gen` | ✓ Kani (BMC) |
| **sway**     | ✓ (ABI)       | **24** | **none** | ✓ | ✓ | `sway-dynamic` (forc test) | **none** | ~ stub (property `#[test]`) |
| **ton**      | ✓ (ABI)       | **24** | `misti` | ✓ | ✓ | `ton-dynamic` (@ton/sandbox) | `sandbox-gen` | **absent** |
| **cardano**  | ✓ (blueprint) | **23** | `aiken check` † | ✓ | ✓ | `cardano-dynamic` (aiken test) | `fuzz-gen` | ~ `cardano-prove` (aiken test scaffold) |
| **rust_wasm**| ✓ (crates)    | **22** | `clippy` | ✓ | ✓ | `rust-wasm-dynamic` (cargo test) | `fuzz-gen` | ✓ Kani (BMC) |
| **circom**   | ✓ (templates) | **5** | `circomspect` | ✓ | ~ scaffold (witness forgery) | **none** | **none** | ~ `circom-prove` (compile + ceremony verify) |

Reading the columns:

- **Fingerprint / threat-model / exploit-gen** are **✓ across the board.** Every pack
  parses its interface artefact, derives a taxonomy-driven threat model, and emits PoC
  scaffolds.
- **External SAST wrapped** names the *source-level security analyzer* each pack drives.
  `sec3` and `soteria` (Solana), `caracal` and `amarna` (Cairo), `move-analyzer` (Move),
  `cosmwasm-check` (CosmWasm), `scout` (ink! and Soroban), `clippy` (Stylus and rust_wasm),
  and `misti` (TON) all inspect the contract source. † `aiken check` (Cardano)
  type-checks and runs the project's own tests. It is not a dedicated security analyzer,
  just the closest wrappable tool. **Sway has no source-level security analyzer to wrap at
  all.** Separately, most Rust-family packs also run `cargo-audit`, which covers dependency
  advisories rather than source SAST. TON runs `npm audit` over its Blueprint and
  TypeScript harness, and Cairo, Move and Cardano have no Cargo analogue.
- **Prove / formal** splits three ways. The Rust-family packs (Solana, CosmWasm, ink!,
  Soroban, Stylus and rust_wasm) drive Kani bounded model checking. Move drives the
  real Move Prover, and Cairo compiles the p2 invariants into snforge property
  harnesses. Sway and Cardano emit property-`test` scaffolds, which are honest
  substitutes rather than machine-checked proofs; Sway's is the thinnest, at `assert(true)`
  placeholders. **TON has no prove or formal step at all.**
- **Sway is the thinnest pack**: no external SAST, no fuzz-gen harness generator, and only a
  stub prover. **TON is the only pack with no prove step.**

## Per-pack reference

### solana: Rust + Anchor (Solana)

- **Interface:** the Anchor IDL (`idl.py`), consumed by `solana-fingerprint --idl` and by
  the Trident harness generator. It falls back to a source scan when no IDL is present.
- **Detectors (26):** the richest set. The Solana and Anchor-native lanes cover missing
  signer and owner checks, account cosplay, arbitrary CPI, PDA-seed issues,
  `remaining_accounts` abuse, duplicate mutable accounts, sysvar spoofing and rent revival,
  alongside the shared value and accounting lanes.
- **Wrapped tools:** `solana-sec3` (Sec3 X-ray) and `solana-soteria` (Soteria), which are two
  real source-level analyzers, plus `solana-cargo-audit` and `solana-build` (`anchor build`
  or `cargo-build-sbf`).
- **Dynamic / prove:** `solana-trident-gen` emits a Trident invariant-fuzz harness from the
  IDL, `solana-dynamic` runs `anchor test` or Trident, and `solana-kani` proves the p2
  invariants through Kani BMC.
- **Gaps:** none notable. This is the flagship pack.

### cairo: Cairo 1 / Starknet (also Cairo 0)

- **Interface:** Starknet ABI (`abi.py`), parsed inside `cairo-fingerprint`.
- **Detectors (23):** felt overflow and field-prime wrap, `l1_handler` auth, L1-to-L2 message
  replay, storage-var collision on upgrade, unchecked syscalls, library-call risk, and the
  account-abstraction and reentrancy-callback lanes.
- **Wrapped tools:** `cairo-caracal` (Caracal, Cairo 1 and Starknet) and `cairo-amarna`
  (Amarna, Cairo 0), which are two real source analyzers, plus `cairo-build` (`scarb`).
  There is no `cargo-audit`, because Cairo is not Rust.
- **Dynamic / prove:** `cairo-snforge-gen` generates a Starknet-Foundry harness,
  `cairo-dynamic` runs `snforge`, and `cairo-prove` compiles each invariant into an snforge
  `#[test]` or `#[fuzzer]` property. That is bounded property verification, with "a formal
  backend tomorrow".

### move: Move (Aptos + Sui)

- **Interface:** none. `move-fingerprint` parses modules, structs and abilities directly,
  because there is no ABI or IDL artefact.
- **Detectors (23):** capability leaks, witness and `sui` ownership confusion, generic-type
  confusion, resource leaks, public-entry exposure and randomness, plus the shared value
  lanes. It covers both Aptos Move and Sui Move.
- **Wrapped tools:** `move-analyze` (move-analyzer language-server diagnostics) and
  `move-build` (`aptos` or `sui`).
- **Dynamic / prove:** `move-fuzz-gen` and `move-fuzz` drive the Move test harness, and there
  are **two real formal-verification verbs**: `move-prove` (standalone `move prove`) and
  `move-prover` (`aptos move prove`, with invariant-driven harnesses from the p2 model).
  This is the only pack wrapping a production formal prover rather than BMC.

### cosmwasm: Rust + CosmWasm (Cosmos SDK)

- **Interface:** JSON message schema (`schema.py`), parsed in `cosmwasm-fingerprint`.
- **Detectors (23):** `submsg`/reply reentrancy, IBC handling, migrate/admin auth, unbounded
  iteration, unchecked address, funds accounting, plus shared lanes.
- **Wrapped tools:** `cosmwasm-check` (validates the compiled Wasm is a deployable CosmWasm
  contract, the source-integrity analyzer); `cosmwasm-cargo-audit`; `cosmwasm-build`
  (`cargo` targeting wasm32).
- **Dynamic / prove:** `cosmwasm-multitest-gen` + `cosmwasm-multitest` (cw-multi-test scenario/
  invariant tests via `cargo test`); `cosmwasm-kani` (Kani BMC).

### ink: Rust + ink! (Substrate / Polkadot)

- **Interface:** contract metadata (`metadata.py`), parsed in `ink-fingerprint`.
- **Detectors (24):** `allow_reentry` misuse, caller authorization, external-call ordering,
  storage exhaustion, division-by-zero, weak randomness, zero-address, plus shared lanes.
- **Wrapped tools:** `ink-scout` (Scout / `cargo-scout-audit`, the ink! source analyzer);
  `ink-cargo-audit`; `ink-build` (`cargo-contract`).
- **Dynamic / prove:** `ink-drink-gen` + `ink-drink` (drink! scenario/invariant tests via
  `cargo test`); `ink-kani` (Kani BMC).

### soroban: Rust + Soroban SDK (Stellar)

- **Interface:** contract spec extracted from the Wasm `contractspecv0` section, exposed as a
  dedicated `soroban-spec` verb and used by fingerprint.
- **Detectors (24):** missing `require_auth`, storage-TTL / temporary-storage / storage-growth
  hazards, unsafe cross-contract calls, unsafe storage keys, precision loss, plus shared lanes.
- **Wrapped tools:** `soroban-scout` (Scout); `soroban-cargo-audit`; `soroban-build`
  (`cargo` / `stellar` CLI).
- **Dynamic / prove:** `soroban-fuzz-gen` + `soroban-dynamic`; `soroban-kani` (Kani BMC).

### stylus: Rust + Stylus SDK (Arbitrum, WASM)

- **Interface:** exported Ethereum ABI via `cargo stylus export-abi --json`, dedicated
  `stylus-abi` verb.
- **Detectors (24):** `msg_value` in non-payable, reentrancy (incl. `#[reentrant]` flag),
  storage-layout collision, unchecked interop calls, storage growth, precision loss, plus
  shared lanes.
- **Wrapped tools:** `stylus-clippy` (Clippy lints); `stylus-cargo-audit`; `stylus-build`
  (`cargo` / `cargo-stylus`).
- **Dynamic / prove:** `stylus-fuzz-gen` + `stylus-dynamic` (cargo test); `stylus-kani`
  (Kani BMC).

### sway: Sway (Fuel / FuelVM)

- **Interface:** forc ABI JSON (exported functions + types), dedicated `sway-abi` verb.
- **Detectors (24):** predicate auth, missing `#[storage]` attribute, unchecked `msg_asset`,
  unchecked transfer, storage growth, precision loss, plus shared lanes.
- **Wrapped tools:** no source-level security analyzer (none mature enough to wrap);
  `sway-build` (`forc build`), `forc test` for in-language unit tests, and `cargo-audit` only
  over the companion `fuels-rs` Rust test harness.
- **Dynamic / prove:** `sway-dynamic` runs `forc test`; no fuzz-gen; `sway-prove` is a
  stub. It emits one property `#[test]` per p2 invariant with an `assert(true)`
  placeholder to fill in (there is no formal prover for Sway).
- **This is the thinnest pack:** no SAST, no fuzz-gen, stub prover. It leans on its 24 custom
  detectors plus the derived property harnesses.

### ton: FunC + Tact (TON)

- **Interface:** Tact ABI (receivers + getters + message types), dedicated `ton-abi` verb.
- **Detectors (24):** missing bounce handling, improper message mode, `seqno` replay, unchecked
  sender / return, plus shared lanes, TON's actor/message model.
- **Wrapped tools:** `ton-misti` (Misti, the TON/Tact source analyzer, the one real SAST);
  `ton-build` (`func` + `fift`, or `tact`); dependency advisories via `npm audit` over the
  Blueprint project's `package.json` (TON is not Rust, so no `cargo-audit`).
- **Dynamic / prove:** `ton-sandbox-gen` + `ton-dynamic` drive `@ton/sandbox` (Blueprint)
  tests; **`ton` is the only pack with no prove/formal verb.**

### cardano: Aiken (Cardano / Plutus / UTxO)

- **Interface:** CIP-57 `plutus.json` blueprint (validators + schemas), dedicated
  `cardano-blueprint` verb.
- **Detectors (23):** UTxO-model-specific, double satisfaction, missing datum/signer/value
  checks, value-conservation, redeemer/datum confusion, reference-input trust, unbounded datum
  / validity range, unchecked mint, staking control.
- **Wrapped tools:** `aiken check` (type-check + the project's own test suite. Cardano has no
  Cargo/rustc analogue, so this is the closest wrappable tool, not a security SAST);
  `cardano-build` (`aiken build`).
- **Dynamic / prove:** `cardano-fuzz-gen` + `cardano-dynamic` (aiken tests); `cardano-prove`
  emits Aiken `test` property harnesses that run under `aiken check` (property scaffold, not a
  machine-checked proof).

### circom: Circom ZK circuits

- **Not a chain pack.** Every other pack targets a smart-contract language. This one targets the
  **circuit** — the constraint system a proof is checked against — which has no calls, no state,
  no ordering and no external world. It shares none of the DeFi check vocabulary: reentrancy,
  oracles, vault shares and MEV have no meaning here.
- **Interface:** the circuit itself. There is no IDL or ABI, so `circom-fingerprint` recovers the
  interface from source — every `template`, its `signal input` / `signal output` declarations, the
  `component main {public [...]}` entry point, the include graph, and the ceremony artefacts
  (`*.zkey` / `*.ptau` / `*.r1cs`) sitting in the tree.
- **Detectors (5):** the five constraint shapes, defined once here and run by both
  `circom-detect` and the p3 `circom_scan` detector (which maps them onto its
  `circom-*` shape ids through `circom.taxonomy.SCAN_SHAPES`). Two are what circomspect
  structurally does not do: `assert()` standing in for a constraint (it has no such pass), and
  public-input binding (it never reads the `component main` public list, so it cannot tell an
  unused private intermediate from an unbound public input). The other three — an unconstrained
  `<--`, a comparator input with no range check, a division by an unproven-non-zero divisor —
  are the toolchain-free floor under circomspect's own dataflow passes. They are statement-scoped
  pattern checks written to err towards silence, and when circomspect analysed the whole corpus
  its findings supersede them in `findings.json` rather than being filed twice. The circomlib
  primitives produce no finding from any of the five.
- **Wrapped tools:** `circomspect` for detection, `circom` + `snarkjs` for `circom-prove`. All
  three are optional and each degrades with a `skippedReason`.
- **Dynamic / prove:** no fuzzing — a circuit has no transaction sequence to fuzz. `circom-prove`
  compiles the circuit and verifies the ceremony transcript; a toolchain failure is reported as
  unknown, never as a failed ceremony.
- **Exploit-gen is a scaffold, not a PoC.** An exploit against a circuit is a *witness*: values
  satisfying every constraint while the statement is false. Producing one needs the circuit's own
  input format and the ceremony proving key, so the scaffold is marked `runnable: false` with
  what it is blocked on. Phase 6's rule stands — an unreproduced PoC is an unproven candidate.
- **Relationship to the EVM path.** The pack audits the circuit; `precompile_crypto_scan`,
  `fiat_shamir_scan` and `zk_provenance` audit the Solidity verifier that consumes its proofs.
  A protocol shipping both wants both.

### rust_wasm: generic Rust to Wasm

Both a **shared base** and a **standalone pack**. It factors out cargo build orchestration,
`cargo-audit`, Clippy SAST, and Kani for the Rust-family packs (Solana, CosmWasm, ink!,
Soroban, Stylus), **and** exposes its own `rust-wasm-*` surface for generic Rust-to-Wasm
contracts outside those ecosystems.

- **Interface:** none. `rust-wasm-fingerprint` parses the Rust crates directly.
- **Detectors (22):** the shared/base lanes, access control, arithmetic/overflow,
  reentrancy, `unsafe` code, unchecked calls, oracle/vault/value lanes.
- **Wrapped tools:** `rust-wasm-clippy`, `rust-wasm-cargo-audit`, `rust-wasm-build` (`cargo`).
- **Dynamic / prove:** `rust-wasm-fuzz-gen` + `rust-wasm-dynamic` (cargo test); `rust-wasm-kani`
  (Kani BMC).

## Running a pack audit

The pack steps are CLI subcommands (`audit-core <pack>-<verb> <repo>`), not MCP tools. If
the `audit-core` console script is not on `PATH`, use the module form:
`PYTHONPATH=src python3 -m audit_core.cli <pack>-<verb> <repo>`.

1. **`<pack>-doctor`** checks which toolchains are installed and sets expectations for what runs
   vs. degrades. Run it first.
2. **`<pack>-fingerprint`** parses the interface (IDL/ABI/schema/spec/blueprint), entry points,
   program identifiers, writes `audit-output/<pack>/fingerprint.json`.
3. **`<pack>-threat-model`** builds the pack taxonomy + threat model for this target, writes
   `threat-model.json`.
4. **`<pack>-detect`** runs the pack's source detectors, writes `audit-output/<pack>/findings.json`.
   (Run the wrapped SAST verbs too where available: `solana-sec3`/`-soteria`,
   `cairo-caracal`/`-amarna`, `ink-scout`, `ton-misti`, …)
5. **`<pack>-exploit-gen`** emits PoC scaffolds, writes `exploit-prep.json`. Add the pack's dynamic /
   prove verbs where supported (`<pack>-dynamic` or `-fuzz`/`-multitest`/`-drink`,
   `<pack>-fuzz-gen`/`-trident-gen`/`-snforge-gen`/`-sandbox-gen`, and `<pack>-kani`/`-prove`).

Or run the whole front half in one command: `<pack>-run <repo>` executes fingerprint, then
threat-model, then detect, then exploit-gen, then prove, and bridges the result in one shot
(source-only by default; degrades gracefully when a binary is absent).

### How pack_bridge feeds the shared pipeline

`pack_bridge` (an MCP tool; also the `pack-bridge` CLI subcommand, and folded into every
`<pack>-run`) is a pure, pack-agnostic normaliser. It reads `audit-output/<pack>/findings.json`
(the flat `detector`/`category`/`severity`/`confidence`/`message`/`file`/`line` records every
pack shares) and folds them into `p6_exploit_development/validated-findings.json`, the shape the
p7 severity phase ingests:

- **Severity fidelity**: each pack finding is mapped to an engine `classification` *within the
  same severity tier*, refined by category keywords, so the pack severity survives into p7's
  automated prep. The original pack `severity`, `category`, `confidence`, `detector`, and `pack`
  are preserved verbatim as provenance and ride all the way into the report.
- **No fabricated PoC**: bridged static-detector findings legitimately start with no
  proof-of-concept, so the bridge emits none (p7 re-scores confidence from evidence).

```
pack_bridge(pack="cairo", repo="./target")   # → p6_exploit_development/validated-findings.json
        → /severity   (p7 calibration, severity-analyst)
        → /report     (p8, report-writer)
        → /remediate  (p9)  → /monitor (p10)
```

From p7 onward the flow is identical to an EVM audit. The packs reuse the whole
severity, report, remediation, monitoring back half unchanged. In Claude Code the entire
sequence is one command: `/pack-audit <ecosystem> <repo>` (e.g. `/pack-audit cairo ./my-repo`).

Notes:

- **Output lives under `audit-output/<pack>/`** (`solana`, `cairo`, `move`, `cosmwasm`, `ink`,
  `soroban`, `stylus`, `sway`, `ton`, `cardano`, `rust_wasm`), then the shared `p6…`/`p7…`/`p8…`
  trees once bridged.
- **Graceful degradation is the contract**. A skipped tool (`ran:false` + `skippedReason`) is
  normal, not a failure. Surface it and keep going.
- **The signature-level `skeleton`** (p1) covers the brace-based packs (Rust, Cairo, Move, Sway,
  Aiken, TON FunC + Tact, Circom), so you can orient on a non-EVM target the same way you would on
  Solidity. Read the control surface before the full source.
