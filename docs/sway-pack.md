# Fuel Sway pack

The Sway pack brings the audit methodology to Fuel's Sway smart contracts:
a Rust/Solidity-inspired language compiled to the FuelVM. It is a
self-contained module tree under `src/audit_core/sway/` that supplies its own
fingerprinting, taxonomy, detector registry, tool doctor, and artefact
templates. Unlike its closest siblings (`stylus`, `soroban`), Sway is not
Rust: its ABI (`abi Name { ... }`), storage
(`storage { ... }` + `storage.x.read()`/`.write()`), and forwarded-coin model
(`msg_amount()`/`msg_asset_id()`) are FuelVM-native concepts with no direct
Cargo/rustc analogue, so `source.py` recovers them directly rather than reusing
the Rust-family parser. The pack does reuse the shared Rust-family helpers in
`audit_core.rust_wasm` (the generic unchecked-arithmetic scan and the
`integrations` build/cargo-audit wrappers, which drive the companion
`fuels-rs` Rust test harness a `forc new --with-tests` project scaffolds). It
is deliberately seamed from the EVM phases so it can later move behind the
domain-pack interface without a rewrite (see `domain-pack-architecture.md`).

The pack fingerprints, builds a p2 threat model, runs the static detector
suite, and generates exploit-PoC scaffolds. The concrete detectors reason over
the parsed ABI-method / predicate-script model (see the Detectors section
below).

## Supported inputs

- A Sway program directory (contract, predicate, script, or library). The
  source scan recognises the program's declared kind (`contract;` /
  `predicate;` / `script;` / `library;`), `abi Name { ... }` interfaces,
  `impl Trait for Contract { fn ... }` blocks and the methods they implement
  (including their `#[storage(read)]`/`#[storage(write)]`/`#[payable]`
  attributes), `storage { ... }` and `configurable { ... }` blocks, and a
  predicate/script's top-level `fn main()`.
- No external tools are required; the fingerprint degrades gracefully on a
  non-Sway directory to a partial artefact.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `sway-init [output]` | Scaffold the `sway/` output tree with blank artefact templates. |
| `sway-fingerprint <program>` | Scan source into `fingerprint.json` (program kind, ABI methods with payability/storage flags + best-effort selectors, storage/configurable fields, upgradeability, Forc.toml deps). |
| `sway-doctor` | Report which pack tools (`forc`, `forc-build`, `forc-test`, `cargo-audit`) are available on PATH (`--json`). |
| `sway-build <program>` | Build the companion Rust test-harness crate (`cargo build`) into `build.json` (skips gracefully without cargo). |
| `sway-detect <program>` | Run the static detectors into `findings.json`. |
| `sway-threat-model <program>` | Build the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `sway-exploit-gen <program>` | Generate p6 exploit-PoC scaffolds from `findings.json` into `exploit-prep.json` (+ Sway `#[test]` stubs under `exploits/`). |
| `sway-run <program>` | One-command pipeline that runs every stage and writes all artefacts under `sway/`. |
| `sway-taxonomy` | List the vulnerability taxonomy (`--json` for JSON). |

`sway-detect` accepts `--output-dir` (default `<program>/audit-output`) and
writes `findings.json` with `findings`, `detectorsRun`, `toolsRun`, and
severity `counts`.

## Artefacts

Written under `<output>/sway/`:

- `fingerprint.json` — whether Sway program markers were found, the declared
  `programKind` (contract/predicate/script/library), `abis`, `storageFields`,
  `configurable` field names, the exported ABI methods (each with
  `isPayable`/`storageRead`/`storageWrite` and, when every parameter type maps
  to a known primitive, a best-effort `selector` via `sha256`), an
  `upgradeable` signal, cross-contract call count, and `Forc.toml`/`Cargo.toml`
  dependency versions (`swayStdVersion`, `fuelsSdkVersion`).
- `build.json` — the companion Rust test-harness `cargo build` result (reuses
  the rust_wasm build wrapper; the Sway program itself is not built through
  cargo).
- `cargo-audit.json` — RustSec advisories over the companion `fuels-rs` test
  harness dependencies (reuses the rust_wasm cargo-audit wrapper).
- `findings.json` — detector findings with per-severity counts (`findings`,
  `detectorsRun`, `toolsRun`, `counts`).
- `threat-model.json` — actors, trust boundaries, invariants, assumptions (see
  the Threat modeling section).
- `exploit-prep.json` — the p6 exploit-PoC index (`candidates`, per-severity
  `counts`, `scaffoldsGenerated`, `exploitsDir`), with the generated Sway
  `#[test]` stubs under `exploits/`.

## One-command run (`sway-run`)

`sway-run <program>` chains the individual stages into a single invocation so
a whole pack audit can be produced with one command. It runs, in order:

1. **init** — scaffold the blank artefact templates into `<out>/sway/` (via
   `init_sway_output`).
2. **fingerprint** (p1) — `run_fingerprint`, writing `fingerprint.json`.
3. **threat-model** (p2) — `run_threat_model`, writing `threat-model.json`.
4. **detect** (findings) — the detector source scan (`run_findings`), writing
   `findings.json`.
5. **build** — `run_build` reports the companion Rust test harness; tool
   invocation is **skipped by default** for a fast run and degrades
   gracefully without cargo.
6. **cargo-audit** — `run_cargo_audit` folds RustSec advisories over the
   companion harness dependencies into `cargo-audit.json` (skipped by
   default).
7. **exploit-gen** (p6) — `run_exploit_gen`, writing `exploit-prep.json` (+
   Sway `#[test]` stubs under `sway/exploits/`).
8. **bridge** — folds `findings.json` through
   `audit_core.pack_bridge.bridge_findings` into a `validated-findings.json`
   compatible with the engine's p7 severity-triage seam.

Each step is isolated: a failure is logged to stderr and the pipeline continues
to the next stage. All artefacts land under `<output_dir>/sway/`
(`--output-dir` defaults to `<program>/audit-output`). A machine-readable
`run-summary.json` is written (and echoed to stdout) with the artefacts
produced, finding counts by severity, and any per-step errors.

```
audit-core sway-run ./contract --output-dir ./audit-output
```

## Threat modeling (p2)

`sway-threat-model <program>` runs `run_threat_model()`
(`src/audit_core/sway/threat_model.py`) and writes `sway/threat-model.json`
(default `<program>/audit-output`, override with `--output-dir`). Like the
detectors, the model is heuristic: it is seeded from the recovered ABI-method
model in `source.py` and every "present"/evidence signal is a lead, not
ground truth.

The output has four sections, each tied back to the pack taxonomy so it
carries the same stable category ids the detectors emit:

- **`actors`** — who can act on the program: the exported ABI-method caller
  (untrusted, `access-control`), the contract owner/admin (`access-control`),
  and the upgrade/proxy authority (`upgrade-authority`, since FuelVM contracts
  have no automatic upgradeability). Each lists the relevant `powers`.
- **`trustBoundaries`** — where control/data crosses into attacker-influenced
  territory: the `msg`/`tx` host environment (`input-validation`),
  cross-contract `abi()` calls (`reentrancy`), the manually-implemented
  upgrade/proxy path (`upgrade-authority`), external SRC-20 token interfaces
  (`token-compatibility`), and the `#[storage(read/write)]` attribute surface
  (`missing-storage-attr`). Each carries a `present` flag and source
  `evidence`.
- **`invariants`** — native-value conservation (`native-value-accounting`),
  state-mutation ordering vs. external calls (`reentrancy`), arithmetic bounds
  (`unchecked-arithmetic`), bounded iteration (`dos-griefing`),
  storage-attribute/body consistency (`missing-storage-attr`), and forwarded
  asset-id validation (`unchecked-msg-asset`). Severity and rationale are
  reused from the taxonomy.
- **`assumptions`** — environmental assumptions (checked amount arithmetic,
  attacker-influenced host/msg inputs, ungated exported methods, and, for
  predicate programs, a signature/owner check in `main()`) with a best-effort
  `enforcedInCode` flag.

## Exploit development (p6)

`sway-exploit-gen <program>` runs `run_exploit_gen()`
(`src/audit_core/sway/exploit.py`), the Sway analogue of the EVM phase 6
automated exploit prep. It reads the pack `findings.json` and, for every
finding, emits a **generic Sway `#[test]` stub** (run via `forc test`) that
calls the vulnerable ABI method and asserts the exploit for the finding's
taxonomy category — a missing caller check for `access-control`, an
unauthorized spend for `predicate-auth`, payment accepted in the wrong asset
for `unchecked-msg-asset`, and so on. Every stub compiles and *fails* as
shipped (via a placeholder `assert(false);`) so an unfilled PoC never reads as
proven.

The command writes:

- `sway/exploit-prep.json` — the payload (`candidates`, severity `counts`,
  `scaffoldsGenerated`, `exploitsDir`). Each candidate carries its `id`
  (`EXP-NNN`), taxonomy `category`/`categoryTitle`/`severity`, the source
  `detector`/`file`/`line`/`entrypoint`, the exploit `hypothesis`, the impact
  `assertion`, and the `scaffoldPath`.
- `sway/exploits/exploit_NNN_<category>.sw` — one Sway `#[test]` stub per
  finding.

Output goes under `<program>/audit-output` by default; override with
`--output-dir`. Like the rest of the pack the generation is heuristic: the
stubs are scaffolds, not working exploits.

## Taxonomy and detectors

Detectors emit findings tagged with a stable taxonomy category id
(`sway.<category>`). Each detector is heuristic (regex / light structural scan
over the recovered methods) and treats hits as leads. The first block brings
the pack to parity with the common Rust-family detector core (shared with the
rust_wasm/Stylus/Soroban packs); the second block is Sway-specific; the third
block (`weak-randomness`, `precision-loss`, `storage-growth`, `zero-address`,
`division-by-zero`) ports the broadly-applicable concepts the rust_wasm pack
added in #732, adapted to Sway's own idiom (`std::block::height()`/
`std::block::timestamp()`, `storage.x.push(...)`, `Identity`/`ZERO_B256`,
FuelVM's integer-division trap).

| Category | Detector |
|---|---|
| access-control | flags a state-mutating exported ABI method with no caller/owner check |
| input-validation | flags an amount-like exported parameter used/stored without a zero/range check |
| oracle-validation | flags an oracle/price read with no staleness/confidence check |
| signature-safety | flags a signature recovered/verified without nonce/domain/deadline binding |
| upgrade-authority | flags a manually-implemented upgrade/proxy-admin entrypoint with no owner gate |
| token-compatibility | flags hardcoded asset decimals instead of reading `decimals()` |
| unchecked-arithmetic | flags unguarded amount arithmetic (shared overflow scan) |
| dos-griefing | flags an unbounded loop over caller-supplied input |
| mev-ordering | flags a swap with no min-output/slippage bound or deadline |
| governance-flashloan | flags voting power read from a spot balance, not a snapshot/lock |
| native-value-accounting | flags a contract that accepts forwarded coins with no withdrawal path |
| rounding-direction | flags amount division with no explicit rounding direction |
| vault-share-accounting | flags shares derived from a raw balance (inflation attack) |
| emergency-pause | flags a fund-moving contract with no pause/guardian mechanism |
| reentrancy | flags a storage write after an `abi()` cross-contract call |
| missing-storage-attr | flags a function that writes storage but is not attributed `#[storage(write)]` |
| unchecked-msg-asset | flags a function that reads `msg_amount()` without checking `msg_asset_id()` |
| predicate-auth | flags a predicate `main()` with no signature/owner/`b256` check |
| unchecked-transfer | flags a `transfer`/`force_transfer_to_contract` call with no precondition check |
| weak-randomness | flags a randomness-driven decision seeded from a block-level value with no VRF/commit-reveal |
| precision-loss | flags a truncating `as uN` cast on an amount-like value with no checked conversion |
| storage-growth | flags a `StorageVec` grown by one caller-controlled element per call with no size cap |
| zero-address | flags a caller-supplied value written into an owner/admin/... storage slot with no zero-identity check |
| division-by-zero | flags amount-like division with no non-zero guard on the denominator |

### Detector table

| Detector id | Category | Severity | Flags |
|---|---|---|---|
| `sway.access-control` | access-control | high | An exported ABI method that mutates storage with no caller/owner authorization check. |
| `sway.input-validation` | input-validation | medium | An amount-like exported parameter used to mutate storage with no zero/range validation. |
| `sway.oracle-validation` | oracle-validation | high | An oracle/price read (`get_price`, ...) with no staleness/confidence check. |
| `sway.signature-safety` | signature-safety | high | A signature recovery/verification (`ec_recover_address`, ...) with no nonce/domain/deadline binding. |
| `sway.upgrade-authority` | upgrade-authority | high | An upgrade/proxy-admin-shaped method (`upgrade_to`, `set_implementation`, ...) with no owner/governance check. |
| `sway.token-compatibility` | token-compatibility | medium | Hardcoded `pow(n)` / large all-zero literal scaling instead of a dynamic `.decimals()` read. |
| `sway.unchecked-arithmetic` | unchecked-arithmetic | medium | Raw `+`/`-`/`*` on amount-like values without `checked_`/`saturating_` math. |
| `sway.dos-griefing` | dos-griefing | medium | A `for`/`while`/`.iter()` loop with no `.len()`/`.take()`/limit bound. |
| `sway.mev-ordering` | mev-ordering | medium | A swap-shaped method (`swap`/`trade`/`exchange`) with no `min_out`/slippage bound or deadline. |
| `sway.governance-flashloan` | governance-flashloan | high | A vote-shaped method deriving power from a spot balance read with no snapshot/lock. |
| `sway.native-value-accounting` | native-value-accounting | high | A `#[payable]` method (or `msg_amount()` read) with no withdrawal path anywhere in the program. |
| `sway.rounding-direction` | rounding-direction | medium | Amount-like `/` division with no `mul_div`/rounding correction. |
| `sway.vault-share-accounting` | vault-share-accounting | high | Share math reading a raw `balance_of(...)`/`this_balance(...)` with no first-deposit guard. |
| `sway.emergency-pause` | emergency-pause | medium | A fund-moving method (`transfer(`, `force_transfer_to_contract(`, ...) with no pause/guardian marker anywhere in the source. |
| `sway.reentrancy` | reentrancy | high | A storage write (`storage.x.write`/`.insert`/`.push`) following an `abi()`/`transfer` call in the same method. |
| `sway.missing-storage-attr` | missing-storage-attr | medium | A function body writes storage (`storage.x.write(...)`, `.insert(...)`, ...) but is not attributed `#[storage(write)]`. |
| `sway.unchecked-msg-asset` | unchecked-msg-asset | high | A function reads `msg_amount()` with no `msg_asset_id()` reference anywhere in the body. |
| `sway.predicate-auth` | predicate-auth | high | A predicate `main()` with no `ec_recover`/`B512`/`b256`/`owner`/`signature` reference. |
| `sway.unchecked-transfer` | unchecked-transfer | medium | A `transfer(`/`force_transfer_to_contract(` call with no `require()`/`assert()` earlier in the function. |
| `sway.weak-randomness` | weak-randomness | high | A randomness-driven decision (`pick_winner`, `shuffle`, `lottery`, ...) seeded from `std::block::height()`/`std::block::timestamp()` with no VRF/commit-reveal marker. |
| `sway.precision-loss` | precision-loss | medium | A narrowing `as u8`/`u16`/`u32`/`u64`/`u256` cast on an amount-like value with no checked `try_from`/`TryFrom` conversion or bounds `require`/`assert` around the cast. |
| `sway.storage-growth` | storage-growth | medium | An exported method growing a `StorageVec` (`storage.x.push(...)`) with no size cap check anywhere in the function. |
| `sway.zero-address` | zero-address | high | A caller-supplied value written into an owner/admin/beneficiary/recipient/treasury/guardian storage slot (`storage.x.write(...)`) with no zero-identity check. |
| `sway.division-by-zero` | division-by-zero | medium | Amount-like `/` division with no `require`/`assert`/`checked_div`-style non-zero guard on the denominator anywhere in the function. |

## Tools

Wrapped external tools, each behind a `ToolSpec` visible to `sway-doctor`:

- `forc` — the Fuel/Sway toolchain entrypoint (build, test, and deploy Sway
  programs).
- `forc-build` / `forc-test` — informational entries for `forc build` /
  `forc test`; the pack fingerprints and detects purely from `.sw` source and
  does not itself invoke `forc`.
- `cargo` / `cargo-audit` — build and RustSec-scan the companion Rust
  test-harness crate (`fuels-rs`) that `forc new --with-tests` scaffolds.

Each degrades gracefully when the binary is absent, so a run never hard-fails
on a missing dependency. `sway-doctor` reports availability for all four
(`--json` for machine-readable output).

## Reuse, not duplication

The pack deliberately does not reimplement Rust-family infrastructure that
already exists, even though Sway itself is not Rust:

- `audit_core.rust_wasm.crates.parse_manifest` (the generic TOML
  dependency-table parser) is consumed directly by `fingerprint.py` to read
  `Forc.toml`'s `[dependencies]` table unmodified.
- `audit_core.rust_wasm.overflow.scan_sources` (the integer-overflow /
  `checked_*` scan) is consumed directly by `sway.unchecked-arithmetic` — its
  signal (amount-like operand names paired with a bare arithmetic operator) is
  language-agnostic.
- `audit_core.rust_wasm.integrations.build.run_build` and
  `audit_core.rust_wasm.integrations.cargo_audit.run_cargo_audit` are imported
  and called as-is from `sway/integrations/build.py` and
  `sway/integrations/cargo_audit.py` — exactly like the Stylus pack — to drive
  the companion `fuels-rs` Rust test harness a Sway workspace commonly
  scaffolds alongside its `.sw` source.

## Testing

- `tests/sway_golden.py` holds a `good`/`bad` fixture pair per detector.
- `tests/test_sway_fixtures.py` parametrizes over the live detector registry
  so every detector proves it flags its bad fixture and stays quiet on its
  good one.
- `tests/test_sway_pack.py` covers the taxonomy, artefact templates, and
  detector registry, and exercises `audit_core.sway.cli.register` directly
  (the pack's CLI wiring into `audit_core.cli.main` is done separately).
- `tests/test_sway_fingerprint.py` covers the source scanner and the
  fingerprint artefact.
- `tests/test_sway_det_common_core.py` adds targeted severity/quiet
  assertions, including for the four Sway-specific detectors.

Run the pack suite with:

```
python -m pytest tests/ -k sway -q
```
