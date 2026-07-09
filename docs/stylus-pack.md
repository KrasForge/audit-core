# Arbitrum Stylus pack

The Stylus pack brings the audit methodology to Arbitrum Stylus smart
contracts: Rust (using the `stylus-sdk` crate) compiled to WASM and deployed on
Arbitrum. It is a self-contained module tree under `src/audit_core/stylus/`
that supplies its own fingerprinting, taxonomy, detector registry, tool doctor,
and artefact templates. Stylus contracts are Rust compiled to Wasm, so the pack
is a sibling of `rust_wasm` and `soroban` — the closest existing templates — and
reuses their shared Rust/Wasm infrastructure (crate fingerprinting, the cargo
build/cargo-audit wrappers, the integer-overflow scan, and the Kani harness
generator) instead of duplicating it. It is deliberately seamed from the EVM
phases so it can later move behind the domain-pack interface without a rewrite
(see `domain-pack-architecture.md` and `multi-ecosystem-roadmap.md`).

The pack fingerprints, builds a p2 threat model, runs the static detector
suite, generates exploit-PoC scaffolds, and can drive Kani proof harnesses. The
concrete detectors reason over the parsed `#[public]`/`#[external]` method
model (see the Detectors section below).

## Supported inputs

- A Stylus contract crate or a Cargo workspace (Rust source). The source scan
  recognises the `#[entrypoint]` contract struct, `#[storage]` /
  `sol_storage! {}` storage structs, `#[public]`/`#[external]` impl blocks and
  the methods they expose (including a per-method `#[payable]` flag), and raw
  interop call sites (`call`/`delegate_call`/`static_call`/`RawCall`) used to
  reach other, often Solidity, contracts.
- No external tools are required; the fingerprint degrades gracefully on a
  non-Stylus directory to a partial artefact.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `stylus-init [output]` | Scaffold the `stylus/` output tree with blank artefact templates. |
| `stylus-fingerprint <program>` | Scan source into `fingerprint.json` (entrypoints, storage structs, exported methods with payability + best-effort selectors, reentrant-feature flag, upgradeability, crate deps). |
| `stylus-doctor` | Report which pack tools (`cargo`, `cargo-stylus`, `cargo-audit`, `cargo-kani`) are available on PATH (`--json`). |
| `stylus-build <program>` | Build the contract Wasm (`cargo build --target wasm32-unknown-unknown`) into `build.json` (skips gracefully without cargo). |
| `stylus-cargo-audit <program>` | Scan crate dependencies against the RustSec advisory DB into `cargo-audit.json`. |
| `stylus-detect <program>` | Run the static detectors into `findings.json`. |
| `stylus-threat-model <program>` | Build the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `stylus-exploit-gen <program>` | Generate p6 exploit-PoC scaffolds from `findings.json` into `exploit-prep.json` (+ Rust test stubs under `exploits/`). |
| `stylus-kani <program>` | Generate Kani (p5) proof harnesses from the p2 invariants and run `cargo kani` into `kani.json` (+ harnesses under `kani/`). |
| `stylus-run <program>` | One-command pipeline that runs every stage and writes all artefacts under `stylus/`. |
| `stylus-taxonomy` | List the vulnerability taxonomy (`--json` for JSON). |

`stylus-detect` accepts `--output-dir` (default `<program>/audit-output`) and
writes `findings.json` with `findings`, `detectorsRun`, `toolsRun`, and
severity `counts`.

## Artefacts

Written under `<output>/stylus/`:

- `fingerprint.json` - whether `stylus_sdk` markers were found, the
  `#[entrypoint]` struct(s), `#[storage]`/`sol_storage!` storage struct(s), the
  exported methods (each with `isPayable` and, when every parameter type maps
  to a known Solidity ABI type, a best-effort `selector` derived via the shared
  pure-Python Keccak-256), whether the `reentrant` feature is enabled, an
  `upgradeable` signal, cross-contract call count, and crate dependencies.
- `build.json` - the `cargo build --target wasm32-unknown-unknown` result and
  any produced `.wasm` artefacts (reuses the rust_wasm build wrapper).
- `cargo-audit.json` - RustSec advisories over the crate dependencies (reuses
  the rust_wasm cargo-audit wrapper).
- `findings.json` - detector findings with per-severity counts (`findings`,
  `detectorsRun`, `toolsRun`, `counts`).
- `threat-model.json` - actors, trust boundaries, invariants, assumptions (see
  the Threat modeling section).
- `exploit-prep.json` - the p6 exploit-PoC index (`candidates`, per-severity
  `counts`, `scaffoldsGenerated`, `exploitsDir`), with the generated Rust test
  stubs under `exploits/` (see the Exploit development section).
- `kani.json` - the p5 Kani prover index (`tool`, `pack`, `available`, `ran`,
  `ok`, `skippedReason`, `harnessDir`, `harnesses`, `findings`), with the
  generated proof harnesses under `kani/`.

## One-command run (`stylus-run`)

`stylus-run <program>` chains the individual stages into a single invocation so
a whole pack audit can be produced with one command. It runs, in order:

1. **init** — scaffold the blank artefact templates into `<out>/stylus/` (via
   `init_stylus_output`).
2. **fingerprint** (p1) — `run_fingerprint`, writing `fingerprint.json`.
3. **threat-model** (p2) — `run_threat_model`, writing `threat-model.json` and
   feeding its `invariants` forward to the prover step.
4. **detect** (findings) — the detector source scan (`run_findings`), writing
   `findings.json`.
5. **build** (p1) — `run_build` reports the contract Wasm; tool invocation is
   **skipped by default** for a fast run and degrades gracefully without cargo.
6. **cargo-audit** — `run_cargo_audit` folds RustSec advisories over the crate
   dependencies into `cargo-audit.json` (skipped by default).
7. **exploit-gen** (p6) — `run_exploit_gen`, writing `exploit-prep.json` (+
   Rust test stubs under `stylus/exploits/`).
8. **stylus-kani** (p5) — `run_kani` with the p2 invariants. Tool invocation
   is **skipped by default** (`--skip-tools`) for a fast one-command run; the
   harnesses are still written and the step degrades gracefully when the
   `cargo-kani` binary is absent.
9. **bridge** — folds `findings.json` through
   `audit_core.pack_bridge.bridge_findings` into a `validated-findings.json`
   compatible with the engine's p7 severity-triage seam.

Each step is isolated: a failure is logged to stderr and the pipeline continues
to the next stage. All artefacts land under `<output_dir>/stylus/`
(`--output-dir` defaults to `<program>/audit-output`). A machine-readable
`run-summary.json` is written (and echoed to stdout) with the artefacts
produced, finding counts by severity, tool availability, and any per-step
errors.

```
audit-core stylus-run ./contract --output-dir ./audit-output
```

## Threat modeling (p2)

`stylus-threat-model <program>` runs `run_threat_model()`
(`src/audit_core/stylus/threat_model.py`) and writes `stylus/threat-model.json`
(default `<program>/audit-output`, override with `--output-dir`). Like the
detectors, the model is heuristic: it is seeded from the recovered
`#[public]`/`#[external]` method model in `source.py` and every
"present"/evidence signal is a lead, not ground truth.

The output has four sections, each tied back to the pack taxonomy so it
carries the same stable category ids the detectors emit:

- **`actors`** — who can act on the contract: the exported-method caller
  (untrusted, `access-control`), the contract owner/admin (`access-control`),
  and the upgrade/proxy authority (`upgrade-authority`, since Stylus has no
  automatic upgradeability). Each lists the relevant `powers`.
- **`trustBoundaries`** — where control/data crosses into attacker-influenced
  territory: the `msg`/`block` host environment (`input-validation`), raw
  interop calls into other, often Solidity, contracts (`reentrancy`), the
  manually-implemented upgrade/proxy path (`upgrade-authority`), external
  token interfaces (`token-compatibility`), and storage layout across
  upgrades (`storage-layout-collision`). Each carries a `present` flag and
  source `evidence`.
- **`invariants`** — native-value conservation (`native-value-accounting`),
  state-mutation ordering vs. external calls (`reentrancy`), arithmetic bounds
  (`unchecked-arithmetic`), bounded iteration (`dos-griefing`), and
  storage-layout stability across upgrades (`storage-layout-collision`).
  Severity and rationale are reused from the taxonomy.
- **`assumptions`** — environmental assumptions (release-build overflow
  checks, attacker-influenced host/msg inputs, ungated exported methods, and
  the opt-in `reentrant` feature) with a best-effort `enforcedInCode` flag.

## Exploit development (p6)

`stylus-exploit-gen <program>` runs `run_exploit_gen()`
(`src/audit_core/stylus/exploit.py`), the Stylus analogue of the EVM phase 6
automated exploit prep (`automated_exploit_prep.py`). It reads the pack
`findings.json` and, for every finding, emits a **generic Rust integration-test
stub** that instantiates the contract, exercises the vulnerable exported
method, and asserts the exploit for the finding's taxonomy category — a
missing caller check for `access-control`, a stale-state reentrant callback
for `reentrant-flag`, a dead value branch for `msg-value-nonpayable`, and so
on. Every stub is a `#[test]` skeleton with `// TODO` fill-ins; it compiles and
*fails* as shipped (via a placeholder `assert!(false, ...)`) so an unfilled PoC
never reads as proven.

The command writes:

- `stylus/exploit-prep.json` — the payload (`candidates`, severity `counts`,
  `scaffoldsGenerated`, `exploitsDir`). Each candidate carries its `id`
  (`EXP-NNN`), taxonomy `category`/`categoryTitle`/`severity`, the source
  `detector`/`file`/`line`/`entrypoint`, the exploit `hypothesis`, the impact
  `assertion`, and the `scaffoldPath`.
- `stylus/exploits/exploit_NNN_<category>.rs` — one runnable Rust
  integration-test stub per finding.

Output goes under `<program>/audit-output` by default; override with
`--output-dir`. Like the rest of the pack the generation is heuristic: the
stubs are scaffolds, not working exploits.

## Taxonomy and detectors

Detectors emit findings tagged with a stable taxonomy category id
(`stylus.<category>`). Each detector is heuristic (regex / light structural
scan over the recovered methods) and treats hits as leads. The first block
brings the pack to parity with the common Rust-family detector core (shared
with the rust_wasm/Soroban/ink!/CosmWasm packs); the second block is
Stylus-specific.

| Category | Detector |
|---|---|
| access-control | flags a state-mutating exported method with no caller/owner check |
| input-validation | flags an amount-like exported parameter used/stored without a zero/range check |
| oracle-validation | flags an oracle/price read with no staleness/confidence check |
| signature-safety | flags a signature verified without nonce/domain/deadline binding |
| upgrade-authority | flags a manually-implemented upgrade/proxy-admin entrypoint with no owner gate |
| token-compatibility | flags hardcoded token decimals instead of reading `decimals()` |
| unchecked-arithmetic | flags unguarded amount arithmetic (shared overflow scan) |
| dos-griefing | flags an unbounded loop over caller-supplied input |
| mev-ordering | flags a swap with no min-output/slippage bound or deadline |
| governance-flashloan | flags voting power read from a spot balance, not a snapshot/lock |
| native-value-accounting | flags a contract that accepts native value with no withdrawal path |
| rounding-direction | flags amount division with no explicit rounding direction |
| vault-share-accounting | flags shares derived from a raw balance (inflation attack) |
| emergency-pause | flags a fund-moving contract with no pause/guardian mechanism |
| reentrancy | flags a storage write after an external call (checks-effects-interactions) |
| reentrant-flag | flags a write-after-call reentrancy *only* when the stylus-sdk `reentrant` feature is explicitly enabled |
| unchecked-interop-call | flags a raw `call`/`delegate_call`/`RawCall` whose result is discarded (`let _ = ...`) |
| storage-layout-collision | flags a `#[storage]`/`sol_storage!` struct combined with a manual upgrade/proxy signal |
| msg-value-nonpayable | flags a method reading `msg::value()` that is not marked `#[payable]` |
| weak-randomness | flags a randomness-driven decision seeded from a manipulable block value with no VRF/commit-reveal |
| precision-loss | flags a truncating `as uN`/`as iN` cast on an amount-like value instead of a checked `try_from`/`try_into` |
| storage-growth | flags an exported method that grows a persistent storage collection by one caller-controlled element per call with no size cap |
| zero-address | flags a caller-supplied value assigned straight into an owner/admin/beneficiary/recipient/treasury/guardian storage slot with no zero/default-address check |
| division-by-zero | flags amount-like division with no `checked_div`/non-zero guard in the enclosing function |

### Detector table

| Detector id | Category | Severity | Flags |
|---|---|---|---|
| `stylus.access-control` | access-control | high | An exported method that mutates storage with no caller/owner authorization check. |
| `stylus.input-validation` | input-validation | medium | An amount-like exported parameter used to mutate storage with no zero/range validation. |
| `stylus.oracle-validation` | oracle-validation | high | An oracle/price read (`get_price`, `lastprice`, ...) with no staleness/confidence check. |
| `stylus.signature-safety` | signature-safety | high | A signature verification (`ecrecover`, ...) with no nonce/domain/deadline binding. |
| `stylus.upgrade-authority` | upgrade-authority | high | An upgrade/proxy-admin-shaped method (`upgrade_to`, `set_implementation`, ...) with no owner/governance check. |
| `stylus.token-compatibility` | token-compatibility | medium | Hardcoded `pow(n)` / `decimals = n` scaling instead of a dynamic `.decimals()` read. |
| `stylus.unchecked-arithmetic` | unchecked-arithmetic | medium (low if release `overflow-checks` on) | Raw `+`/`-`/`*` on amount-like values without `checked_`/`saturating_` math. |
| `stylus.dos-griefing` | dos-griefing | medium | A `for`/`while`/`.iter()` loop with no `.len()`/`.take()`/limit bound. |
| `stylus.mev-ordering` | mev-ordering | medium | A swap-shaped method (`swap`/`trade`/`exchange`) with no `min_out`/slippage bound or deadline. |
| `stylus.governance-flashloan` | governance-flashloan | high | A vote-shaped method deriving power from a spot balance read with no snapshot/lock. |
| `stylus.native-value-accounting` | native-value-accounting | high | A `#[payable]` method (or `msg::value()` read) with no withdrawal path anywhere in the contract. |
| `stylus.rounding-direction` | rounding-direction | medium | Amount-like `/` division with no `mul_div`/`div_ceil`/rounding correction. |
| `stylus.vault-share-accounting` | vault-share-accounting | high | Share math reading a raw `balance_of(...)` with no first-deposit (`is_zero`/`== 0`) guard. |
| `stylus.emergency-pause` | emergency-pause | medium | A fund-moving method (`transfer_eth`, `.transfer(`, ...) with no pause/guardian marker anywhere in the source. |
| `stylus.reentrancy` | reentrancy | high | A storage write (`self.*.set(`/`.setter(`/`.insert(`/`.push(`) following a raw interop call in the same method. |
| `stylus.reentrant-flag` | reentrant-flag | high | Same write-after-call ordering as `reentrancy`, gated on the stylus-sdk `reentrant` feature being enabled (Cargo.toml `features = ["reentrant"]` or a `#[reentrant]` source marker). |
| `stylus.unchecked-interop-call` | unchecked-interop-call | medium | A `call`/`delegate_call`/`static_call`/`RawCall` result discarded via `let _ = ...`. |
| `stylus.storage-layout-collision` | storage-layout-collision | medium | A `#[storage]`/`sol_storage!` struct combined with an upgrade/proxy signal (`upgrade_to`, `set_implementation`, `migrate`, ...) anywhere in the source. |
| `stylus.msg-value-nonpayable` | msg-value-nonpayable | medium | A method reading `msg::value()` that carries no `#[payable]` attribute. |
| `stylus.weak-randomness` | weak-randomness | high | A randomness-driven decision (winner/shuffle/lottery pick) derived from a manipulable block value (`block::timestamp()`/`block::number()`/blockhash) with no VRF/commit-reveal marker. |
| `stylus.precision-loss` | precision-loss | medium | A truncating `as uN`/`as iN` cast on an amount-like value instead of a checked `try_from`/`try_into`. |
| `stylus.storage-growth` | storage-growth | medium | An exported method grows a persistent storage collection (`self.field.push(...)`) by one caller-controlled element per call with no size cap. |
| `stylus.zero-address` | zero-address | high | A caller-supplied value assigned straight into an owner/admin/beneficiary/recipient/treasury/guardian storage slot (`self.owner.set(...)`) with no zero/default-address check. |
| `stylus.division-by-zero` | division-by-zero | medium | Amount-like division with no `checked_div`/non-zero guard anywhere in the enclosing function. |

## Formal verification — Kani (p5)

[Kani](https://model-checking.github.io/kani/) is a bit-precise bounded model
checker for Rust. `stylus-kani` reuses the shared Rust-family generator
`audit_core.rust_wasm.kani` (the same module Solana, CosmWasm, ink!, and
Soroban consume) that turns the p2 threat-model **invariants** into
`#[kani::proof]` harness skeletons and wraps `cargo kani` execution, so the
pack carries no Kani-specific logic of its own:

```
audit-core stylus-kani <program> [--skip-tools] [--output-dir DIR]
```

The command reads the pack's `threat-model.json` invariants (regenerating them
via the pack's threat model when the artefact is absent), then for each
invariant:

- classifies it into one of four proof-harness kinds —
  `arithmetic-no-overflow`, `balance-conservation`, `monotonic-supply`, or
  `no-panic-on-valid-input` — from its id / category / statement;
- emits a `#[kani::proof]` harness under `<out>/stylus/kani/<id>.rs` with
  `// TODO(stylus)` fill-ins where the contract-specific state construction goes;
- records the harness and any `VERIFICATION:- FAILED` results in
  `<out>/stylus/kani.json`.

The harnesses are **scaffolds**, not machine-checked proofs. When the
`cargo-kani` binary is not on `PATH` the harnesses are still written and the
run degrades gracefully with `"available": false` rather than failing.
`--skip-tools` skips invocation entirely.

## Tools

Wrapped external tools, each behind a `ToolSpec` visible to `stylus-doctor`:

- `cargo` — build the contract Wasm and run the Rust toolchain (requires the
  `wasm32-unknown-unknown` rustup target).
- `cargo-stylus` — the Stylus-specific cargo subcommand (check / deploy /
  export-abi).
- `cargo-audit` — scan crate dependencies against the RustSec advisory DB.
- `kani` (`cargo-kani`) — bounded model checking of contract invariants.

Each degrades gracefully when the binary is absent, so a run never hard-fails
on a missing dependency. `stylus-doctor` reports availability for all four
(`--json` for machine-readable output).

## Reuse, not duplication

The pack deliberately does not reimplement Rust-family infrastructure that
already exists:

- `audit_core.rust_wasm.crates` (crate-dependency fingerprinting) is consumed
  directly by `fingerprint.py`.
- `audit_core.rust_wasm.overflow` (the integer-overflow / `checked_*` scan) is
  consumed directly by `stylus.unchecked-arithmetic`.
- `audit_core.rust_wasm.integrations.build.run_build` and
  `audit_core.rust_wasm.integrations.cargo_audit.run_cargo_audit` are imported
  and called as-is from `stylus/integrations/build.py` and
  `stylus/integrations/cargo_audit.py` — Stylus contracts compile to the same
  `wasm32-unknown-unknown` target and use the same RustSec advisory workflow as
  every other Rust-family pack.
- `audit_core.rust_wasm.kani.run_kani(..., pack="stylus")` is called directly
  from `stylus/cli.py`, the same pattern Soroban follows.
- `audit_core.keccak.function_selector` (the shared pure-Python Keccak-256) is
  reused for the best-effort ABI selector derivation in `fingerprint.py`.

## Testing

- `tests/stylus_golden.py` holds a `good`/`bad` fixture pair per detector.
- `tests/test_stylus_fixtures.py` parametrizes over the live detector registry
  so every detector proves it flags its bad fixture and stays quiet on its
  good one.
- `tests/test_stylus_pack.py` covers the taxonomy, artefact templates, and
  detector registry.
- `tests/test_stylus_fingerprint.py` covers the source scanner and the
  fingerprint artefact.
- `tests/test_stylus_det_common_core.py` adds targeted severity/quiet
  assertions for the four Stylus-specific detectors.

Run the pack suite with:

```
python -m pytest tests/ -k stylus -q
```
