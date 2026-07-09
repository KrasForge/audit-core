# Rust / Wasm pack

The rust_wasm pack is a lightweight, framework-agnostic detector pack for
generic Rust smart contracts that compile to Wasm (ink!, near-sdk, Substrate
pallets, raw wasm-bindgen contracts). It lives under
`src/audit_core/rust_wasm/` and mirrors the Solana pack's structure: its own
detector contract, taxonomy, source scanner, checks, and CLI. It reuses the
shared Rust-family helpers in `audit_core.rust_wasm` (`cargo`, `crates`,
`overflow`) that the Solana / ink! / CosmWasm packs also build on.

It is deliberately seamed from the EVM phases and the other packs: the whole
pack is wired in through a single `register()` call in `src/audit_core/cli.py`.

## Supported inputs

- A Rust contract crate or workspace directory. The scanner walks every `*.rs`
  file (skipping `target/` and `.git/`) and recovers `fn` definitions with
  their signatures and brace-matched bodies. No framework-specific interface
  artefact is required; detection is heuristic over the recovered functions and
  raw source.

## Commands

All commands are registered by the pack through a single `register()` call and
share the `audit-core` entry point.

| Command | Purpose |
|---|---|
| `rust-wasm-init [output]` | Scaffold the pack output tree with blank artefact templates under `rust_wasm/`. |
| `rust-wasm-fingerprint <program>` | Detect the Wasm framework(s), exported functions, entrypoints, and crates into `rust_wasm/fingerprint.json`. |
| `rust-wasm-doctor` | Report which pack tools (cargo, cargo-audit, cargo-kani) are available on PATH (`--json`). |
| `rust-wasm-build <program>` | Build the contract Wasm (`cargo build --target wasm32-unknown-unknown`) into `rust_wasm/build.json` (skips gracefully without cargo). |
| `rust-wasm-cargo-audit <program>` | Scan crate dependencies against the RustSec advisory DB into `rust_wasm/cargo-audit.json`. |
| `rust-wasm-detect <program>` | Run the static detectors over the contract into `rust_wasm/findings.json`. |
| `rust-wasm-threat-model <program>` | Build the p2 threat model into `rust_wasm/threat-model.json`. |
| `rust-wasm-exploit-gen <program>` | Generate p6 exploit-PoC scaffolds from `findings.json` into `rust_wasm/exploit-prep.json` (+ Rust test stubs under `rust_wasm/exploits/`). |
| `rust-wasm-run <program>` | One-command pipeline that runs every stage and writes all artefacts under `rust_wasm/`. |
| `rust-wasm-taxonomy` | List the vulnerability taxonomy (`--json` for JSON). |

`rust-wasm-detect` accepts `--output-dir` (default `<program>/audit-output`) and
writes `findings.json` with `findings`, `detectorsRun`, `toolsRun`, and severity
`counts`.

## One-command run (`rust-wasm-run`)

`rust-wasm-run <program>` chains the individual stages into a single invocation
so a whole pack audit can be produced with one command. It runs, in order:

1. **init** — scaffold the blank artefact templates into `<out>/rust_wasm/`
   (via `init_rust_wasm_output`).
2. **fingerprint** (p1) — `run_fingerprint`, detecting the Wasm framework(s),
   exported functions, entrypoints, and crates into `fingerprint.json`.
3. **threat-model** (p2) — `run_threat_model`, writing `threat-model.json` and
   feeding its `invariants` forward to the prover step.
4. **detect** (findings) — the detector source scan (`run_findings`), writing
   `findings.json`.
5. **build** (p1) — `run_build` reports the contract Wasm; tool invocation is
   **skipped by default** for a fast run and degrades gracefully without cargo.
6. **cargo-audit** — `run_cargo_audit` folds RustSec advisories over the crate
   dependencies into `cargo-audit.json` (skipped by default).
7. **exploit-gen** (p6) — `run_exploit_gen`, writing `exploit-prep.json` (+ Rust
   test stubs under `rust_wasm/exploits/`).
8. **rust-wasm-kani** (p5) — `run_kani` with the p2 invariants. Tool invocation
   is **skipped by default** (`--skip-tools`) for a fast one-command run; the
   harnesses are still written and the step degrades gracefully when the
   `cargo-kani` binary is absent.
9. **bridge** — folds `findings.json` through
   `audit_core.pack_bridge.bridge_findings` into a `validated-findings.json`
   compatible with the engine's p7 severity-triage seam.

Each step is isolated: a failure is logged to stderr and the pipeline continues
to the next stage. All artefacts land under `<output_dir>/rust_wasm/`
(`--output-dir` defaults to `<program>/audit-output`). A machine-readable
`run-summary.json` is written (and echoed to stdout) with the artefacts produced,
finding counts by severity, tool availability, and any per-step errors.

```
audit-core rust-wasm-run ./contract --output-dir ./audit-output
```

## Threat modeling (p2)

`rust-wasm-threat-model <program>` runs `run_threat_model()`
(`src/audit_core/rust_wasm/threat_model.py`) and writes
`rust_wasm/threat-model.json` (default `<program>/audit-output`, override with
`--output-dir`). Like the detectors, the model is heuristic: it is seeded from
the recovered `fn` model in `source.py` and every "present"/evidence signal is a
lead, not ground truth. The artefact shape is defined by the blank template in
`src/audit_core/rust_wasm/templates/threat-model.json` and scaffolded by
`init_rust_wasm_output` (`artefacts.py`).

The output has four sections, each tied back to the pack taxonomy so it carries
the same stable category ids the detectors emit:

- **`actors`** — who can act on the contract: the exported-entrypoint caller
  (untrusted, `access-control`), the contract owner/admin (`access-control`),
  and the code-replacement authority (`upgrade-authority`). Each lists the
  relevant entrypoint `powers`.
- **`trustBoundaries`** — where control/data crosses into attacker-influenced
  territory: host imports / env calls (`input-validation`), cross-contract calls
  (`reentrancy`), the code-replacement/upgrade path (`upgrade-authority`), and
  external token interfaces (`token-compatibility`). Each carries a `present`
  flag and source `evidence`.
- **`invariants`** — balance/value conservation (`native-value-accounting`),
  state-mutation ordering vs. external calls (`reentrancy`), arithmetic bounds
  (`arithmetic-overflow`), and bounded iteration / recoverable panics
  (`dos-griefing`). Severity and rationale are reused from the taxonomy.
- **`assumptions`** — environmental assumptions (release-build overflow checks,
  attacker-influenced host/env inputs, ungated exported entrypoints, re-entrant
  callbacks) with a best-effort `enforcedInCode` flag.

## Exploit development (p6)

`rust-wasm-exploit-gen <program>` runs `run_exploit_gen()`
(`src/audit_core/rust_wasm/exploit.py`), the non-EVM analogue of the EVM phase 6
automated exploit prep (`automated_exploit_prep.py`). It reads the pack
`findings.json` and, for every finding, emits a **generic Rust integration-test
stub** that instantiates the contract, exercises the vulnerable exported
entrypoint, and asserts the exploit for the finding's taxonomy category — a
missing caller check for `access-control`, an unchecked wrap for
`arithmetic-overflow`, trapped funds for `native-value-accounting`, and so on.
Every stub is a `#[test]` skeleton with `// TODO` fill-ins; it compiles and
*fails* as shipped (via a placeholder `assert!(false, ...)`) so an unfilled PoC
never reads as proven.

The command writes:

- `rust_wasm/exploit-prep.json` — the payload (`candidates`, severity `counts`,
  `scaffoldsGenerated`, `exploitsDir`). Each candidate carries its `id`
  (`EXP-NNN`), taxonomy `category`/`categoryTitle`/`severity`, the source
  `detector`/`file`/`line`/`entrypoint`, the exploit `hypothesis`, the impact
  `assertion`, and the `scaffoldPath`.
- `rust_wasm/exploits/exploit_NNN_<category>.rs` — one runnable Rust
  integration-test stub per finding. Drop them under the target crate's `tests/`
  directory, wire the imports to the contract under test, and fill in the
  `// TODO` markers to complete the proof of concept.

Output goes under `<program>/audit-output` by default; override with
`--output-dir` (the same directory `rust-wasm-detect` writes `findings.json`
into, which is where `run_exploit_gen` reads it from when no findings list is
passed). The artefact shape is defined by the blank template in
`src/audit_core/rust_wasm/templates/exploit-prep.json` and scaffolded by
`init_rust_wasm_output` (`artefacts.py`). Like the rest of the pack the
generation is heuristic: the stubs are scaffolds, not working exploits.

## Taxonomy and detectors

Detectors emit findings tagged with a stable taxonomy category id
(`rust_wasm.<category>`). Each detector is heuristic (regex / light structural
scan over the recovered functions) and treats hits as leads.

| Category | Detector |
|---|---|
| oracle-validation | flags an oracle/price read with no staleness/confidence check |
| arithmetic-overflow | flags unguarded amount arithmetic (shared overflow scan) |
| access-control | flags a state-mutating exported fn with no caller/owner check |
| upgrade-authority | flags a code-replacement/upgrade entrypoint with no owner gate |
| reentrancy | flags a state write after an external call (checks-effects-interactions) |
| dos-griefing | flags an unbounded loop over caller-supplied input |
| rounding-direction | flags amount division with no explicit rounding direction |
| vault-share-accounting | flags shares derived from a raw balance (inflation attack) |
| signature-safety | flags a signature verified without nonce/domain/deadline binding |
| token-compatibility | flags hardcoded token decimals instead of reading `decimals()` |
| input-validation | flags a numeric parameter used/stored without a zero/range check |
| emergency-pause | flags a fund-moving contract with no pause/guardian mechanism |
| native-value-accounting | flags a contract that accepts native value with no withdrawal path |
| mev-ordering | flags a swap with no min-output/slippage bound or deadline |
| governance-flashloan | flags voting power read from a spot balance, not a snapshot/lock |
| unchecked-call-result | flags a fallible external call whose `Result` is discarded (`let _ = ...`) |
| weak-randomness | flags a randomness-driven decision (winner/shuffle/lottery) seeded from a block timestamp/number/hash with no VRF/commit-reveal |
| precision-loss | flags a truncating `as uN`/`as iN` cast on an amount-like value instead of a checked `try_from`/`try_into` |
| storage-growth | flags an exported fn that grows a persistent collection (`push`) with no size cap |
| zero-address | flags an owner/admin/beneficiary/recipient/treasury/guardian field assigned from a parameter with no zero/default-address check |
| unsafe-code | flags an `unsafe { }` block with no preceding `// SAFETY:` justification comment |
| division-by-zero | flags amount-like division with no `checked_div`/non-zero guard in the enclosing function |

## Formal verification — Kani (p5)

[Kani](https://model-checking.github.io/kani/) is a bit-precise bounded model
checker for Rust. The shared module `audit_core.rust_wasm.kani` turns the p2
threat-model **invariants** into `#[kani::proof]` harness skeletons and wraps
`cargo kani` execution, so every Rust-family pack (rust_wasm, Solana, CosmWasm,
ink!) gets the same p5 formal layer.

```
audit-core rust-wasm-kani <program> [--skip-tools] [--output-dir DIR]
```

The command reads the pack's `threat-model.json` invariants (regenerating them
via the pack's threat model when the artefact is absent), then for each
invariant:

- classifies it into one of four proof-harness kinds —
  `arithmetic-no-overflow`, `balance-conservation`, `monotonic-supply`, or
  `no-panic-on-valid-input` — from its id / category / statement;
- emits a `#[kani::proof]` harness under `<out>/rust_wasm/kani/<id>.rs` with
  `// TODO(<pack>)` fill-ins where the contract-specific state construction goes;
- records the harness and any `VERIFICATION:- FAILED` results in
  `<out>/rust_wasm/kani.json`.

The harnesses are **scaffolds**, not machine-checked proofs: a real proof needs
the contract's own state setup wired in at the `// TODO` markers. When the
`cargo-kani` binary is not on `PATH` (detected via `shutil.which`) the harnesses
are still written and the run degrades gracefully with `"available": false`
rather than failing. `--skip-tools` skips invocation entirely.

The generator is shared: `solana-kani`, `cosmwasm-kani`, and `ink-kani` call the
same `run_kani(..., pack=...)` and write `<out>/<pack>/kani.json`.

## Testing

- `tests/rust_wasm_golden.py` holds a `good`/`bad` fixture pair per detector.
- `tests/test_rust_wasm_fixtures.py` parametrizes over the live detector
  registry so every detector proves it flags its bad fixture and stays quiet on
  its good one.
- `tests/test_rust_wasm_det_<name>.py` are the per-detector unit tests.

Run the pack suite with:

```
python -m pytest tests/ -k rust_wasm -q
```
