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
| `rust-wasm-detect <program>` | Run the static detectors over the contract into `rust_wasm/findings.json`. |
| `rust-wasm-taxonomy` | List the vulnerability taxonomy (`--json` for JSON). |

`rust-wasm-detect` accepts `--output-dir` (default `<program>/audit-output`) and
writes `findings.json` with `findings`, `detectorsRun`, `toolsRun`, and severity
`counts`.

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
