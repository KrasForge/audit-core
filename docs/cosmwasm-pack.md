# CosmWasm pack

The CosmWasm pack audits CosmWasm contracts: Rust plus the cosmwasm-std
framework, compiled to Wasm and run by the wasmd/CosmWasm VM on Cosmos SDK
chains. It is a self-contained module tree under `src/audit_core/cosmwasm/`,
seamed from the EVM phases and attached to the CLI with a single `register()`
call. CosmWasm is part of the Rust to Wasm sub-family, so it shares
`audit_core.rust_wasm` (cargo-audit, overflow analysis, crate fingerprinting)
with the Solana and ink! packs.

## Supported inputs

- A CosmWasm contract crate (a directory of Rust sources with a `Cargo.toml`).
- Message JSON schemas, when the crate ships them (`schema/*.json`,
  `schema/raw/*.json`, or `**/*_msg.json`, ignoring `target/`), or an explicit
  path passed with `--schema`. The ExecuteMsg / QueryMsg variants and the
  InstantiateMsg fields are read from the schema when present and from the source
  scan otherwise.
- The code id is a chain-assigned identity, so it is read from a scope or build
  artefact when present and otherwise left blank.

## Commands

| Command | Purpose |
|---|---|
| `cosmwasm-init [output]` | Scaffold the `cosmwasm/` output tree with blank artefact templates. |
| `cosmwasm-fingerprint <contract>` | Parse message schemas plus the entry-point scan into `fingerprint.json`. |
| `cosmwasm-detect <contract>` | Run the static detectors into `findings.json`. |
| `cosmwasm-doctor` | Report which pack tools are available on PATH. |
| `cosmwasm-build <contract>` | Build the contract to Wasm (wasm32-unknown-unknown). |
| `cosmwasm-check <contract>` | Validate the compiled Wasm with cosmwasm-check into `cosmwasm-check.json`. |
| `cosmwasm-cargo-audit <contract>` | Run cargo-audit; fold RustSec advisories into findings. |
| `cosmwasm-multitest-gen <contract>` | Generate a cw-multi-test scenario plus invariant harness from the schema. |
| `cosmwasm-multitest <contract>` | Run the cw-multi-test tests; ingest violations into `multitest.json`. |
| `cosmwasm-taxonomy` | List the vulnerability taxonomy. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent.

## Artefacts

Written under `<output>/cosmwasm/`:

- `scope.json` - protocol, chain, contracts, code ids.
- `fingerprint.json` - protocol, chain, code id, ExecuteMsg / QueryMsg variants,
  InstantiateMsg fields, the entry-point set (with the risk-bearing ones and IBC
  flagged), and crate dependencies.
- `findings.json` - detector findings with per-severity counts.
- Tool artefacts: `cosmwasm-check.json`, `cargo-audit.json`, `multitest.json`.

These are registered with the `validate` engine (a clean tree passes; corrupted
shapes flag).

## Tools

Behind a `ToolSpec` visible to `cosmwasm-doctor`:

- `cargo-wasm` (cargo) - build the contract to Wasm (wasm32-unknown-unknown).
- `cosmwasm-check` - validate that the compiled Wasm is a deployable CosmWasm
  contract.
- `cargo-audit` - RustSec advisory scanning (shared Rust-family wrapper).
- `cw-multi-test` (cargo) - multi-contract scenario and invariant testing (runs
  under cargo test).

## Message dispatch, not selectors

CosmWasm has no 4-byte selector. A contract exposes a small set of entry points
(`instantiate`, `execute`, `query`, `migrate`, `reply`, `sudo`, and the IBC
entry points) and dispatches inside each one on a Serde-tagged JSON enum
(`ExecuteMsg`, `QueryMsg`). The pack fingerprints the message surface from the
JSON schema (or the source scan) rather than deriving a hash, so the variant
names in `fingerprint.json` match the on-chain message keys a caller sends.

## Actor-model and sub-message gotchas

CosmWasm is a strict actor model: a contract cannot make a synchronous call into
another contract and read its return value inline. To call out, it returns
`SubMsg` values in its `Response`; the VM dispatches them after the current
handler finishes, and results come back through the `reply` entry point. Two
consequences drive the taxonomy:

- Sub-message reentrancy. State is committed at handler boundaries, so a handler
  that dispatches a sub-message and then, in the same handler or in `reply`,
  writes state that a callee could have observed or changed opens a
  check-then-act gap. The `reply-reentrancy` detector flags a storage write that
  follows a sub-message dispatch with no guard; the fix is to commit state
  before dispatching.
- Funds accounting. Value moves by returning `BankMsg::Send` (or an
  IBC transfer), not by an inline transfer, and `info.funds` is attached to the
  incoming call rather than pulled. A payout that is not checked against a
  recorded balance, or a deposit that trusts `info.funds` without validating the
  denom and amount, is a `funds-accounting` finding.

## IBC gotchas

IBC entry points (`ibc_packet_receive`, `ibc_packet_ack`, `ibc_packet_timeout`,
and the channel handshake) are asynchronous and adversarial: packets can be
replayed, can time out, and acks can carry failure. The `ibc-handling` detector
flags a receive path with no replay guard (no sequence or commitment check) and
a contract that sends packets but never handles timeout or ack, since an
unhandled timeout strands escrowed funds. Guard receives with a processed-set
check and always implement the timeout and ack paths.

## Taxonomy and detectors

| Category | Severity | Detector |
|---|---|---|
| missing-admin-auth | high | privileged execute arm with no sender / owner check |
| migrate-auth | high | `migrate()` with no version or admin guard |
| reply-reentrancy | high | storage write after a sub-message dispatch with no guard |
| unbounded-iteration | medium | iterating an unbounded `range` with no `take` / pagination |
| ibc-handling | high | receive with no replay guard, or send with no timeout / ack path |
| funds-accounting | high | `BankMsg` payout not checked against a recorded balance |
| integer-overflow | medium | unchecked amount arithmetic (release overflow-checks off) |
| oracle-validation | high | oracle price used with no staleness / confidence check |
| precision-arithmetic | medium | truncating `as u../as i..` cast on an amount (precision loss) |
| access-control | high | execute variant moves value / privileged msg with no sender check |
| upgrade-authority | medium | `migrate()` never calls `set_contract_version` (state unmigrated) |
| submsg-reply-safety | high | SubMsg reply id unhandled, or `reply()` not dispatching on `msg.id` |
| dos-griefing | medium | storage load / query inside a loop over caller-supplied data |
| rounding-direction | medium | share/payout division with no explicit rounding direction |
| vault-share-accounting | high | shares from a raw balance or with no first-deposit guard |
| signature-safety | high | signature verify with no nonce / domain binding (replayable) |
| token-compatibility | medium | hardcoded token decimals / power-of-ten scaling |
| input-validation | medium | `Addr::unchecked` on untrusted input (no `addr_validate`) |
| emergency-pause | medium | withdraw / exit path gated on a pause flag (can trap funds) |
| native-value-accounting | high | `info.funds` consumed with no denom/amount reconciliation |
| mev-ordering | medium | swap with no slippage bound (`min_out`/`max_spread`) or deadline |
| governance-flashloan | high | voting power from a spot balance with no snapshot / height binding |

Findings from the detectors, cargo-audit, cosmwasm-check, and the cw-multi-test
run all share one `Finding` shape and fold into the same triage flow. The
integer-overflow detector downgrades from medium to low when the crate sets
`overflow-checks = true` on the release profile, matching the shared Rust-family
overflow analysis. Because the actor model pushes cross-contract logic into
sub-messages and replies, the reply-reentrancy and funds-accounting detectors
carry more of the weight here than a naive port of an EVM reentrancy check
would.
