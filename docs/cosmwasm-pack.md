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
| `cosmwasm-threat-model <contract>` | Seed the p2 threat model (actors, trust boundaries, invariants, assumptions) into `threat-model.json`. |
| `cosmwasm-exploit-gen <contract>` | Turn `findings.json` into runnable cw-multi-test exploit PoC stubs; seed `exploit-prep.json`. |
| `cosmwasm-doctor` | Report which pack tools are available on PATH. |
| `cosmwasm-build <contract>` | Build the contract to Wasm (wasm32-unknown-unknown). |
| `cosmwasm-check <contract>` | Validate the compiled Wasm with cosmwasm-check into `cosmwasm-check.json`. |
| `cosmwasm-cargo-audit <contract>` | Run cargo-audit; fold RustSec advisories into findings. |
| `cosmwasm-multitest-gen <contract>` | Generate a cw-multi-test scenario plus invariant harness from the schema. |
| `cosmwasm-multitest <contract>` | Run the cw-multi-test tests; ingest violations into `multitest.json`. |
| `cosmwasm-taxonomy` | List the vulnerability taxonomy. |
| `cosmwasm-run <contract>` | One-command pipeline: init → fingerprint → threat-model → detect → exploit-gen → kani, then bridge findings. |

Every tool-backed command accepts `--skip-tools` and degrades gracefully when a
binary is absent.

## One-command run (`cosmwasm-run`)

`cosmwasm-run <contract> [--output-dir DIR] [--skip-tools]` drives the whole pack
in a single command, reusing the same functions the individual subcommands call.
It runs these steps in order, each isolated in its own `try`/`except` so one
failing step is logged and the pipeline continues:

1. **init** - scaffold the `cosmwasm/` output tree (`init_cosmwasm_output`).
2. **fingerprint** - `run_fingerprint` → `fingerprint.json`.
3. **threat-model** - `run_threat_model` → `threat-model.json`.
4. **detect** - the static detectors (`run_findings`) → `findings.json`.
5. **exploit-gen** - `run_exploit_gen` reads `findings.json` and writes
   `exploit-prep.json` plus the cw-multi-test PoC stubs under `exploits/`.
6. **cosmwasm-kani** - the p5 prover (`run_kani`, the same function the standalone
   `cosmwasm-kani` command uses). To keep the one-command run CI-safe the prover
   never requires the `cargo-kani` binary: harnesses are generated and `run_kani`
   degrades gracefully to `{"available": false}` when the binary is absent
   (`kani.json`). Passing `--skip-tools` skips this step outright. Use the
   standalone `cosmwasm-kani` command (without `--skip-tools`) to actually invoke
   `cargo kani`.
7. **bridge** - fold `findings.json` through `audit_core.pack_bridge.bridge_findings`
   into `validated-findings.json` so pack findings flow into the engine's
   p7→p10 severity → report → remediation → monitoring pipeline.

All artefacts are written under `<output-dir>/cosmwasm/` (default
`<contract>/audit-output/cosmwasm/`). A summary is printed at the end listing the
steps that ran, the artefacts written, finding counts by severity, whether the
Kani prover was available, and which pack tools are on `PATH`.

## Artefacts

Written under `<output>/cosmwasm/`:

- `scope.json` - protocol, chain, contracts, code ids.
- `fingerprint.json` - protocol, chain, code id, ExecuteMsg / QueryMsg variants,
  InstantiateMsg fields, the entry-point set (with the risk-bearing ones and IBC
  flagged), and crate dependencies.
- `findings.json` - detector findings with per-severity counts.
- `threat-model.json` - the p2 threat model: actors, trust boundaries,
  invariants, and environment assumptions (see below).
- `exploit-prep.json` - the p6 exploit candidates (one per finding category),
  each pointing at a generated cw-multi-test PoC stub under `exploits/` (see
  below).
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

## Threat modeling (p2)

`cosmwasm-threat-model <contract>` seeds a CosmWasm-specific p2 threat model into
`threat-model.json`, mirroring the EVM p2 shape (`actors`, `trustBoundaries`,
`invariants`) and adding the environment `assumptions` the review holds the
contract to. It is source-only — it reuses the fingerprint (entry-point set,
message surface from the schema, IBC flag) plus a light source scan, so it runs
with no toolchain. Every emitted item carries a `present` flag reflecting whether
*this* contract actually exercises the surface, so the artefact doubles as a
scoped review checklist.

The CosmWasm manifestation it encodes:

- Actors: `info.sender` (the arbitrary, untrusted external caller — authorization
  is re-derived per message), the contract admin, the migrate authority (whoever
  holds the chain-level admin address can swap the code id via `migrate`), and
  IBC counterparties (remote chains and permissionless relayers). Each actor's
  `powers` are seeded from the actual message surface (the ExecuteMsg variants,
  the risk-bearing and IBC entry points).
- Trust boundaries, each tied to a taxonomy category: the SubMsg / `reply`
  dispatch seam (`submsg-reply-safety`), cw20 vs native `info.funds`
  (`funds-accounting`), the `migrate` entry point (`migrate-auth`), the IBC
  packet handlers (`ibc-handling`), and oracle queries (`oracle-validation`).
- Invariants, each tied to the taxonomy: funds conservation — `info.funds`
  reconciles with internal accounting (`funds-accounting` /
  `native-value-accounting`); reply-id handling completeness — every dispatched
  reply id is handled and no state is carried unguarded across the dispatch
  boundary (`submsg-reply-safety` / `reply-reentrancy`); admin-gated state
  transitions (`missing-admin-auth` / `access-control` / `migrate-auth`); and no
  unbounded iteration over a caller-growable map (`unbounded-iteration` /
  `dos-griefing`).

The `assumptions` list captures what is *not* enforced in code — the admin key
custody, the VM's commit-at-handler-boundary model, permissionless IBC relayers,
oracle freshness, and the cw2 version guard on `migrate` — each with its
`breakageConsequence`, so the same `enforcedInCode=False` entries the EVM triage
flow reasons over are available here too. The threat-model boundaries and
invariants point back at the detector categories below, so a `present` boundary
maps directly to the detectors that should have covered it.

## Exploit development (p6)

`cosmwasm-exploit-gen <contract>` mirrors the EVM p6 automated exploit prep: it
ingests the pack `findings.json` and turns each finding into a runnable
proof-of-concept. Where the EVM flow emits Foundry test skeletons, the CosmWasm
target is a `cw-multi-test` *integration* test — the same harness the
`cosmwasm-multitest` command drives — so a filled-in stub runs under `cargo
test` with no extra scaffolding. It is source-only and reuses the fingerprint
for the ExecuteMsg surface, so it needs no toolchain.

The command groups the findings by taxonomy category and writes one stub per
category under `<output>/cosmwasm/exploits/exploit_<category>.rs`. Each stub:

- stores the contract's code and instantiates it as `owner` with a realistic
  `InstantiateMsg` (marked `// TODO`);
- executes the vulnerable `ExecuteMsg` variant — seeded from the finding's
  handler or the fingerprint's variants — from an `attacker` address; and
- asserts the exploit succeeds, so the test *passes on the vulnerable contract*
  and fails once the fix lands.

The attack step and the assertion are seeded per category, so the stub already
spells out *what* to prove: a missing sender-auth arm succeeding for a non-admin
(`missing-admin-auth` / `access-control`), value credited with no
`must_pay`/`one_coin` reconciliation (`funds-accounting` /
`native-value-accounting`), a SubMsg whose reply id has no arm in `reply()`
(`submsg-reply-safety` / `reply-reentrancy`), a `migrate` that runs with no cw2
name/version gate (`migrate-auth` / `upgrade-authority`), and so on across the
taxonomy. Only the message shapes are left to fill in.

`exploit-prep.json` records the candidate list — one entry per category with its
`id` (`CWX-NNN`), `classification`, `severity`, the target `ExecuteMsg`, the
`attack`/`assertion` prose, and the `pocPath` — plus per-severity `counts` and
the `categoriesCovered`, so it folds into the same triage flow as the EVM
`exploit-prep.json`.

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

## Formal verification — Kani (p5)

`audit-core cosmwasm-kani <contract>` generates Kani proof harnesses from the p2
`threat-model.json` invariants into `cosmwasm/kani.json` (+ harnesses under
`cosmwasm/kani/`) via the shared `audit_core.rust_wasm.kani` generator. See
[rust-wasm-pack.md](rust-wasm-pack.md) for the full description.
