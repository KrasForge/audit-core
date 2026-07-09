# TON pack

The TON pack brings the audit methodology to **The Open Network** — smart
contracts written in **FunC** (`.fc`/`.func`) and **Tact** (`.tact`), running on
the actor/message-passing TVM. It is a self-contained, seamed module tree under
`src/audit_core/ton/` that supplies its own source scanner, fingerprinting,
taxonomy, detector registry, tool doctor, and artefact templates. TON is not
Rust, so the pack does not reuse the `rust_wasm` base; its build and
dependency-audit wrappers are TON-native (`func`/`fift`/`tact`, and `npm audit`
over a Blueprint project's `package.json`).

## Supported inputs

- A FunC or Tact contract, or a Blueprint/toncli workspace. The source scan
  recognises `recv_internal` / `recv_external` handlers, `impure`/`method_id`
  global functions and get-methods (FunC), and `contract` / `receive(...)` /
  `get fun` / `init(...)` (Tact).
- No external tools are required; the fingerprint and detectors degrade
  gracefully on a non-TON directory to a partial artefact.

## Commands

| Command | Purpose |
|---|---|
| `ton-init [output]` | Scaffold the `ton/` output tree with blank artefact templates. |
| `ton-fingerprint <program>` | FunC vs Tact, entry points, get-methods, message opcodes, project markers → `fingerprint.json`. |
| `ton-build <program>` | Build the FunC/Tact contract (`func`/`fift`/`tact`) → `build.json` (skips gracefully without the toolchain). |
| `ton-detect <program>` | Run the static detectors → `findings.json`. |
| `ton-threat-model <program>` | Build the p2 threat model → `threat-model.json`. |
| `ton-exploit-gen <program>` | Generate per-category TON PoC stubs → `exploits/` + `exploit-prep.json`. |
| `ton-run <program>` | Whole pipeline (fingerprint → build → cargo-audit → threat-model → detect → exploit-gen → bridge) in one command. |
| `ton-taxonomy` | List the TON vulnerability taxonomy. |
| `ton-doctor` | Report which pack tools are available on PATH. |

## Detectors (24)

The common-core set adapted to TVM idioms — `access-control`,
`input-validation`, `oracle-validation`, `signature-safety`,
`upgrade-authority`, `token-compatibility`, `unchecked-arithmetic`,
`dos-griefing`, `mev-ordering`, `governance-flashloan`,
`native-value-accounting`, `rounding-direction`, `vault-share-accounting`,
`emergency-pause`, `reentrancy` — plus four **TON-specific** classes:

| Detector | Flags |
|---|---|
| `ton.missing-bounce-handling` | sends a message with no bounce / `bounced` receiver, so a failed downstream call is silently dropped. |
| `ton.unchecked-sender` | a state change / value send in `recv_internal` with no `sender_address` check. |
| `ton.improper-message-mode` | a `send_raw_message` mode literal that ignores fees / errors. |
| `ton.replay-seqno` | `recv_external` handling that `accept_message`s with no seqno / nonce check (replayable). |

Plus five detectors adapted from the rust_wasm/Sway `#732`/`#736` parity sets
to TVM/FunC/Tact idioms:

| Detector | Flags |
|---|---|
| `ton.weak-randomness` | a winner/lottery/prize decision seeded from `rand`/`randomize`/`random`/`now()`/`cur_lt()` with no VRF/commit-reveal; TON's PRNG seed and transaction ordering are validator-controlled. |
| `ton.precision-loss` | a coin/amount value serialized with a narrow fixed bit width (`store_uint`/`load_uint`, or Tact's `Int as uintN`) instead of the `Coins` wire type. |
| `ton.storage-growth` | a message handler grows a persistent dict/map collection by one caller-controlled entry per call with no size cap. |
| `ton.division-by-zero` | coin/amount division with no non-zero guard on the denominator in scope. |
| `ton.unchecked-return` | a dict-getter's (`udict_get?`/`idict_get?`) found-flag is discarded or never checked. |

## Artefacts

Written under `<output>/ton/`: `fingerprint.json`, `build.json`,
`cargo-audit.json`, `threat-model.json`, `findings.json`, `exploit-prep.json`,
plus `validated-findings.json` and `run-summary.json` from `ton-run`. The
`findings.json` shape is validated by the shared seamed-pack engine.
