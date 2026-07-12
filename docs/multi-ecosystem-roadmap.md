# Multi-Ecosystem Roadmap (beyond EVM)

Plan for extending audit-core past EVM/Solidity to the other major smart-contract
ecosystems — **Solana/Anchor, Cairo/Starknet, Move (Aptos/Sui), CosmWasm, and
ink!** — as the growth vector that *deepens* the web3 identity rather than
diluting it (see `domain-pack-architecture.md` for the engine/pack split this
feeds).

## Status: ✅ delivered

The pack rollout is complete. All five planned ecosystems ship as self-contained
packs under `src/audit_core/`, plus a shared `rust_wasm` support module and
additional packs (Soroban, Stylus, Sway, TON, Cardano) landed on the same
interface:

| Ecosystem | Pack | Capabilities |
|---|---|---|
| Solana / Anchor | `solana/` | fingerprint · detect · threat · exploit · dynamic |
| Cairo / Starknet | `cairo/` | + Move-Prover-style `prove` |
| Move (Aptos/Sui) | `move_lang/` | + `prove` + `fuzz` |
| CosmWasm | `cosmwasm/` | fingerprint · detect · threat · exploit · dynamic |
| ink! | `ink/` | fingerprint · detect · threat · exploit · dynamic |
| (shared) | `rust_wasm/` | cargo/`cargo-audit` orchestration + clippy SAST |

Every pack flows through the same scope→triage→severity→report engine and the p1
`skeleton` tool, exposing `<pack>-*` CLI subcommands and MCP tools. The prose
below is kept as design rationale. **Remaining constraint (not a code gap):** as
the "Tooling gaps" note calls out, ink! and CosmWasm have thin *upstream* security
tooling, so those packs lean on custom detectors + methodology rather than
wrapping third-party analyzers — an external ecosystem reality, not unfinished work.

## Sequencing: pilot-first, then extract packs, then the rest

Ecosystems come first — but not all at once, and not onto the current EVM
monolith. The order that avoids a rewrite:

1. **Build one non-EVM pilot (Solana).** Add it with a *light* internal seam
   (separate module tree, its own fingerprinting/tools/taxonomy). Do **not**
   thread `if chain == …` branches through the existing EVM phases.
2. **Extract the pack architecture from two real examples.** With `web3-evm`
   and the Solana pilot both concrete, the correct `Step / ArtefactSchema /
   Detector / ToolSpec / Pack` boundary is *observed*, not guessed — satisfying
   the "generalize from two examples, never one" rule.
3. **Land the remaining four as packs.** Cairo, Move, CosmWasm, ink! each plug
   in via the now-proven pack interface, reusing the whole
   scope→fingerprint→threat-model→triage→…→report pipeline unchanged.

This honours "add the ecosystems first" while keeping the codebase clean: the
pilot pays for the abstraction, and the abstraction makes ecosystems 3–6 cheap.

## What every ecosystem reuses vs. must provide

The 10-phase methodology is ecosystem-agnostic; only the domain layer changes.

**Reused unchanged (engine / methodology):** scope & provenance, the threat-model
*flow*, triage mechanics (confidence, correlation, hit-rate), manual-review
support, severity → report → remediation, `validate`, `render`, `run`, the MCP
surface.

**Provided per ecosystem (the pack):** source/artefact **fingerprinting**, the
**tool** integrations, the **vuln taxonomy**, the **dynamic-analysis** (fuzzers /
provers), and the **detectors**.

A pleasing validation of the approach: **every one of these ecosystems has a
"selector"-like function identifier**, so the fingerprinting concept generalizes
directly — each pack just supplies its own derivation:

| Ecosystem | Function identifier | Derivation |
|---|---|---|
| EVM | 4-byte selector | `keccak256(sig)[:4]` |
| Solana/Anchor | 8-byte discriminator | `sha256("global:<name>")[:8]` |
| Starknet/Cairo | selector | `starknet_keccak(name)` (Keccak, masked to 250 bits) |
| ink! | 4-byte selector | `blake2b(sig)[:4]` |
| Move | function/module handle | typed signature (no hash) |
| CosmWasm | message variant | JSON schema of `ExecuteMsg`/`QueryMsg` |

`keccak.py` already covers EVM and most of Starknet; the others are one small
hash helper each.

## Prioritisation

By contest volume × tooling maturity × TVL. Higher = build sooner.

| Ecosystem | Lang / VM | Contest volume | Tooling maturity | Priority |
|---|---|---|---|---|
| Solana / Anchor | Rust / SVM | High | Medium | **1 (pilot)** |
| Cairo / Starknet | Cairo / CairoVM | Medium–High | Medium (Crytic tools) | 2 |
| Move (Aptos/Sui) | Move | Medium (Sui rising) | Medium (Move Prover) | 3 |
| CosmWasm | Rust / Wasm | Medium | Low–Medium | 4 |
| ink! | Rust / Wasm | Low | Low | 5 |

---

## 1. Solana / Anchor — pilot

**Model.** Account-based, not contract-storage: programs are (mostly) stateless
and operate on **accounts** passed in per instruction; state lives in accounts
and PDAs (program-derived addresses); cross-program invocation (CPI) instead of
`call`. This is the biggest mental shift from EVM and the source of most bugs.

**Fingerprinting.** Parse the **Anchor IDL** (instructions, accounts, types),
program ID, and 8-byte discriminators (`sha256("global:<ix>")[:8]`,
`sha256("account:<Name>")[:8]`). Non-Anchor native programs: recover instruction
layout heuristically.

**Tools.** `anchor`, `cargo build-sbf`, `cargo-audit`, Sec3 X-ray / Soteria,
Trident (Ackee, coverage-guided fuzzing), L3X / radar static analyzers.

**Top vuln classes (the taxonomy this pack registers):** missing signer check,
missing owner/`is_writable` check, account-type confusion ("cosplay"), arbitrary
CPI / unchecked program ID, PDA seed collision & bump handling, missing
rent-exemption, `close`-then-reinit, duplicate mutable accounts, sysvar
spoofing, unchecked integer math, missing `has_one`/constraint validation.

**Dynamic.** Trident invariant fuzzing seeded from the IDL; `anchor test`.

---

## 2. Cairo / Starknet

**Model.** Cairo 1 (Rust-like) over a STARK-provable VM; **everything is a
`felt252` field element**, so arithmetic and overflow semantics differ from EVM
(native `u256` came later). Starknet has native account abstraction and
**L1↔L2 messaging**.

**Fingerprinting.** Contract **class hash**, ABI, and selectors via
`starknet_keccak` (Keccak masked to 250 bits — reuses `keccak.py`).

**Tools.** `scarb`, **Starknet Foundry (`snforge`)**, and the Crytic static
analyzers **Caracal** (Cairo 1) / **amarna** (Cairo 0) — a real advantage, since
Trail of Bits already maintains analyzers here.

**Top vuln classes:** `felt` over/underflow & unsafe casts, L1→L2 message
replay / unconsumed messages, `l1_handler` auth, account-abstraction
validate/execute gaps, storage-var collisions, reentrancy via `call_contract`,
unchecked `library_call` (class-hash) upgrades.

**Dynamic.** `snforge` fuzz + invariant tests; Caracal detectors feed triage.

---

## 3. Move (Aptos / Sui)

**Model.** Resource-oriented language with **linear types** and abilities
(`copy`/`drop`/`store`/`key`) — many EVM bug classes (reentrancy, arbitrary
storage writes) are *structurally impossible*, which shifts the bug surface to
access control, arithmetic, and object handling. **Aptos (account/global
storage) and Sui (object-centric ownership) differ enough to be sub-packs.**

**Fingerprinting.** Module & function signatures, ability constraints, resource
types; Sui object types and ownership.

**Tools.** `aptos move` / `sui move`, the **Move Prover** (formal verification
via `spec {}` blocks — a strong, distinctive angle), `move-analyzer`, ecosystem
fuzzers.

**Top vuln classes:** capability/access-control leaks, arithmetic
overflow/precision, generic type confusion, resource leaks / missing `acquires`,
`public entry` over-exposure, Sui object ownership & transfer bugs, flash-loan-
style economic bugs within Move.

**Dynamic.** Move Prover specs (prove invariants outright) + fuzzing.

---

## 4. CosmWasm

**Model.** Rust compiled to Wasm on Cosmos-SDK chains; **actor / message-passing**
model with `instantiate` / `execute` / `query` / `migrate` / `sudo` / `reply`
entry points and IBC. Sub-message `reply` handling is a reentrancy-like surface.

**Fingerprinting.** JSON schema of `ExecuteMsg` / `QueryMsg` / `InstantiateMsg`,
code ID, entry-point set.

**Tools.** `cargo`, `cosmwasm-check`, `cw-multi-test`, `cargo-audit`.

**Top vuln classes:** missing admin/authorization checks, `migrate()` auth,
sub-message (`reply`) reentrancy, unbounded iteration → gas exhaustion, IBC
packet replay/timeout handling, funds/`BankMsg` accounting, integer overflow.

**Dynamic.** `cw-multi-test` scenario + invariant tests.

---

## 5. ink!

**Model.** Rust + the ink! macro framework, compiled to Wasm on Substrate's
`pallet-contracts`; contract with storage, messages, events, and cross-contract
calls. Smallest ecosystem, least-mature security tooling.

**Fingerprinting.** The `.contract` metadata bundle (messages, events, and
4-byte **blake2** selectors), code hash.

**Tools.** `cargo-contract`, **drink** (testing), `cargo-audit`.

**Top vuln classes:** cross-contract reentrancy, integer overflow, missing
access control, storage exhaustion / trapping, unchecked cross-contract call
results.

**Dynamic.** drink!-based scenario tests.

---

## The Rust sub-family (shared leverage)

Solana, CosmWasm, and ink! are all **Rust → Wasm/SBF**, so they share real
infrastructure the packs can factor into a small common helper: `cargo` build
orchestration, `cargo-audit` (RustSec advisories), Rust overflow/`checked_*`
analysis, and crate-dependency fingerprinting. Cairo (its own toolchain) and
Move (its own language + Prover) stand apart. This suggests a natural grouping:
a shared `rust-wasm` support module three packs draw on, plus standalone Cairo
and Move packs.

## Build sequence (interleaved with the pack refactor)

1. **Solana pilot** into a seamed module tree (own fingerprinting, tools,
   taxonomy, discriminator helper) — no EVM-phase edits.
2. **Extract packs** (`domain-pack-architecture.md` Steps 0–4) from EVM + Solana
   as the two examples.
3. **Cairo pack** — leverages `keccak.py` (sn_keccak) and Crytic's Caracal.
4. **Move pack** (Aptos first, Sui sub-pack) — Move Prover integration is the
   headline feature.
5. **CosmWasm** and **6. ink!** packs, reusing the `rust-wasm` support module.

Acceptance test throughout: adding ecosystems 3–6 must touch **zero**
`audit_core/engine/` files. If it does, the pack boundary leaked.

## Risks & notes

- **Breadth vs. depth per ecosystem.** A shallow pack for five chains is worth
  less than a deep pack for two. Prioritise depth on Solana + Cairo before
  spreading thin.
- **Tooling gaps.** ink! and CosmWasm have thin security tooling; those packs
  lean more on methodology + custom detectors than on wrapping existing tools.
- **Sui vs. Aptos divergence.** Treat Sui as a sub-pack of Move, not an
  afterthought — the object model changes the bug surface materially.
- **Don't fork the methodology.** Every ecosystem flows through the *same*
  triage→severity→report engine; only the domain layer differs. If a pack wants
  to change the engine, reconsider the boundary first.
