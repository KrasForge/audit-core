# Framework-specific bug classes

Every domain pack detects a shared **common core** of bug classes that recur
across all smart-contract ecosystems (access control, arithmetic, oracle
validation, reentrancy, rounding, vault-share accounting, …). On top of that
core, each framework has bug classes rooted in *its own* execution model,
account/storage model, or type system — the classes that do not translate to
other ecosystems. This document catalogs those **framework-specific** classes,
pack by pack.

Each pack registers its taxonomy in `src/audit_core/<pack>/taxonomy.py`; the ids
below are the stable `category` tags that detectors and findings carry
(`<pack>.<category>`). See [domain-pack-architecture.md](domain-pack-architecture.md)
for how the packs are seamed from the core engine.

---

## The common core (shared across all frameworks)

These classes appear in every pack (sometimes under a framework-flavored id) and
are **not** repeated in the per-framework tables below:

`access-control` · `arithmetic-overflow` / `unchecked-arithmetic` ·
`oracle-validation` · `reentrancy` · `rounding-direction` ·
`vault-share-accounting` · `signature-safety` · `token-compatibility` ·
`input-validation` · `emergency-pause` · `native-value-accounting` ·
`mev-ordering` · `governance-flashloan` · `upgrade-authority` · `dos-griefing` ·
`unchecked-call-result` (Rust/Wasm packs).

The **rust_wasm** pack is the framework-agnostic base — it detects *only* the
common core and has no framework-specific classes of its own.

---

## EVM / Solidity

The EVM pipeline's Phase-3 detectors go well beyond the common core into
Solidity- and EVM-specific territory. Each has a standalone reference doc:

| Bug class | What it is |
|---|---|
| Proxy / delegatecall safety | Storage-layout collisions, uninitialized implementations, `delegatecall` hazards — [proxy-safety.md](proxy-safety.md) |
| EIP-7702 delegation | EOA-code delegation hazards, `tx.origin`/`msg.sender` assumptions — [eip7702-safety.md](eip7702-safety.md) |
| ERC-4337 account abstraction | UserOp validation, paymaster and bundler trust — [erc4337-aa.md](erc4337-aa.md) |
| ERC-4626 vaults | First-depositor inflation, preview/round mismatches — [erc4626-vault.md](erc4626-vault.md) |
| ERC-7540 async vaults | Async request/claim lifecycle bugs — [erc7540-async-vault.md](erc7540-async-vault.md) |
| Restaking / LRT | Slashing, withdrawal-queue and operator accounting — [restaking-pack.md](restaking-pack.md) |
| Uniswap-v4 hooks | Hook permission and callback-ordering bugs — [univ4-hook.md](univ4-hook.md) |
| ABI encoding | `abi.encodePacked` collisions, malformed calldata — [encoding-safety.md](encoding-safety.md) |
| Low-level call safety | Unchecked `.call`/`.delegatecall` return values — [lowlevel-call-safety.md](lowlevel-call-safety.md) |
| Forced-ether / balance | `address(this).balance` assumptions, `selfdestruct` pushes — [balance-safety.md](balance-safety.md) |
| Randomness / timing | `block.timestamp`/`blockhash` as entropy — [randomness-time.md](randomness-time.md) |
| NFT (ERC-721/1155) | Safe-transfer callbacks, approval scope — [nft-safety.md](nft-safety.md) |
| Compiler / pragma | Known solc bugs, floating pragmas — [compiler-safety.md](compiler-safety.md) |
| Gas-parameter safety | Hardcoded gas stipends, 63/64 rule — [gas-parameter-safety.md](gas-parameter-safety.md) |
| Identifier / unicode | Homoglyph and bidi source spoofing — [identifier-safety.md](identifier-safety.md) · [unicode-safety.md](unicode-safety.md) |
| Account / token compat | Fee-on-transfer, rebasing, non-standard ERC-20 — [account-compatibility.md](account-compatibility.md) |
| Cross-chain / bridge | Message replay, chain-id binding — [cross-chain-safety.md](cross-chain-safety.md) |

---

## Solana (SVM / Anchor)

Solana's account model — every account is passed in by the caller and must be
validated — creates a whole family of bugs that do not exist on account-less
VMs. Taxonomy: `src/audit_core/solana/taxonomy.py`.

| Class (id) | Sev | Why it's Solana-specific |
|---|---|---|
| `missing-signer-check` | high | An instruction acts on an account without verifying the required party actually **signed** the transaction. |
| `missing-owner-check` | high | An account is used without confirming its **owning program**, or a mutated account is not required to be writable. |
| `account-type-confusion` | high | An account is deserialized as a type without validating its **discriminator**, letting one account type cosplay another. |
| `arbitrary-cpi` | high | A cross-program invocation (CPI) targets a **program id that is attacker-controllable** or otherwise unchecked. |
| `pda-seed-handling` | medium | A program-derived address uses **collidable seeds** or an unchecked / non-canonical bump. |
| `rent-and-revival` | medium | An account is left rent-payable, or a **closed account can be revived** and reinitialized. |
| `duplicate-mutable-accounts` | medium | An instruction accepts the **same account in two mutable positions** without a distinctness check. |
| `sysvar-spoofing` | medium | A sysvar (clock, rent, instructions) is accepted without checking it is the **canonical address**. |
| `missing-constraint` | medium | A relationship that should be enforced with Anchor's `has_one` / `constraint` is **not validated**. |
| `unvalidated-remaining-accounts` | high | `remaining_accounts` are supplied **outside `#[derive(Accounts)]`** (no owner/key checks); iterating them into a CPI/transfer without validation lets an attacker inject arbitrary accounts. |

_(Solana also carries `arithmetic-cast` — narrowing-cast precision loss — as a
specialization of the common arithmetic class.)_

---

## Cairo / Starknet

Cairo's `felt252` field arithmetic, native account abstraction, and L1↔L2
messaging are the source of its unique classes. Taxonomy:
`src/audit_core/cairo/taxonomy.py`.

| Class (id) | Sev | Why it's Cairo-specific |
|---|---|---|
| `felt-overflow` | medium | `felt252` arithmetic wraps **modulo the field prime** and felt↔sized-int casts truncate, differing from `u256` expectations. |
| `l1l2-message-replay` | high | An **L1↔L2 message** can be replayed or is never consumed, or a nonce/consumption check is missing. |
| `l1-handler-auth` | high | An `l1_handler` entrypoint does not verify the **L1 sender** allowed to trigger it. |
| `account-abstraction` | high | An account contract's **`__validate__`/`__execute__`** has a missing signature check, a validate/execute mismatch, or a fee bypass. |
| `storage-collision` | medium | Manual storage addressing or component/mixin overlap makes two **storage vars share an address**. |
| `library-call-upgrade` | high | `library_call` or `replace_class` uses an **attacker-influenced class hash**, allowing an upgrade hijack. |
| `reentrancy-callback` | high | State updated after a **token-receiver hook / `on_*` callback** into an external contract with no reentrancy guard. |
| `unchecked-syscall-result` | medium | A low-level `*_syscall` **`SyscallResult` is discarded** (`let _ = ...`), silently swallowing a failed call_contract / library_call / deploy / send_message_to_l1. |

---

## Move (Aptos / Sui)

Move's resource types, capability pattern, generics, and (on Sui) the object
model create classes with no EVM analog. Taxonomy:
`src/audit_core/move_lang/taxonomy.py`.

| Class (id) | Sev | Why it's Move-specific |
|---|---|---|
| `capability-leak` | high | A **capability** is stored or returned where an unauthorized caller can obtain and misuse it. |
| `generic-type-confusion` | high | A generic instantiation (**phantom type / witness**) lets one type stand in for another. |
| `resource-leak` | medium | A **resource** is dropped or left dangling, or a function reads global storage without the required **`acquires`**. |
| `public-entry-exposure` | high | A **`public entry`** function exposes a privileged operation without an adequate authorization check. |
| `sui-object-ownership` | high | **Shared vs. owned object** confusion, an unintended `public_transfer`, or a wrapped-object escape. |
| `witness-ownership` | high | A public function accepts a **one-time-witness** type without verifying it, or a Sui object escapes its intended owner. |
| `randomness-undergasing` | high | (Aptos) A **`public entry fun`** reads `aptos_framework::randomness` without the `#[randomness]` gate — vulnerable to test-and-abort / undergasing. |

---

## CosmWasm

CosmWasm's actor model — messages, sub-messages with replies, `info.funds`, and
IBC — is the root of its specific classes. Taxonomy:
`src/audit_core/cosmwasm/taxonomy.py`.

| Class (id) | Sev | Why it's CosmWasm-specific |
|---|---|---|
| `missing-admin-auth` | high | An `execute` variant runs a privileged action with **no admin / sender authorization**. |
| `migrate-auth` | high | A **`migrate()`** entrypoint runs without admin authorization or migrates state unsafely. |
| `reply-reentrancy` | high | A **`reply` / sub-message** path allows reentrancy back into the contract. |
| `unbounded-iteration` | medium | A loop over **user-growable state** can exhaust gas and brick the contract. |
| `ibc-handling` | high | An **IBC** entrypoint has replayable packets or missing timeout / ack handling. |
| `funds-accounting` | high | Attached **`info.funds`** or `BankMsg` amounts are mishandled (over/under-payment, missing validation). |
| `submsg-reply-safety` | high | A **`SubMsg` reply id** is dispatched but not handled, or `reply()` does not dispatch on `msg.id`. |
| `unchecked-address` | high | A user-supplied address is wrapped with **`Addr::unchecked`** instead of `deps.api.addr_validate`, skipping bech32 validation / normalization. |

---

## ink!

ink!'s `#[ink(message)]` dispatch, `env().transfer` native value, and
cross-contract `Ref` calls drive its specific classes. Taxonomy:
`src/audit_core/ink/taxonomy.py`.

| Class (id) | Sev | Why it's ink!-specific |
|---|---|---|
| `caller-authorization` | high | A mutating **`#[ink(message)]`** moves funds or mints/burns without a caller authorization check. |
| `external-call-ordering` | high | A message sends native value via **`env().transfer`** and only *afterwards* updates balances (CEI violation). |
| `storage-exhaustion` | medium | **Unbounded storage growth** or iteration over an unbounded collection can trap the contract. |
| `cross-contract-reentrancy` | high | State written after an external **cross-contract call** with no reentrancy guard. |
| `allow-reentry-flag` | high | A cross-contract call sets **`CallFlags::ALLOW_REENTRY`** / `set_allow_reentry(true)`, re-enabling the reentrancy ink! disables by default. |

_(ink! shares `unchecked-call-result` with the Rust/Wasm common core.)_

---

## Soroban / Stellar

Soroban's `require_auth` authorization, tiered storage with time-to-live, and
typed `DataKey` storage keys are the root of its specific classes. Taxonomy:
`src/audit_core/soroban/taxonomy.py`. See also [soroban-pack.md](soroban-pack.md).

| Class (id) | Sev | Why it's Soroban-specific |
|---|---|---|
| `missing-require-auth` | high | State/value change on behalf of an address without **`require_auth` / `require_auth_for_args`**, so any caller can act as it. |
| `storage-ttl-archival` | medium | Storage written without extending its **time-to-live**, so an entry can expire / archive and read back as absent. |
| `unsafe-cross-contract` | high | A cross-contract call targets a **caller-controlled / unvalidated contract id**, or trusts its return value. |
| `unsafe-storage-key` | medium | A storage entry is keyed by a **raw scalar** instead of a typed **`DataKey`** enum, so keys from different namespaces collide. |
| `temporary-storage-critical` | high | Balance/amount-like state is written to **`temporary()`** storage, which is evicted **permanently** on TTL lapse (unlike persistent state), so accounting can silently reset. |

---

## Summary

| Framework | Specific classes | Model that creates them |
|---|:-:|---|
| EVM / Solidity | 17 (see docs) | proxies, EIPs, ERCs, EVM opcodes |
| Solana | 10 | caller-supplied account model |
| Cairo / Starknet | 8 | felt252 field, native AA, L1↔L2, syscalls |
| Move (Aptos/Sui) | 7 | resources, capabilities, objects, randomness |
| CosmWasm | 8 | actor/sub-message model, IBC, addresses |
| ink! | 5 | message dispatch, native transfer, call flags |
| Soroban | 5 | require_auth, tiered TTL storage, DataKey |
| Arbitrum Stylus | 4 | reentrancy off-by-default, Solidity interop, sol_storage! layout, #[payable] router |
| Fuel / Sway | 4 | `#[storage]` attributes, native-asset `msg_asset_id`, predicate auth, forc build |
| TON | 4 | message bounces, `recv_internal` sender, send-mode flags, external-message seqno replay |
| Cardano / Aiken | 8 | eUTXO validators, datum/redeemer, value-preservation, double-satisfaction, mint policies |
| rust_wasm | 0 | framework-agnostic (common core only) |
