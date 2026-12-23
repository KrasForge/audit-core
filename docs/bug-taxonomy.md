# Bug taxonomy

The catalogue of bug classes audit-core covers, and *how* it covers each across
the pipeline. This is the conceptual map; its companions are the concrete surfaces:

- **[detectors.md](detectors.md)**, the 74 Phase-3 `*_scan` detector *shapes* (the
  automated half of the coverage below), with severity/confidence per shape.
- **[phases.md](phases.md)**, the pipeline that produces the coverage (p3 automated
  triage, p4 manual review lanes, p5 dynamic/formal, p6 exploit/economic).
- **[the severity model](severity-model.md)**, how a class instance becomes a rated finding.

## How coverage works

A bug class is rarely caught by one tool. audit-core layers coverage, so a class
flagged automatically is also *hunted by hand* and *proven dynamically*:

| Tier | Phase | What it contributes |
|---|---|---|
| **Detect** | p3, automated triage | `*_scan` pattern/structural detectors flag candidate sites (zero-false-positive, `scan_all`) |
| **Review** | p4, manual review lane | a human specialist confirms/refutes and finds the logic bugs no detector catches |
| **Prove** | p5, dynamic analysis | invariant fuzzing / formal / mutation turns a suspicion into a reproduced violation |
| **Model** | p6, exploit dev | PoC + economic model: is it *actually* exploitable and profitable |

The Covered by column below names the load-bearing entry in each tier that applies
(p3 detector in `code`, the p4 review lane, and the p5/p6 technique). A class with no p3
detector is review-first. It lives in manual review and dynamic analysis.

## The DASP-10 baseline

Every finding carries a DASP-10 tag (the classic Decentralized Application Security
Project top-10). DASP-10 is the *anchor*, but it predates modern DeFi, so audit-core
extends it: everything DASP folds into DASP-10 "Unknown Unknowns" (oracle
manipulation, share-inflation, MEV, cross-chain, account abstraction, ZK, …) is broken
out into its own families below.

| # | DASP-10 category | audit-core family (below) |
|---|---|---|
| 1 | Reentrancy | [Reentrancy & composition](#1-reentrancy--unsafe-composition) |
| 2 | Access Control | [Access control & authorization](#2-access-control--authorization) |
| 3 | Arithmetic | [Arithmetic & precision](#3-arithmetic--precision) |
| 4 | Unchecked Low-Level Calls | [Low-level calls & encoding](#8-low-level-calls--encoding) |
| 5 | Denial of Service | [Denial of service & griefing](#7-denial-of-service--griefing) |
| 6 | Bad Randomness | [Randomness & time](#16-randomness--time-dependence) |
| 7 | Front-Running | [MEV, ordering & slippage](#6-mev-ordering--slippage) |
| 8 | Time Manipulation | [MEV, ordering & slippage](#6-mev-ordering--slippage) |
| 9 | Short Addresses | folded into [token integration](#10-token-standard-integration-erc-20-family) |
| 10 | Unknown Unknowns | families 4-5, 9-21 (the modern DeFi classes) |

---

## 1. Reentrancy & unsafe composition

*DASP-1.* Re-entering a contract before its state settles, or trusting an untrusted
callback.

| Bug class | What it is | Covered by |
|---|---|---|
| Classic / cross-function reentrancy | External call before state update lets the callee re-enter | `reentrancy`, reentrancy-composition lane, p5 invariant fuzz |
| Read-only reentrancy | A view returns mid-update state that a consumer trusts | `reentrancy`, p1 `read_only_reentrancy`, reentrancy-composition lane |
| Cross-contract reentrancy | Shared state re-entered via a second contract | reentrancy-composition lane, p5 |
| Unsafe callback / hook | Attacker-controlled callback runs inside a critical section | `hook_scan`, `callback_auth_scan` |
| Safe-mint / safe-transfer reentrancy | `onERC721Received` / `onERC1155Received` re-enters | `nft_scan` |
| ERC-777 hook reentrancy | `tokensReceived` / `tokensToSend` fires inside a plain-looking transfer, or is callable directly | `erc777_scan`, `token_assumptions` |

## 2. Access control & authorization

*DASP-2.* Who may do what, and the gaps.

| Bug class | What it is | Covered by |
|---|---|---|
| Missing / incorrect auth | A privileged action lacks (or mis-checks) its guard | `access_scan`, access-control lane |
| Unprotected initializer | `initialize()` callable by anyone | `access_scan`, `proxy_scan`, access-control lane |
| `tx.origin` authentication | Auth on `tx.origin` is phishable | `access_scan` |
| Privilege escalation / role confusion | A role reaches a capability it should not | p1 `control_plane_scan`, access-control lane |
| Unprotected `selfdestruct` / `delegatecall` | Anyone can destroy or hijack the contract | `selfdestruct_scan`, `proxy_scan` |
| Unauthenticated flash-loan / pool callback | Callback does not verify the lender/pool caller | `callback_auth_scan` |

## 3. Arithmetic & precision

*DASP-3.* Math that overflows, truncates, or rounds the wrong way.

| Bug class | What it is | Covered by |
|---|---|---|
| Overflow / underflow / unsafe cast | Truncating downcast or unchecked math | `arithmetic_scan`, accounting lane |
| Rounding direction / precision loss | Rounds in the user's favour or loses precision | `rounding_scan`, accounting lane, p5 |
| Stale accumulator ("sync before mutate") | Rewards/debt price against a stale index | `accrual_scan` |

## 4. Accounting & value math

*DASP-10.* Share/asset bookkeeping, the DeFi heart.

| Bug class | What it is | Covered by |
|---|---|---|
| Vault share inflation (first-depositor) | Donation skews share price to steal deposits | `vault_scan`, `async_vault_scan`, accounting lane, p5 |
| ERC-4626 rounding / share accounting | Convert/preview rounding leaks value | `vault_scan`, accounting lane |
| Async-vault (ERC-7540) request/claim pricing | Double-claim, controller auth, request-vs-claim price | `async_vault_scan` |
| Fee / interest math | Fee split or interest accrual mis-computed | accounting lane, p4 `business_logic_review`, p5 invariant |
| ETH value accounting | `msg.value` in a loop, forced/locked ether | `ethvalue_scan`, `balance_scan` |

## 5. Oracle & price manipulation

*DASP-10.* Trusting a manipulable or stale price.

| Bug class | What it is | Covered by |
|---|---|---|
| Spot-price / AMM manipulation | Pricing off a manipulable spot reserve | `oracle_scan`, oracle-pricing lane, p6 economic |
| Stale / negative answer, missing bounds | No staleness/min-max/round check on the feed | `oracle_guard_scan`, `oracle_scan`, oracle-pricing lane |
| L2 sequencer-uptime gap | Feed read without the sequencer-up check | `oracle_guard_scan`, `l2_scan` |
| Decimals mismatch | Feed/token decimals assumed | `oracle_scan`, oracle-pricing lane |

## 6. MEV, ordering & slippage

*DASP-7 / DASP-8.* Value extracted by controlling transaction order or time.

| Bug class | What it is | Covered by |
|---|---|---|
| Missing slippage / min-out | Swap with `amountOutMin = 0` | `mev_scan`, `slippage_scan`, mev-ordering lane |
| Missing deadline | Trade executes at a stale, attacker-chosen block | `mev_scan`, mev-ordering lane |
| Sandwich / front-running | Ordering-dependent value leak | mev-ordering lane, p6 economic |
| Unprotected liquidation | Liquidation front-runnable / grief-able | mev-ordering lane |
| `block.timestamp` / `block.number` as clock | Miner-influenceable timing | `mev_scan`, `randomness_scan` |

## 7. Denial of service & griefing

*DASP-5.* Making a path revert, stall, or run out of gas.

| Bug class | What it is | Covered by |
|---|---|---|
| Unbounded loop over state array | Growth makes a critical path un-callable | `dos_scan`, p5 gas-DoS |
| External call in a loop | One reverting callee blocks the batch | `dos_scan`, `gas_scan` |
| Gas griefing / fixed-gas stipend | Fixed-gas send or unbounded returndata | `gas_scan`, `gasparam_scan` |
| Parallel-array length mismatch | Co-indexed arrays of unequal length revert / mispair | `array_length_scan` |
| Pausability gap | Pause with no unpause, or a drain path not pause-gated | `emergency_scan`, `pause_coverage_scan` |

## 8. Low-level calls & encoding

*DASP-4.* Unchecked raw calls and ambiguous encoding.

| Bug class | What it is | Covered by |
|---|---|---|
| Unchecked call / transfer return | Silent failure treated as success | `lowlevel_scan`, `erc20_scan` |
| Call to codeless address ("phantom") | `call` to an EOA / not-yet-deployed target returns success | `codeless_call_scan` |
| `abi.encodePacked` collision | Ambiguous packed encoding across dynamic args | `encoding_scan` |
| Missing input validation | Zero-address / bounds / array checks absent | `validation_scan` |

## 9. Upgradeability & proxies

*DASP-2 / DASP-10.* Proxy patterns and their storage hazards.

| Bug class | What it is | Covered by |
|---|---|---|
| Storage-layout collision / gap | New/reordered slots corrupt state on upgrade | `proxy_scan`, `storage_scan`, p1 `storage_layout_diff`, upgradeability lane |
| Uninitialized implementation | Impl left initializable / not `_disableInitializers()` | `proxy_scan`, upgradeability lane |
| Unsafe / arbitrary `delegatecall` | Caller-controlled delegatecall target | `proxy_scan`, upgradeability lane |
| Context hazard | `immutable`/constructor state in an upgradeable contract | `context_hazard_scan` |

## 10. Token-standard integration (ERC-20 family)

*DASP-4 / DASP-9 / DASP-10.* Assuming tokens behave "normally".

| Bug class | What it is | Covered by |
|---|---|---|
| Unchecked ERC-20 transfer / approve | Missing-return or `false`-return token | `erc20_scan`, p1 `token_compatibility_matrix` |
| Weird-token assumptions | Fee-on-transfer / rebasing / weird-decimals / no-return | `token_scan`, `token_standard_scan`, p5 adversarial-mock |
| xERC20 bridge mint/burn limits | Cross-chain mint limit / rate-limit gaps | `xerc20_scan` |
| NFT safety | 721/1155 batch length, safe-mint reentrancy, approval | `nft_scan` |
| Token-bound accounts (ERC-6551) | TBA ownership / execution assumptions | `tba_scan` |

## 11. Signatures, permits & replay

*DASP-10.* Signed-message handling.

| Bug class | What it is | Covered by |
|---|---|---|
| EIP-2612 / Permit2 misuse | Nonce not consumed, witness unbound, expiry ignored, permit front-run DoS | `permit_scan` |
| ERC-3009 `transferWithAuthorization` | Front-runnable submit, unconsumed nonce, window unenforced | `erc3009_scan` |
| Signature malleability / replay | No domain separator, cross-chain/cross-account replay, `ecrecover` `s`-malleability | `signature_scan` |
| Smart-account signatures (ERC-6492/7739) | Counterfactual-signer / cross-account replay | `account_sig_scan` |

## 12. Account abstraction

*DASP-10.* ERC-4337 and the smart-account stack.

| Bug class | What it is | Covered by |
|---|---|---|
| ERC-4337 paymaster / validation | Paymaster drain, EntryPoint checks, validation-rule violations | `aa_scan`, `aa_ext_scan`, account-abstraction lane |
| Modular accounts (ERC-6900 / 7579) | Unguarded module install, missing type check, validator bypass, unnamespaced storage | `modular_account_scan`, account-abstraction lane |
| EIP-7702 delegated EOA | Broken is-EOA check, storage collision, unprotected init | `eip7702_scan`, account-abstraction lane |
| Safe modules | Unsafe module wiring / guard bypass | `safe_module_scan`, account-abstraction lane |
| Smart-account compatibility | Unsafe `transferFrom`, `ecrecover`-only auth | `account_compat_scan` |

The detectors answer the site-level questions here. The **conditional
`account-abstraction-reviewer` lane** (#3397) takes the residue they structurally
cannot reach: paymaster drain *economics* given this validation logic, install
ordering and validator/hook *composition*, storage namespacing under the account's
real install order, and the 7702 delegation lifecycle. It is dispatched only when
the target has an AA surface, and `lane-briefing.json` records the N/A with its
reason when it does not.

## 13. Cross-chain, bridges & L2

*DASP-10.* Trust that crosses a domain boundary.

| Bug class | What it is | Covered by |
|---|---|---|
| Untrusted remote / replay | Trusted-remote misconfig, message replay | `bridge_scan`, cross-chain lane |
| Unhandled failed message | Blocking `receive`, no failure path | `bridge_scan`, p2 `message_lifecycle_analysis`, cross-chain lane |
| L2 address aliasing | L1-to-L2 `msg.sender` alias not applied | `l2_scan`, cross-chain lane |
| Cross-domain sender unvalidated | OP-Stack `xDomainMessageSender` not bound to the messenger | `l2_scan` |
| Retryable-ticket / L2 timing | Unsafe retryable value, `block.number` as L1 clock | `l2_scan` |

## 14. Cryptography, ZK & precompiles

*DASP-10.* On-chain crypto and verifiers, and the ZK circuits the verifiers check.

| Bug class | What it is | Covered by |
|---|---|---|
| Precompile guard missing | BN254/BLS12-381/P-256 success flag / subgroup / on-curve unchecked | `precompile_crypto_scan` |
| Fiat-Shamir incompleteness | Transcript omits a public input/commitment ("Frozen Heart") | `fiat_shamir_scan` |
| Attested settlement / Merkle distributor | Swappable root, payout-to-wrong-earner, replayable nullifier | `attested_settlement_scan` |
| VRF / verifiable randomness misuse | Unvalidated proof, request/fulfill assumptions | `vrf_scan` |
| Under-constrained circuit | A `<--` no constraint binds, `assert()` used as a constraint, a comparator input with no range check, a division by an unproven-non-zero divisor, an unbound public signal: the prover's witness satisfies the circuit while the statement is false | `circom_scan`, `circomspect_analysis`, the `circom-*` pack, p2 `zk-exploit` attack tree |

## 15. Governance

*DASP-10.* Voting and execution.

| Bug class | What it is | Covered by |
|---|---|---|
| Flash-loan / live-balance voting | Voting power from a same-block borrow | `governance_scan`, p6 economic |
| Double execution | A proposal executable twice | `governance_scan` |
| Checkpoint accounting | ERC20Votes checkpoint off-by-one / un-moved power | `checkpoint_scan` |

## 16. Randomness & time dependence

*DASP-6 / DASP-8.* Predictable entropy or manipulable time.

| Bug class | What it is | Covered by |
|---|---|---|
| Block-derived entropy | `blockhash`/`block.prevrandao`/timestamp as randomness | `randomness_scan` |
| VRF misuse | Verifiable-randomness integration errors | `vrf_scan` |
| Block-number / timestamp clock | Rollup-specific timing assumptions | `mev_scan`, `l2_scan` |

## 17. Restaking & intents

*DASP-10.* Newer composition primitives.

| Bug class | What it is | Covered by |
|---|---|---|
| Restaking (EigenLayer-style) | Operator/AVS slashing & withdrawal assumptions | `restaking_scan` |
| Cross-chain intents (ERC-7683) | Unvalidated filler data, unbound settlement oracle, missing deadline | `intent_scan` |

## 18. Hooks, singleton AMM & transient storage

*DASP-10.* Uniswap-V4-era patterns.

| Bug class | What it is | Covered by |
|---|---|---|
| V4 hook safety | Callback auth, unsettled deltas, permission mismatch | `hook_scan` |
| Transient storage (EIP-1153) | `tstore`/`tload` not cleared across the call | `transient_scan` |
| Blob opcodes (EIP-4844) | `blobhash` returns 0 for an absent blob; `blobbasefee` is an unbounded market price | `blob_scan`, `bytecode_evm_analysis` |

## 19. Business logic & state machines

*DASP-10 "Unknown Unknowns", the review-first core.* No generic detector catches these;
they are found by hand and proven by fuzzing.

| Bug class | What it is | Covered by |
|---|---|---|
| Spec-vs-implementation gap | Code diverges from intended behaviour | business-logic lane, p4 `business_logic_review` |
| State-machine error | Illegal transition / stuck state | p2 `state_machine_analysis`, p4 `lifecycle_review` |
| Broken protocol invariant | An always-true property that is not | p2 `spec_reconstruction` (invariants), p5 invariant fuzz / formal |
| Composition / integration bug | Two correct pieces unsafe together | p4 `async_composition`, p1 `composability_scan` |

## 20. Supply chain, provenance & compiler

*DASP-10.* Trusting the build and its inputs.

| Bug class | What it is | Covered by |
|---|---|---|
| Floating / outdated pragma | Unpinned or known-buggy solc | `pragma_scan`, p0 `sbom` |
| Dependency CVE / unpinned dep | Vulnerable or unpinned import | p0 `sbom`, p1 `dependency_scan` |
| Provenance / bytecode mismatch | Source does not match the deployed/claimed commit | p0 `provenance_check` |
| ERC-2771 context spoofing | Trusted-forwarder `_msgSender()` spoofable | `erc2771_scan` |

## 21. Code hygiene & informational

*DASP-10 (low).* Non-exploitable-but-reportable defects.

| Bug class | What it is | Covered by |
|---|---|---|
| Identifier shadowing / homoglyphs | Shadowed vars, confusable Unicode | `identifier_scan`, `unicode_scan` |
| Hygiene (magic numbers, eval-order) | Class-34 low-severity smells | `code_hygiene_scan` |
| Process / certification defect | Class-36 documentation-layer defects | `process_defect_scan` |
| `selfdestruct` presence | Destructible contract | `selfdestruct_scan` |

---

## Non-EVM coverage

For non-Solidity targets the **ecosystem packs** (Solana, Cairo, Move, CosmWasm, ink!,
Soroban, Stylus, Sway, TON, Cardano) carry their own language-specific detector families
(`<pack>-detect`), which bridge into the shared p6-p10 severity/report pipeline. See
[ecosystem-packs.md](ecosystem-packs.md).

## Keeping this current

This taxonomy is a curated conceptual map, not a generated file. The authoritative,
drift-guarded list of the automated detectors is [detectors.md](detectors.md) (its "58
detectors" count is pinned by `tests/test_readme_counts.py`). When a new `*_scan` detector
lands (see the `add-detector` skill), add its bug class to the right family here and its
shape to `detectors.md`.
