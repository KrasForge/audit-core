# Detectors

Phase 3 ships **74 source-level detectors**. A detector is a `*_scan.py` module
that reads the target's source with regex and light structural parsing, needs
**no compiler**, and emits `StaticAnalysisFinding`s that fold into
`p3_automated_triage/static-analysis.json`. Each one is exposed as a CLI
subcommand (`audit-core <name>-scan <repo>`), as an MCP tool
(`mcp__audit-core__<name>_scan`), and, for the curated set, as one pass inside
`scan_all`. Every finding carries a `detector`, which is the *shape*, plus a
`severity`, a `confidence`, a DASP or bug-class tag, and a file and line anchor.

> This page is the **automated half** of the coverage: the concrete detector
> shapes. For the conceptual map of every bug *class* audit-core covers (across
> automated triage, the manual review lanes, dynamic and formal analysis, and
> economic modelling) and how each maps to DASP-10, see the
> **[bug taxonomy](bug-taxonomy.md)**.

**Discipline.**
- **Offline-first.** No paid APIs, no network and no new hard dependencies, so a
  detector runs on a bare checkout.
- **Zero-false-positive.** Each pass is *sink-anchored* and, where relevant,
  *fingerprint-gated*, so the deliberately **safe** shape stays quiet. Every
  detector ships golden good and bad fixtures (`tests/test_evm_precision.py`) that
  pin both the intended true positive **and** the intended non-flag.
- **Graceful.** A pass that never sees its surface simply emits nothing.

**`scan_all`** runs the **59 curated** vulnerability modules together as a single
zero-false-positive sweep. `token_signature_scan` is one module that exposes two
of those passes, `token-scan` and `signature-scan`, so the curated registry counts
**60 passes** over 59 modules. The remaining **6 of the 66** stay **standalone and
opt-in**, which keeps the aggregate high-signal:

- **`vyper-scan`**. `.vy` only, because the Solidity source-gatherer skips Vyper.
  It gathers its own files and is *not* part of the Solidity `scan_all` aggregate.
- **`code-hygiene-scan`**. Deliberately all-**LOW** class-34 hygiene, kept out of
  the critical and high lanes.
- **`process-defect-scan`**. Certification and informational class-36
  documentation-layer defects.
- **`pause-coverage-scan`**. A pause-guard *omission*. Judging it needs the
  protocol's own pause policy, so it is an advisory pass rather than an aggregate
  one.
- **`spec-conformance-scan`**. Advisory NatSpec-vs-code review seeds for intent
  divergence, explicitly not folded into the aggregate.
- **`taint-scan`**. Runs Slither when it is installed and lists flows to review, not
  findings, so it writes its own `taint.json`. Without Slither it reads the
  dependencies from the source alone.

Under MCP phase gating (`set_phase("p3")`) the curated scanners bucket into
`p3-scan:{core, erc, aa, crypto}` sub-groups that you opt into for targeted
re-runs. `scan_all` stays visible.

> **Notation.** Each shape is written `shape-name` **(S/C)**, where the first
> letter is severity and the second is confidence. Severity is **H**igh,
> **M**edium, **L**ow or **I**nfo. Confidence is **H**igh, **M**edium or **L**ow.
> These values are reproduced from the detector registry and are ground truth.

---

## Oracle & pricing

**`oracle_scan`**. The deep price-manipulation pass: Chainlink *push*, Pyth /
RedStone / API3 *pull*, and UMA *optimistic* feeds.
`stale-oracle` (H/M), `spot-price` (H/M), `pull-oracle-unsafe-read` (H/M),
`pull-oracle-confidence-ignored` (M/M), `pull-oracle-nonatomic-update` (M/L),
`pull-oracle-update-fee-griefing` (M/M), `pull-oracle-expo-mishandled` (H/M),
`pull-oracle-publisher-trust-unbounded` (M/L), `optimistic-oracle-unsettled-read` (M/L).
Flags a Chainlink answer consumed with no staleness/validity check; a price
derived from live AMM reserves or a pool balance (flash-loan manipulable); a Pyth
`getPriceUnsafe` or an unchecked confidence band / age bound; an `updatePriceFeeds`
fee not quoted via `getUpdateFee` (or excess not refunded); a signed `expo` scaling
that drops the sign; an unguarded RedStone-signer / API3-dAPI trust set; and a UMA
assertion read before it settles. A correctly guarded push feed or a TWAP read is
not flagged.

**`oracle_guard_scan`**: tag `oracle-validation`. The two answer-validations
`oracle_scan` does not cover.
`unchecked-chainlink-bounds` (M/M), `missing-sequencer-uptime` (L/L).
Flags a Chainlink read whose `minAnswer`/`maxAnswer` circuit-breaker bound is
never checked (a pinned-to-bound price is wrong but not stale), and an L2 read
with no sequencer-uptime feed. File-scoped: a read is flagged only when the guard
token appears nowhere in the same file.

## Arithmetic & precision

**`arithmetic_scan`**: silent value loss Slither misses.
`unsafe-downcast` (M/M).
Flags a narrowing integer cast (`uintN`/`intN`, N < 256) of a non-literal value,
which truncates the high bits without reverting. One finding per contract, with the
other lines in `otherLines`. Literal-argument casts and the `SafeCast.toUintN(...)`
form are not flagged, and neither is an operand that fits by its own text: a block
number or timestamp, one byte, `x % 2**N`, `x >> K`, `min(x, type(uintN).max)`, or a
value the function has already checked against `type(uintN).max`. *(The registry's shape enumerator
omits this shape; the module emits it. See below.)*

**`rounding_scan`**: the rounding-direction analyzer (locates every rounding site
and infers floor/ceil/unknown).
`div-before-mul` (M/H), `unchecked-sub-after-div` (M/L),
`first-depositor-inflation` (H/M), `round-trip-conversion` (M/L).
Flags precision loss that benefits the caller: division ordered before
multiplication, an unchecked subtraction after a division, a share-price inflation
site (first-depositor), and a lossy round-trip conversion.

## Access control & privilege

**`access_scan`**: three high-frequency privilege bugs.
`unprotected-initializer` (H/M), `tx-origin-auth` (M/H), `unprotected-setter` (H/M).
Flags an initializer anyone can call, `tx.origin` used for authorization
(phishing-vulnerable), and an externally reachable function that writes privileged
state with no caller check.

**`emergency_scan`**: tag `emergency-stop`. Two pause-mechanism bugs.
`pause-without-unpause` (M/M), `unprotected-pause` (H/M).
Flags a contract that can be paused but never unpaused (funds freeze forever) and
a pause entry point with no authorization (anyone griefs the protocol to a halt).

**`pause_coverage_scan`**: tag `pause-coverage`. Advisory; opt-in (not in `scan-all`).
`unpausable-value-path` (M/L).
In a contract that pause-gates at least one function, flags a permissionless,
value-moving external/public function that omits the guard (no `whenNotPaused` /
`require(!paused())`), so the emergency stop misses that drain path during an incident.
Access-controlled admin paths and `unpause`/`rescue`/`recover`/`emergency` names are
excluded. Advisory because leaving a value path live while paused (e.g. letting users
withdraw their *own* funds) is often intentional and lexically indistinguishable from a
forgotten guard, so it is a standalone pass, not folded into the zero-false-positive
`scan-all` aggregate. Per-function complement to `emergency_scan`.

## Upgradeability & proxy

**`proxy_scan`**: tag `proxy-safety`. The proxy bug class.
`missing-disable-initializers` (H/M), `arbitrary-delegatecall` (H/M),
`missing-storage-gap` (M/L), `unprotected-upgrade-authorization` (H/M).
Flags an implementation left initializable, a `delegatecall` to a
caller-controlled target (code/storage takeover), a missing storage gap, and an
unprotected upgrade-authorization (`_authorizeUpgrade` with no gate).

**`context_hazard_scan`**: tag `deployment-context`. Correct in isolation, wrong
in a runtime context.
`immutable-in-upgradeable` (M/L), `tx-gasprice-dependence` (L/L).
Flags an `immutable` used behind a proxy (baked into the implementation's bytecode,
never set in the proxy's context) and logic keyed on `tx.gasprice` (sender-chosen,
EIP-1559-decoupled, gameable).

**`selfdestruct_scan`**: tag `selfdestruct-semantics` (EIP-6780). Reliance on a
removal that no longer happens.
`selfdestruct-removal-reliance` (M/M), `selfdestruct-redeploy-reliance` (M/L),
`deprecated-selfdestruct` (L/M).
Flags a `selfdestruct`/`suicide` reachable **outside a constructor** that relies on
the account being deleted (kill-switch, storage wipe, or CREATE2 metamorphic
redeploy) since post-Dencun the code and storage now persist. A constructor-time
self-destruct (still same-tx-as-creation) keeps the old delete semantics and is
deliberately not flagged.

## Reentrancy & hooks

**`hook_scan`**: tag `univ4-hook`. Uniswap V4 / singleton-AMM hook safety.
`callback-auth` (H/M), `unsettled-delta` (H/L), `permission-mismatch` (M/M),
`hook-reentrancy` (H/L), `return-delta-unchecked` (M/L).
Flags an `unlockCallback`/`lockAcquired` that does not check the caller is the
`PoolManager`; a flash-accounting callback that opens deltas (`swap`/`modifyLiquidity`)
but never `settle`/`take`/`sync`/`clear`s them; a declared hook permission with no
matching hook function; a hook that re-enters the manager from a callback; and an
unguarded return-delta hook. Scoped to V4-hook files (`IHooks`/`BaseHook`/
`unlockCallback`/`beforeSwap`).

**`erc777_scan`**: tag `erc777-hook-reentrancy`. ERC-777 hooks that fire inside a
transfer (family 1, the imBTC / Lendf.me / Uniswap-V1 vector).
`erc777-hook-unauthenticated` (H/M), `erc777-transfer-then-state` (M/M),
`erc777-untrusted-token-lead` (L/L).
Flags a `tokensReceived`/`tokensToSend` implementation that acts on its arguments
with no caller check, so anyone can call the hook directly and book the credit for
a deposit that never arrived; and, in a file that already shows an ERC-777 surface,
a token transfer followed by a state write with no reentrancy guard (the transfer
runs the counterparty's hook before it returns, so the state is still stale). The
same shape on a *caller-supplied* token is emitted low/low as a
token-compatibility **lead** to confirm, not as a finding, because no static pass
can know an arbitrary token is ERC-777; that lead needs an ERC-777 signal somewhere
in the analysed sources, or it would restate the generic CEI shape `reentrancy`
already owns. A hook that authenticates its caller (`msg.sender` test, allow-list
lookup, or an `only*` modifier) or does nothing but emit is silent, as is a
guarded or state-first transfer.

*Companions (not `*_scan` detectors, so outside the 58): the dedicated p3
`reentrancy` pass and the p1 read-only-reentrancy map (see the composability
suite below).*

## Denial of service & gas

**`dos_scan`**: two availability bugs.
`unbounded-loop` (H/M), `call-in-loop` (H/M).
Flags a loop bound by a user-growable state array (iteration cost climbs to a gas
brick) and an external transfer/call inside a loop (one reverting recipient bricks
the batch).

**`array_length_scan`**: tag `array-length`. Parallel-array length mismatch (55).
`mismatched-array-length` (M/M).
Flags a function that iterates two or more co-indexed dynamic-array arguments
(`a[i]`, `b[i]`) in a loop with no `require(a.length == b.length)`, so a caller passing
arrays of different lengths reverts the batch partway (griefing / batch DoS) or, under
`unchecked`/assembly indexing, pairs mismatched elements: airdrop / batch-transfer /
governance-`execute` entry points. Generalises `nft_scan`'s ERC-1155-specific
`erc1155-length-mismatch`; the ERC-1155 `*batch*` ids/amounts case is left to `nft_scan`.

**`gas_scan`**: tag `gas-griefing`. Two gas-shaped bugs.
`fixed-gas-stipend` (M/M), `unbounded-returndata-copy` (L/L).
Flags an ETH send through the fixed 2300-gas stipend (`transfer`/`send`), broken
for many contract recipients after gas repricings, and a low-level call whose
returned bytes are copied into memory (callee-inflatable grief).

**`gasparam_scan`**: tag `gas-parameter`. Gas leaking into correctness.
`hardcoded-call-gas` (M/M), `gasleft-branch` (L/M).
Flags a low-level call forwarding a hardcoded gas literal (`call{gas: 100000}` /
`.gas(100000)`) and a `gasleft()` reading that gates control flow
(caller-controlled, interacts with the 63/64 rule).

## MEV & ordering

**`mev_scan`**: tag `mev-ordering`. The *literal*-bound ordering bugs.
`missing-slippage` (H/M), `unprotected-deadline` (M/M).
Flags a swap that accepts any output (no/zero slippage bound) and a deadline set to
`block.timestamp` (no protection: the proposer picks the timestamp).

**`slippage_scan`**: tag `mev-ordering`. The *spoofable* (on-chain-computed)
slippage bound, the more insidious sibling of `missing-slippage`.
`spoofable-slippage` (H/M).
Flags a non-zero minimum-out **computed in the same transaction from a manipulable
on-chain source**: `getAmountsOut`, `slot0`, a V3 quoter, or an ERC-4626
`previewRedeem`/`convertToAssets`, because a sandwich moves the pool and the
in-tx quote together, so the "protection" tracks the manipulated price. A bound from
a **user parameter** or an **oracle/TWAP** read (`latestRoundData`, `observe`) is
the correct pattern and is deliberately not flagged. Strictly sink-anchored on the
minimum-out argument of a known swap sink, resolved through at most one local
assignment; **known blind spot:** tuple-destructured spot reads
(`(uint160 p,,,,,,) = pool.slot0()`). V1 resolves single-identifier assignments only.

## Tokens (ERC-20 family)

**`erc20_scan`**: tag `erc20-safety`. The single most common token-integration bug.
`unchecked-erc20-transfer` (M/M), `unchecked-erc20-approve` (L/M).
Flags a bare `transfer`/`transferFrom`/`approve` whose boolean return is discarded
(a non-standard token returning `false` fails silently). The `require`-wrapped,
result-assigned, and `SafeERC20` forms are safe; ETH sends
(`payable(x).transfer(amount)`) are structurally excluded.

**`token_standard_scan`**: tag `token-standard`. ERC-6909 / ERC-2981 / ERC-4907.
`erc6909-operator-only-auth` (H/M), `erc6909-allowance-not-spent` (H/M),
`erc2981-royalty-unbounded` (M/L), `erc2981-royalty-payout-unbounded` (M/M),
`erc4907-userof-ignores-expiry` (H/M), `erc4907-setuser-no-owner-gate` (H/M).
Flags an ERC-6909 `transferFrom` authorized solely on the over-broad `setOperator`
grant, or one that reads a per-id `allowance` but never spends it; an ERC-2981
`royaltyInfo` amount not bounded by `salePrice`, and a caller paying the returned
amount with no `royaltyAmount <= salePrice` bound (advisory metadata treated as an
enforced transfer); an ERC-4907 `userOf` that ignores `expires`, and a `setUser`
with no owner/approved gate. Does not touch `nft_scan` or the ERC-20 passes.

**`xerc20_scan`**: tag `xerc20-crosschain`. ERC-7281 (xERC20) / ERC-7802.
`xerc20-mint-no-rate-limit` (H/M), `erc7802-crosschain-unauthorized` (H/H).
Flags an xERC20 `mint`/`burn` a bridge can reach without consuming its per-bridge
rate limit (unbacked supply from one compromised bridge) and a
`crosschainMint`/`crosschainBurn` with no caller authorization.

**`erc3009_scan`**: tag `erc3009`. `transferWithAuthorization` (USDC/Circle family).
`erc3009-transferwithauth-frontrunnable` (M/M), `erc3009-auth-not-consumed` (H/M),
`erc3009-missing-validity-window` (M/M).
Flags an integrator that submits a user's `transferWithAuthorization` (front-runnable
nonce-consumption griefing: `receiveWithAuthorization` closes it), an implementation
that does not mark the authorization nonce used (replayable), and one that ignores the
`validAfter`/`validBefore` window.

## Vaults

**`vault_scan`**: tag `erc4626-vault`. ERC-4626 share-accounting.
`inflation-attack` (H/M), `preview-rounding` (M/L).
Flags a custom share price (`totalSupply`/`totalAssets`) with no donation mitigation
(first-depositor inflation) and a `previewMint`/`previewWithdraw` that rounds down
where ERC-4626 requires rounding up. Scoped to ERC-4626-like files.

**`async_vault_scan`**: tag `erc7540-async-vault`. ERC-7540 request/fulfil/claim.
`double-claim` (H/M), `unauthorized-controller` (H/M),
`pending-claimable-accounting` (M/L), `price-at-claim` (M/M).
Flags a claim that pays from `claimableDepositRequest`/`claimableRedeemRequest`
without zeroing it (double-claim); a request/claim taking a `controller`/`owner`
operand with no caller-is-owner/`isOperator` check; a fulfil that moves value from
pending to claimable without decrementing pending; and a claim priced at the *live*
rate instead of a rate fixed at request time. Separate from `vault_scan`.

## Reward & interest accounting

**`accrual_scan`**: tag `reward-accounting`. The stale "sync before mutate"
accumulator class.
`unsynced-reward-accrual` (H/M), `unsynced-interest-accrual` (H/L).
Flags a MasterChef / Synthetix `stake`/`deposit`/`withdraw`/`unstake` that mutates
the staked balance **without** `updatePool`/`updateReward`/`massUpdatePools` first
(rewards price against a stale `accRewardPerShare`/`rewardPerToken`), and a
Compound/Aave-fork `borrow`/`repay`/`redeem`/`liquidate` that mutates lending
balances without `accrueInterest` first (debt/collateral against a stale
`borrowIndex`/`exchangeRateStored`). **Fingerprint-gated:** a file is inspected only
when it *defines both* an accumulator identifier and a sync routine. `emergencyWithdraw`
(deliberately forfeits rewards) and any sync-first path are silent by design.
**Known v1 blind spots:** cross-function sync (entry point carries the modifier, an
internal `_deposit` does the mutation) and the reward-*claim* half (`getReward`
paying out without settling `rewards[account]`).

**`stuck_value_scan`**: tag `stuck-value`. The *negative-space* "sink with no
drain" class: value-holding storage (an accrued reward/fee/escrow/owed mapping)
that is credited (incremented) but has **no reachable outflow** anywhere in the
contract: no decrement, no `= 0` reset, no `delete`, and no transfer/mint
statement that spends it, so recoverable value is permanently locked (LEND H-2:
`protocolReward` accrues but no withdrawal function exists).
`value-sink-no-drain` (M, low-confidence).
Deliberately conservative: **any** sign of egress silences the finding, and pure
rate accumulators (`accRewardPerShare`/`rewardPerToken`/indices) are excluded as
monotonic-by-design. Because a deliberate burn/donation looks identical without
an intent signal, findings are emitted low-confidence: "confirm recoverability".

## Signatures & permits

**`permit_scan`**: tag `permit`. Permit2 + EIP-2612 (relayable bearer signatures).
`permit2-sigtransfer-nonce-not-consumed` (H/M), `permit2-witness-unbound` (H/M),
`permit2-allowance-expiration-ignored` (M/M), `permit-frontrun-dos` (M/M).
Flags a Permit2 `ISignatureTransfer` (`permitTransferFrom`/`permitWitnessTransferFrom`)
that never consumes its unordered nonce (replayable); a `permitWitnessTransferFrom`
that never binds the `witness` into the signed digest; an `IAllowanceTransfer`
`permit` that consumes the allowance while ignoring `expiration` (a time-boxed grant
made standing); and an EIP-2612 integrator that submits a user's `permit` then acts
on it with no `try/catch`/pre-check (front-run nonce-consumption griefing, distinct
from a missing deadline, class 9.4). Distinct from `erc3009_scan`.

**`token_signature_scan`**: one module exposing **two** curated passes,
`signature-scan` and `token-scan` (folds unsafe-token + signature-replay findings
into triage with DASP tags).
*signature-scan:* `unchecked-ecrecover` (H/H), `cached-domain-separator` (M/M).
*token-scan:* `unchecked-transfer` (M/H), `fee-on-transfer` (M/M),
`unsafe-approve` (M/M), `erc777-reentrancy` (M/L), `hardcoded-decimals` (L/L).
Flags a raw `ecrecover` auth (no zero-address / malleability handling), a
`DOMAIN_SEPARATOR` cached without chain-id rebuild, an unchecked token transfer, a
fee-on-transfer assumption gap, an `approve` race (non-zero to non-zero), an ERC-777
receiver-hook reentrancy surface, and a hardcoded `decimals`.

**`checkpoint_scan`**: tag `governance-attack`. Vote-checkpoint accounting.
`checkpoint-binary-search-offbyone` (H/M), `delegation-not-moved-on-transfer` (H/M).
Flags a hand-rolled checkpoint binary search whose boundary comparator / empty-history
default diverges from OZ `Checkpoints` (reads voting power from the wrong block at a
boundary) and an ERC20Votes-style token overriding `_afterTokenTransfer`/`_update`
without `_moveVotingPower`/`_moveDelegateVotes` (stale/double-counted delegate
checkpoints). The OZ reference implementations stay quiet.

## Account abstraction

**`aa_scan`**: tag `erc4337-aa`. The deep ERC-4337 account/paymaster suite.
`missing-entrypoint-check` (H/M), `paymaster-drain` (H/L),
`validation-storage-access` (M/M), `initcode-frontrun` (M/L),
`aggregator-unchecked` (M/L), `aggregator-not-pinned` (H/L),
`aggregate-batch-unverified` (M/L), `aggregate-verify-missing` (H/L).
Flags an entry point (`validateUserOp`/`validatePaymasterUserOp`/`execute`/`postOp`)
not restricted to the `EntryPoint`; a paymaster sponsoring with no spend limit/allowlist;
validation reading banned env state (`block.timestamp`/`number`/`blockhash`/`gasleft`,
an ERC-7562 rule violation); a factory CREATE2 salt not bound to a signature
(squattable counterfactual); and the signature-aggregator gaps (17.5): an aggregator
never pinned to an allowlisted value, or an aggregate `validateSignatures` that is
missing or skips per-UserOp verification. Scoped to 4337 files; the lighter
`erc_compliance` check is untouched.

**`aa_ext_scan`**: tag `aa-ext`. Three newer smart-account / approval EIPs.
`erc7710-delegation-no-caveat` (M/L), `erc7484-module-no-attestation` (M/L),
`erc7674-transient-approval-live-callout` (L/L).
Flags an ERC-7710/7715 `redeemDelegation` that executes without running the delegation
caveats; an ERC-7484 account that installs a module without querying the attestation
registry; and an ERC-7674 transient approval left live across an external call.

**`modular_account_scan`**: tag `erc6900-7579-modular`. Plug-in module takeover.
`unguarded-module-install` (H/M), `missing-module-type-check` (H/L),
`validator-selector-bypass` (H/L), `unnamespaced-module-storage` (M/L).
Flags an `installModule`/`installValidation` with no owner/`onlyEntryPointOrSelf`
gate; an install that never checks the module type/interface (confusion between
validator and executor); selector routing that dispatches without verifying a
registered validation module; and a module writing fixed (non-ERC-7201-namespaced)
storage that collides with the account.

**`account_compat_scan`**: tag `account-compatibility`. One root bug: assuming the
counterparty is an EOA.
`unsafe-erc721-transfer` (M/M), `missing-erc1271-support` (L/L).
Flags an NFT moved with `transferFrom` instead of `safeTransferFrom` (locked in a
contract that cannot receive it) and signature auth via `ecrecover` only, with no
EIP-1271 `isValidSignature` path (a Safe / AA wallet cannot authorize).

**`account_sig_scan`**: tag `smart-account-sig`. ERC-6492 / ERC-7739.
`sig-7739-cross-account-replay` (M/L), `sig-6492-counterfactual-unsupported` (L/L).
Flags an ERC-1271 `isValidSignature` that recovers over the raw hash with no
account-domain binding (same digest valid on every account sharing the signer:
the `TypedDataSign`/`PersonalSign` rehash rebinds it) and an external
contract-signature check with no ERC-6492 (`0x6492…`) counterfactual support.

**`safe_module_scan`**: tag `access-control-bypass`. Safe module / transaction-guard
reachability (2.12 to 2.13).
`safe-module-unguarded` (H/M), `safe-enablemodule-unguarded` (H/M),
`safe-guard-delegatecall-bypass` (M/M), `safe-guard-brick` (M/M).
Flags a module routing `execTransactionFromModule` for any caller (a universal spend
key that bypasses the threshold) and an `enableModule` reachable off a non-owner /
non-self path; and a guard that inspects only the outer `execTransaction` and never
the `operation` (MultiSend `delegatecall` bypass) or one whose `checkTransaction` can
revert unconditionally (bricks the Safe, since guard removal also routes through it).
A correctly gated module / operation-aware conditionally-reverting guard stays quiet.

**`eip7702_scan`**: tag `eip7702`. Delegated-EOA safety.
`broken-eoa-check` (M/M), `unprotected-delegation-init` (H/M),
`redelegation-storage-collision` (M/L), `erc7914-standing-native-allowance` (H/L).
Flags EOA-detection idioms broken by 7702 (`tx.origin == msg.sender`,
`extcodesize == 0`, `code.length == 0`, `isContract`); a delegated account's
`initialize` with no caller check (front-runnable claim); a re-delegation target that
writes fixed non-namespaced slots (collides with the previous delegate); and an
ERC-7914 standing native-token allowance. Scoped to 7702 / classic-EOA-idiom files.

## Meta-transactions & context

**`erc2771_scan`**: tag `access-control-bypass`. Trusted-forwarder context spoofing
(2.11).
`erc2771-mixed-identity` (H/M), `erc2771-mutable-forwarder` (H/M),
`erc2771-msgsender-no-length-guard` (M/M).
Flags a contract that reads `_msgSender()` in one place but authorizes with raw
`msg.sender` in the same path (identity confusion); a trusted-forwarder address that
is settable post-deploy rather than `immutable` (a compromised forwarder appends any
`from`); and an `_msgSender()`/`_msgData()` override that slices the last 20 calldata
bytes without the `msg.data.length >= 20` guard.

## NFTs & token-bound accounts

**`nft_scan`**: tag `nft-safety`. Two NFT-specific bugs.
`erc721-safemint-reentrancy` (H/M), `erc1155-length-mismatch` (M/M).
Flags an ERC-721 safe-mint/transfer whose `onERC721Received` hook runs before state
is settled (reentrancy) and an ERC-1155 batch trusting unchecked parallel arrays
(a length mismatch desyncs accounting).

**`tba_scan`**: tag `erc6551-tba`. Token-bound accounts (owner follows the NFT).
`tba-execute-unauthorized` (H/M), `tba-cached-owner` (H/L),
`tba-signer-no-owner-check` (H/L).
Flags an `execute`/`executeCall` that moves value without gating on the current token
owner/signer; an `owner()` from a cached address instead of the live
`IERC721(...).ownerOf(tokenId)` (a former holder keeps control after a sale); and an
`isValidSigner`/`isValidSignature` returning its magic value without checking the
current owner.

## Cross-chain & bridges

**`bridge_scan`**: tag `cross-chain`. Generic cross-chain receivers + per-provider
message authentication (11.13 to 11.15, 11.22 to 11.23).
`untrusted-remote` (H/M), `blocking-receive` (M/L),
`layerzero-unverified-peer` (H/M), `ccip-unverified-source` (H/M),
`wormhole-unverified-emitter` (H/M), `wormhole-vaa-replay` (H/M),
`hyperlane-unverified-origin` (H/M).
Flags a receive handler that does not verify the message came from a trusted
remote/peer (any chain forges a message) and a blocking receive with no failure
isolation (one revert bricks the channel); plus the four dominant stacks: LayerZero
v2 peer binding, Chainlink CCIP source/sender allowlisting, Wormhole VAA emitter +
replay verification, Hyperlane origin/sender validation. Each fires only when its
provider surface is present and the check is absent; a correctly gated integration
stays quiet. *(Companion: the p2 `cross_chain_code_scan`.)*

## L2 & rollups

**`l2_scan`**: tag `l2-semantics`. Rollup execution-layer primitives generic
detectors miss.
`l2-alias-check-missing` (H/M), `l2-xdomain-sender-unvalidated` (H/M),
`l2-retryable-unsafe` (M/M), `l2-block-number-timing` (L/L).
Flags an Arbitrum L2 contract authenticating an L1 counterpart against raw
`msg.sender` with no `applyL1ToL2Alias`/`AddressAliasHelper` un-aliasing; an OP-Stack
contract reading `xDomainMessageSender()` without first requiring
`msg.sender == <CrossDomainMessenger>`; an `unsafeCreateRetryableTicket` (skips the
value-covers-cost check); and `block.number`-as-time on L2 (returns the L1 block on
Arbitrum; per-rollup block times differ). Every shape is gated on an L2-specific
token, so ordinary L1 Solidity is untouched.

## Restaking & intents

**`restaking_scan`**: tag `restaking-lst-lrt`. EigenLayer-style restaking + LST/LRT.
`withdrawal-queue-accounting` (H/M), `exchange-rate-donation` (H/M),
`slashing-accounting` (M/L), `delegation-share-math` (M/L), `collateral-depeg` (M/M).
Flags a `completeQueuedWithdrawal` that pays without marking the withdrawal processed
(double-complete); an LST/LRT exchange rate (`totalUnderlying`/`totalShares`) with no
donation/inflation mitigation; a `slash` dividing with no explicit rounding; an
`undelegate`/share-removal converting shares to underlying with raw division; and a
dependent protocol valuing LST collateral off a live rate (`stEthPerToken`/
`getPooledEthByShares`/`getRate`) with no depeg guard. Separate from `vault_scan` /
`async_vault_scan`.

**`intent_scan`**: tag `erc7683-intent`. Cross-chain intent settlement.
`unvalidated-filler-data` (H/M), `unbound-settlement-oracle` (H/M),
`missing-deadline-enforcement` (M/M), `filler-controlled-repayment` (H/L).
Flags a `fill` consuming filler-supplied `originData`/`fillerData` without validating
it against the resolved order; settlement trusting a cross-chain oracle/attestation
with no source/replay binding (`nonce`/`orderId`/`chainId`/consumed-order map); a
`fillDeadline`/`openDeadline` modeled but never enforced; and a repayment address
taken straight from filler input.

**`attested_settlement_scan`**: tag `attested-settlement`. Off-chain-attested
reward settlement (Merkle distributors).
`attested-root-swappable-no-timelock` (H/M), `attested-claim-redirect` (H/M),
`attested-claim-replayable-nullifier` (H/M), `attested-sweep-no-deadline` (M/M).
Flags a `setMerkleRoot`/`updateRoot` that swaps the live root with no timelock
(retroactive dilution/redirection of accrued balances); a `claim` paying `msg.sender`
or an arbitrary `to` instead of the proof-committed `account`; a claim that marks only
`(index)` used, not `(root, index)`/`(account, root)` (replayable across a root
update); and an unclaimed-funds sweep with no grace period/deadline. A correctly built
distributor (timelocked root, earner-bound payout, root-scoped nullifier, deadline-gated
sweep) stays quiet.

## Cryptography

**`precompile_crypto_scan`**: tag `precompile-crypto`. The mechanical
missing-guard half of the advanced-crypto rows (the soundness half stays manual 4.19).
`bn254-unchecked-precompile-success` (H/M), `bn254-pairing-not-enforced` (H/M),
`bn254-point-not-validated` (M/M), `verifyproof-return-ignored` (H/M),
`bls-subgroup-check-missing` (H/M), `p256-signature-not-validated` (M/M),
`webauthn-challenge-not-bound` (H/M), `zk-proof-no-nullifier` (H/M),
`zk-input-not-context-bound` (M/M).
Flags (when the precompile/verifier surface is present and the guard absent) a
BN254 `ecPairing`/`ecMul`/`ecAdd` (0x06 to 0x08) call with unchecked `success`; a pairing
result never required to equal 1; a G1/G2 point with no on-curve/field check; an
ignored `verifyProof` boolean; a BLS12-381 (EIP-2537) point with no subgroup/on-curve
check; a P-256/RIP-7212 verify with no low-s/malleability or key validation (incl. the
silent-accept-on-absent-precompile fallback); a WebAuthn/`isValidSignature` that never
binds the challenge (origin/type/RP-ID); a ZK proof with no nullifier (replayable); and
a public input not bound to on-chain context (chainId/nullifier/`msg.sender`).
Correctly guarded verifiers stay quiet.

**`fiat_shamir_scan`**: tag `fiat-shamir`. Transcript completeness (16.7, "Frozen
Heart").
`fiat-shamir-incomplete-transcript` (H/M), `fiat-shamir-review-checklist` (M/L).
Fires only when a Fiat-Shamir proving system (PLONK/Halo2/Nova/Bulletproofs) *and* a
challenge/transcript concept are present (Groth16 has no Fiat-Shamir and produces
nothing). When the transcript is statically reconstructable, flags any public input or
prover commitment/round message not absorbed before its challenge is squeezed; when it
cannot be reconstructed (opaque transcript object/library), emits a lower-confidence
`review-checklist` (absorbed-vs-expected) rather than a silent pass.

**`circom_scan`**: tag `zk-circuit`. Under-constrained Circom circuits, read from the
circuit itself rather than the verifier, with no toolchain installed.
`circom-unconstrained-assignment` (H/M), `circom-assert-not-constraint` (H/M),
`circom-missing-range-check` (H/M), `circom-unconstrained-division` (H/M),
`circom-public-signal-unconstrained` (H/M).
Reads the target's own `*.circom` (vendored / test / mock circuits excluded, the
`zk_provenance` filter), never Solidity. Flags a `<--` target that no `===` / `<==` in its
template mentions; an `assert()` over a *signal* (it binds the witness generator, not the
proof; an assert over a template parameter is an instantiation guard and stays quiet); an
entry-template input wired into a `LessThan`-family comparator with no `Num2Bits` /
range bound, or a literal `Num2Bits(>=254)` with no `AliasCheck`; a constrained quotient
whose divisor no constraint proves non-zero (an `in != 0 ? 1/in : 0` branch, an inverse
`d * dinv === 1`, or an `IsZero` on the divisor all count); and a `component main` public
signal no constraint mentions. The shapes are the Circom pack's checks (`circom-detect`
runs the same five). The circomlib primitives (`Num2Bits`, `Num2Bits_strict`, `IsZero`,
`IsEqual`, `LessThan` and siblings) produce no finding. A target with no circuit records a
`skipped` run, not a clean one. `circomspect_analysis` is the dataflow-precise companion
where its binary is installed.

## Governance

**`governance_scan`**: tag `governance`. Two cheap high-impact governance bugs.
`live-balance-voting` (H/M), `proposal-double-execution` (H/L).
Flags voting weight read from a live `balanceOf` instead of a past snapshot
(flash-loan-vote-repay in one tx) and an `execute` path that runs a proposal's actions
without marking it executed (runs twice). Scoped to governance-like files.

## Low-level & encoding

**`lowlevel_scan`**: raw-call safety plus the aggregator/swap-router class (31) and
payable-multicall value reuse (13.7).
`unchecked-call` (M/H), `arbitrary-call` (H/M), `router-approval-arbitrary-call` (H/M),
`router-permissionless-sweep` (M/M), `payable-multicall-value-reuse` (H/M).
Flags a `.call`/`.delegatecall`/`.staticcall`/`.send` whose success bool is discarded;
a `.call`/`.staticcall` to a caller-controlled target; a router that makes an arbitrary
external call while holding standing approvals (crafted calldata moves a third party's
approved balance, the recurring approval-drainer); a permissionless balance sweep; and
a `payable` `multicall`/`batch` that `delegatecall`s `address(this)` in a loop, so every
sub-call observes the full `msg.value` (one deposit credited N times).

**`codeless_call_scan`**: tag `codeless-call`. Call to a codeless address (57).
`unchecked-call-target-existence` (M/L).
Flags a low-level `call`/`staticcall` that encodes a function invocation and checks its
success bool but never verifies the target has code; a call to an EOA / not-yet-deployed
/ post-`selfdestruct` address returns `success == true` with empty returndata, so the
`require(ok)` passes against a silent no-op (the caller credits a transfer that never
ran). Distinct from `lowlevel_scan`'s unchecked-return shape (here the bool *is*
checked); `address(this)` / `immutable` / `new`-constructed targets and
`code.length`/`isContract`/OpenZeppelin-`Address` guards are excluded.

**`encoding_scan`**: tag `encoding-safety`. Assembly/encoding + EIP-712 struct-hashing
(9.13 to 9.15).
`encodepacked-collision` (M/M), `extcodesize-eoa-check` (M/M),
`eip712-typehash-struct-mismatch` (H/M), `eip712-dynamic-member-unhashed` (H/M),
`eip712-cached-domain-not-rebuilt` (M/M).
Flags hashing several dynamic values with `abi.encodePacked` (ambiguous packing leads to
collisions that defeat signature/Merkle checks); a code-size EOA gate (bypassable from
a constructor); a `TYPEHASH` whose fields do not match the struct/`abi.encode` data; a
dynamic/array/nested-struct member encoded raw instead of `keccak256`-hashed; and a
cached `DOMAIN_SEPARATOR` never rebuilt on a `block.chainid` change. The EIP-712 shapes
map to the `signature-replay` class.

**`transient_scan`**: tag `transient-storage`. EIP-1153 `TSTORE`/`TLOAD` failure modes
(13.13 to 13.14).
`transient-lock-not-cleared` (H/M), `transient-lock-cleared-on-partial-exit` (H/M),
`transient-approval-survives-tx` (H/M).
Flags a `tstore(slot, 1)` reentrancy/flash-accounting lock never zeroed (stays set for
the rest of the tx, later checks bricked or bypassable); a lock set and cleared but with
an early `return` between them (reset skipped on that path); and a transient
allowance/auth/"unlocked" flag never zeroed at end of its operation (live for every later
call in the same tx / bundled `multicall`). Scoped to files touching the transient
opcodes.

**`blob_scan`**: tag `eip4844-blob`. EIP-4844 blob opcodes, the source-level
sibling of `transient_scan` on the EVM-semantics surface (family 18).
`blobhash-result-unchecked` (M/M), `blobbasefee-unbounded-value` (M/L).
Flags a `blobhash(index)` return consumed without ever being tested for zero:
`BLOBHASH` does not revert, it yields `bytes32(0)` for any index at or past the
transaction's blob count and for a transaction carrying no blobs, so an absent blob
is stored and later trusted as a valid versioned hash (a loop over a hardcoded blob
count is the same defect, and is silent once it stops on the zero return). Also
flags `block.blobbasefee` priced straight into an outflow (a reimbursement, a
refund, a stored fee) with no cap, where a blob-market spike scales the payout.
Scoped to files touching a blob opcode; any comparison of the blobhash result, and
any cap in the paying function, keep it quiet.

## ETH value & balance

**`ethvalue_scan`**: tag `eth-accounting`. ETH value handling.
`msgvalue-in-loop` (H/M), `locked-ether` (M/L).
Flags `msg.value` read inside a loop (a payable batch/multicall reuses the value each
iteration, one deposit credited many times) and locked ether (accepts ETH with no
egress path).

**`balance_scan`**: tag `balance-safety`. Balance-assumption / forced-ether.
`self-balance-accounting` (M/M), `strict-balance-equality` (M/L).
Flags accounting/arithmetic on `address(this).balance` and a strict `==`/`!=` against a
live balance, both broken by a forced `selfdestruct` send or a token donation.

## Storage & memory

**`storage_scan`**: tag `storage-safety`. Two storage footguns.
`delete-mapping-noop` (M/M), `uninitialized-storage-pointer` (M/L).
Flags deleting a whole mapping (a silent no-op that leaves every entry) and an
uninitialized struct-typed storage local (aliases slot zero, corrupts state).

**`storage_copy_scan`**: tag `SWC-000 Discarded Write`.
`storage-copy-discarded-write` (H/H).
Flags a struct copied into `memory` from a state variable, mutated, and never
written back: the state change the author wrote is discarded, so the guard that
reads that field stays satisfied and the operation repeats. Quiet on a `storage`
reference, on a copy that is written back, and on one that is returned, emitted
or passed to a call. A true positive here is rarely informational, because the
mutation exists only because a state change was intended (#3418).

**`slot_alias_scan`**: tag `storage-aliasing`. Symbolic storage-slot aliasing:
two accesses alias iff their symbolic addresses can be equal (#3352).
`proxy-implementation-slot-clash` (H/H), `assembly-slot-aliases-declared` (H/M),
`erc7201-namespace-collision` (H/H), `erc7201-noncanonical-base` (M/M),
`state-after-storage-gap` (M/M).
Flags a delegatecalling contract that also declares sequential state (the
implementation counts from zero into the same space), an `sstore` whose reduced
slot lands inside a declared variable's region, a namespace pinned to something
other than `keccak256(keccak256(id) - 1) & ~0xff`, two namespaces whose structs
overlap, and a variable declared past `__gap`. Every verdict carries the
keccak-injectivity assumption, and an assembly slot that does not reduce is
reported `unknown` in the p1 slot map rather than raised as a finding.

## Compiler & pragma

**`pragma_scan`**: *standalone* (its hits never survived triage), tag `compiler-safety`. Solidity build configuration.
`floating-pragma` (L/H), `outdated-pragma` (M/H).
Flags a floating pragma (compiles under an unintended compiler) and a pre-0.8 pragma
(no built-in overflow checks).

**`vyper_scan`**: *standalone*, tag `compiler-safety`. The Vyper sibling of
`pragma_scan` (`.vy` only, not in `scan_all`).
`vyper-known-bad-version` (M/H), `vyper-floating-version` (L/H).
Flags a Vyper contract pinned to a known advisory range (the `@nonreentrant`
reentrancy-lock miscompilation family 0.2.15 / 0.2.16 / 0.3.0, the July-2023
Curve/Vyper drains) and a floating/unpinned Vyper version pragma.

## Randomness

**`randomness_scan`**: tag `randomness-time`. Block-derived entropy and time.
`weak-randomness` (H/M), `block-number-as-clock` (M/L).
Flags a "random" value derived from `block.prevrandao`/`blockhash`/`keccak256` of
block data (or a modulo of it, predictable/biasable) and `block.number` arithmetic
assuming a fixed block interval.

**`vrf_scan`**: tag `vrf-randomness`. Chainlink VRF integration misuse (complementary
to `randomness_scan`, no overlap).
`unauthenticated-vrf-callback` (H/H), `unchecked-vrf-request-id` (M/L).
Flags a hand-rolled `fulfillRandomWords`/`rawFulfillRandomWords`/`fulfillRandomness`
that is `external`/`public`, does not inherit `VRFConsumerBaseV2`/`…V2Plus`, and carries
no `msg.sender == vrfCoordinator` check (anyone supplies attacker-chosen "random" words);
and a callback that discards its `requestId` (unnamed/unreferenced), so a duplicate/stale
fulfillment is applied blindly. A correct base-class or coordinator-guarded callback is
not flagged.

## Source integrity

**`unicode_scan`**: tag `unicode-safety`. Trojan Source / invisible bytes.
`bidi-control-character` (H/H), `invisible-character` (M/M).
Flags bidirectional control characters (CVE-2021-42574, an override such as U+202E
reorders how a line renders vs. how the compiler reads it, even hidden in a comment or
string) and invisible/zero-width characters (zero-width space in an identifier, no-break
space, BOM in the body). Only the specific dangerous code points fire; ordinary non-ASCII
UI text is left alone.

**`identifier_scan`**: tag `identifier-safety`. Names that deceive the reader.
`state-variable-shadowing` (M/L), `confusable-homoglyph` (M/L).
Flags a function/constructor parameter shadowing a state variable (`owner = owner`
self-assigns, the slot never changes, a low-confidence prompt where the compiler warning
was ignored) and Latin mixed with Cyrillic/Greek letters in string literals/comments
(a homoglyph forging a role string).

## Input & code hygiene

**`validation_scan`**: tag `input-validation`. Two cheap omissions.
`missing-zero-address-check` (M/M), `unbounded-approval` (L/L).
Flags a setter/constructor storing an address argument with no zero-address guard (one
finding per contract, with the other lines in `otherLines`) and an unbounded `type(uint256).max` approval.

**`code_hygiene_scan`**: *standalone*, tag `code-hygiene`. Class-34 hygiene,
deliberately all-**LOW** (kept out of critical/high triage).
Dedicated pattern-matches: `code-hygiene-eval-order` (L/M), a side-effecting
sub-expression whose result depends on unspecified evaluation order (`a[i++] = a[i++]`,
`f(i, i++)`, 34.3); `code-hygiene-hardcoded-address` (L/H) and `code-hygiene-magic-number`
(L/L), inline addresses / magic thresholds with no named `constant`/`immutable` (34.6).
Plus **normalization** of already-produced wrapped-tool findings into a single
`code-hygiene` view (rows 34.1/34.2/34.4/34.5/34.7/34.8: Slither `dead-code` /
`unused-state` / `unused-return` / `events-access` / `events-maths` /
`deprecated-standards` / `assert-state-change`, Solhint style/naming, SMTChecker `assert`);
it tags and deduplicates their output, it does not re-run them.

**`interval_scan`**: *standalone*, tag `arithmetic`. The sound counterpart to
`arithmetic_scan`: for every `a + b` / `a - b` / `a * b` site it runs the
abstract-interpretation fixpoint with the **interval domain** over the enclosing
function, reads the operands' ranges off the resulting in-states, and classifies the
site **proven-safe / violable / unknown**. It folds into `static-analysis.json`
*alongside* `arithmetic_scan`, not in place of it. Two rules keep a sound pass from
trading a missed bug for a false alarm: a `violable` site is only reported where the
wrap would be **silent** (inside `unchecked`, or under a pragma admitting a pre-0.8
compiler, under 0.8 checked arithmetic the same site reverts, a liveness question,
not silent value loss); and a site whose operands are both still full-range for their
width establishes nothing, so it stays `unknown` and is withheld rather than emitted
as a guess. Opt-in (not in `scan-all`) because the withheld-`unknown` tail is the
manual queue, not a finding list.

**`process_defect_scan`**: *standalone*. Class-36 process / specification defects become
`process-defect` findings, deliberately **certification / informational** (never pollutes
critical/high triage).
`process-defect-36.1`..`36.3` (I), the Phase 0 intake documentation-readiness gate
(no business-logic spec / no architecture doc / no threat model); `process-defect-36.4`
(L), implementation diverges from documentation (from the 4.15 spec-conformance lane);
`process-defect-36.5` (L), undocumented dangerous-construct use (from the construct
scans); `process-defect-36.6` (I), missing NatSpec on public/external interfaces (from
this module's own source parse). Wiring that turns observations the pipeline already made
into explicit findings.

**`spec_conformance_scan`**: *standalone (advisory review seeds)*, tag
`spec-conformance`. The hardest bug class: code internally consistent but wrong
relative to *intent*. Surfaces two deterministic seeds into the review queue.
`natspec-access-contradiction` (M/M): a function whose NatSpec ascribes control
to one authority ("Allows the **owner** to…") while the code enforces a
*different* explicit one (`onlyRole(MANAGER_ROLE)`); doc and code disagree about
who may call it (Karak F-002). Only fires when **both** sides name an authority
and they conflict: an unprotected function (access_scan's job) and a bare
descriptive mention ("returns the owner's balance") stay quiet, and the claimed
caller is bound to the access phrase so "allows the owner to change the manager"
claims *owner*, not manager. `spec-todo-marker` (I/L), a `TODO`/`FIXME`/`BUG`
comment stating an unmet requirement ("TODO: make the more recent snapshot
compulsory", Karak F-006), scoped to requirement words so cosmetic TODOs stay
quiet. Kept out of `scan_all` (leads for a spec-conformance review, not confirmed
vulnerabilities).

---

## Running detectors

- **One detector, CLI:** `audit-core <name>-scan <repo>`
  (e.g. `audit-core oracle-scan ./target`). Writes/folds into
  `audit-output/p3_automated_triage/static-analysis.json` and prints the run.
- **One detector, MCP:** `mcp__audit-core__<name>_scan` (e.g. `oracle_scan`).
- **All curated at once:** `audit-core scan-all <repo>` / `mcp__audit-core__scan_all`,
  the 63 curated modules (64 passes) as the zero-false-positive sweep
  (`tests/test_evm_precision.py`). The **6 standalone** passes are *not* included;
  run them explicitly: `audit-core vyper-scan <repo>`,
  `audit-core code-hygiene-scan <repo>`, `audit-core process-defect-scan <repo>`,
  `audit-core pause-coverage-scan <repo>`, `audit-core spec-conformance-scan <repo>`,
  `audit-core taint-scan <repo>`, `audit-core interval-scan <repo>`,
  `audit-core conservation-scan <repo>`, `audit-core effect-scan <repo>`
  (or the matching MCP tools). Without a source/sink spec `taint-scan` takes
  the parameters of external functions and the state that holds value.
- **Phase gating (keep the surface small):** `set_phase("p3")` narrows the visible
  MCP surface to the p3 triage tools and collapses the 74 individual scanners into
  opt-in sub-groups **`p3-scan:{core, erc, aa, crypto}`** for targeted re-runs;
  `scan_all` stays visible. `list_tool_groups` shows the groups. Start pre-gated with
  `--phase p3` / `AUDIT_CORE_MCP_PHASES=p3`.
- **Diff-native:** `review_diff` runs the curated detectors over only a PR's changed
  Solidity (+ its reverse-import closure) and hunk-anchors findings to changed lines
  (see `/review-diff`); the shipped `pr-review` GitHub Action posts them as inline PR
  comments.
- **Export:** every shape folds into `static-analysis.json` for the Phase 3
  triage/severity pipeline; `export_sarif` renders SARIF 2.1.0 for GitHub code scanning.

---

## Composability suite (Phase 1)

Beyond the p3 detectors, Phase 1 runs a composability suite that reasons about how the
protocol interacts with *external* contracts, a different question from a single-file
source scan. `composability_scan` runs the suite together; each member is also invokable
standalone and writes its own artifact:

- **`return_value_assumptions`**. Call sites that assume an external call's return
  (success, amount, or a returned value) without checking it
  (written to `composability-assumptions.json`).
- **`token_compatibility_matrix`**. The weird-ERC20 behaviours the code must tolerate
  (fee-on-transfer, rebasing, missing return, non-standard `decimals`, blocklists) as a
  per-token matrix (written to `token-compatibility.json`).
- **`read_only_reentrancy`**. A map of view functions whose value is read *during* an
  external call's window (the read-only-reentrancy surface), plus reentrancy-lock-scope
  analysis: cross-function / cross-contract lock gaps and TSTORE-bypass
  (written to `read-only-reentrancy.json`).
- **`permit2_scan`**. Permit2 usage sites and their integration hazards.
- **`integration_packs_scan`**. Integration-version hazards for the protocols/versions
  the target composes with.
- **`erc_compliance`**. ERC behavioural-compliance diffs (where an implementation
  deviates from the standard's expected behaviour).

These are p1 composability analyses, not p3 `*_scan` detectors, so they are **not** part
of the 66 and do not fold into `static-analysis.json`.

## Historical-findings corpus & invariant library

A distilled corpus of known bug patterns lives under
`src/audit_core/json/findings-corpus/`, split by category (`tokens.json`,
`weird-erc20-extra.json`, `defi-vaults.json`, `randomness.json`, `access-control.json`,
`signatures.json` / `signature-extra.json`, `cross-chain.json`, `low-level-calls.json`,
…). It powers the protocol-specific `checklist`, so a review is seeded with the concrete
patterns that have actually caused losses in comparable protocols rather than a generic
list. A companion invariant library backs `gen_invariants`, so the Phase 5 harness emits
real, compiling assertions (tied to the corpus's property patterns) rather than stubs.
