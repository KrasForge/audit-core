# Bug-class Detector Expansion Roadmap

A portfolio of themed detector families that widen the range of bugs the audit
pipeline can find. Each family is offline-first (no paid APIs, no new hard
dependencies) and composes with the existing 10-phase pipeline: most are
source-level Phase 3 passes that fold findings into `static-analysis.json` with a
DASP tag and confidence, exactly like the rounding, reentrancy, and token passes.
A few extend an existing pass, the historical-findings corpus, or the invariant
harness.

The goal is bug diversity: cover the high-frequency contest and audit bug classes
that no dedicated offline detector reaches today.

## Status: ✅ delivered

Every family below (waves 1–7, A–AG) has shipped as a real Phase 3 `*_scan.py`
pass folding findings into `static-analysis.json` with a DASP tag and confidence,
each with a standalone CLI command and MCP tool. There are **53 source-level
detectors** under `src/audit_core/phases/p3_automated_triage/`; `scan_all` runs
them together. The prose below is kept as design rationale. Representative
family → scanner mapping:

| Family | Shipped scanner |
|---|---|
| A Oracle / price · AD Oracle validation | `oracle_scan.py`, `oracle_guard_scan.py` |
| B Arithmetic · K ERC4626 vault | `arithmetic_scan.py`, `rounding_scan.py`, `vault_scan.py` |
| C Access control · U Emergency/pausability | `access_scan.py`, `emergency_scan.py` |
| D Upgradeability / proxy · AG Context hazards | `proxy_scan.py`, `context_hazard_scan.py` |
| E DoS · P Gas & griefing depth | `dos_scan.py`, `gas_scan.py` |
| F MEV / ordering | `mev_scan.py` |
| G Weird-ERC20 · Z ERC20 return-value | `erc20_scan.py`, `token_standard_scan.py` |
| H Signature safety · AE SC-account | `token_signature_scan.py`, `account_sig_scan.py`, `account_compat_scan.py` |
| I Low-level call · AB Gas parameter | `lowlevel_scan.py`, `gasparam_scan.py` |
| J Randomness / time | `randomness_scan.py` |
| L Governance / flash-loan | `governance_scan.py` |
| M Cross-chain / bridge | `bridge_scan.py`, `p2_threat_modeling/cross_chain_code_scan.py` |
| S Input validation · T NFT | `validation_scan.py`, `nft_scan.py` |
| V Compiler / pragma | `pragma_scan.py` |
| W ETH value · AA Balance assumption | `ethvalue_scan.py`, `balance_scan.py` |
| X Storage / memory · Y Encoding / assembly | `storage_scan.py`, `encoding_scan.py` |
| AC Unicode source safety | `unicode_scan.py` |
| AF Identifier / name safety | `identifier_scan.py` |

Families N (corpus) and O (invariant library) also shipped — `json/findings-corpus/`
and `p5_dynamic_analysis/invariant_library.py` respectively.

## A. Oracle and price manipulation

Stale Chainlink answers (no `updatedAt` / `answeredInRound` / min-answer / L2
sequencer-uptime checks), spot prices derived from AMM reserves or `balanceOf`,
single-source feeds with no TWAP, and price-decimals mismatches.

## B. Arithmetic and precision safety

Unsafe downcasting and truncation (`uint256` to `uint128`/`uint64`), decimals
scaling mismatches across tokens, signed/unsigned confusion, arithmetic inside
`unchecked` blocks, and off-by-one bound errors. Complements the rounding pass.

## C. Access control and privilege

Unprotected `initialize()` (no `initializer` modifier), privileged setters with
no caller check, `tx.origin` authorisation, missing two-step ownership transfer,
and functions that are more visible than their role warrants.

## D. Upgradeability and proxy safety

Missing `_disableInitializers` or a constructor in an upgradeable contract, a
missing storage gap or a storage-layout collision, `delegatecall` to an arbitrary
target, reinitialization, and `selfdestruct` in an implementation.

## E. Denial of service and griefing

Unbounded loops over a user-growable array, transfers or external calls inside a
loop (push-payment DoS), array-shift removal DoS, gas griefing, and a revert path
that bricks a shared flow.

## F. MEV and ordering

Missing slippage protection (`amountOutMin == 0`), a deadline equal to
`block.timestamp` or absent, sandwichable operations without a minimum-out, and
unprotected liquidation ordering.

## G. Weird-ERC20 full matrix

Rebasing, double-entrypoint (proxied) tokens, blocklists, ERC777 reentrant hooks,
low and high decimals, silent-failing transfers, revert-on-zero-transfer,
upgradeable tokens, and the approve race. Extends the token-assumption pass.

## H. Signature safety beyond replay

ECDSA malleability (`ecrecover` result not zero-checked, `s`/`v` not restricted),
permit front-running, EIP-1271 handling, and domain-separator rebuild on a fork.
Extends the signature-replay pass.

## I. Low-level call safety

Unchecked `.call` return values, return-data-size assumptions (return bombs), the
63/64 gas-forwarding rule, and raw calls to a user-controlled target.

## J. Randomness and time dependence

`block.timestamp` / `blockhash` / `block.prevrandao` used for randomness,
timestamp-gated critical logic, and block number used as a clock.

## K. ERC4626 vault suite

Donation and inflation attacks, deposit/withdraw asymmetry, hook reentrancy,
fee-on-transfer tokens in the deposit path, and preview/convert rounding
direction. Vault-specific, complements the rounding and reentrancy passes.

## L. Governance and flash-loan

Voting power read from live `balanceOf` rather than a snapshot, missing timelock
on privileged operations, proposal double-execution, and quorum manipulation.

## M. Cross-chain, bridge, and LayerZero OFT

Message replay / missing nonce tracking, trusted-remote or peer misconfiguration,
source-to-destination decimals mismatch, and unhandled failed messages that
strand funds.

## N. Historical-findings corpus expansion

Grow the corpus toward 60-100 distilled patterns across all the families above,
so each new pattern surfaces another bug class in the localised checklist.

## O. Invariant library

Protocol-type invariant templates (ERC20 supply conservation, ERC4626 share
monotonicity, AMM constant-product, lending health factor, restaking
share/underlying conservation, yield-tokenization SY-rate / accrual-index
positivity, and a swap-router zero-leftover-balance property) so `gen-invariants`
emits real assertions instead of stubs, catching accounting bugs under the
fuzzer. Each family is keyed on the getters present in the target's source, so the
emitted Solidity compiles and runs; all four backends (forge, Halmos, Certora,
Scribble) pick them up through `_augment_with_library`.

## Second wave

Five more families extend the portfolio into bug classes the first wave did not
reach. Same discipline: source-level Phase 3 passes that fold findings into
`static-analysis.json`.

### P. Gas and griefing depth

A fixed 2300-gas stipend send (`address.transfer` / `address.send`) that breaks
for smart-contract recipients after the gas-cost repricings, and an unbounded
returndata copy (`bytes memory` captured from a low-level call) that a callee can
inflate to grief the caller. Complements the DoS family.

### S. Input validation

An address parameter assigned to a privileged state variable with no
`!= address(0)` guard (a zero owner or feed bricks the contract), and an
unbounded `type(uint256).max` approval that leaves an infinite allowance
outstanding.

### T. NFT safety

An ERC721 `_safeMint` / `_safeTransfer` that runs the receiver hook before the
state update (reentrancy), and an ERC1155 batch function whose `ids` and
`amounts` arrays are used without a length-equality check.

### U. Emergency and pausability

A `Pausable` contract that can be paused but has no reachable unpause (funds
freeze forever), and a reachable `renounceOwnership` that can permanently brick
owner-gated operations.

### V. Compiler and pragma

A floating pragma (`^` / `>=`) that lets the contract compile under an unintended
compiler, and a pre-0.8 pragma that lacks built-in overflow checks.

## Third wave

Three more families reach EVM bug classes the first two waves did not touch.

### W. ETH value accounting

`msg.value` read inside a loop (a `payable` batch or multicall reuses the same
value on every iteration, so one deposit is credited many times), and locked
ether (a contract that accepts ETH through a `payable` function or `receive` /
`fallback` but exposes no path to send ETH back out).

### X. Storage and memory safety

`delete` applied to a mapping variable (a silent no-op that leaves every entry in
place), and an uninitialized storage pointer (a struct-typed `storage` local
declared with no initializer, which aliases slot zero and corrupts state).

### Y. Encoding and assembly

`keccak256(abi.encodePacked(...))` over two or more arguments, where dynamic
types make the packed encoding ambiguous and two different inputs hash the same
(breaking signature and Merkle checks), and an `extcodesize` / `code.length` /
`isContract` gate used to block contracts, which a caller bypasses from within
its constructor.

## Fourth wave

Three more families reach EVM bug classes the earlier waves left uncovered: the
single most common real-world token integration mistake, the forced-ether
accounting assumption, and gas parameters baked into the source.

### Z. ERC20 return-value safety

A bare `token.transfer(to, amount)` / `token.transferFrom(from, to, amount)`
statement whose boolean return is discarded (a non-reverting non-standard token,
for example one that returns `false` on failure, silently fails and the caller
believes the transfer succeeded), and the same discarded return on a bare
`token.approve(spender, amount)`. The safe forms wrap the call in `require(...)`,
assign the result, or route through `SafeERC20`. ETH sends (`payable(x).transfer`)
are not flagged; only two-argument (transfer) and three-argument (transferFrom)
ERC20 calls are.

### AA. Balance assumption and forced ether

`address(this).balance` used in an accounting comparison or arithmetic (an
attacker can force ether in with `selfdestruct` and inflate the balance past any
internally tracked amount), and a strict `==` / `!=` equality against
`address(this).balance` or a `balanceOf(...)` reading (a single forced send or
donation breaks the exact-match check). Internal accounting should track credited
amounts in state rather than trusting the live balance.

### AB. Gas parameter and gas dependence

A low-level call that forwards a hardcoded gas literal (`call{gas: 100000}(...)`
or the legacy `.gas(100000)(...)`), which breaks the callee after an opcode
gas-cost repricing, and a `gasleft()` reading used in a comparison that gates
control flow (a caller sets the supplied gas precisely, so the branch is
attacker-controlled and interacts with the 63/64 forwarding rule).

## Fifth wave

One family, chosen after auditing the existing coverage rather than guessing: the
first four waves plus the corpus, the pattern-rule catalog, and the external-tool
wrappers already reach the common logic-bug classes (division-before-multiplication,
hardcoded decimals, timelock, first-depositor, and so on are all covered), so this
wave targets a class with verified zero coverage anywhere in the tree.

### AC. Unicode source safety (Trojan Source)

Two source-integrity exposures that live in bytes a reviewer's screen does not
render, so no logic-level detector can see them:

- `bidi-control-character`: a Unicode bidirectional control character (CVE-2021-42574,
  "Trojan Source"). An override such as U+202E RIGHT-TO-LEFT OVERRIDE, or one of
  the isolates U+2066 to U+2069, reorders how a line renders versus how the
  compiler reads it, so a reviewer can approve code that behaves differently from
  what they saw. The published attack hides the character in a comment or string
  literal, so the whole file is scanned.
- `invisible-character`: a zero-width or otherwise invisible character (zero-width
  space / joiner / non-joiner, word joiner, a no-break space masquerading as a
  normal space, a byte-order mark inside the file body, line / paragraph
  separators). These hide code from a reader and from grep, or forge confusable
  identifiers and whitespace.

A leading byte-order mark is legitimate and not flagged, and ordinary non-ASCII
text (an accented letter in a UI string) is left alone: only the specific
dangerous code points match.

## Sixth wave

Two families drawn from a grep-verified audit of what the earlier waves, the
corpus, the pattern-rule catalog and the tool wrappers do not touch (Tier A of
that review): the classes that survived as genuinely uncovered, useful and
detectable.

### AD. Oracle answer validation

The oracle pass already flags a stale feed and a spot-price read; these are the
two validations it does not cover:

- `unchecked-chainlink-bounds`: a Chainlink read (`latestRoundData`,
  `latestAnswer`, `getRoundData`) whose answer is consumed with no `minAnswer` /
  `maxAnswer` bound comparison anywhere in the file. A feed pinned to its
  aggregator's circuit-breaker bound returns a wrong-but-not-stale price, so a
  read that only checks staleness still trusts a bad value.
- `missing-sequencer-uptime`: a Chainlink read with no sequencer-uptime feed
  reference in the file. On an L2, a price consumed while the sequencer is down
  (or within its grace period) is unreliable; this is reported at low confidence
  because an L1-only deployment does not need the check.

### AE. Smart-contract-account assumptions

One root bug in two shapes: code that assumes the counterparty is an externally
owned account and breaks when it is a contract.

- `unsafe-erc721-transfer`: an NFT moved with `transferFrom` (an `IERC721(...)`
  cast, or a call whose token-id argument is named as such) instead of
  `safeTransferFrom`. The unsafe variant does not invoke the receiver hook, so an
  NFT sent to a contract that cannot handle it is locked forever.
- `missing-erc1271-support`: signature-based authorization that validates only
  through `ecrecover`, with no `isValidSignature` / EIP-1271 path in the file.
  `ecrecover` returns an EOA, so a smart-contract wallet (Safe, an
  account-abstraction account) cannot authorize, and any flow gated on the
  signature silently excludes them.

## Seventh wave

The Tier B classes from the coverage audit: real but lower-yield than Tier A,
because a modern compiler already warns on one, and the others are niche or
higher false-positive. They are shipped at low confidence, as review prompts
rather than confident defects.

### AF. Identifier and name safety

- `state-variable-shadowing`: a function or constructor parameter that shares a
  name with a state variable. The parameter shadows the storage slot, so an
  assignment inside the body updates the local and silently leaves state
  unchanged. Solidity warns on this, so it is reported at low confidence and
  aimed at code where the warning was ignored.
- `confusable-homoglyph`: a token that mixes Latin letters with Cyrillic or Greek
  letters (for example a Cyrillic "a" inside an otherwise Latin word). Because
  Solidity identifiers are ASCII, the surface is mostly string literals and
  comments, where a homoglyph can forge a role string or mislead a reviewer.

### AG. Latent context hazards

Two hazards that are correct in isolation but wrong in a specific runtime context.

- `immutable-in-upgradeable`: an `immutable` state variable declared in a contract
  that also shows upgradeable signals (an `initializer`, an `Initializable` /
  `UUPSUpgradeable` base). An immutable is written by the constructor into the
  implementation's bytecode, but a proxy delegatecalls into that implementation
  and never runs its constructor in the proxy's context, so every proxy reads the
  implementation's value (often zero) rather than its own.
- `tx-gasprice-dependence`: `tx.gasprice` used in a comparison or branch that
  gates logic. The sender chooses the gas price, and under EIP-1559 the effective
  value is decoupled further, so any refund or reward computed from it is
  gameable.

## Conventions

Every family follows the established discipline: real detectors with golden
good/bad fixtures, findings folded into the triage flow with a DASP tag and
confidence, a standalone CLI command and MCP tool, and a feature doc. The full
test suite stays green on each change.
