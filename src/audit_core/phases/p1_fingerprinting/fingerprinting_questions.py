"""
Phase 1.4 — The 20 Fingerprinting Questions

Synthesis layer that consolidates data from all prior passes (1.2.x, 1.3.x)
and answers 20 structured questions.  Populates or enriches:

  - ``fingerprint.json``    — Q1 category, Q6 compositionModel,
                              Q7 upgradeModel, Q10 unusualPatterns
  - ``actors.json``         — Q3 trustBoundaries, Q9 authModel
  - ``value-flow.json``     — Q2 valueCustody, Q8 accountingModel
                              (rounding folded in — see roundingStrategy),
                              Q11 tokenSurface, Q12 mevExposure,
                              Q19 economicParams
  - ``attack-surface.json`` — Q4 dependencies, Q5 asyncBoundaries,
                              Q13 lifecycle, Q14 timingDeps,
                              Q15 livenessDeps, Q16 invariants,
                              Q17 errorHandling, Q18 encodingRisks,
                              Q20 attackSurface

Q8 (accounting) now subsumes the former standalone rounding question: rounding
direction / precision is validated as a sub-attribute of the accounting model
rather than counted separately.  The freed Q15 slot is the **liveness /
off-chain-actor dependency** question — which off-chain actor the protocol
depends on being *alive* (keepers, liquidators, relayers, oracle updaters, the
L2 sequencer, guardians, epoch crankers), scanned from source.

Questions whose data was already captured by prior passes are validated
(gaps flagged).  New patterns for Q5, Q13, Q14, Q15, Q16–Q18, Q20 are scanned
from source files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import (
    AsyncBoundary,
    AttackSurface,
    AttackSurfaceEntry,
    Dependency,
    EncodingRisk,
    ErrorHandlingIssue,
    LifecycleState,
    LivenessDependency,
    TimingDependency,
)
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import log, save_raw
from audit_core.sol_scope import claimed_segments, excluded_segment

PHASE = "1.4"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── source helpers ──────────────────────────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_source_files(repo: Path, scope: dict | None = None) -> list[Path]:
    """Collect source .sol files, excluding tests and deps.

    The dependency exclusion is `sol_scope.excluded_segment`, i.e. the same rule
    `select_sol_sources` applies, rather than a fourth local copy of it. It used
    to be `repo/lib` and `repo/node_modules` tested with `is_relative_to`, which
    anchors the whole notion of "vendored" to the REPO ROOT. In a monorepo the
    dependency roots are one level down (`token-bridge/lib/forge-std/`,
    `system-contracts/lib/openzeppelin-contracts/`) and nothing matched, so every
    vendored .sol was scanned as first-party source. Q13 then published 17
    lifecycle states that are not the target's: `AccountAccessKind.*` and
    `BroadcastTxType.*` out of forge-std's `Vm.sol` cheatcode ABI, `State.*` out
    of OpenZeppelin's `RefundEscrow`, `ModelType.*` out of LayerZero's
    `PriceFeed`. p2's `spec_reconstruction` turns each terminal one into an
    invariant, so `invariants.json` — the denominator p5 must DECIDE — carried 20
    statements about Foundry and OpenZeppelin as properties of the client's
    protocol. The sibling p1 collectors were each given a depth-independent
    version of this (#2674, #2806, #2876); these two were missed. (#3702)

    *scope* is the engagement's `scope.json`: a segment an `inScope` entry
    actually traverses is not an exclusion on this target, which is what keeps a
    repo whose audited sources live under `test/` visible. (#3514)
    """
    # Scan from the detected source root (mirrors _collect_rs_source_files) so a
    # re-run doesn't pick up .sol under audit-output/ (exploit PoCs written by
    # later phases) as production source. The audit-output guard below still
    # applies when the root falls back to the repo itself. (#1766)
    root = _find_source_root(repo)
    all_sol = list(root.rglob("*.sol"))
    claimed = claimed_segments(scope)

    source_files: list[Path] = []
    for f in all_sol:
        rel = f.relative_to(repo)
        parts = rel.parts
        if excluded_segment(rel, claimed):
            continue
        if f.name.endswith(".t.sol") or f.name.startswith("Test"):
            continue
        if "script" in parts or "scripts" in parts:
            continue
        source_files.append(f)
    return source_files


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ── pattern definitions ────────────────────────────────────────────────────

# Q5: Async boundaries
ASYNC_WITHDRAWAL_QUEUE = re.compile(
    r"\b(requestWithdraw\w*|queueWithdraw\w*|claimWithdraw\w*|pendingWithdraw\w*"
    r"|withdrawalQueue|withdrawRequest|requestRedeem\w*)\b",
    re.MULTILINE,
)
ASYNC_BRIDGE = re.compile(
    r"\b(lzReceive|ccipReceive|_nonblockingLzReceive|receiveMessage"
    r"|relayMessage|trustedRemote|endpoint\.send|sendToL\d"
    r"|bridgeMessage|crossChainCall|receivePayload)\b",
    re.MULTILINE,
)
# 11.3: Bridge receiver functions (LayerZero, CCIP, Axelar, Wormhole, etc.)
BRIDGE_RECEIVER = re.compile(
    r"function\s+(_?lzReceive|_?nonblockingLzReceive|ccipReceive"
    r"|onMessageReceived|handleReceiveMessage|receivePayload"
    r"|_executeMessage|receiveWormholeMessages|executeWithToken)\s*\(",
    re.MULTILINE,
)
# 11.3: Source chain / sender verification keywords
BRIDGE_SRC_CHAIN_CHECK = re.compile(
    r"\b(srcChainId|sourceChainId|sourceChain|_srcChainId|srcEid"
    r"|_origin\.srcEid|trustedRemoteLookup|isTrustedRemote"
    r"|_srcAddress|trustedRemote|onlyTrustedRemote)\b",
    re.MULTILINE,
)
# 11.5: Sequential nonce patterns
BRIDGE_NONCE_SEQ = re.compile(
    r"\b(inboundNonce|nextNonce|receivedNonces|nonceMapping"
    r"|failedMessages|storedPayload|nonce\s*\+\+|nonce\s*\+=\s*1"
    r"|messageNonce|_nonces)\b",
    re.MULTILINE,
)
# 11.5: Non-blocking / retry patterns (mitigate nonce gap)
BRIDGE_NONBLOCKING = re.compile(
    r"\b(nonblockingLzReceive|retryMessage|retryPayload"
    r"|forceResumeReceive|failedMessages|storedPayload)\b",
    re.MULTILINE,
)
# 12.2: Flash mint detection
FLASH_MINT_FUNC = re.compile(
    r"\b(flashMint|flashLoan|ERC3156FlashLender|IERC3156"
    r"|maxFlashLoan|_flashMint)\b",
    re.MULTILINE,
)
# 12.2: totalSupply used as pricing/governance invariant. The comparison branch
# is `(?:[<>]=?|==|!=)` — a genuine comparison — not `[><=!]=?`, which also
# matched a plain assignment `totalSupply =` (every ERC20 mint/burn), turning any
# ordinary token into a false "supply invariant" for the flash-mint check. (#1766)
TOTAL_SUPPLY_INVARIANT = re.compile(
    r"(require\s*\([^)]*totalSupply|totalSupply\s*(?:[<>]=?|==|!=)"
    r"|quorum.*totalSupply|price.*totalSupply|totalSupply.*price"
    r"|totalSupply.*quorum)",
    re.MULTILINE,
)
# 12.4: Flash fee function
FLASH_FEE_FUNC = re.compile(
    r"function\s+flashFee\s*\(",
    re.MULTILINE,
)
# 12.4: Flash fee returning zero
FLASH_FEE_ZERO = re.compile(
    r"function\s+flashFee\s*\([^)]*\)[^{]*\{[^}]*return\s+0\s*;",
    re.DOTALL,
)
# 13.4: SELFDESTRUCT usage (deprecated post-EIP-6780)
EVM_SELFDESTRUCT = re.compile(
    r"\bselfdestruct\s*\(",
    re.MULTILINE,
)
# 13.5: extcodesize / code.length check (EOA check bypass in constructor).
# The isContract alternative carries the negating polarity: a bare
# `isContract\s*\(` matched `require(token.isContract())` too — a check that the
# target *is* a contract, the opposite of an EOA check — and build_evm_risks then
# reported it as "== 0 as EOA check (bypassable in constructor)", a claim that is
# simply false for that code. Only `!isContract(…)` / `isContract(…) == false`
# are the EOA idiom. (#3136)
EVM_EXTCODESIZE_CHECK = re.compile(
    r"(extcodesize\s*\([^)]*\)\s*==\s*0"
    r"|\bcode\.length\s*==\s*0"
    r"|!\s*[\w.]*\bisContract\s*\([^)]*\)"
    r"|\bisContract\s*\([^)]*\)\s*==\s*false)",
    re.MULTILINE,
)
# 13.6: msg.value inside for/while loop. The loop header allows one level of
# nested parens — `[^)]*` stopped at the first `)`, so a header holding a call
# (`i < recipients.count()`, `i < getLen()`) never reached the `{` and the whole
# loop was skipped; the same loop written `i < to.length` was detected, making
# a genuine msg.value-duplication bug visible or invisible on an irrelevant
# syntactic detail. (#3138)
EVM_MSG_VALUE_IN_LOOP = re.compile(
    r"\b(?:for|while)\s*\((?:[^()]|\([^()]*\))*\)\s*\{.{0,2000}?msg\.value",
    re.DOTALL,
)
# 14.3: State transition guard. Covers both the classic `require(state == ...)`
# and the Solidity >=0.8.4 custom-error form `if (state != State.Open) revert
# NotOpen();` — recognising only require() left the now-dominant revert idiom
# invisible, so a fully guarded state machine was reported as "transitions
# without guards" and omitted from the guarded list. (#2810)
LOGIC_STATE_TRANSITION_GUARD = re.compile(
    r"(?:require|if)\s*\([^)]*\b(?:state|status)\s*(?:==|!=)",
    re.MULTILINE,
)
# 14.3: State assignment (state = State.X)
LOGIC_STATE_ASSIGNMENT = re.compile(
    r"\b(?:state|status)\s*=\s*(?:State|Status)\.",
    re.MULTILINE,
)


def _state_machine_signals(text: str, enum_types: list[str]) -> tuple[bool, bool]:
    """Return ``(has_assignment, has_guard)`` for the 14.3 state-machine check.

    The two module-level patterns above hardcode the identifiers ``state`` /
    ``status`` and the enum types ``State.`` / ``Status.``, so the #947 widening
    of ``LIFECYCLE_STATE_VAR`` (which captures *any* enum) could never reach
    14.3: an ``enum Phase { … }`` / ``phase = Phase.Settled;`` state machine set
    ``logic_has_state_enum`` but neither assignment nor guard, and landed in
    *neither* 14.3 output list — a genuinely unguarded auction/epoch state
    machine was silently skipped.  Derive the patterns from the enum type names
    actually declared in this file so the widening does what it claims. (#2815)
    """
    has_assign = bool(LOGIC_STATE_ASSIGNMENT.search(text))
    has_guard = bool(LOGIC_STATE_TRANSITION_GUARD.search(text))
    if enum_types and not (has_assign and has_guard):
        alt = "|".join(re.escape(t) for t in enum_types)
        if not has_assign:
            has_assign = bool(
                re.search(rf"\b\w+\s*=\s*(?:{alt})\s*\.", text, re.MULTILINE)
            )
        if not has_guard:
            has_guard = bool(re.search(
                rf"(?:require|if)\s*\([^)]*(?:==|!=)\s*(?:{alt})\s*\.",
                text,
                re.MULTILINE,
            ))
    return has_assign, has_guard


# 14.4: Staking/validator contract indicators
LOGIC_STAKING_FUNC = re.compile(
    r"function\s+(stake|deposit|delegate|registerValidator|createValidator)\s*\(",
    re.MULTILINE,
)
# 14.4: Slash/penalty function
LOGIC_SLASH_FUNC = re.compile(
    r"\b(slash|slashValidator|penalty|penalize|confiscate|seize)\s*\(",
    re.MULTILINE,
)
# 14.5: Interest rate model functions
LOGIC_RATE_FUNC = re.compile(
    r"function\s+(getBorrowRate|getSupplyRate|utilizationRate"
    r"|baseRatePerBlock|baseRatePerSecond|getInterestRate"
    r"|calculateInterestRate|interestRateModel)\s*\(",
    re.MULTILINE,
)
# 14.5: Rate boundary clamping (min/max near rate)
LOGIC_RATE_CLAMP = re.compile(
    r"(?:Math\.min|Math\.max)\s*\([^)]*(?:rate|Rate|utilization)"
    r"|(?:min|max)\([^)]*(?:rate|Rate|utilization)"
    r"|(?:rate|Rate|utilization)\s*(?:>=?|<=?)\s*(?:\d|[A-Z_]+|1e)"
    r"|(?:rate|Rate|utilization)[^;\n]*(?:Math\.min|Math\.max|min\(|max\()",
    re.MULTILINE,
)
# 14.6: FIFO / queue ordering enforcement
LOGIC_QUEUE_FIFO = re.compile(
    r"\b(firstInQueue|queueHead|queueTail|nextInQueue|queueIndex"
    r"|processQueue|fulfillQueue|partialFill|partialWithdraw)\b",
    re.MULTILINE,
)
# 14.6: Bounded queue length
LOGIC_QUEUE_BOUNDED = re.compile(
    r"(require\s*\([^)]*(?:queue|Queue)\.length\s*<"
    r"|maxQueueLength|MAX_QUEUE|queueLimit)",
    re.MULTILINE,
)
# 15.2: Commit-reveal pattern (commit function + reveal function)
INFO_COMMIT_FUNC = re.compile(
    r"function\s+commit\w*\s*\([^)]*bytes32",
    re.MULTILINE,
)
INFO_REVEAL_FUNC = re.compile(
    r"function\s+reveal\w*\s*\(",
    re.MULTILINE,
)
# 15.2: Commitment hash with salt/nonce
INFO_COMMIT_SALT = re.compile(
    r"keccak256\s*\([^)]*(?:salt|nonce|secret|sender|msg\.sender)",
    re.MULTILINE,
)
# 15.3: Sensitive calldata parameters (bid amounts, trade values, reveal values).
# The name is matched as a *prefix* (`\w*`, like INFO_COMMIT_FUNC above): the
# exact-name alternation missed the standard suffixed spellings real protocols
# use — `swapExactTokensForTokens`, `placeBidFor` — so the most front-runnable
# functions in a DEX or auction never reached build_info_disclosure_risks. (#3140)
INFO_SENSITIVE_PARAM = re.compile(
    r"function\s+(?:bid|placeBid|submitBid|swap|trade|reveal"
    r"|submitOrder|placeOrder|commit)\w*\s*\([^)]*(?:uint256|uint128|int256)",
    re.MULTILINE,
)
# 15.3: Private/encrypted submission pattern
INFO_PRIVATE_SUBMIT = re.compile(
    r"\b(encryptedBid|sealedBid|privateTx|flashbots"
    r"|privateMempool|submarineSend|commitHash)\b",
    re.MULTILINE,
)
# 7.4: Transparent proxy pattern (selector clash risk)
PROXY_TRANSPARENT = re.compile(
    r"\b(TransparentUpgradeableProxy|TransparentProxy"
    r"|AdminUpgradeabilityProxy|ProxyAdmin)\b",
    re.MULTILINE,
)
# 7.4: ProxyAdmin usage (mitigates selector clash by isolating admin calls)
PROXY_ADMIN_ISOLATED = re.compile(
    r"\b(ProxyAdmin|ifAdmin|_fallback\s*\(\)|admin\(\)\s*==\s*msg\.sender"
    r"|onlyProxyAdmin|_setAdmin)\b",
    re.MULTILINE,
)
# 7.5: Beacon proxy pattern (shared upgrade risk)
PROXY_BEACON = re.compile(
    r"\b(BeaconProxy|UpgradeableBeacon|IBeacon|beacon\.implementation"
    r"|_beacon|setBeacon)\b",
    re.MULTILINE,
)
# 7.5: Canary / staged rollout mechanism (mitigates beacon risk)
PROXY_BEACON_STAGED = re.compile(
    r"\b(canary|staged|phased|rollout|gradual|batchUpgrade"
    r"|upgradeSubset|pilotBeacon)\b",
    re.MULTILINE,
)
# 7.7: Immutable variable declaration
PROXY_IMMUTABLE_VAR = re.compile(
    r"\b\w+\s+(?:public\s+|private\s+|internal\s+)?immutable\s+\w+",
    re.MULTILINE,
)
# 7.7: Upgradeable / proxy inheritance pattern
PROXY_UPGRADEABLE = re.compile(
    r"\b(Initializable|UUPSUpgradeable|TransparentUpgradeableProxy"
    r"|ERC1967Upgrade|_authorizeUpgrade|upgradeTo|upgradeToAndCall"
    r"|OwnableUpgradeable|ERC20Upgradeable)\b",
    re.MULTILINE,
)
ASYNC_EPOCH = re.compile(
    r"\b(epoch|currentEpoch|nextEpoch|epochDuration|settlementPeriod"
    r"|roundId|currentRound|epochEnd|epochStart)\b",
    re.MULTILINE,
)
ASYNC_GOVERNANCE = re.compile(
    r"\b(propose|queue|execute|cancel|timelockController"
    r"|proposalDeadline|votingDelay|votingPeriod|queueTransaction)\b",
    re.MULTILINE,
)
#: Tokens that mean on-chain governance and nothing else. Any one is enough.
_GOVERNANCE_STRONG = frozenset({
    "timelockController", "proposalDeadline", "votingDelay", "votingPeriod",
    "queueTransaction",
})

#: The Governor lifecycle verbs. Each is an ordinary word on its own, so at
#: least two distinct ones must co-occur before this is governance. (#3511)
_GOVERNANCE_WEAK = frozenset({"propose", "queue", "execute", "cancel"})


def _is_governance(tokens: list[str]) -> bool:
    """Whether the matched tokens are evidence of a governance surface. (#3511)"""
    found = set(tokens)
    if found & _GOVERNANCE_STRONG:
        return True
    return len(found & _GOVERNANCE_WEAK) >= 2


ASYNC_VESTING = re.compile(
    r"\b(vesting|vestingSchedule|cliff|linearRelease|vestingDuration"
    r"|releasable|vestedAmount|vestingPeriod)\b",
    re.MULTILINE,
)
ASYNC_TWO_STEP = re.compile(
    r"\b(pendingOwner|acceptOwnership|transferOwnership.*pending"
    r"|twoStep|Ownable2Step)\b",
    re.MULTILINE,
)

# Q13: Lifecycle / state machine
LIFECYCLE_PAUSE = re.compile(
    r"\b(pause|unpause|paused|whenNotPaused|whenPaused|Pausable)\b",
    re.MULTILINE,
)
LIFECYCLE_INIT = re.compile(
    r"\b(initialize|initializer|reinitializer|_disableInitializers"
    r"|Initializable|initialized)\b",
    re.MULTILINE,
)
# Q13 — loose migration/emergency *hint*.  It matches nouns and adjectives
# (`migration`, `deprecated`, `shutdown`) as well as function names, so it is a
# boolean signal only; it must never feed entryFunctions. (#3142)
LIFECYCLE_MIGRATION = re.compile(
    r"\b(migrate|migration|deprecated|shutdown|emergencyShutdown"
    r"|emergencyWithdraw|emergencyExit)\b",
    re.MULTILINE,
)
# Q13 — the declared migration/emergency *functions*.  Every LIFECYCLE_MIGRATION
# match used to be appended to migration_funcs and written straight to
# LifecycleState.entryFunctions ("strictly function names", #1766), so a contract
# carrying only the NatSpec line `/// @notice deprecated, use V2` — no migration
# code at all — produced an Emergency/Migration state whose entry "function" was
# a comment word, which Phase 2 review_planning then queued as a review
# lane. (#3142)
LIFECYCLE_MIGRATION_FUNC = re.compile(
    r"\bfunction\s+(migrate\w*|shutdown\w*|emergency\w+)\s*\(",
    re.MULTILINE,
)
# Q13: capture *any* enum declaration as a lifecycle candidate. Q13 expects
# epoch/round (open→accepting→settled) and position (open→close→liquidate)
# lifecycles whose enums are commonly named Phase/Round/Epoch/Mode, not just
# *State*/*Status* — restricting to "stat" missed them and the 14.3
# state-guard check. (#947)
# Group 1 is the enum *type* name, group 2 the member body: 14.3 needs the type
# name to recognise assignments/guards on enums that aren't literally
# State/Status (#2815), and Q13 labels each member with its type (#2827).
LIFECYCLE_STATE_VAR = re.compile(
    r"\benum\s+(\w+)\s*\{([^}]*)\}",
    re.MULTILINE,
)
# Q13 — Solidity comments inside an enum body.  The body used to be split on
# raw commas, so a comma in a trailing `// accepting bids, no fills yet` comment
# became two bogus "lifecycle states" and swallowed the member that followed
# it; the real member never appeared as its own state. (#2827)
_ENUM_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_ENUM_MEMBER = re.compile(r"^[A-Za-z_]\w*$")


# Q13 — a function's signature, from `function` through the `)` of its return
# list or its opening brace. An enum named in here is a parameter or a return
# type, not stored state.
_FN_HEADER = re.compile(r"\bfunction\b[^{;]*", re.DOTALL)
# Q13 — a declaration that ends a statement: `Status public status;` or
# `Status s = Status.Open;`. Anchored on the terminator so a parameter list
# (`(JoinKind kind)`) and a cast (`JoinKind(raw)`) cannot match. The type must
# start uppercase, which is Solidity's convention for a user-defined type and
# excludes `uint256` / `address` / `bytes32` without an exhaustive builtin list.
_STORED_DECL = re.compile(
    r"\b([A-Z][\w$]*)\s+"
    r"(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+|override\s+)*"
    r"[A-Za-z_$][\w$]*\s*(?:=|;)"
)


def _function_spans(code: str) -> list[tuple[int, int]]:
    """Header+body spans of every function in *code* (comments already blanked)."""
    spans: list[tuple[int, int]] = []
    for fm in _FN_HEADER.finditer(code):
        brace = code.find("{", fm.end() - 1)
        semi = code.find(";", fm.end() - 1)
        # The header itself (parameters + returns), plus the body when there is
        # one -- a local is not state either.
        end = fm.end()
        if brace != -1 and (semi == -1 or brace < semi):
            end = _matching_brace(code, brace)
        spans.append((fm.start(), end))
    return spans


def stored_type_names(text: str) -> list[str]:
    """User-defined type names *text* declares in a STORED position. (#3470)

    A contract-level variable or a struct field. Deliberately not filtered to
    enums here: an enum is routinely declared in a library and stored by the
    contract that imports it, so the file that knows the name is not the file
    that knows it is state. :func:`build_lifecycle` intersects this across every
    scan against the enum names actually declared anywhere in the target.
    """
    code = strip_noncode(text)
    spans = _function_spans(code)
    out: list[str] = []
    for m in _STORED_DECL.finditer(code):
        if any(s <= m.start() < e for s, e in spans):
            continue
        name = m.group(1)
        if name not in out:
            out.append(name)
    return out


def stored_enum_types(text: str, enum_types: list[str]) -> list[str]:
    """Which of *enum_types* this source actually STORES. (#3470)

    Q13 captured every enum declaration as a lifecycle candidate (#947 widened
    it deliberately, to reach Phase/Round/Epoch machines that are not named
    State/Status). But an ABI **dispatch tag** is also an enum, and on a
    Balancer-derived AMM `JoinKind` / `ExitKind` / `SwapKind` are discriminators
    decoded out of a `userData` blob to pick a code path -- never stored, never
    transitioned. Q13 emitted one lifecycle state per tag, `spec_reconstruction`
    turned each into an invariant that constrains no state variable, and 12 of
    the target's 31 invariants were unencodable noise that `gen_invariants`
    could never encode.

    The discriminator is storage. A lifecycle state has to live somewhere
    between transactions, so the enum must back a contract-level variable or a
    struct field. Function parameters, return types and locals are excluded:
    those are exactly the dispatch-tag shape.
    """
    stored = set(stored_type_names(text))
    return [name for name in enum_types if name in stored]


def _matching_brace(text: str, open_idx: int) -> int:
    """Index just past the `}` closing the brace at *open_idx*."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def _enum_members(body: str) -> list[str]:
    """Return the identifier members of an enum body, comments removed. (#2827)"""
    cleaned = _ENUM_COMMENT.sub("", body)
    members: list[str] = []
    for part in cleaned.split(","):
        name = part.strip()
        if _ENUM_MEMBER.match(name):
            members.append(name)
    return members


# Q14: Timing dependencies
TIMING_TIMESTAMP = re.compile(
    r"\bblock\.timestamp\b", re.MULTILINE,
)
TIMING_BLOCK_NUMBER = re.compile(
    r"\bblock\.number\b", re.MULTILINE,
)
TIMING_DEADLINE = re.compile(
    r"\b(deadline|expiry|expiration|validUntil|validBefore)\b",
    re.MULTILINE,
)
TIMING_COOLDOWN = re.compile(
    r"\b(cooldown|cooldownPeriod|cooldownEnd|unstakingDelay"
    r"|withdrawDelay|lockPeriod|lockDuration|lockEnd)\b",
    re.MULTILINE,
)
TIMING_INTEREST = re.compile(
    r"\b(accrue|accrual|accrueInterest|ratePerSecond|ratePerBlock"
    r"|lastAccrueTime|lastUpdateTime|interestAccumulator)\b",
    re.MULTILINE,
)
TIMING_ORACLE_STALENESS = re.compile(
    r"\b(updatedAt|staleness|staleThreshold|heartbeat|maxDelay"
    r"|sequencerGracePeriod|priceAge)\b",
    re.MULTILINE,
)

# Q15: Liveness / off-chain-actor dependencies — which off-chain actor the
# protocol depends on being *alive* (and acting in time) for correctness or
# solvency.  Distinct from Q3 (honesty) — this is availability.
LIVENESS_KEEPER = re.compile(
    r"\b(performUpkeep|checkUpkeep|AutomationCompatible|KeeperCompatible"
    r"|onlyKeeper|keeperRegistry|[Gg]elato|automationForwarder)\b",
    re.MULTILINE,
)
LIVENESS_LIQUIDATOR = re.compile(
    r"(function\s+(?:liquidate|_?liquidate\w*|liquidationCall)\s*\("
    r"|onlyLiquidator|\bliquidator\b)",
    re.MULTILINE,
)
LIVENESS_RELAYER = re.compile(
    r"\b(trustedForwarder|executeMetaTransaction|forwardRequest"
    r"|onlyRelayer|\brelayer\b|MinimalForwarder)\b",
    re.MULTILINE,
)
LIVENESS_ORACLE_UPDATER = re.compile(
    r"\b(updatePrice|pushPrice|submitPrice|reportPrice|updateAnswer"
    r"|setPrice|\bpoke\b|fulfillPriceRequest)\b",
    re.MULTILINE,
)
LIVENESS_SEQUENCER = re.compile(
    r"\b(sequencerUptimeFeed|SequencerUptime|sequencerGracePeriod|\bsequencer\b)\b",
    re.MULTILINE,
)
# The uppercase role constants are the dominant real spelling: an OpenZeppelin
# AccessControl contract declares `bytes32 public constant PAUSER_ROLE = …` and
# guards pause() with `onlyRole(PAUSER_ROLE)` — never a lowercase `pauser`
# identifier — so Q15 omitted the guardian-pauser LivenessDependency for the most
# widely used access-control library in the ecosystem. (#3144)
LIVENESS_GUARDIAN = re.compile(
    r"\b(onlyGuardian|\bguardian\b|onlyPauser|\bpauser\b"
    r"|GUARDIAN_ROLE|PAUSER_ROLE|EMERGENCY_ROLE)\b",
    re.MULTILINE,
)
LIVENESS_CRANKER = re.compile(
    r"\b(\bcrank\b|processEpoch|settleEpoch|advanceEpoch|rolloverEpoch)\b",
    re.MULTILINE,
)

# Q16: Core invariants (heuristic detection)
INVARIANT_SOLVENCY = re.compile(
    r"\b(totalAssets|totalSupply|totalDebt|totalBorrowed)\b",
    re.MULTILINE,
)
INVARIANT_SHARE_ROUNDTRIP = re.compile(
    r"\b(convertToShares|convertToAssets)\b",
    re.MULTILINE,
)

# Q17: Error handling
ERROR_TRY_CATCH = re.compile(
    r"\btry\b\s+\w+", re.MULTILINE,
)
ERROR_LOW_LEVEL_CALL = re.compile(
    r"\.(call|delegatecall|staticcall)\s*[\({]",
    re.MULTILINE,
)
ERROR_UNCHECKED_RETURN = re.compile(
    r"\.transfer\(|\.send\(",
    re.MULTILINE,
)
# Q17 — an empty catch *body*.  Solidity's only catch forms are `catch {}`,
# `catch Error(string memory r) {}`, `catch Panic(uint) {}` and
# `catch (bytes memory d) {}`; `catch ()` is a syntax error, so the old
# `catch\s*\(\s*\)\s*\{` could never match on real source and Q17's
# highest-signal check (`try oracle.getPrice() … catch {}`) was inert on every
# target.  Match the optional catch parameter and require an empty body. (#2820)
ERROR_EMPTY_CATCH = re.compile(
    r"catch\s*(?:\w+\s*\([^)]*\)|\([^)]*\))?\s*\{\s*\}",
    re.MULTILINE,
)
ERROR_FALLBACK = re.compile(
    r"\b(fallback|receive)\s*\(",
    re.MULTILINE,
)

# How a Solidity contract actually reaches another contract. Counting only the
# low-level primitives plus bare `.transfer(`/`.send(` missed the entire modern
# idiom: a bridge custodying every deposited asset, whose six SafeERC20 payouts
# and one `Address.functionCall` are the whole attack surface, was ranked
# "612 lines, 0 external calls" and therefore medium priority. SafeERC20 and
# OpenZeppelin's Address helpers are wrappers, but the call they make is as
# external as any other. (#3311)
_EXTERNAL_CALL_METHODS = re.compile(
    r"\.\s*(?:"
    r"call|delegatecall|staticcall|transfer|send"
    r"|safeTransferFrom|safeTransfer|safeApprove"
    r"|safeIncreaseAllowance|safeDecreaseAllowance"
    r"|functionCallWithValue|functionStaticCall|functionDelegateCall"
    r"|functionCall|sendValue"
    r")\s*[({]",
    re.MULTILINE,
)
# `IERC20(token).balanceOf(...)` — an interface-typed call through a cast. The
# cast is what makes it external, so the method name does not have to be known.
_EXTERNAL_CALL_CAST = re.compile(
    r"\b(?!(?:if|for|while|return|require|revert|assert|emit)\b)"
    r"[A-Z]\w*\s*\(\s*[^;{}]*?\)\s*\.\s*\w+\s*\(",
    re.MULTILINE,
)


#: A Solidity function declared `external` or `public`, i.e. one an attacker can
#: reach directly. Visibility may sit anywhere in the modifier list, so the name
#: is captured first and the visibility matched across the rest of the header.
_ENTRY_FUNCTION = re.compile(
    r"\bfunction\s+(\w+)\s*\([^)]*\)\s*([^{;]*)",
    re.MULTILINE | re.DOTALL,
)


def entry_functions(text: str) -> list[str]:
    """Externally reachable function names in Solidity *text*, in source order.

    A file-level attack-surface ranking still has to name its entry points: with
    only a path, the Phase-2 flow-spec matcher had nothing to bind a call chain
    to. Names carry `()` to match the `entryFunctions` convention (#1766). (#3311)
    """
    out: list[str] = []
    for m in _ENTRY_FUNCTION.finditer(text):
        name, header = m.group(1), m.group(2)
        if not re.search(r"\b(external|public)\b", header):
            continue
        entry = f"{name}()"
        if entry not in out:
            out.append(entry)
    return out


def count_external_calls(text: str) -> int:
    """Number of external-call sites in Solidity *text*.

    Counts each site once: the two patterns overlap on
    ``IERC20(t).safeTransfer(...)``, which is one call, not two. Deduplicating on
    the position of the ``.`` keeps the count a usable complexity signal rather
    than an inflated one. (#3311)
    """
    sites: set[int] = set()
    for m in _EXTERNAL_CALL_METHODS.finditer(text):
        sites.add(m.start())
    for m in _EXTERNAL_CALL_CAST.finditer(text):
        # Anchor on the dot so a cast-then-call lands on the same site as the
        # method-name match for the same expression.
        sites.add(text.rindex(".", m.start(), m.end()))
    return len(sites)
# Q17 — evidence that the file is meant to hold or receive ETH at all.  The
# "external calls but no receive()" issue is only meaningful for such a file:
# external_calls counts `.transfer(`/`.send(` too, so *every* contract that calls
# `token.transfer(...)` and correctly declines ETH was listed as an
# error-handling issue, and the [:10] truncation then reported an arbitrary ten
# of them. (#3150)
ERROR_ETH_HANDLING = re.compile(
    r"\bpayable\b|\bmsg\.value\b"
    r"|address\s*\(\s*this\s*\)\s*\.balance"
    r"|\.call\s*\{\s*value\s*:",
    re.MULTILINE,
)

ENCODING_DECODE = re.compile(
    r"abi\.decode\s*\(", re.MULTILINE,
)
ENCODING_ENCODE_PACKED = re.compile(
    r"abi\.encodePacked\s*\(", re.MULTILINE,
)
# Q18 — resolve which identifiers were *declared* with an ABI-dynamic type
# (string / bytes / T[]), so the encodePacked collision heuristic keys off real
# types rather than argument-name prefixes. (#946)
_DYN_STRING_BYTES_DECL = re.compile(
    r"\b(?:string|bytes)\b(?!\d)"
    r"(?:\s+(?:memory|calldata|storage|public|private|internal"
    r"|external|constant|immutable))*"
    r"\s+(\w+)",
    re.MULTILINE,
)
_DYN_ARRAY_DECL = re.compile(
    r"\b[A-Za-z_]\w*(?:\.\w+)?(?:\[[^\]]*\])*\[\]"
    r"(?:\s+(?:memory|calldata|storage|public|private|internal|external))*"
    r"\s+(\w+)",
    re.MULTILINE,
)
_IDENT_HEAD = re.compile(r"\s*([A-Za-z_]\w*)")
_ARG_INLINE_DYNAMIC = re.compile(r"\b(?:string|bytes)\b(?!\d)")


def _split_top_level_args(args: str) -> list[str]:
    """Split a comma-separated argument list on top-level commas only.

    Commas inside nested calls / index expressions (``f(a, b)``, ``x[a, b]``)
    are not separators.  Commas, brackets and parens inside a string literal
    (``"a,b"``, ``"a)b"``) are ignored too, so ``encodePacked("a,b", x)`` splits
    into two args rather than mis-registering the literal halves. (#1766)
    """
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    quote = ""          # active string-literal delimiter, "" when outside one
    escaped = False
    for c in args:
        if quote:
            cur.append(c)
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == quote:
                quote = ""
            continue
        if c in ("'", '"'):
            quote = c
            cur.append(c)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    if cur:
        parts.append("".join(cur))
    return parts
ENCODING_CALLDATA_SLICE = re.compile(
    r"msg\.data\[|calldataload|calldatacopy", re.MULTILINE,
)
ENCODING_MERKLE = re.compile(
    r"\b(MerkleProof|merkleRoot|merkleProof|verify\w*Proof)\b",
    re.MULTILINE,
)
ENCODING_EIP712 = re.compile(
    r"\b(DOMAIN_SEPARATOR|_domainSeparatorV4|EIP712|hashTypedData"
    r"|_hashTypedDataV4)\b",
    re.MULTILINE,
)
# Each alternative carries its own leading `\b`.  A single trailing `\b` after
# the group sat immediately behind `(`, so the delegatecall/batch branches only
# matched when the very next character was a word character — the standard
# multi-line form `impl.delegatecall(\n    data\n)` (and even `delegatecall( data)`)
# left has_multicall False on a contract that does exactly what the risk
# describes. (#3146)
ENCODING_MULTICALL = re.compile(
    r"\bmulticall\b|\bMulticall\b|\bdelegatecall\s*\(|\bbatch\s*\(",
    re.MULTILINE,
)

# Governance & Voting (Bug Class 10) patterns
# 10.2: Proposal snapshot timing. The alternation is parenthesised so the `|`
# binds only the block.number/block.timestamp choice — an ungrouped `|` split
# this into `snapshot = block.number` OR a bare `block.timestamp`, firing on any
# contract that reads block.timestamp anywhere (e.g. a permit deadline). (#1766)
GOV_SNAPSHOT_AT_CREATION = re.compile(
    r"snapshot\s*=\s*(?:block\.number|block\.timestamp)", re.MULTILINE
)
GOV_SNAPSHOT_FUTURE = re.compile(r"snapshotBlock|snapshotTime|futureSnapshot", re.MULTILINE)
# 10.3: Quorum calculation. Both alternatives must sit in the `quorum = …`
# context — an ungrouped `|` let the second branch (`totalSupply(`) match any
# totalSupply() call, so every ERC20 was flagged as quorum-manipulable. (#1766)
GOV_QUORUM_TOTALSUPPLY = re.compile(r"quorum\s*=\s*[^;\n]*totalSupply", re.MULTILINE)
# Same ungrouped-`|` defect as the sibling above, left unfixed one line below it:
# the bare `snapshot\s*\(` branch escaped the `quorum = …` context and matched any
# snapshot() call, so an OpenZeppelin ERC20Snapshot token with no governance at
# all was reported as "Quorum based on snapshot (less manipulable)" — a
# governance verdict about a contract that has no quorum. (#3148)
GOV_QUORUM_SNAPSHOT = re.compile(
    r"quorum\s*=\s*(?:snapshot|snapshotTotalSupply|[^;\n]*snapshot\s*\()",
    re.MULTILINE,
)
# 10.4: Timelock bypass — detect execute functions, then check timelock presence separately
GOV_EXECUTE_FUNCTION = re.compile(
    r"\bfunction\s+execute\w*\s*\(", re.MULTILINE,
)
GOV_TIMELOCK_REF = re.compile(
    r"(?:TimelockController|ITimelock|timelockDelay|_timelock|timelock\s*[=.(]|delay\s*>=?\s*\d|eta\s*[><=]|require\s*\([^)]*delay)",
    re.MULTILINE,
)
# 10.5: Vote double-counting — require both delegation AND direct voting
GOV_DELEGATE_FUNC = re.compile(r"\bdelegate\w*\s*\(", re.MULTILINE)
GOV_VOTE_FUNC = re.compile(r"\b(castVote|_countVote|votingPower|getVotes)\s*\(", re.MULTILINE)
GOV_CROSS_CHAIN_VOTE = re.compile(r"crossChainVote|voteAggregator|aggregateVotes", re.MULTILINE)


# ── per-file scan ───────────────────────────────────────────────────────────


# mutable builder: per-file accumulator filled field-by-field by scan_text /
# scan_rs_text — ~120 assignments across the Q5/Q13–Q18/Q20 rules — so it stays
# a plain @dataclass rather than the frozen+slots value-object shape the p3
# detector records use. The marker makes the mutability a decision. (#3240)
@dataclass
class _FileScan:
    path: str = ""
    #: Externally reachable function names in this file, so a file-level ranking
    #: can still hand consumers the entry points. (#3311)
    entry_functions: list[str] = field(default_factory=list)
    # Q5
    async_withdrawal: list[str] = field(default_factory=list)
    async_bridge: list[str] = field(default_factory=list)
    async_epoch: list[str] = field(default_factory=list)
    async_governance: list[str] = field(default_factory=list)
    async_vesting: list[str] = field(default_factory=list)
    async_two_step: list[str] = field(default_factory=list)
    # Q13
    has_pause: bool = False
    has_init: bool = False
    has_migration: bool = False
    migration_funcs: list[str] = field(default_factory=list)
    state_enums: list[str] = field(default_factory=list)
    # Enum *type* names declared in the file, so 14.3 can key its assignment /
    # guard patterns off the real types rather than literal State/Status. (#2815)
    state_enum_types: list[str] = field(default_factory=list)
    # User-defined type names this file declares in a STORED position (a
    # contract-level variable or a struct field). Not filtered to enums here:
    # an enum is routinely declared in a library and stored by the contract
    # that imports it, so the file that knows the name is not the file that
    # knows it is state. `build_lifecycle` intersects across all scans. (#3470)
    stored_types: list[str] = field(default_factory=list)
    # Q14
    has_timestamp: bool = False
    has_block_number: bool = False
    deadline_vars: list[str] = field(default_factory=list)
    cooldown_vars: list[str] = field(default_factory=list)
    interest_accrual: list[str] = field(default_factory=list)
    oracle_staleness: list[str] = field(default_factory=list)
    # Q15: liveness / off-chain-actor dependencies
    liveness_keeper: bool = False
    liveness_liquidator: bool = False
    liveness_relayer: bool = False
    liveness_oracle_updater: bool = False
    liveness_sequencer: bool = False
    liveness_guardian: bool = False
    liveness_cranker: bool = False
    # Q16
    solvency_vars: list[str] = field(default_factory=list)
    share_roundtrip: bool = False
    # Q17
    try_catch_count: int = 0
    low_level_calls: int = 0
    unchecked_returns: int = 0
    empty_catches: int = 0
    has_fallback: bool = False
    has_receive: bool = False
    # Does the file deal in ETH at all (payable / msg.value / balance / call{value:})?
    # Gates the "no receive()" issue, which is meaningless otherwise. (#3150)
    handles_eth: bool = False
    # Q18
    abi_decode: int = 0
    encode_packed: int = 0
    calldata_slice: int = 0
    has_merkle: bool = False
    has_eip712: bool = False
    has_multicall: bool = False
    # Governance & Voting (10.2-10.5)
    gov_snapshot_at_creation: bool = False
    gov_snapshot_future: bool = False
    gov_quorum_totalsupply: bool = False
    gov_quorum_snapshot: bool = False
    gov_has_execute: bool = False
    gov_has_timelock: bool = False
    gov_has_delegate: bool = False
    gov_has_vote: bool = False
    gov_cross_chain_vote: bool = False
    # bridge / cross-chain (11.3, 11.5)
    bridge_has_receiver: bool = False
    bridge_has_src_check: bool = False
    bridge_has_nonce_seq: bool = False
    bridge_has_nonblocking: bool = False
    # flash loan / composability (12.2, 12.4)
    flash_has_mint: bool = False
    flash_has_supply_invariant: bool = False
    flash_has_fee_func: bool = False
    flash_fee_zero: bool = False
    # EVM-level / low-level (13.4, 13.5, 13.6)
    evm_has_selfdestruct: bool = False
    evm_extcodesize_check: bool = False
    evm_msg_value_in_loop: bool = False
    # logic errors (14.3, 14.4, 14.5, 14.6)
    logic_has_state_enum: bool = False
    logic_has_state_guard: bool = False
    logic_has_state_assign: bool = False
    logic_has_staking: bool = False
    logic_has_slash: bool = False
    logic_has_rate_func: bool = False
    logic_has_rate_clamp: bool = False
    logic_has_withdrawal_queue: bool = False
    logic_has_queue_fifo: bool = False
    logic_has_queue_bounded: bool = False
    # information disclosure (15.2, 15.3)
    info_has_commit: bool = False
    info_has_reveal: bool = False
    info_has_commit_salt: bool = False
    info_has_sensitive_param: bool = False
    info_has_private_submit: bool = False
    # upgrade & proxy (7.4, 7.5, 7.7)
    proxy_has_transparent: bool = False
    proxy_has_admin_isolated: bool = False
    proxy_has_beacon: bool = False
    proxy_has_beacon_staged: bool = False
    proxy_has_immutable_var: bool = False
    proxy_has_upgradeable: bool = False
    # Q18 – abi.encodePacked dynamic-type collision
    encode_packed_dynamic_collision: bool = False
    # complexity (for Q20)
    line_count: int = 0
    external_calls: int = 0


def scan_text(text: str, rel: str) -> _FileScan:
    """Pure core: scan Solidity *source text* for Q5, Q13–Q18, Q20 patterns.

    The analysis used to sit behind ``path.read_text()``, so none of the ~120
    rules in this module could be exercised without writing a file to disk —
    a pattern that never fires is indistinguishable from one that does when
    every test only ever asserts against synthetic source it just wrote. The
    rules now take text and ``_scan_file`` is the only thing that reads the
    filesystem, per the functional-core / imperative-shell rule. (#3243)
    """
    result = _FileScan(path=rel)
    result.line_count = text.count("\n") + 1

    # Q5: Async boundaries
    for m in ASYNC_WITHDRAWAL_QUEUE.finditer(text):
        t = m.group(1)
        if t not in result.async_withdrawal:
            result.async_withdrawal.append(t)

    for m in ASYNC_BRIDGE.finditer(text):
        t = m.group(1)
        if t not in result.async_bridge:
            result.async_bridge.append(t)
    for m in ASYNC_EPOCH.finditer(text):
        t = m.group(1)
        if t not in result.async_epoch:
            result.async_epoch.append(t)
    for m in ASYNC_GOVERNANCE.finditer(text):
        t = m.group(1)
        if t not in result.async_governance:
            result.async_governance.append(t)
    # Every token in the governance pattern except the five below is an ordinary
    # verb: `cancel` on an order book, `execute` on a router, `queue` on a
    # withdrawal queue, `propose` on a two-party agreement. One of them alone
    # fabricated a "governance-proposal" async boundary for a protocol with no
    # governance surface at all -- no proposals, no voting, no timelock, no
    # governor -- and `trust_boundaries` and `threat_tooling` both inherited it.
    # A fabricated boundary is worse than a missing one: it makes the output look
    # populated and architectural, and invites the reader to trust the list.
    # (#3511, the same discipline as #3313)
    if not _is_governance(result.async_governance):
        result.async_governance.clear()
    for m in ASYNC_VESTING.finditer(text):
        t = m.group(1)
        if t not in result.async_vesting:
            result.async_vesting.append(t)
    for m in ASYNC_TWO_STEP.finditer(text):
        t = m.group(1)
        if t not in result.async_two_step:
            result.async_two_step.append(t)

    # Q13: Lifecycle
    result.has_pause = bool(LIFECYCLE_PAUSE.search(text))
    result.has_init = bool(LIFECYCLE_INIT.search(text))
    # Capture the actual migration/emergency function names so build_lifecycle
    # can populate entryFunctions with functions, not file paths. (#1766)
    # Only *declared functions* qualify — the loose keyword regex stays a
    # separate boolean hint so comment words never become entry functions. (#3142)
    for m in LIFECYCLE_MIGRATION_FUNC.finditer(text):
        fn = m.group(1)
        if fn not in result.migration_funcs:
            result.migration_funcs.append(fn)
    result.has_migration = bool(LIFECYCLE_MIGRATION.search(text))
    for m in LIFECYCLE_STATE_VAR.finditer(text):
        enum_name = m.group(1)
        if enum_name not in result.state_enum_types:
            result.state_enum_types.append(enum_name)
        # Qualify each member with its enum type: comments are stripped first so
        # comment fragments no longer become states, and `OrderType.Buy` reads as
        # the order-type enum it is instead of a bare protocol lifecycle
        # state. (#2827)
        result.state_enums.extend(
            f"{enum_name}.{member}" for member in _enum_members(m.group(2))
        )
    # What this file stores. Q13 gates on the union across every scan, so a
    # dispatch tag never becomes a lifecycle state. (#3470)
    result.stored_types = stored_type_names(text)

    # Q14: Timing
    result.has_timestamp = bool(TIMING_TIMESTAMP.search(text))
    result.has_block_number = bool(TIMING_BLOCK_NUMBER.search(text))
    for m in TIMING_DEADLINE.finditer(text):
        v = m.group(1)
        if v not in result.deadline_vars:
            result.deadline_vars.append(v)
    for m in TIMING_COOLDOWN.finditer(text):
        v = m.group(1)
        if v not in result.cooldown_vars:
            result.cooldown_vars.append(v)
    for m in TIMING_INTEREST.finditer(text):
        v = m.group(1)
        if v not in result.interest_accrual:
            result.interest_accrual.append(v)
    for m in TIMING_ORACLE_STALENESS.finditer(text):
        v = m.group(1)
        if v not in result.oracle_staleness:
            result.oracle_staleness.append(v)

    # Q15: Liveness / off-chain-actor dependencies
    result.liveness_keeper = bool(LIVENESS_KEEPER.search(text))
    result.liveness_liquidator = bool(LIVENESS_LIQUIDATOR.search(text))
    result.liveness_relayer = bool(LIVENESS_RELAYER.search(text))
    result.liveness_oracle_updater = bool(LIVENESS_ORACLE_UPDATER.search(text))
    result.liveness_sequencer = bool(LIVENESS_SEQUENCER.search(text))
    result.liveness_guardian = bool(LIVENESS_GUARDIAN.search(text))
    result.liveness_cranker = bool(LIVENESS_CRANKER.search(text))

    # Q16: Invariants
    for m in INVARIANT_SOLVENCY.finditer(text):
        v = m.group(1)
        if v not in result.solvency_vars:
            result.solvency_vars.append(v)
    result.share_roundtrip = bool(INVARIANT_SHARE_ROUNDTRIP.search(text))

    # Q17: Error handling
    result.try_catch_count = len(ERROR_TRY_CATCH.findall(text))
    result.low_level_calls = len(ERROR_LOW_LEVEL_CALL.findall(text))
    result.unchecked_returns = len(ERROR_UNCHECKED_RETURN.findall(text))
    result.empty_catches = len(ERROR_EMPTY_CATCH.findall(text))
    result.handles_eth = bool(ERROR_ETH_HANDLING.search(text))
    for m in ERROR_FALLBACK.finditer(text):
        fn = m.group(1)
        if fn == "fallback":
            result.has_fallback = True
        elif fn == "receive":
            result.has_receive = True

    # Q18: Encoding
    result.abi_decode = len(ENCODING_DECODE.findall(text))
    # Count encodePacked and check for dynamic type collision risk
    encode_packed_matches = list(ENCODING_ENCODE_PACKED.finditer(text))
    result.encode_packed = len(encode_packed_matches)
    # Resolve which identifiers were declared with an ABI-dynamic type so the
    # collision heuristic keys off real types, not argument-name prefixes —
    # abi.encodePacked(sender, spender) (two addresses) is not a collision. (#946)
    dynamic_names = set(_DYN_STRING_BYTES_DECL.findall(text))
    dynamic_names |= set(_DYN_ARRAY_DECL.findall(text))
    # Flag if any encodePacked call has >=2 dynamic-type (SWC-133) arguments.
    result.encode_packed_dynamic_collision = False
    for m in encode_packed_matches:
        # Extract the argument list (balanced-paren scan, not a full parser).
        # Parens inside a string literal (``")"``) don't change depth, so a
        # literal like abi.encodePacked("a)b", x) isn't truncated early. (#1766)
        start = m.end()
        depth = 1
        args = ""
        quote = ""
        escaped = False
        for i, c in enumerate(text[start:], start):
            if quote:
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    quote = ""
                continue
            if c in ("'", '"'):
                quote = c
                continue
            if c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
                if depth == 0:
                    args = text[start:i]
                    break
        if not args:
            continue
        dyn_count = 0
        for a in _split_top_level_args(args):
            a = a.strip()
            if not a:
                continue
            head = _IDENT_HEAD.match(a)
            ident = head.group(1) if head else ""
            is_dynamic = (
                '"' in a or "'" in a            # string / hex literal
                or a.endswith('[]')             # inline array type
                or bool(_ARG_INLINE_DYNAMIC.search(a))  # bytes(...)/string(...)
                or ident in dynamic_names       # declared dynamic type
            )
            if is_dynamic:
                dyn_count += 1
        if dyn_count >= 2:
            result.encode_packed_dynamic_collision = True
            break
    result.calldata_slice = len(ENCODING_CALLDATA_SLICE.findall(text))
    result.has_merkle = bool(ENCODING_MERKLE.search(text))
    result.has_eip712 = bool(ENCODING_EIP712.search(text))
    result.has_multicall = bool(ENCODING_MULTICALL.search(text))

    # Governance & Voting (10.2-10.5)
    result.gov_snapshot_at_creation = bool(GOV_SNAPSHOT_AT_CREATION.search(text))
    result.gov_snapshot_future = bool(GOV_SNAPSHOT_FUTURE.search(text))
    result.gov_quorum_totalsupply = bool(GOV_QUORUM_TOTALSUPPLY.search(text))
    result.gov_quorum_snapshot = bool(GOV_QUORUM_SNAPSHOT.search(text))
    result.gov_has_execute = bool(GOV_EXECUTE_FUNCTION.search(text))
    result.gov_has_timelock = bool(GOV_TIMELOCK_REF.search(text))
    result.gov_has_delegate = bool(GOV_DELEGATE_FUNC.search(text))
    result.gov_has_vote = bool(GOV_VOTE_FUNC.search(text))
    result.gov_cross_chain_vote = bool(GOV_CROSS_CHAIN_VOTE.search(text))

    # Bridge / cross-chain (11.3, 11.5)
    result.bridge_has_receiver = bool(BRIDGE_RECEIVER.search(text))
    result.bridge_has_src_check = bool(BRIDGE_SRC_CHAIN_CHECK.search(text))
    result.bridge_has_nonce_seq = bool(BRIDGE_NONCE_SEQ.search(text))
    result.bridge_has_nonblocking = bool(BRIDGE_NONBLOCKING.search(text))

    # Flash loan / composability (12.2, 12.4)
    result.flash_has_mint = bool(FLASH_MINT_FUNC.search(text))
    result.flash_has_supply_invariant = bool(TOTAL_SUPPLY_INVARIANT.search(text))
    result.flash_has_fee_func = bool(FLASH_FEE_FUNC.search(text))
    result.flash_fee_zero = bool(FLASH_FEE_ZERO.search(text))

    # EVM-level / low-level (13.4, 13.5, 13.6)
    result.evm_has_selfdestruct = bool(EVM_SELFDESTRUCT.search(text))
    result.evm_extcodesize_check = bool(EVM_EXTCODESIZE_CHECK.search(text))
    result.evm_msg_value_in_loop = bool(EVM_MSG_VALUE_IN_LOOP.search(text))

    # Logic errors (14.3, 14.4, 14.5, 14.6)
    result.logic_has_state_enum = bool(result.state_enum_types)
    result.logic_has_state_assign, result.logic_has_state_guard = (
        _state_machine_signals(text, result.state_enum_types)
    )
    result.logic_has_staking = bool(LOGIC_STAKING_FUNC.search(text))
    result.logic_has_slash = bool(LOGIC_SLASH_FUNC.search(text))
    result.logic_has_rate_func = bool(LOGIC_RATE_FUNC.search(text))
    result.logic_has_rate_clamp = bool(LOGIC_RATE_CLAMP.search(text))
    result.logic_has_withdrawal_queue = bool(ASYNC_WITHDRAWAL_QUEUE.search(text))
    result.logic_has_queue_fifo = bool(LOGIC_QUEUE_FIFO.search(text))
    result.logic_has_queue_bounded = bool(LOGIC_QUEUE_BOUNDED.search(text))

    # Information disclosure (15.2, 15.3)
    result.info_has_commit = bool(INFO_COMMIT_FUNC.search(text))
    result.info_has_reveal = bool(INFO_REVEAL_FUNC.search(text))
    result.info_has_commit_salt = bool(INFO_COMMIT_SALT.search(text))
    result.info_has_sensitive_param = bool(INFO_SENSITIVE_PARAM.search(text))
    result.info_has_private_submit = bool(INFO_PRIVATE_SUBMIT.search(text))

    # Upgrade & proxy (7.4, 7.5, 7.7)
    result.proxy_has_transparent = bool(PROXY_TRANSPARENT.search(text))
    result.proxy_has_admin_isolated = bool(PROXY_ADMIN_ISOLATED.search(text))
    result.proxy_has_beacon = bool(PROXY_BEACON.search(text))
    result.proxy_has_beacon_staged = bool(PROXY_BEACON_STAGED.search(text))
    result.proxy_has_immutable_var = bool(PROXY_IMMUTABLE_VAR.search(text))
    result.proxy_has_upgradeable = bool(PROXY_UPGRADEABLE.search(text))

    # Complexity for Q20
    result.external_calls = count_external_calls(text)
    result.entry_functions = entry_functions(text)

    return result


def _scan_file(path: Path, rel: str) -> _FileScan:
    """I/O shell: read a Solidity file and hand its text to ``scan_text``.

    An unreadable file still degrades to an empty scan rather than raising —
    it contributes nothing, exactly as before. (#3243)
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return _FileScan(path=rel)
    return scan_text(text, rel)


# ── Soroban / Rust source helpers & scanner ─────────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")


def _find_rs_source_root(repo: Path) -> Path:
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files(repo: Path) -> list[Path]:
    """Collect source .rs files, excluding tests, target/, and deps."""
    root = _find_rs_source_root(repo)
    all_rs = list(root.rglob("*.rs"))

    source_files: list[Path] = []
    for f in all_rs:
        parts = f.relative_to(repo).parts
        if "target" in parts:
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
            continue
        if f.name.startswith("test_") or f.name.endswith("_test.rs"):
            continue
        source_files.append(f)
    return source_files


# Soroban regex patterns for fingerprinting questions
_SOL_FP_CROSS_CONTRACT = re.compile(
    r"\binvoke_contract\b|\bcross_contract\b|\benv\.invoke_contract\b",
    re.MULTILINE,
)
_SOL_FP_PAUSE = re.compile(
    r"\bpause\b|\bunpause\b|\bis_paused\b|\bset_paused\b", re.MULTILINE
)
_SOL_FP_INIT = re.compile(
    r"\bfn\s+initialize\b|\bfn\s+init\b|\bfn\s+__constructor\b", re.MULTILINE
)
_SOL_FP_MIGRATION = re.compile(
    r"\bupdate_current_contract_wasm\b|\bmigrate\b|\bfn\s+upgrade\b", re.MULTILINE
)
_SOL_FP_TIMESTAMP = re.compile(
    r"env\.ledger\(\)\.timestamp\(\)|ledger_timestamp|current_timestamp", re.MULTILINE
)
_SOL_FP_DEADLINE = re.compile(
    r"\b(expiry|deadline|expires_at|valid_until|timeout)\b", re.MULTILINE | re.IGNORECASE
)
_SOL_FP_SOLVENCY = re.compile(
    r"\b(total_supply|total_balance|reserve|collateral|balance)\b", re.MULTILINE | re.IGNORECASE
)
# Q16 — a real share-conversion entrypoint.  The old DOTALL
# `(deposit.*withdraw|mint.*burn|…)` fired on any file mentioning both words and
# fabricated ERC-4626 round-trip invariants for contracts that have no share
# conversion at all. (#2833)
_SOL_FP_SHARE_ROUNDTRIP = re.compile(
    r"\bfn\s+(?:convert_to_shares|convert_to_assets|shares_to_assets"
    r"|assets_to_shares|preview_deposit|preview_redeem|preview_mint"
    r"|preview_withdraw)\b",
    re.MULTILINE,
)
_SOL_FP_UNWRAP = re.compile(r"\.unwrap\(\)", re.MULTILINE)
_SOL_FP_EXPECT = re.compile(r"\.expect\(", re.MULTILINE)
_SOL_FP_INVOKE = re.compile(r"\binvoke_contract\b", re.MULTILINE)
_SOL_FP_MERKLE = re.compile(r"[Mm]erkle|merkle_root|merkle_proof", re.MULTILINE)
_SOL_FP_MULTICALL = re.compile(r"\bmulticall\b|\bbatch_execute\b", re.MULTILINE)
_SOL_FP_REQUIRE_AUTH = re.compile(r"require_auth\b", re.MULTILINE)
_SOL_FP_LZ_RECEIVE = re.compile(
    r"\blz_receive\b|\breceive_message\b|\bon_receive\b", re.MULTILINE
)
_SOL_FP_SRC_CHAIN_CHECK = re.compile(
    r"(src_chain|source_chain|origin_chain|src_eid|source_eid)", re.MULTILINE
)
# Word-anchored so `nonce` only matches as its own identifier — unanchored it
# also hit `nonces`, `nonce_key` and any prose containing the substring. (#2830)
_SOL_FP_NONCE_SEQ = re.compile(
    r"\b(nonce|sequence_number|msg_nonce|next_nonce)\b", re.MULTILINE
)
_SOL_FP_STAKING = re.compile(
    r"\b(stake|unstake|staking|staked_balance)\b", re.MULTILINE | re.IGNORECASE
)
_SOL_FP_SLASH = re.compile(r"\bslash\b|\bpenalty\b|\bpenalize\b", re.MULTILINE | re.IGNORECASE)
_SOL_FP_RATE = re.compile(
    r"\b(exchange_rate|rate_per_share|conversion_rate|price_per_share)\b",
    re.MULTILINE | re.IGNORECASE,
)
_SOL_FP_UPGRADE = re.compile(
    r"\bupdate_current_contract_wasm\b|\bupgradeable\b|\bset_wasm_hash\b", re.MULTILINE
)
# Q15: liveness / off-chain-actor dependencies (Rust/Soroban)
_SOL_FP_LIVENESS_KEEPER = re.compile(r"\b(keeper|upkeep|automation)\b", re.MULTILINE | re.IGNORECASE)
_SOL_FP_LIVENESS_LIQUIDATOR = re.compile(r"\b(liquidate|liquidator|liquidation)\b", re.MULTILINE | re.IGNORECASE)
_SOL_FP_LIVENESS_RELAYER = re.compile(r"\b(relayer|forwarder|meta_tx)\b", re.MULTILINE | re.IGNORECASE)
_SOL_FP_LIVENESS_ORACLE_UPDATER = re.compile(r"\b(update_price|push_price|submit_price|report_price)\b", re.MULTILINE)
_SOL_FP_LIVENESS_GUARDIAN = re.compile(r"\b(guardian|pauser)\b", re.MULTILINE | re.IGNORECASE)
_SOL_FP_LIVENESS_CRANKER = re.compile(r"\b(crank|process_epoch|settle_epoch|advance_epoch)\b", re.MULTILINE)


def _strip_cfg_test_modules(text: str) -> str:
    """Remove ``#[cfg(test)] mod <name> { ... }`` blocks by brace-matching the
    body, so non-test code *after* an inline test module is preserved rather than
    deleted to EOF by a greedy ``.*`` (#943)."""
    pattern = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")
    out: list[str] = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() < pos:
            continue  # inside a span already removed
        out.append(text[pos:m.start()])
        depth, i = 0, m.end() - 1  # i at the opening '{'
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        pos = i
    out.append(text[pos:])
    return "".join(out)


def scan_rs_text(text: str, rel: str) -> _FileScan:
    """Pure core: scan Rust/Soroban *source text*, populating _FileScan.

    Same split as ``scan_text`` — the Soroban rules are now reachable from a
    string, with the read confined to ``_scan_rs_file``. (#3243)
    """
    result = _FileScan(path=rel)

    # Strip test modules (brace-matched, so code after them survives — a greedy
    # `.*` to EOF dropped real code following an inline #[cfg(test)] mod). (#943)
    text_no_tests = _strip_cfg_test_modules(text)
    result.line_count = text_no_tests.count("\n") + 1

    # Q5: Async — cross-contract calls act as async boundary
    if _SOL_FP_CROSS_CONTRACT.search(text_no_tests):
        result.async_bridge.append("cross-contract-invoke")

    # Q13: Lifecycle
    result.has_pause = bool(_SOL_FP_PAUSE.search(text_no_tests))
    result.has_init = bool(_SOL_FP_INIT.search(text_no_tests))
    # Capture migration entrypoints as functions (not paths) for entryFunctions.
    for m in _SOL_FP_MIGRATION.finditer(text_no_tests):
        fn = m.group(0).strip()
        if fn not in result.migration_funcs:
            result.migration_funcs.append(fn)
    result.has_migration = bool(result.migration_funcs)

    # Q14: Timing
    result.has_timestamp = bool(_SOL_FP_TIMESTAMP.search(text_no_tests))
    for m in _SOL_FP_DEADLINE.finditer(text_no_tests):
        v = m.group(1)
        if v not in result.deadline_vars:
            result.deadline_vars.append(v)

    # Q16: Invariants
    for m in _SOL_FP_SOLVENCY.finditer(text_no_tests):
        v = m.group(1)
        if v not in result.solvency_vars:
            result.solvency_vars.append(v)
    result.share_roundtrip = bool(_SOL_FP_SHARE_ROUNDTRIP.search(text_no_tests))

    # Q17: Error handling
    result.unchecked_returns = len(_SOL_FP_UNWRAP.findall(text_no_tests))
    result.low_level_calls = len(_SOL_FP_INVOKE.findall(text_no_tests))

    # Q18: Encoding
    result.has_merkle = bool(_SOL_FP_MERKLE.search(text_no_tests))
    result.has_multicall = bool(_SOL_FP_MULTICALL.search(text_no_tests))

    # Bridge (11.x)
    result.bridge_has_receiver = bool(_SOL_FP_LZ_RECEIVE.search(text_no_tests))
    result.bridge_has_src_check = bool(_SOL_FP_SRC_CHAIN_CHECK.search(text_no_tests))
    result.bridge_has_nonce_seq = bool(_SOL_FP_NONCE_SEQ.search(text_no_tests))

    # Q15: Liveness / off-chain-actor dependencies
    result.liveness_keeper = bool(_SOL_FP_LIVENESS_KEEPER.search(text_no_tests))
    result.liveness_liquidator = bool(_SOL_FP_LIVENESS_LIQUIDATOR.search(text_no_tests))
    result.liveness_relayer = bool(_SOL_FP_LIVENESS_RELAYER.search(text_no_tests))
    result.liveness_oracle_updater = bool(_SOL_FP_LIVENESS_ORACLE_UPDATER.search(text_no_tests))
    result.liveness_guardian = bool(_SOL_FP_LIVENESS_GUARDIAN.search(text_no_tests))
    result.liveness_cranker = bool(_SOL_FP_LIVENESS_CRANKER.search(text_no_tests))

    # Logic (14.x)
    result.logic_has_staking = bool(_SOL_FP_STAKING.search(text_no_tests))
    result.logic_has_slash = bool(_SOL_FP_SLASH.search(text_no_tests))
    result.logic_has_rate_func = bool(_SOL_FP_RATE.search(text_no_tests))

    # Upgrade (7.x)
    result.proxy_has_upgradeable = bool(_SOL_FP_UPGRADE.search(text_no_tests))

    # Complexity for Q20
    result.external_calls = len(_SOL_FP_INVOKE.findall(text_no_tests))

    return result


def _scan_rs_file(path: Path, rel: str) -> _FileScan:
    """I/O shell: read a Rust file and hand its text to ``scan_rs_text``.

    Degrades to an empty scan on an unreadable file, as before. (#3243)
    """
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return _FileScan(path=rel)
    return scan_rs_text(text, rel)


# ── Governance & Voting: build governance risks (10.2-10.5) ───────────────

# Every ``build_*_risks`` family below reports *risks only*.  The former
# "mitigation present" counterparts ("… with timelock (delay present)",
# "Bridge receiver with source chain verification", …) were appended to the same
# list and then folded into ``attack-surface.json``'s ``encodingRisks``, where
# Phase 2 turns each element into a RiskCluster labelled "calldata decoding
# mismatch / type confusion" and a review-queue entry — so three correct
# mitigations became three fabricated encoding-risk clusters, and Q18 counted as
# "answered" on a target with zero real encoding risk.  Good news is not a
# risk: it is no longer emitted. (#2843)


def _has_governance_context(s: _FileScan) -> bool:
    """True when the file carries an actual proposal/vote/governor construct.

    ``execute*`` on its own is not a governance signal — an ERC-4337 account's
    ``execute(address,uint256,bytes)`` or a router's ``executeSwap`` matches
    GOV_EXECUTE_FUNCTION just as well. (#2824)
    """
    return (
        s.gov_has_vote
        or s.gov_has_delegate
        or s.gov_snapshot_at_creation
        or s.gov_snapshot_future
        or s.gov_quorum_totalsupply
        or s.gov_quorum_snapshot
        or s.gov_cross_chain_vote
    )


def build_governance_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """Detect governance/voting risks: 10.2-10.5."""
    risks: list[EncodingRisk] = []
    # 10.2: Proposal snapshot timing
    files_snapshot_at_creation = [s.path for s in scans if s.gov_snapshot_at_creation]
    if files_snapshot_at_creation:
        risks.append(EncodingRisk(
            pattern="Proposal snapshot at creation (may be front-runnable)",
            files=_unique(files_snapshot_at_creation),
        ))
    # 10.3: Quorum manipulation
    files_quorum_totalsupply = [s.path for s in scans if s.gov_quorum_totalsupply]
    if files_quorum_totalsupply:
        risks.append(EncodingRisk(
            pattern="Quorum based on totalSupply (manipulable)",
            files=_unique(files_quorum_totalsupply),
        ))
    # 10.4: Timelock bypass — an execute function in a *governance* file with no
    # timelock reference. (#2824)
    files_execute_no_timelock = [
        s.path for s in scans
        if s.gov_has_execute and _has_governance_context(s)
        and not s.gov_has_timelock
    ]
    if files_execute_no_timelock:
        risks.append(EncodingRisk(
            pattern="Governance execute without timelock (delay bypass risk)",
            files=_unique(files_execute_no_timelock),
        ))
    # 10.5: Vote double-counting — flag when both delegation AND voting present
    files_delegate_and_vote = [
        s.path for s in scans if s.gov_has_delegate and s.gov_has_vote
    ]
    files_cross_chain_vote = [s.path for s in scans if s.gov_cross_chain_vote]
    if files_delegate_and_vote:
        risks.append(EncodingRisk(
            pattern="Delegation and direct vote both present (double-count risk)",
            files=_unique(files_delegate_and_vote),
        ))
    if files_cross_chain_vote:
        risks.append(EncodingRisk(
            pattern="Cross-chain vote aggregation (double-count risk)",
            files=_unique(files_cross_chain_vote),
        ))
    return risks


def build_bridge_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """11.3 & 11.5: Detect cross-chain bridge risk patterns."""
    risks: list[EncodingRisk] = []
    # 11.3: Receiver without source chain verification
    files_receiver_no_src = [
        s.path for s in scans if s.bridge_has_receiver and not s.bridge_has_src_check
    ]
    if files_receiver_no_src:
        risks.append(EncodingRisk(
            pattern="Bridge receiver without source chain/sender verification (spoofing risk)",
            files=_unique(files_receiver_no_src),
        ))
    # 11.5: Sequential nonce without non-blocking / retry — gated on the bridge
    # receiver the check is *about*, like 11.3 above.  BRIDGE_NONCE_SEQ matches
    # `_nonces`, `messageNonce` and `nonce++`, so an EIP-2612 permit token with
    # no cross-chain code at all was reported as a bridge that drops
    # messages. (#2830)
    files_nonce_no_retry = [
        s.path for s in scans
        if s.bridge_has_receiver and s.bridge_has_nonce_seq
        and not s.bridge_has_nonblocking
    ]
    if files_nonce_no_retry:
        risks.append(EncodingRisk(
            pattern="Sequential nonce without retry/non-blocking (message drop risk)",
            files=_unique(files_nonce_no_retry),
        ))
    return risks


def build_flash_loan_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """12.2 & 12.4: Detect flash loan / composability risk patterns."""
    risks: list[EncodingRisk] = []
    # 12.2: Flash mint + totalSupply invariant = inflation risk. Correlate
    # per-file — the same contract must expose both — so a flash-mint in one file
    # plus an unrelated totalSupply comparison in another doesn't fire (and drag
    # unrelated files into the finding). (#1766)
    files_flash_mint = [s.path for s in scans if s.flash_has_mint]
    files_mint_and_invariant = [
        s.path for s in scans if s.flash_has_mint and s.flash_has_supply_invariant
    ]
    if files_mint_and_invariant:
        risks.append(EncodingRisk(
            pattern="Flash mint with totalSupply invariant (inflation manipulation risk)",
            files=_unique(files_mint_and_invariant),
        ))
    elif files_flash_mint:
        risks.append(EncodingRisk(
            pattern="Flash mint/loan capability present",
            files=_unique(files_flash_mint),
        ))
    # 12.4: Flash fee zero — no fee charged
    files_fee_zero = [s.path for s in scans if s.flash_fee_zero]
    if files_fee_zero:
        risks.append(EncodingRisk(
            pattern="Flash loan fee returns zero (no-cost flash loan risk)",
            files=_unique(files_fee_zero),
        ))
    return risks


def build_evm_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """13.4, 13.5, 13.6: Detect EVM-level / low-level risk patterns."""
    risks: list[EncodingRisk] = []
    # 13.4: SELFDESTRUCT usage (post-EIP-6780 deprecation)
    files_selfdestruct = [s.path for s in scans if s.evm_has_selfdestruct]
    if files_selfdestruct:
        risks.append(EncodingRisk(
            pattern="selfdestruct usage (deprecated post-EIP-6780, only sends ETH)",
            files=_unique(files_selfdestruct),
        ))
    # 13.5: extcodesize/code.length == 0 as EOA check (bypassable in constructor)
    files_extcodesize = [s.path for s in scans if s.evm_extcodesize_check]
    if files_extcodesize:
        risks.append(EncodingRisk(
            pattern="extcodesize/code.length == 0 as EOA check (bypassable in constructor)",
            files=_unique(files_extcodesize),
        ))
    # 13.6: msg.value reuse in loop (same ETH counted multiple times)
    files_msg_value_loop = [s.path for s in scans if s.evm_msg_value_in_loop]
    if files_msg_value_loop:
        risks.append(EncodingRisk(
            pattern="msg.value used inside loop (same ETH counted multiple times)",
            files=_unique(files_msg_value_loop),
        ))
    return risks


def build_logic_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """14.3-14.6: Detect protocol-specific logic error risk patterns."""
    risks: list[EncodingRisk] = []
    # 14.3: State enum with assignments but no transition guards
    files_state_no_guard = [
        s.path for s in scans
        if s.logic_has_state_enum and s.logic_has_state_assign
        and not s.logic_has_state_guard
    ]
    if files_state_no_guard:
        risks.append(EncodingRisk(
            pattern="State machine transitions without guards (invalid transition risk)",
            files=_unique(files_state_no_guard),
        ))
    # 14.4: Staking contract without slash/penalty
    files_staking_no_slash = [
        s.path for s in scans if s.logic_has_staking and not s.logic_has_slash
    ]
    if files_staking_no_slash:
        risks.append(EncodingRisk(
            pattern="Staking/validator without slash or penalty function",
            files=_unique(files_staking_no_slash),
        ))
    # 14.5: Rate model without boundary clamping
    files_rate_no_clamp = [
        s.path for s in scans if s.logic_has_rate_func and not s.logic_has_rate_clamp
    ]
    if files_rate_no_clamp:
        risks.append(EncodingRisk(
            pattern="Interest rate model without boundary clamping (edge case risk)",
            files=_unique(files_rate_no_clamp),
        ))
    # 14.6: Withdrawal queue without FIFO/partial fill or unbounded
    files_queue_no_fifo = [
        s.path for s in scans
        if s.logic_has_withdrawal_queue and not s.logic_has_queue_fifo
    ]
    files_queue_unbounded = [
        s.path for s in scans
        if s.logic_has_withdrawal_queue and not s.logic_has_queue_bounded
    ]
    if files_queue_no_fifo:
        risks.append(EncodingRisk(
            pattern="Withdrawal queue without FIFO/partial fill enforcement",
            files=_unique(files_queue_no_fifo),
        ))
    if files_queue_unbounded:
        risks.append(EncodingRisk(
            pattern="Withdrawal queue without bounded length (DoS griefing risk)",
            files=_unique(files_queue_unbounded),
        ))
    return risks


def build_info_disclosure_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """15.2 & 15.3: Detect information disclosure risk patterns."""
    risks: list[EncodingRisk] = []
    # 15.2: Commit-reveal without salt (predictable commitment)
    files_commit_no_salt = [
        s.path for s in scans
        if s.info_has_commit and s.info_has_reveal and not s.info_has_commit_salt
    ]
    if files_commit_no_salt:
        risks.append(EncodingRisk(
            pattern="Commit-reveal without salt/nonce (predictable commitment)",
            files=_unique(files_commit_no_salt),
        ))
    # 15.3: Sensitive calldata without private submission
    files_sensitive_no_private = [
        s.path for s in scans
        if s.info_has_sensitive_param and not s.info_has_private_submit
    ]
    if files_sensitive_no_private:
        risks.append(EncodingRisk(
            pattern="Sensitive parameters in calldata without private submission (front-runnable)",
            files=_unique(files_sensitive_no_private),
        ))
    return risks


def build_upgrade_proxy_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """7.4, 7.5, 7.7: Detect upgrade & proxy risk patterns."""
    risks: list[EncodingRisk] = []
    # 7.4: Transparent proxy without isolated admin (selector clash)
    files_transparent_no_admin = [
        s.path for s in scans
        if s.proxy_has_transparent and not s.proxy_has_admin_isolated
    ]
    if files_transparent_no_admin:
        risks.append(EncodingRisk(
            pattern="Transparent proxy without ProxyAdmin isolation (selector clash risk)",
            files=_unique(files_transparent_no_admin),
        ))
    # 7.5: Beacon proxy without staged rollout
    files_beacon_no_staged = [
        s.path for s in scans
        if s.proxy_has_beacon and not s.proxy_has_beacon_staged
    ]
    if files_beacon_no_staged:
        risks.append(EncodingRisk(
            pattern="Beacon proxy without staged rollout (shared upgrade risk across all proxies)",
            files=_unique(files_beacon_no_staged),
        ))
    # 7.7: Immutable variables in upgradeable contracts
    files_immutable_upgradeable = [
        s.path for s in scans
        if s.proxy_has_immutable_var and s.proxy_has_upgradeable
    ]
    if files_immutable_upgradeable:
        risks.append(EncodingRisk(
            pattern="Immutable variables in upgradeable contract (values lost on upgrade)",
            files=_unique(files_immutable_upgradeable),
        ))
    return risks


# ── Q15: build liveness / off-chain-actor dependencies ─────────────────────

# (actor, predicate, impact-if-absent)
_LIVENESS_SPECS: list[tuple[str, str, str]] = [
    (
        "automation-keeper", "liveness_keeper",
        "off-chain keeper/automation must call the upkeep; if it stops or is "
        "griefed, scheduled actions (rebalances, settlements, accrual) stall",
    ),
    (
        "liquidator", "liveness_liquidator",
        "solvency depends on liquidators acting promptly and profitably; "
        "unprofitable, gas-priced-out, or censored liquidations leave bad debt",
    ),
    (
        "meta-tx-relayer", "liveness_relayer",
        "user actions route through a relayer/trusted forwarder; relayer "
        "downtime or censorship blocks users from transacting",
    ),
    (
        "oracle-updater", "liveness_oracle_updater",
        "prices depend on an off-chain updater pushing fresh data; a stalled "
        "updater yields stale prices with no on-chain fallback",
    ),
    (
        "l2-sequencer", "liveness_sequencer",
        "correctness depends on the L2 sequencer being up; sequencer downtime "
        "can strand liquidations/withdrawals or freeze the price feed",
    ),
    (
        "guardian-pauser", "liveness_guardian",
        "emergency response depends on a guardian/pauser acting in time; an "
        "absent or slow guardian cannot stop an in-progress incident",
    ),
    (
        "epoch-cranker", "liveness_cranker",
        "epoch/checkpoint progression depends on someone calling the crank; a "
        "stalled crank freezes settlement and downstream accounting",
    ),
]


def build_liveness_deps(scans: list[_FileScan]) -> list[LivenessDependency]:
    """Q15: Identify off-chain actors the protocol depends on being *alive*.

    This is the availability axis (who must act), distinct from Q3 trust
    boundaries (who must be honest).  Each entry names the actor, the files
    where the dependency surfaces, and what breaks if the actor goes dark."""
    deps: list[LivenessDependency] = []
    for actor, attr, impact in _LIVENESS_SPECS:
        files = [s.path for s in scans if getattr(s, attr)]
        if files:
            deps.append(LivenessDependency(
                actor=actor,
                files=_unique(files),
                impact=impact,
            ))
    return deps


# ── Q13: build lifecycle ───────────────────────────────────────────────────

def build_lifecycle(scans: list[_FileScan]) -> list[LifecycleState]:
    """Q13: Map lifecycle states from scan results."""
    states: list[LifecycleState] = []

    # State enums found. entryFunctions is a *function-name* field, so an enum
    # value (which has no scanned entry function) leaves it empty rather than
    # mislabelling the file paths where the enum appears as functions. (#1766)
    #
    # Only enums that are STORED somewhere in the target. The set is taken
    # across every scan rather than per file, because an enum is routinely
    # declared in a library and stored by the contract that imports it. An enum
    # nobody stores is a dispatch tag, and emitting a lifecycle state per tag is
    # how "Terminal state 'SwapKind.GIVEN_IN' has no exit transitions" reached
    # invariants.json about an argument value. (#3470)
    stored: set[str] = set()
    for s in scans:
        stored.update(s.stored_types)
    enum_files: dict[str, list[str]] = {}
    for s in scans:
        for st in s.state_enums:
            if st.split(".", 1)[0] not in stored:
                continue
            enum_files.setdefault(st, []).append(s.path)
    for st_name in enum_files:
        states.append(LifecycleState(
            state=st_name,
            files=_unique(enum_files[st_name]),
        ))

    # Implicit states
    pause_files = [s.path for s in scans if s.has_pause]
    if pause_files:
        states.append(LifecycleState(
            state="Paused",
            entryFunctions=["pause()"],
            exitFunctions=["unpause()"],
            files=_unique(pause_files),
        ))

    init_files = [s.path for s in scans if s.has_init]
    if init_files:
        states.append(LifecycleState(
            # `Uninitialized -> Initialized` is a TRANSITION written into the
            # state field, and every consumer downstream reads this list as
            # states. p2 built `lc-sm-uninitialized--> -ini` and
            # `lc-terminal-uninitialized--> -ini` out of it, and the terminal
            # one then shipped a description about a state machine beside an
            # unrelated `debtIndex() >= 1e18` expression. The state a target is
            # actually in after `initialize()` is `Initialized`, and it having
            # an entry and no exit is exactly the terminal-state claim worth
            # making. (#3604)
            state="Initialized",
            entryFunctions=["initialize()"],
            files=_unique(init_files),
        ))

    # Emergency/Migration: entryFunctions carries the captured migration
    # function names; the file paths where they live go in the files field. (#1766)
    # Gate on migration_funcs, not the loose has_migration hint: a file that only
    # mentions "deprecated"/"migration" in prose has no migration entry point, so
    # listing it under the state's files claimed code that isn't there. (#3142)
    migration_funcs: list[str] = []
    migration_files: list[str] = []
    for s in scans:
        if s.migration_funcs:
            migration_funcs.extend(s.migration_funcs)
            migration_files.append(s.path)
    if migration_funcs:
        states.append(LifecycleState(
            state="Emergency/Migration",
            entryFunctions=_unique(migration_funcs),
            files=_unique(migration_files),
        ))

    return states


# ── Q14: build timing dependencies ─────────────────────────────────────────

def build_timing_deps(scans: list[_FileScan]) -> list[TimingDependency]:
    """Q14: Identify timing dependencies from scan results."""
    groups: dict[str, list[str]] = {
        "block.timestamp": [],
        "block.number": [],
        "deadline/expiry": [],
        "cooldown/lock": [],
        "interest-accrual": [],
        "oracle-staleness": [],
    }

    for s in scans:
        if s.has_timestamp:
            groups["block.timestamp"].append(s.path)
        if s.has_block_number:
            groups["block.number"].append(s.path)
        if s.deadline_vars:
            groups["deadline/expiry"].append(s.path)
        if s.cooldown_vars:
            groups["cooldown/lock"].append(s.path)
        if s.interest_accrual:
            groups["interest-accrual"].append(s.path)
        if s.oracle_staleness:
            groups["oracle-staleness"].append(s.path)

    return [
        TimingDependency(pattern=pat, files=_unique(files))
        for pat, files in groups.items()
        if files
    ]


# ── Q16: derive invariants ─────────────────────────────────────────────────

def derive_invariants(
    scans: list[_FileScan],
    fingerprint: dict,
    value_flow: dict,
    *,
    is_soroban: bool = False,
) -> list[str]:
    """Q16: Derive plausible core invariants from code patterns.

    The solvency names and the share-round-trip wording are framework-aware.
    The Rust/Soroban scanner captures snake_case names (``total_supply``) and
    has no ERC-4626 ``convertToShares``, so keying off the camelCase EVM names
    silently ignored every solvency variable that was actually scanned while
    the old deposit/withdraw round-trip heuristic emitted two uncheckable
    EVM-vault invariants — which then flowed into Phase 2 invariant derivation
    and Phase 5 harness generation. (#2833)
    """
    invs: list[str] = []

    # Filter out None values from scans
    scans = [s for s in scans if s is not None]
    # Solvency. _SOL_FP_SOLVENCY matches case-insensitively, so compare lowered.
    solvency = {v.lower() for s in scans for v in s.solvency_vars}
    if is_soroban:
        # No total-assets / total-debt equivalent is scanned on the Rust path,
        # so only the supply invariant can be established soundly. (#2833)
        has_total_assets = False
        has_total_debt = False
        has_total_supply = "total_supply" in solvency
    else:
        has_total_assets = "totalassets" in solvency
        has_total_debt = "totaldebt" in solvency or "totalborrowed" in solvency
        has_total_supply = "totalsupply" in solvency

    if has_total_assets and has_total_debt:
        invs.append("totalAssets() >= totalDebt() (protocol solvency)")
    if has_total_assets and has_total_supply:
        invs.append(
            "sum(balanceOf[i]) * sharePrice <= totalAssets "
            "(no claims exceed backing)"
        )
    if has_total_supply:
        invs.append(
            "total_supply == sum(balances) for all holders" if is_soroban
            else "totalSupply == sum(balanceOf[i]) for all i"
        )

    # Share round-trip
    has_roundtrip = any(s.share_roundtrip for s in scans)
    if has_roundtrip:
        if is_soroban:
            invs.append(
                "convert_to_shares(convert_to_assets(shares)) <= shares "
                "(round-trip does not create value)"
            )
            invs.append(
                "convert_to_assets(convert_to_shares(assets)) <= assets "
                "(round-trip does not create value)"
            )
        else:
            invs.append(
                "convertToShares(convertToAssets(shares)) <= shares "
                "(round-trip does not create value)"
            )
            invs.append(
                "convertToAssets(convertToShares(assets)) <= assets "
                "(round-trip does not create value)"
            )

    # ERC-4626. Coerce with `or ""` so an explicit JSON null (accountingModel:
    # null in a hand-edited/external artifact) doesn't raise on `in` / .lower().
    # (#1766)
    accounting = value_flow.get("accountingModel") or ""
    if "4626" in accounting or "vault" in accounting.lower():
        invs.append(
            "total_supply == 0 iff total_assets == 0 "
            "(shares exist iff assets exist)" if is_soroban
            else "totalSupply == 0 iff totalAssets == 0 "
            "(shares exist iff assets exist)"
        )

    # Upgrade
    upgrade = fingerprint.get("upgradeModel") or ""
    if upgrade and upgrade != "immutable":
        invs.append("upgrade preserves all user balances")

    # Pause
    has_pause = any(s.has_pause for s in scans)
    if has_pause:
        invs.append("paused protocol cannot accept new deposits")
        invs.append("emergency withdrawal always works (even when paused)")

    return invs


# ── Q17: build error handling ──────────────────────────────────────────────

def build_error_handling(
    scans: list[_FileScan], *, is_soroban: bool = False,
) -> list[ErrorHandlingIssue]:
    """Q17: Identify error handling patterns from scan results.

    For Soroban/Rust targets the low-level-call and unchecked-return counters
    track ``invoke_contract`` and ``.unwrap()`` respectively, so the emitted
    labels are framework-aware rather than Solidity-worded. (#958)
    """
    issues: list[ErrorHandlingIssue] = []

    empty_catch_files = [s.path for s in scans if s.empty_catches > 0]
    if empty_catch_files:
        issues.append(ErrorHandlingIssue(
            pattern="empty catch blocks (silent failures)",
            files=_unique(empty_catch_files),
        ))

    low_level_files = [s.path for s in scans if s.low_level_calls > 0]
    if low_level_files:
        issues.append(ErrorHandlingIssue(
            pattern=(
                "cross-contract calls (invoke_contract)" if is_soroban
                else "low-level calls (.call/.delegatecall/.staticcall)"
            ),
            files=_unique(low_level_files),
        ))

    unchecked_files = [s.path for s in scans if s.unchecked_returns > 0]
    if unchecked_files:
        issues.append(ErrorHandlingIssue(
            pattern=(
                "unchecked .unwrap()/.expect() (panics on Err/None)"
                if is_soroban
                else "unchecked .transfer/.send return values"
            ),
            files=_unique(unchecked_files),
        ))

    try_catch_files = [s.path for s in scans if s.try_catch_count > 0]
    if try_catch_files:
        issues.append(ErrorHandlingIssue(
            pattern="try/catch blocks (review for swallowed errors)",
            files=_unique(try_catch_files),
        ))

    fallback_files = [s.path for s in scans if s.has_fallback]
    if fallback_files:
        issues.append(ErrorHandlingIssue(
            pattern="fallback functions",
            files=_unique(fallback_files),
        ))

    # receive() is an EVM concept — Soroban/Rust has no such fallback and the
    # Rust scanner never sets has_receive, so this would flag every cross-contract
    # Rust file with a meaningless EVM-only issue. Skip it there. (#1766)
    # …and it only says anything about a file that handles ETH: a pure ERC-20
    # vault that calls `token.transfer(...)` and declares no receive() is
    # *correct*, not an error-handling issue. (#3150)
    if not is_soroban:
        no_receive_files = [
            s.path for s in scans
            if not s.has_receive and s.external_calls > 0 and s.handles_eth
        ]
        if no_receive_files:
            issues.append(ErrorHandlingIssue(
                pattern="contracts with external calls but no receive()",
                files=_unique(no_receive_files[:10]),
            ))

    return issues


# ── Q18: build encoding risks ─────────────────────────────────────────────

def build_encoding_risks(scans: list[_FileScan]) -> list[EncodingRisk]:
    """Q18: Identify data encoding and parsing risks."""
    risks: list[EncodingRisk] = []

    # Standard encodePacked risk
    packed_files = [s.path for s in scans if s.encode_packed > 0]
    if packed_files:
        risks.append(EncodingRisk(
            pattern="abi.encodePacked (hash collision risk)",
            files=_unique(packed_files),
        ))
    # Specific: encodePacked with multiple dynamic types (SWC-133)
    packed_dyn_files = [s.path for s in scans if s.encode_packed_dynamic_collision]
    if packed_dyn_files:
        risks.append(EncodingRisk(
            pattern="abi.encodePacked with multiple dynamic types (SWC-133 hash collision)",
            files=_unique(packed_dyn_files),
        ))

    decode_files = [s.path for s in scans if s.abi_decode > 0]
    if decode_files:
        risks.append(EncodingRisk(
            pattern="abi.decode (malformed calldata risk)",
            files=_unique(decode_files),
        ))

    slice_files = [s.path for s in scans if s.calldata_slice > 0]
    if slice_files:
        risks.append(EncodingRisk(
            pattern="calldata slicing (off-by-one, wrong offset risk)",
            files=_unique(slice_files),
        ))

    merkle_files = [s.path for s in scans if s.has_merkle]
    if merkle_files:
        risks.append(EncodingRisk(
            pattern="Merkle proof verification (leaf/node collision risk)",
            files=_unique(merkle_files),
        ))

    eip712_files = [s.path for s in scans if s.has_eip712]
    if eip712_files:
        risks.append(EncodingRisk(
            pattern="EIP-712 signed data (replay risk without chainId/contract)",
            files=_unique(eip712_files),
        ))

    multicall_files = [s.path for s in scans if s.has_multicall]
    if multicall_files:
        risks.append(EncodingRisk(
            pattern="multicall/batch (msg.value reuse in delegatecall loop)",
            files=_unique(multicall_files),
        ))

    return risks


# ── Q20: build attack surface summary ──────────────────────────────────────

_MAX_ATTACK_SURFACE_ENTRIES = 15


def build_attack_surface_summary(
    scans: list[_FileScan],
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
) -> list[AttackSurfaceEntry]:
    """Q20: Synthesize prioritized attack surface from all available data."""
    entries: list[AttackSurfaceEntry] = []
    seen: set[str] = set()

    def _add(bucket: list[AttackSurfaceEntry], entry: AttackSurfaceEntry) -> None:
        """Append *entry* unless its target was already recorded. (#2836)"""
        if entry.target in seen:
            return
        seen.add(entry.target)
        bucket.append(entry)

    # Highest-complexity files (line count + external calls)
    complex_files = sorted(
        scans,
        key=lambda s: s.line_count + s.external_calls * 50,
        reverse=True,
    )
    for s in complex_files[:5]:
        if s.line_count > 50 or s.external_calls > 0:
            _add(entries, AttackSurfaceEntry(
                target=s.path,
                priority="high" if s.external_calls > 2 else "medium",
                rationale=(
                    f"{s.line_count} lines, {s.external_calls} external calls"
                ),
                entryFunctions=list(s.entry_functions),
            ))

    # Files with error-handling concerns.  Candidates already carried by the
    # complexity pass are filtered out *before* the [:3] slice — slicing first
    # let the big files consume all three slots as no-ops, so the files that
    # actually motivated the check never appeared. (#2836)
    error_files = [
        s for s in scans
        if s.path not in seen and (s.empty_catches > 0 or s.low_level_calls > 2)
    ]
    for s in error_files[:3]:
        _add(entries, AttackSurfaceEntry(
            target=s.path,
            priority="high",
            rationale="error-handling complexity (empty catches or many low-level calls)",
        ))

    # Files with encoding risks (same filter-then-slice ordering) (#2836)
    encoding_files = [
        s for s in scans
        if s.path not in seen
        and (s.encode_packed > 0 or s.calldata_slice > 0 or s.has_multicall)
    ]
    for s in encoding_files[:3]:
        _add(entries, AttackSurfaceEntry(
            target=s.path,
            priority="medium",
            rationale="encoding/parsing complexity",
        ))

    # Value-moving files (from value-flow data). `or {}` / `or []` tolerate an
    # explicit null nested value, not just an absent key. (#1766)
    custody = value_flow.get("valueCustody") or {}
    direct = custody.get("direct") or []
    for path in direct[:3]:
        _add(entries, AttackSurfaceEntry(
            target=path,
            priority="high",
            rationale="holds tokens directly (balanceOf(address(this)))",
        ))

    # Aggregate/synthesis signals — trust boundaries, unusual patterns and
    # zero-coverage paths.  They are collected separately and get *reserved*
    # slots in the cap below: appended after up to 15 per-file entries they were
    # always truncated away by the cap on any mid-size target, discarding the
    # highest-value pointers the phase has. (#2839)
    reserved: list[AttackSurfaceEntry] = []

    # Trust boundary crossings (from actors data)
    boundaries = actors.get("trustBoundaries") or []
    if boundaries:
        _add(reserved, AttackSurfaceEntry(
            target="trust-boundaries",
            priority="high",
            rationale=f"{len(boundaries)} trust boundary crossings identified",
        ))

    # Unusual patterns (from fingerprint)
    unusual = fingerprint.get("unusualPatterns") or []
    if unusual:
        _add(reserved, AttackSurfaceEntry(
            target="unusual-patterns",
            priority="medium",
            rationale=f"{len(unusual)} unusual patterns flagged",
        ))

    # Untested paths (from fingerprint test scan)
    test_scan = fingerprint.get("testScan") or {}
    untested = test_scan.get("untestedPaths") or []
    for path in untested[:3]:
        _add(reserved, AttackSurfaceEntry(
            target=path,
            priority="medium",
            rationale="zero test coverage",
        ))

    budget = max(_MAX_ATTACK_SURFACE_ENTRIES - len(reserved), 0)
    return entries[:budget] + reserved


# ── gap detection ───────────────────────────────────────────────────────────

def detect_gaps(
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
) -> list[str]:
    """Check which of the 20 questions lack answers and flag gaps."""
    gaps: list[str] = []

    # Q1: category
    if not fingerprint.get("category"):
        gaps.append("Q1: protocol category not set")

    # Q2: value custody. Check the same key set count_answered does
    # (direct / external / accountingOnly) so an accounting-only target isn't
    # both counted answered and flagged as a gap. (#1766)
    custody = value_flow.get("valueCustody") or {}
    if (
        not custody.get("direct")
        and not custody.get("external")
        and not custody.get("accountingOnly")
    ):
        gaps.append("Q2: no value custody identified")

    # Q3: trust boundaries
    if not actors.get("trustBoundaries"):
        gaps.append("Q3: no trust boundaries identified")

    # Q6: composition model
    if not fingerprint.get("compositionModel"):
        gaps.append("Q6: composition model not set")

    # Q7: upgrade model
    if not fingerprint.get("upgradeModel"):
        gaps.append("Q7: upgrade model not set")

    # Q8: accounting model (rounding folded in — no longer a standalone Q15)
    if not value_flow.get("accountingModel"):
        gaps.append("Q8: accounting model not set")
    else:
        rs = value_flow.get("roundingStrategy") or {}
        if not rs.get("direction"):
            gaps.append(
                "Q8: accounting model set but rounding direction not characterised"
            )

    # Q9: auth model
    if not actors.get("authModel"):
        gaps.append("Q9: auth model not set")

    # Q10: unusual patterns
    if not fingerprint.get("unusualPatterns"):
        gaps.append("Q10: no unusual patterns flagged, so look harder")

    # Q11: token surface
    ts = value_flow.get("tokenSurface") or {}
    if not ts.get("erc20s") and not ts.get("nativeEth"):
        gaps.append("Q11: no token interaction surface identified")

    # Q12: MEV exposure
    mev = value_flow.get("mevExposure") or {}
    if (
        not mev.get("sandwichTargets")
        and not mev.get("frontrunTargets")
        and not mev.get("backrunTargets")
    ):
        gaps.append("Q12: no MEV exposure identified, so verify that is correct")

    # Q15 (liveness / off-chain-actor deps) is scan-derived — like Q5/Q13/Q14/
    # Q16–Q18/Q20 it is answered from source, not gap-checked here.

    # Q19: economic params
    ep = value_flow.get("economicParams") or {}
    if not ep.get("feeRates") and not ep.get("hardcodedConstants"):
        gaps.append("Q19: no economic parameters identified")

    return gaps


# ── count answered questions ────────────────────────────────────────────────

def count_answered(
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
    attack_surface: AttackSurface,
) -> int:
    """Count how many of the 20 questions have at least partial answers."""
    count = 0

    # Q1
    if fingerprint.get("category"):
        count += 1
    # Q2
    custody = value_flow.get("valueCustody") or {}
    if custody.get("direct") or custody.get("external") or custody.get("accountingOnly"):
        count += 1
    # Q3
    if actors.get("trustBoundaries"):
        count += 1
    # Q4
    if attack_surface.dependencies or fingerprint.get("dependencies"):
        count += 1
    # Q5
    if attack_surface.asyncBoundaries:
        count += 1
    # Q6
    if fingerprint.get("compositionModel"):
        count += 1
    # Q7
    if fingerprint.get("upgradeModel"):
        count += 1
    # Q8
    if value_flow.get("accountingModel"):
        count += 1
    # Q9
    if actors.get("authModel"):
        count += 1
    # Q10
    if fingerprint.get("unusualPatterns"):
        count += 1
    # Q11
    ts = value_flow.get("tokenSurface") or {}
    if ts.get("erc20s") or ts.get("nativeEth"):
        count += 1
    # Q12: check the same key set detect_gaps does (incl. backrunTargets) so a
    # backrun-only target isn't counted not-answered yet flagged as no gap.
    # (#1766)
    mev = value_flow.get("mevExposure") or {}
    if (
        mev.get("sandwichTargets")
        or mev.get("frontrunTargets")
        or mev.get("backrunTargets")
    ):
        count += 1
    # Q13
    if attack_surface.lifecycle:
        count += 1
    # Q14
    if attack_surface.timingDeps:
        count += 1
    # Q15: liveness / off-chain-actor dependencies (rounding folded into Q8)
    if attack_surface.livenessDeps:
        count += 1
    # Q16
    if attack_surface.invariants:
        count += 1
    # Q17
    if attack_surface.errorHandling:
        count += 1
    # Q18
    if attack_surface.encodingRisks:
        count += 1
    # Q19
    ep = value_flow.get("economicParams") or {}
    if ep.get("feeRates") or ep.get("hardcodedConstants"):
        count += 1
    # Q20
    if attack_surface.attackSurface:
        count += 1

    return count


# ── orchestrator ────────────────────────────────────────────────────────────

def _tagged(risks: list, category: str) -> list:
    """Stamp *category* onto each risk before it joins ``encodingRisks``.

    Seven non-encoding families are collected into that one list, so without a
    discriminator a bridge / governance / proxy risk reached Phase 2 indexed as
    an ABI-calldata risk and `boundary_analysis` built a "calldata decoding
    mismatch" cluster around it. (#2843)
    """
    for risk in risks:
        if hasattr(risk, "category"):
            risk.category = category
    return risks


def run_fingerprinting_questions(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
    *,
    output_dir: Path | None = None,
) -> AttackSurface:
    """Phase 1.4 — The 20 Fingerprinting Questions.

    Synthesizes data from all prior Phase 1 passes and scans for
    additional patterns to answer the 20 questions.  Returns a
    populated AttackSurface.
    """
    _log("starting fingerprinting questions (20-question synthesis)")

    # Soroban: use Rust source scanner. `or ""` / `or {}` tolerate explicit
    # JSON nulls (framework: null, target: null) in malformed artifacts. (#1766)
    framework = fingerprint.get("framework") or ""
    if not framework:
        framework = (scope.get("target") or {}).get("framework") or ""
    is_soroban = "soroban" in framework.lower()

    if is_soroban:
        source_files = _collect_rs_source_files(repo)
        _log(f"scanning {len(source_files)} Rust source files (Soroban)")
        scans = [_scan_rs_file(f, str(f.relative_to(repo))) for f in source_files]
    else:
        source_files = _collect_source_files(repo, scope)
        _log(f"scanning {len(source_files)} source files")
        scans = [_scan_file(f, str(f.relative_to(repo))) for f in source_files]

    # Q4: Dependencies (copy from fingerprint). `or []` tolerates an explicit
    # null; the isinstance guard skips malformed non-dict list entries. (#1766)
    fp_deps = fingerprint.get("dependencies") or []
    dependencies = [
        Dependency(
            name=d.get("name") or "",
            type=d.get("type") or "",
            files=d.get("files") or [],
            bugFamilies=d.get("bugFamilies") or [],
        )
        for d in fp_deps
        if isinstance(d, dict)
    ]

    # Q5: Async boundaries
    async_boundaries = build_async_boundaries(scans)
    _log(f"Q5: {len(async_boundaries)} async boundary types")

    # Q13: Lifecycle
    lifecycle = build_lifecycle(scans)
    _log(f"Q13: {len(lifecycle)} lifecycle states")

    # Q14: Timing dependencies
    timing_deps = build_timing_deps(scans)
    _log(f"Q14: {len(timing_deps)} timing dependency types")

    # Q15: Liveness / off-chain-actor dependencies
    liveness_deps = build_liveness_deps(scans)
    _log(f"Q15: {len(liveness_deps)} liveness/off-chain-actor dependencies")

    # Q16: Core invariants
    invariants = derive_invariants(
        scans, fingerprint, value_flow, is_soroban=is_soroban,
    )
    _log(f"Q16: {len(invariants)} derived invariants")

    # Q17: Error handling
    error_handling = build_error_handling(scans, is_soroban=is_soroban)
    _log(f"Q17: {len(error_handling)} error handling patterns")

    # Q18: Encoding risks
    encoding_risks = build_encoding_risks(scans)
    _log(f"Q18: {len(encoding_risks)} encoding risk patterns")

    # Governance & Voting risks (10.2-10.5)
    governance_risks = build_governance_risks(scans)
    _log(f"Governance: {len(governance_risks)} governance risk patterns")
    encoding_risks.extend(_tagged(governance_risks, "governance"))

    # Bridge / Cross-chain risks (11.3, 11.5)
    bridge_risks = build_bridge_risks(scans)
    _log(f"Bridge: {len(bridge_risks)} bridge risk patterns")
    encoding_risks.extend(_tagged(bridge_risks, "bridge"))

    # Flash Loan / Composability risks (12.2, 12.4)
    flash_loan_risks = build_flash_loan_risks(scans)
    _log(f"Flash loan: {len(flash_loan_risks)} flash loan risk patterns")
    encoding_risks.extend(_tagged(flash_loan_risks, "flash-loan"))

    # EVM-level / Low-level risks (13.4, 13.5, 13.6)
    evm_risks = build_evm_risks(scans)
    _log(f"EVM: {len(evm_risks)} EVM-level risk patterns")
    encoding_risks.extend(_tagged(evm_risks, "evm"))

    # Logic error risks (14.3-14.6)
    logic_risks = build_logic_risks(scans)
    _log(f"Logic: {len(logic_risks)} logic risk patterns")
    encoding_risks.extend(_tagged(logic_risks, "logic"))

    # Information disclosure risks (15.2, 15.3)
    info_risks = build_info_disclosure_risks(scans)
    _log(f"Info disclosure: {len(info_risks)} info disclosure risk patterns")
    encoding_risks.extend(_tagged(info_risks, "info-disclosure"))

    # Upgrade & Proxy risks (7.4, 7.5, 7.7)
    upgrade_risks = build_upgrade_proxy_risks(scans)
    _log(f"Upgrade/proxy: {len(upgrade_risks)} upgrade risk patterns")
    encoding_risks.extend(_tagged(upgrade_risks, "upgrade"))

    # Q20: Attack surface summary
    attack_entries = build_attack_surface_summary(
        scans, fingerprint, actors, value_flow,
    )
    _log(f"Q20: {len(attack_entries)} attack surface entries")

    # Assemble result
    result = AttackSurface(
        dependencies=dependencies,
        asyncBoundaries=async_boundaries,
        lifecycle=lifecycle,
        timingDeps=timing_deps,
        invariants=invariants,
        errorHandling=error_handling,
        encodingRisks=encoding_risks,
        livenessDeps=liveness_deps,
        attackSurface=attack_entries,
    )

    # Soroban value-movement sites (cross-contract invokes + token ops) so the
    # Phase 2 cross-contract-invoke trust boundary can fire. Empty on EVM. (#1268)
    if is_soroban:
        from audit_core.soroban import source as _sb
        from audit_core.soroban.detectors import SourceFile
        sb_sources: list[SourceFile] = []
        for f in source_files:
            try:
                sb_sources.append(
                    SourceFile(str(f.relative_to(repo)), f.read_text(errors="replace"))
                )
            except OSError:
                continue
        result.valueFlows = _sb.value_flow_sites(sb_sources)
        _log(f"Soroban value flows: {len(result.valueFlows)}")

    # Gap detection
    gaps = detect_gaps(fingerprint, actors, value_flow)
    result.gaps = gaps
    if gaps:
        _log(f"detected {len(gaps)} unanswered questions")
        for g in gaps:
            _log(f"  gap: {g}")

    # Count answered
    result.questionsAnswered = count_answered(
        fingerprint, actors, value_flow, result,
    )
    _log(f"questions answered: {result.questionsAnswered}/20")

    # Save raw summary
    lines: list[str] = [
        "=== Phase 1.4: Fingerprinting Questions Summary ===",
        f"Questions answered: {result.questionsAnswered}/20",
        "",
        "--- Q4: Dependencies ---",
        *[f"  {d.name} ({d.type}): {', '.join(d.bugFamilies)}" for d in dependencies],
        "",
        "--- Q5: Async Boundaries ---",
        *[f"  {ab.pattern}: {', '.join(ab.files)}" for ab in async_boundaries],
        "",
        "--- Q13: Lifecycle ---",
        *[
            f"  {ls.state}: entry={ls.entryFunctions} exit={ls.exitFunctions}"
            for ls in lifecycle
        ],
        "",
        "--- Q14: Timing Dependencies ---",
        *[f"  {td.pattern}: {', '.join(td.files)}" for td in timing_deps],
        "",
        "--- Q15: Liveness / Off-chain-actor Dependencies ---",
        *[f"  {ld.actor}: {', '.join(ld.files)}. {ld.impact}" for ld in liveness_deps],
        "",
        "--- Q16: Invariants ---",
        *[f"  - {inv}" for inv in invariants],
        "",
        "--- Q17: Error Handling ---",
        *[f"  {eh.pattern}: {', '.join(eh.files)}" for eh in error_handling],
        "",
        "--- Q18: Encoding Risks ---",
        *[f"  {er.pattern}: {', '.join(er.files)}" for er in encoding_risks],
        "",
        "--- Q20: Attack Surface ---",
        *[
            f"  [{ae.priority}] {ae.target}: {ae.rationale}"
            for ae in attack_entries
        ],
        "",
        "--- Gaps ---",
        *([f"  {g}" for g in gaps] if gaps else ["  None, all questions answered"]),
    ]
    save_raw(output_dir, "fingerprinting-questions", "\n".join(lines))

    _log("done")
    return result

# ── Q5: build async boundaries ─────────────────────────────────────────────
def build_async_boundaries(scans: list[_FileScan]) -> list[AsyncBoundary]:
    """Q5: Identify async boundaries from scan results."""
    groups: dict[str, list[str]] = {
        "withdrawal-queue": [],
        "bridge-message": [],
        "epoch-settlement": [],
        "governance-proposal": [],
        "vesting-cliff": [],
        "two-step-ownership": [],
    }

    for s in scans:
        if s.async_withdrawal:
            groups["withdrawal-queue"].append(s.path)
        if s.async_bridge:
            groups["bridge-message"].append(s.path)
        if s.async_epoch:
            groups["epoch-settlement"].append(s.path)
        if s.async_governance:
            groups["governance-proposal"].append(s.path)
        if s.async_vesting:
            groups["vesting-cliff"].append(s.path)
        if s.async_two_step:
            groups["two-step-ownership"].append(s.path)

    return [
        AsyncBoundary(pattern=pat, files=_unique(files))
        for pat, files in groups.items()
        if files
    ]
