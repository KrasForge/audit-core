"""
Phase 1.4 — The 20 Fingerprinting Questions

Synthesis layer that consolidates data from all prior passes (1.2.x, 1.3.x)
and answers 20 structured questions.  Populates or enriches:

  - ``fingerprint.json``    — Q1 category, Q6 compositionModel,
                              Q7 upgradeModel, Q10 unusualPatterns
  - ``actors.json``         — Q3 trustBoundaries, Q9 authModel
  - ``value-flow.json``     — Q2 valueCustody, Q8 accountingModel,
                              Q11 tokenSurface, Q12 mevExposure,
                              Q15 roundingStrategy, Q19 economicParams
  - ``attack-surface.json`` — Q4 dependencies, Q5 asyncBoundaries,
                              Q13 lifecycle, Q14 timingDeps,
                              Q16 invariants, Q17 errorHandling,
                              Q18 encodingRisks, Q20 attackSurface

Questions whose data was already captured by prior passes are validated
(gaps flagged).  New patterns for Q5, Q13, Q14, Q16–Q18, Q20 are scanned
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
    TimingDependency,
)
from audit_core.runner import log, save_raw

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


def _collect_source_files(repo: Path) -> list[Path]:
    """Collect source .sol files, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    source_files: list[Path] = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(f.is_relative_to(d) for d in dep_dirs):
            continue
        if any(f.is_relative_to(d) for d in test_dirs):
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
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
LIFECYCLE_MIGRATION = re.compile(
    r"\b(migrate|migration|deprecated|shutdown|emergencyShutdown"
    r"|emergencyWithdraw|emergencyExit)\b",
    re.MULTILINE,
)
LIFECYCLE_STATE_VAR = re.compile(
    r"\benum\s+\w*[Ss]tat(?:e|us)\w*\s*\{([^}]+)\}",
    re.MULTILINE,
)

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
ERROR_EMPTY_CATCH = re.compile(
    r"catch\s*\(\s*\)\s*\{",
    re.MULTILINE,
)
ERROR_FALLBACK = re.compile(
    r"\b(fallback|receive)\s*\(",
    re.MULTILINE,
)

# Q18: Data encoding & parsing
ENCODING_DECODE = re.compile(
    r"abi\.decode\s*\(", re.MULTILINE,
)
ENCODING_ENCODE_PACKED = re.compile(
    r"abi\.encodePacked\s*\(", re.MULTILINE,
)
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
ENCODING_MULTICALL = re.compile(
    r"\b(multicall|Multicall|delegatecall\s*\(|batch\s*\()\b",
    re.MULTILINE,
)


# ── per-file scan ───────────────────────────────────────────────────────────

@dataclass
class _FileScan:
    path: str = ""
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
    state_enums: list[str] = field(default_factory=list)
    # Q14
    has_timestamp: bool = False
    has_block_number: bool = False
    deadline_vars: list[str] = field(default_factory=list)
    cooldown_vars: list[str] = field(default_factory=list)
    interest_accrual: list[str] = field(default_factory=list)
    oracle_staleness: list[str] = field(default_factory=list)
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
    # Q18
    abi_decode: int = 0
    encode_packed: int = 0
    calldata_slice: int = 0
    has_merkle: bool = False
    has_eip712: bool = False
    has_multicall: bool = False
    # complexity (for Q20)
    line_count: int = 0
    external_calls: int = 0


def _scan_file(path: Path, rel: str) -> _FileScan:
    """Scan a Solidity file for patterns related to Q5, Q13–Q18, Q20."""
    result = _FileScan(path=rel)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return result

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
    result.has_migration = bool(LIFECYCLE_MIGRATION.search(text))
    for m in LIFECYCLE_STATE_VAR.finditer(text):
        states = [s.strip() for s in m.group(1).split(",") if s.strip()]
        result.state_enums.extend(states)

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
    for m in ERROR_FALLBACK.finditer(text):
        fn = m.group(1)
        if fn == "fallback":
            result.has_fallback = True
        elif fn == "receive":
            result.has_receive = True

    # Q18: Encoding
    result.abi_decode = len(ENCODING_DECODE.findall(text))
    result.encode_packed = len(ENCODING_ENCODE_PACKED.findall(text))
    result.calldata_slice = len(ENCODING_CALLDATA_SLICE.findall(text))
    result.has_merkle = bool(ENCODING_MERKLE.search(text))
    result.has_eip712 = bool(ENCODING_EIP712.search(text))
    result.has_multicall = bool(ENCODING_MULTICALL.search(text))

    # Complexity for Q20
    result.external_calls = len(
        re.findall(r"\.(call|delegatecall|staticcall|transfer|send)\s*[\({]", text)
    )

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


# ── Q13: build lifecycle ───────────────────────────────────────────────────

def build_lifecycle(scans: list[_FileScan]) -> list[LifecycleState]:
    """Q13: Map lifecycle states from scan results."""
    states: list[LifecycleState] = []

    # State enums found
    enum_files: dict[str, list[str]] = {}
    for s in scans:
        for st in s.state_enums:
            enum_files.setdefault(st, []).append(s.path)
    for st_name, files in enum_files.items():
        states.append(LifecycleState(
            state=st_name,
            entryFunctions=_unique(files),
        ))

    # Implicit states
    pause_files = [s.path for s in scans if s.has_pause]
    if pause_files:
        states.append(LifecycleState(
            state="Paused",
            entryFunctions=["pause()"],
            exitFunctions=["unpause()"],
        ))

    init_files = [s.path for s in scans if s.has_init]
    if init_files:
        states.append(LifecycleState(
            state="Uninitialized → Initialized",
            entryFunctions=["initialize()"],
        ))

    migration_files = [s.path for s in scans if s.has_migration]
    if migration_files:
        states.append(LifecycleState(
            state="Emergency/Migration",
            entryFunctions=_unique(migration_files),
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
) -> list[str]:
    """Q16: Derive plausible core invariants from code patterns."""
    invs: list[str] = []

    # Solvency
    has_total_assets = any("totalAssets" in s.solvency_vars for s in scans)
    has_total_debt = any(
        "totalDebt" in s.solvency_vars or "totalBorrowed" in s.solvency_vars
        for s in scans
    )
    has_total_supply = any("totalSupply" in s.solvency_vars for s in scans)

    if has_total_assets and has_total_debt:
        invs.append("totalAssets() >= totalDebt() (protocol solvency)")
    if has_total_assets and has_total_supply:
        invs.append(
            "sum(balanceOf[i]) * sharePrice <= totalAssets "
            "(no claims exceed backing)"
        )
    if has_total_supply:
        invs.append("totalSupply == sum(balanceOf[i]) for all i")

    # Share round-trip
    has_roundtrip = any(s.share_roundtrip for s in scans)
    if has_roundtrip:
        invs.append(
            "convertToShares(convertToAssets(shares)) <= shares "
            "(round-trip does not create value)"
        )
        invs.append(
            "convertToAssets(convertToShares(assets)) <= assets "
            "(round-trip does not create value)"
        )

    # ERC-4626
    accounting = value_flow.get("accountingModel", "")
    if "4626" in accounting or "vault" in accounting.lower():
        invs.append(
            "totalSupply == 0 ↔ totalAssets == 0 "
            "(shares exist iff assets exist)"
        )

    # Upgrade
    upgrade = fingerprint.get("upgradeModel", "")
    if upgrade and upgrade != "immutable":
        invs.append("upgrade preserves all user balances")

    # Pause
    has_pause = any(s.has_pause for s in scans)
    if has_pause:
        invs.append("paused protocol cannot accept new deposits")
        invs.append("emergency withdrawal always works (even when paused)")

    return invs


# ── Q17: build error handling ──────────────────────────────────────────────

def build_error_handling(scans: list[_FileScan]) -> list[ErrorHandlingIssue]:
    """Q17: Identify error handling patterns from scan results."""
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
            pattern="low-level calls (.call/.delegatecall/.staticcall)",
            files=_unique(low_level_files),
        ))

    unchecked_files = [s.path for s in scans if s.unchecked_returns > 0]
    if unchecked_files:
        issues.append(ErrorHandlingIssue(
            pattern="unchecked .transfer/.send return values",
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

    no_receive_files = [
        s.path for s in scans
        if not s.has_receive and s.external_calls > 0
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

    packed_files = [s.path for s in scans if s.encode_packed > 0]
    if packed_files:
        risks.append(EncodingRisk(
            pattern="abi.encodePacked (hash collision risk with dynamic types)",
            files=_unique(packed_files),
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

def build_attack_surface_summary(
    scans: list[_FileScan],
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
) -> list[AttackSurfaceEntry]:
    """Q20: Synthesize prioritized attack surface from all available data."""
    entries: list[AttackSurfaceEntry] = []

    # Highest-complexity files (line count + external calls)
    complex_files = sorted(
        scans,
        key=lambda s: s.line_count + s.external_calls * 50,
        reverse=True,
    )
    for s in complex_files[:5]:
        if s.line_count > 50 or s.external_calls > 0:
            entries.append(AttackSurfaceEntry(
                target=s.path,
                priority="high" if s.external_calls > 2 else "medium",
                rationale=(
                    f"{s.line_count} lines, {s.external_calls} external calls"
                ),
            ))

    # Files with error-handling concerns
    error_files = [
        s for s in scans
        if s.empty_catches > 0 or s.low_level_calls > 2
    ]
    for s in error_files[:3]:
        entry = AttackSurfaceEntry(
            target=s.path,
            priority="high",
            rationale="error-handling complexity (empty catches or many low-level calls)",
        )
        if entry.target not in {e.target for e in entries}:
            entries.append(entry)

    # Files with encoding risks
    encoding_files = [
        s for s in scans
        if s.encode_packed > 0 or s.calldata_slice > 0 or s.has_multicall
    ]
    for s in encoding_files[:3]:
        entry = AttackSurfaceEntry(
            target=s.path,
            priority="medium",
            rationale="encoding/parsing complexity",
        )
        if entry.target not in {e.target for e in entries}:
            entries.append(entry)

    # Value-moving files (from value-flow data)
    custody = value_flow.get("valueCustody", {})
    direct = custody.get("direct", [])
    for path in direct[:3]:
        entry = AttackSurfaceEntry(
            target=path,
            priority="high",
            rationale="holds tokens directly (balanceOf(address(this)))",
        )
        if entry.target not in {e.target for e in entries}:
            entries.append(entry)

    # Trust boundary crossings (from actors data)
    boundaries = actors.get("trustBoundaries", [])
    if boundaries:
        entries.append(AttackSurfaceEntry(
            target="trust-boundaries",
            priority="high",
            rationale=f"{len(boundaries)} trust boundary crossings identified",
        ))

    # Unusual patterns (from fingerprint)
    unusual = fingerprint.get("unusualPatterns", [])
    if unusual:
        entries.append(AttackSurfaceEntry(
            target="unusual-patterns",
            priority="medium",
            rationale=f"{len(unusual)} unusual patterns flagged",
        ))

    # Untested paths (from fingerprint test scan)
    test_scan = fingerprint.get("testScan", {})
    untested = test_scan.get("untestedPaths", [])
    if untested:
        for path in untested[:3]:
            entry = AttackSurfaceEntry(
                target=path,
                priority="medium",
                rationale="zero test coverage",
            )
            if entry.target not in {e.target for e in entries}:
                entries.append(entry)

    return entries[:15]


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

    # Q2: value custody
    custody = value_flow.get("valueCustody", {})
    if not custody.get("direct") and not custody.get("external"):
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

    # Q8: accounting model
    if not value_flow.get("accountingModel"):
        gaps.append("Q8: accounting model not set")

    # Q9: auth model
    if not actors.get("authModel"):
        gaps.append("Q9: auth model not set")

    # Q10: unusual patterns
    if not fingerprint.get("unusualPatterns"):
        gaps.append("Q10: no unusual patterns flagged — look harder")

    # Q11: token surface
    ts = value_flow.get("tokenSurface", {})
    if not ts.get("erc20s") and not ts.get("nativeEth"):
        gaps.append("Q11: no token interaction surface identified")

    # Q12: MEV exposure
    mev = value_flow.get("mevExposure", {})
    if (
        not mev.get("sandwichTargets")
        and not mev.get("frontrunTargets")
        and not mev.get("backrunTargets")
    ):
        gaps.append("Q12: no MEV exposure identified — verify if correct")

    # Q15: rounding
    rs = value_flow.get("roundingStrategy", {})
    if not rs.get("direction"):
        gaps.append("Q15: rounding direction strategy not identified")

    # Q19: economic params
    ep = value_flow.get("economicParams", {})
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
    custody = value_flow.get("valueCustody", {})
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
    ts = value_flow.get("tokenSurface", {})
    if ts.get("erc20s") or ts.get("nativeEth"):
        count += 1
    # Q12
    mev = value_flow.get("mevExposure", {})
    if mev.get("sandwichTargets") or mev.get("frontrunTargets"):
        count += 1
    # Q13
    if attack_surface.lifecycle:
        count += 1
    # Q14
    if attack_surface.timingDeps:
        count += 1
    # Q15
    rs = value_flow.get("roundingStrategy", {})
    if rs.get("direction"):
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
    ep = value_flow.get("economicParams", {})
    if ep.get("feeRates") or ep.get("hardcodedConstants"):
        count += 1
    # Q20
    if attack_surface.attackSurface:
        count += 1

    return count


# ── orchestrator ────────────────────────────────────────────────────────────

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

    # Collect and scan source files
    source_files = _collect_source_files(repo)
    _log(f"scanning {len(source_files)} source files")
    scans = [_scan_file(f, str(f.relative_to(repo))) for f in source_files]

    # Q4: Dependencies (copy from fingerprint)
    fp_deps = fingerprint.get("dependencies", [])
    dependencies = [
        Dependency(
            name=d.get("name", ""),
            type=d.get("type", ""),
            files=d.get("files", []),
            bugFamilies=d.get("bugFamilies", []),
        )
        for d in fp_deps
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

    # Q16: Core invariants
    invariants = derive_invariants(scans, fingerprint, value_flow)
    _log(f"Q16: {len(invariants)} derived invariants")

    # Q17: Error handling
    error_handling = build_error_handling(scans)
    _log(f"Q17: {len(error_handling)} error handling patterns")

    # Q18: Encoding risks
    encoding_risks = build_encoding_risks(scans)
    _log(f"Q18: {len(encoding_risks)} encoding risk patterns")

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
        attackSurface=attack_entries,
    )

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
        "=== Phase 1.4 — Fingerprinting Questions Summary ===",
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
        *([f"  {g}" for g in gaps] if gaps else ["  None — all questions answered"]),
    ]
    save_raw(output_dir, "fingerprinting-questions", "\n".join(lines))

    _log("done")
    return result
