"""
Phase 0.3 — Target Profile

Auto-populate target-profile.json by:
 - Detecting protocol type from source code patterns
 - Mapping protocol type to priority attacker objectives
 - Pre-filling selection criteria from scope.json data
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import SelectionCriteria, TargetProfile
from audit_core.runner import log

PHASE = "0.3"

# ── protocol-type detection patterns ───────────────────────────────────────

_PROTOCOL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("bridge", re.compile(
        r"IBridge|CrossChain|BridgeAdapter|MessageBridge|LayerZero|Hyperlane"
        r"|IMailbox|sendMessage|receiveMessage|relayMessage",
        re.IGNORECASE,
    )),
    ("zk", re.compile(
        # ``merkle_?proof`` used to sit in this alternation, so any contract
        # importing OpenZeppelin's ubiquitous ``MerkleProof`` library — a stock
        # airdrop/allowlist distributor — classified as ``zk`` and got the
        # proof-system attacker objectives. A Merkle inclusion proof is not a ZK
        # proof; it now only *corroborates* zk via ``_ZK_MERKLE_PATTERN`` below,
        # in a file that already carries a genuine proof-system signal (#2877).
        r"Verifier|IVerifier|verify_?proof|snark|plonk|groth16|circom"
        r"|zk[_-]?proof|ZKP",
        re.IGNORECASE,
    )),
    ("yield-tokenization", re.compile(
        r"PrincipalToken|IPPrincipalToken|StandardizedYield|IStandardizedYield"
        r"|ERC5115|ERC-5115|IPMarket|IPYieldToken|pyIndex|\bpendle\b",
        re.IGNORECASE,
    )),
    ("vault", re.compile(
        r"ERC4626|ERC-4626|IERC4626|convertToShares|convertToAssets"
        r"|totalAssets|maxDeposit|maxWithdraw|previewDeposit|previewRedeem",
        re.IGNORECASE,
    )),
    ("lending", re.compile(
        # ``IPool(?!Manager)`` so Aave's ``IPool``/``IPoolAddressesProvider``
        # still hit, but Uniswap-v4 ``IPoolManager`` (an AMM, matched below)
        # does not spuriously accrue lending hits.
        r"ILendingPool|IPool(?!Manager)|borrow|repay|liquidat|collateral"
        r"|healthFactor|CDP|debtToken|aToken|cToken|comptroller",
        re.IGNORECASE,
    )),
    ("aggregator-router", re.compile(
        # DEX aggregators / swap routers — bug class 31 (approval-exposure /
        # arbitrary-call). 1inch, 0x, Paraswap, Odos, Uniswap Universal Router,
        # Permit2-pull routers. Placed before "amm" so a router that also emits a
        # bare swap( wins the tie on the more specific classification.
        r"AggregationRouter|IAggregationRouter|IAggregationExecutor|AugustusSwapper"
        r"|UniversalRouter|transformERC20|IZeroEx|unoswap|clipperSwap|SwapDescription"
        r"|permitWitnessTransferFrom|IAllowanceTransfer|ISignatureTransfer"
        r"|approvedTarget|allowedSelector",
        re.IGNORECASE,
    )),
    ("prediction-market", re.compile(
        # Prediction markets / Gnosis conditional-token forks — bug class 33.
        # Polymarket, Azuro, Zeitgeist, Omen: split/merge/redeem, payout vectors,
        # index-set partitions, FPMM/LMSR market makers.
        r"ConditionalTokens|IConditionalTokens|splitPosition|mergePositions"
        r"|redeemPositions|reportPayouts|prepareCondition|payoutNumerators"
        r"|payoutDenominator|outcomeSlotCount|conditionId|collectionId"
        r"|FixedProductMarketMaker|indexSet",
        re.IGNORECASE,
    )),
    ("amm", re.compile(
        r"UniswapV[234]|ISwapRouter|IPoolManager|beforeSwap|afterSwap"
        r"|getAmountOut|swap\(|addLiquidity|removeLiquidity|IHook",
        re.IGNORECASE,
    )),
    ("governance", re.compile(
        r"IGovernor|GovernorBravo|propose\(|castVote|queue\(|TimelockController"
        r"|votingDelay|votingPeriod|quorum",
        re.IGNORECASE,
    )),
    ("upgradeable", re.compile(
        r"UUPSUpgradeable|TransparentUpgradeableProxy|ProxyAdmin"
        r"|BeaconProxy|DiamondCut|IDiamondCut|_authorizeUpgrade",
        re.IGNORECASE,
    )),
]

# Merkle-inclusion-proof mentions: a ZK corroborator, never a zk signal on its
# own. Counted only for a file whose text already matched the ``zk`` pattern, so
# a real proof system that merkleises its public inputs keeps the extra weight
# while a plain Merkle airdrop contributes zero zk hits (#2877).
_ZK_MERKLE_PATTERN = re.compile(r"merkle_?proof", re.IGNORECASE)

# Maps protocol type → priority attacker objective IDs (from docs/0.3).
# ``new-deployment`` has no detection pattern, so it is never emitted by
# ``detect_protocol_type``; it stays here as a valid target for the explicit
# ``run_target_profile(protocol_type=...)`` override (#1749).
_OBJECTIVE_MAP: dict[str, list[int]] = {
    "vault":        [1, 5, 6, 7],
    "yield-tokenization": [1, 3, 5, 7],
    "lending":      [1, 5, 6, 11],
    "bridge":       [1, 2, 3, 11],
    "amm":          [1, 3, 7, 9],
    "aggregator-router": [1, 4, 7, 9],
    "prediction-market": [1, 3, 5, 6],
    "governance":   [4, 6, 7, 8],
    "upgradeable":  [4, 8, 12],
    "zk":           [1, 5, 9, 11],
    "new-deployment": [8, 10, 12],
}

# Source dirs to fall back on when scope declares no explicit ``inScope`` list.
_SOURCE_DIRS: tuple[str, ...] = ("src", "contracts", "solidity", "protocol")

# Source-file extensions to glob in the fallback, keyed by target framework —
# mirrors ``effort_estimation._EXT_BY_FRAMEWORK`` so a non-Solidity target
# (Rust/Vyper/Cairo/Move/Sway/…) isn't scanned blind for ``*.sol`` only, which
# left every non-``soroban`` Rust ecosystem resolving zero files (#1749).
# Solidity is the default.
_EXT_BY_FRAMEWORK: dict[str, tuple[str, ...]] = {
    "soroban": ("*.rs",),
    "solana": ("*.rs",),
    "anchor": ("*.rs",),
    "stylus": ("*.rs",),
    "ink": ("*.rs",),
    "cosmwasm": ("*.rs",),
    "near": ("*.rs",),
    "vyper": ("*.vy",),
    "cairo": ("*.cairo",),
    "starknet": ("*.cairo",),
    "move": ("*.move",),
    "aptos": ("*.move",),
    "sui": ("*.move",),
    "sway": ("*.sw",),
    "fuel": ("*.sw",),
    "ton": ("*.fc", "*.func", "*.tact"),
    "cardano": ("*.ak",),
    "aiken": ("*.ak",),
}
_DEFAULT_SOURCE_EXTS: tuple[str, ...] = ("*.sol",)

# Cap per-file reads so a hostile/oversized ``inScope`` entry (a giant blob, or a
# symlink to something like /dev/zero) can't trigger an unbounded read — contents
# are only regex-counted, so a bounded prefix is enough to classify (#1749).
_MAX_READ_BYTES = 5_000_000


def _log(msg: str) -> None:
    log(PHASE, msg)


def _dict(value: object) -> dict:
    """Return ``value`` if it's a dict, else ``{}``.

    Upstream scope.json is untrusted: a key can be present-but-``null`` or hold a
    scalar, so ``d.get(k, {})`` is not enough — it returns the ``None``/scalar and
    the next ``.get`` throws. Guarding here keeps detection degrading gracefully
    instead of aborting the whole tool (#1749).
    """
    return value if isinstance(value, dict) else {}


def _is_blank(value: object) -> bool:
    """True when ``value`` carries no content, recursing into containers.

    Used to tell a *real* scope.json entry from the all-empty placeholder the
    shipped template ships (``audit-core init`` copies it verbatim), so a
    placeholder can't be counted as data (#2872). ``None`` and whitespace-only
    strings are blank; a container is blank when every element is; any other
    scalar (number, bool) counts as content.
    """
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, dict):
        return all(_is_blank(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return all(_is_blank(v) for v in value)
    return False


def _source_exts(scope: dict) -> tuple[str, ...]:
    """Glob extensions for the scope's target framework (Solidity by default)."""
    framework = str(_dict(scope.get("target")).get("framework", "")).lower()
    return _EXT_BY_FRAMEWORK.get(framework, _DEFAULT_SOURCE_EXTS)


def _read_capped(path: Path) -> str | None:
    """Read up to ``_MAX_READ_BYTES`` chars of ``path``; ``None`` on OSError."""
    try:
        with path.open("r", errors="replace") as fh:
            return fh.read(_MAX_READ_BYTES)
    except OSError:
        return None


def _resolve_source_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the source files to scan, respecting ``inScope``.

    With an explicit ``inScope`` list only those entries are scanned — so an
    out-of-scope math lib/mock can't skew detection (#1749); otherwise the common
    source dirs are globbed for the framework's extensions. Untrusted entries are
    filtered: non-string items are dropped, and entries that resolve *outside* the
    repo — an absolute path (``repo / "/etc/passwd" == "/etc/passwd"``) or a ``..``
    traversal — are skipped rather than read (#1749). A directory entry is expanded
    to the source files under it instead of being silently dropped by the later
    ``is_file()`` gate.
    """
    exts = _source_exts(scope)
    in_scope = scope.get("inScope")
    if isinstance(in_scope, list) and in_scope:
        repo_root = repo.resolve()
        files: list[Path] = []
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
            candidate = repo / entry
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue  # absolute path or ../ traversal escapes the repo
            if resolved.is_dir():
                for ext in exts:
                    files.extend(sorted(resolved.rglob(ext)))
            else:
                files.append(candidate)
        return files

    files = []
    for d in _SOURCE_DIRS:
        src = repo / d
        if not src.is_dir():
            continue
        for ext in exts:
            files.extend(sorted(src.rglob(ext)))
    return files


def detect_protocol_type(repo: Path, scope: dict) -> str:
    """Detect protocol type from Solidity/Rust source code patterns."""
    scope = _dict(scope)
    files = _resolve_source_files(repo, scope)

    # Count matches per protocol type
    hits: dict[str, int] = {}
    for p in files:
        if not p.is_file():
            continue
        text = _read_capped(p)
        if text is None:
            continue
        per_file: dict[str, int] = {}
        for ptype, pat in _PROTOCOL_PATTERNS:
            matches = pat.findall(text)
            if matches:
                per_file[ptype] = len(matches)
        # Merkle-proof mentions only add weight to a file that independently
        # looks like a proof system; on their own they are not a zk signal, so a
        # MerkleProof airdrop no longer outvotes the real classification (#2877).
        if "zk" in per_file:
            per_file["zk"] += len(_ZK_MERKLE_PATTERN.findall(text))
        for ptype, count in per_file.items():
            hits[ptype] = hits.get(ptype, 0) + count

    if not hits:
        return ""

    # Return the type with the most matches
    return max(hits, key=hits.get)  # type: ignore[arg-type]


def map_priority_objectives(protocol_type: str) -> list[int]:
    """Map protocol type to priority attacker objectives."""
    return list(_OBJECTIVE_MAP.get(protocol_type, []))


def detect_selection_criteria(repo: Path, scope: dict) -> SelectionCriteria:
    """Pre-fill selection criteria from scope.json data."""
    scope = _dict(scope)
    criteria = SelectionCriteria()

    # Check if previous audits are available. ``previousAudits`` is untrusted:
    # guard non-list shapes (null / scalar) so ``len(None)`` can't crash and a
    # bare scalar isn't mistaken for a non-empty list (#1749). Length alone was
    # not enough either — the shipped scope.json template carries one all-blank
    # placeholder audit, so a freshly-``init``ed engagement with zero audits read
    # as ``previousAuditsAvailable=True`` and earned the 0.8x prior-audits
    # reducing factor in the effort estimate. Only entries that actually carry
    # content count (#2872).
    prev_audits = scope.get("previousAudits", [])
    criteria.previousAuditsAvailable = isinstance(prev_audits, list) and any(
        not _is_blank(entry) for entry in prev_audits
    )

    # Detect ZK/math-heavy over the *same* files protocol detection scans —
    # respecting ``inScope`` so an out-of-scope math lib/mock can't force a false
    # ``zkOrMathHeavy`` (which doubles the effort estimate downstream, #1749).
    files = _resolve_source_files(repo, scope)
    zk_pat = re.compile(
        r"Verifier|snark|plonk|groth16|circom|zk[_-]?proof"
        # WAD/RAY are short all-caps fixed-point unit names; anchor them on word
        # boundaries so the ``ray`` inside the ubiquitous word ``array`` (and
        # ``wad`` inside e.g. ``downward``) can't force a false ``zkOrMathHeavy``
        # — which doubles the effort estimate downstream.
        r"|FixedPoint|\bWAD\b|\bRAY\b|mulDiv|PRBMath|SignedMath|FullMath",
        re.IGNORECASE,
    )
    for f in files:
        if not f.is_file():
            continue
        text = _read_capped(f)
        if text is None:
            continue
        if zk_pat.search(text):
            criteria.zkOrMathHeavy = True
            break

    return criteria


# ── orchestrator ────────────────────────────────────────────────────────────


def run_target_profile(
    repo: Path,
    scope: dict,
    *,
    protocol_type: str = "",
    output_dir: Path | None = None,
) -> TargetProfile:
    """Build a target-profile.json from repo analysis and scope.json.

    Parameters
    ----------
    repo:
        Path to the target repository.
    scope:
        Parsed scope.json dict (from Phase 0.1).
    protocol_type:
        Override auto-detected protocol type (e.g. "vault", "lending").
    output_dir:
        If set, phase working directory for raw output.
    """
    _log("starting target profile generation")
    profile = TargetProfile()

    # 1. Detect or use provided protocol type
    if protocol_type:
        profile.protocolType = protocol_type
        _log(f"protocol type (override): {protocol_type}")
    else:
        detected = detect_protocol_type(repo, scope)
        profile.protocolType = detected
        if detected:
            _log(f"protocol type (detected): {detected}")
        else:
            _log("protocol type: could not auto-detect")

    # 2. Map to priority attacker objectives
    if profile.protocolType:
        profile.priorityObjectives = [
            str(obj) for obj in map_priority_objectives(profile.protocolType)
        ]
        _log(f"priority objectives: {profile.priorityObjectives}")

    # 3. Pre-fill selection criteria
    profile.selection = detect_selection_criteria(repo, scope)
    _log(
        f"selection: zkOrMathHeavy={profile.selection.zkOrMathHeavy}, "
        f"previousAudits={profile.selection.previousAuditsAvailable}"
    )

    # profile.competitiveEdge and profile.notes are intentionally left at their
    # empty defaults here: they capture reviewer judgement (team edge, scoping
    # caveats) that is filled in manually / by the driving agent, not auto-derived
    # from source. They stay in the artifact schema for that later pass (#1749).

    _log("done")
    return profile
