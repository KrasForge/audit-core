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
        r"Verifier|IVerifier|verify_?proof|snark|plonk|groth16|circom"
        r"|zk[_-]?proof|ZKP|merkle_?proof",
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
        r"ILendingPool|IPool|borrow|repay|liquidat|collateral|healthFactor"
        r"|CDP|debtToken|aToken|cToken|comptroller",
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

# Maps protocol type → priority attacker objective IDs (from docs/0.3)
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


def _log(msg: str) -> None:
    log(PHASE, msg)


def detect_protocol_type(repo: Path, scope: dict) -> str:
    """Detect protocol type from Solidity/Rust source code patterns."""
    framework = scope.get("target", {}).get("framework", "")
    in_scope = scope.get("inScope", [])

    # If there are in-scope files, only scan those; otherwise scan common dirs
    if in_scope:
        files = [repo / f for f in in_scope]
    else:
        files = []
        for d in ("src", "contracts", "solidity", "protocol"):
            src = repo / d
            if not src.is_dir():
                continue
            if framework == "soroban":
                files.extend(sorted(src.rglob("*.rs")))
            else:
                files.extend(sorted(src.rglob("*.sol")))

    # Count matches per protocol type
    hits: dict[str, int] = {}
    for f in files:
        p = Path(f) if not isinstance(f, Path) else f
        if not p.is_file():
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ptype, pat in _PROTOCOL_PATTERNS:
            matches = pat.findall(text)
            if matches:
                hits[ptype] = hits.get(ptype, 0) + len(matches)

    if not hits:
        return ""

    # Return the type with the most matches
    return max(hits, key=hits.get)  # type: ignore[arg-type]


def map_priority_objectives(protocol_type: str) -> list[int]:
    """Map protocol type to priority attacker objectives."""
    return list(_OBJECTIVE_MAP.get(protocol_type, []))


def detect_selection_criteria(repo: Path, scope: dict) -> SelectionCriteria:
    """Pre-fill selection criteria from scope.json data."""
    criteria = SelectionCriteria()

    # Check if previous audits are available
    prev_audits = scope.get("previousAudits", [])
    criteria.previousAuditsAvailable = len(prev_audits) > 0

    # Detect ZK/math-heavy from protocol type detection
    files: list[Path] = []
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if not src.is_dir():
            continue
        files.extend(src.rglob("*.sol"))
        files.extend(src.rglob("*.rs"))

    zk_pat = re.compile(
        r"Verifier|snark|plonk|groth16|circom|zk[_-]?proof"
        r"|FixedPoint|WAD|RAY|mulDiv|PRBMath|SignedMath|FullMath",
        re.IGNORECASE,
    )
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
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

    _log("done")
    return profile
