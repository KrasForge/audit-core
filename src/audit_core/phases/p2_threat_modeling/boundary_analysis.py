"""
Phase 2.1.2 — Boundary Analysis

For each trust boundary, applies the boundary questionnaire to generate
risk clusters and top bug classes.

→ populates ``threat-model.json  riskClusters[]``, ``topBugClasses[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.jev import JevAnswer, Noul, Question
from audit_core.models import BugClass, RiskCluster, ThreatModel
from audit_core.phases.p2_threat_modeling.jev_support import (
    P2_NOUL_THRESHOLD,
    bodies,
    boundary_pairs,
    boundary_record,
    merge_suppressed,
    session,
    stamp,
)
from audit_core.runner import log, save_raw

PHASE = "2.1.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── DeFiHackLabs exploit category mapping ─────────────────────────────────

_DEFIHACKLABS_CATEGORIES: list[tuple[list[str], str, str]] = [
    # (boundary keywords, exploit category, evidence note)
    (["oracle", "price"], "price-manipulation", "DeFiHackLabs: flash-loan oracle manipulation PoCs"),
    (["reentr", "callback", "777", "1363", "721", "1155"], "reentrancy", "DeFiHackLabs: read-only and cross-function reentrancy PoCs"),
    (["proxy", "upgrade", "implementation"], "uninitialized-proxy", "DeFiHackLabs: uninitialized proxy and storage collision PoCs"),
    (["accounting", "deposit", "withdraw", "vault"], "donation-attack", "DeFiHackLabs: first-depositor and donation/inflation attack PoCs"),
    (["governance", "timelock", "vote"], "governance-attack", "DeFiHackLabs: governance manipulation PoCs"),
    (["signature", "permit", "nonce"], "signature-replay", "DeFiHackLabs: signature replay and permit abuse PoCs"),
    (["bridge", "cross-chain", "message"], "bridge-exploit", "DeFiHackLabs: cross-chain message replay PoCs"),
    (["liquidat"], "liquidation-exploit", "DeFiHackLabs: liquidation manipulation and bad-debt PoCs"),
    (["dex", "swap", "router"], "sandwich-attack", "DeFiHackLabs: sandwich and MEV extraction PoCs"),
    (["emergency", "rescue", "sweep"], "privilege-escalation", "DeFiHackLabs: emergency function misuse PoCs"),
    (["flash", "flashloan", "borrow"], "flash-loan-manipulation", "DeFiHackLabs: flash loan state manipulation PoCs"),
    (["transient", "tstore", "tload"], "transient-storage-misuse", "DeFiHackLabs: transient storage reentrancy PoCs"),
    (["create2", "metamorphic", "factory"], "metamorphic-deploy", "DeFiHackLabs: CREATE2 address collision and metamorphic contract PoCs"),
]


def _match_defihacklabs(boundary_name: str) -> list[tuple[str, str]]:
    """Return (exploit_category, evidence_note) for matching DeFiHackLabs patterns."""
    matches: list[tuple[str, str]] = []
    name_lower = boundary_name.lower()
    for keywords, category, note in _DEFIHACKLABS_CATEGORIES:
        if any(kw in name_lower for kw in keywords):
            matches.append((category, note))
    return matches


# ── SWC Registry weakness classification ──────────────────────────────────

_SWC_MAPPING: dict[str, tuple[str, str]] = {
    # bug_class → (SWC ID, SWC title)
    "reentrancy": ("SWC-107", "Reentrancy"),
    "access-control-bypass": ("SWC-100", "Function Default Visibility"),
    "emergency-misuse": ("SWC-106", "Unprotected SELFDESTRUCT Instruction"),
    "composability": ("SWC-112", "Delegatecall to Untrusted Callee"),
    "liveness": ("SWC-113", "DoS with Failed Call"),
    "mev-extraction": ("SWC-114", "Transaction Order Dependence"),
    "temporal-manipulation": ("SWC-116", "Block values as a proxy for time"),
    "price-manipulation": ("SWC-120", "Weak Sources of Randomness from Chain Attributes"),
    "upgrade-safety": ("SWC-124", "Write to Arbitrary Storage Location"),
    "accounting": ("SWC-101", "Integer Overflow and Underflow"),
    "signature-replay": ("SWC-117", "Signature Malleability"),
    "token-behaviour": ("SWC-130", "Token Standard Non-Compliance"),
    "liquidation-manipulation": ("SWC-105", "Unprotected Ether Withdrawal"),
    "governance-attack": ("SWC-115", "Authorization through tx.origin"),
    "external-dependency": ("SWC-110", "Assert Violation"),
    "transient-storage-misuse": ("SWC-107", "Reentrancy"),
    "metamorphic-deploy": ("SWC-124", "Write to Arbitrary Storage Location"),
    "flash-loan-manipulation": ("SWC-120", "Weak Sources of Randomness from Chain Attributes"),
    "read-only-reentrancy": ("SWC-107", "Reentrancy"),
    "dos-griefing": ("SWC-113", "DoS with Failed Call"),
}


def _classify_swc(bug_class: str) -> tuple[str, str] | None:
    """Return (SWC ID, SWC title) for a given bug class."""
    return _SWC_MAPPING.get(bug_class)


# ── risk-detection heuristics ──────────────────────────────────────────────

_BOUNDARY_RISK_PATTERNS: list[tuple[list[str], str, str, str]] = [
    # (boundary-name keywords, risk-cluster name, description, bug class)
    (
        ["oracle"],
        "Oracle manipulation",
        "Price data crossing trust boundary can be stale or manipulated",
        "price-manipulation",
    ),
    (
        ["multi-oracle", "fallback oracle", "deviation"],
        "Multi-oracle inconsistency",
        "Multiple oracle feeds without deviation check allow price divergence exploitation",
        "price-manipulation",
    ),
    (
        ["decimal mismatch", "oracle decimal", "1e8", "1e18"],
        "Oracle decimal mismatch",
        "Hardcoded decimals assumption may break with feeds returning different precision",
        "price-manipulation",
    ),
    (
        ["twap", "observe", "consult", "short window"],
        "TWAP manipulation",
        "Short TWAP observation window is vulnerable to sustained multi-block manipulation",
        "price-manipulation",
    ),
    (
        ["answeredInRound", "round completeness", "roundId"],
        "Oracle round completeness",
        "Missing answeredInRound >= roundId check allows stale/incomplete round data",
        "price-manipulation",
    ),
    (
        ["proxy", "implementation", "upgrade"],
        "Upgrade safety",
        "Implementation change can introduce storage collision or re-initialisation",
        "upgrade-safety",
    ),
    (
        ["callback", "777", "1363", "721", "1155", "reentr"],
        "Reentrancy via token callback",
        "Token callback crosses boundary before caller state is settled",
        "reentrancy",
    ),
    (
        ["bridge", "message", "cross-chain"],
        "Cross-chain message replay",
        "Bridge messages may be replayed, reordered, or delayed",
        "replay",
    ),
    (
        ["keeper", "automation", "relayer"],
        "Liveness / censorship",
        "Automated boundary crossing depends on third-party liveness",
        "liveness",
    ),
    (
        ["governance", "timelock"],
        "Governance attack surface",
        "Governance parameter changes can affect economic assumptions",
        "governance-attack",
    ),
    (
        # Bare "user" was too broad — it tagged unrelated boundaries like
        # "User input ↔ panic/unwrap DoS" with an accounting cluster. (#1828)
        ["accounting", "deposit", "withdraw"],
        "Accounting manipulation",
        "User-facing value boundary susceptible to rounding, donation, or inflation",
        "accounting",
    ),
    (
        ["vault", "strategy", "position"],
        "Composability risk",
        "External position or strategy can change behaviour or become insolvent",
        "composability",
    ),
    (
        ["privileged", "admin", "owner", "multisig", "minter", "pauser"],
        "Access control bypass",
        "Privileged role boundary may have escalation or missing guards",
        "access-control-bypass",
    ),
    (
        ["role misconfiguration", "default_admin_role"],
        "Role misconfiguration",
        "Role-based access control may have DEFAULT_ADMIN_ROLE unassigned or misconfigured",
        "access-control-bypass",
    ),
    (
        ["timelock bypass", "delay may be set to 0"],
        "Timelock bypass",
        "Timelock delay can be set to zero, allowing immediate privileged execution",
        "governance-attack",
    ),
    (
        ["ecrecover", "address(0)"],
        "Signature zero-address bypass",
        "ecrecover returns address(0) on invalid signature; missing zero check allows forgery",
        "signature-replay",
    ),
    (
        ["async", "settlement", "queue", "epoch"],
        "Temporal boundary manipulation",
        "Epoch or settlement window can be exploited via timing",
        "temporal-manipulation",
    ),
    (
        ["dex", "swap", "router", "aggregator"],
        "MEV / sandwich exposure",
        "Swap boundary exposed to front-running and sandwich attacks",
        "mev-extraction",
    ),
    (
        ["useless deadline", "block.timestamp deadline", "type(uint256).max"],
        "Useless deadline",
        "Swap deadline set to block.timestamp or max uint always passes, offering no MEV protection",
        "mev-extraction",
    ),
    (
        ["block stuffing", "auction end", "hard deadline", "block number threshold"],
        "Block stuffing / censorship griefing",
        "Time-sensitive operation with hard deadline is vulnerable to block stuffing attack",
        "temporal-manipulation",
    ),
    (
        ["token", "erc20", "asset", "erc4626"],
        "Token behaviour mismatch",
        "Assumption about token interface (fee-on-transfer, rebasing, callbacks) violated",
        "token-behaviour",
    ),
    (
        ["pausable", "paused", "whenNotPaused"],
        "Pausable token risk",
        "Token can be paused, causing transfer reverts and locking user funds in protocol",
        "token-behaviour",
    ),
    (
        ["blocklist", "blacklist", "denylist", "frozen"],
        "Blocklist token risk",
        "Token blocklist can freeze addresses, causing transfer reverts and fund lockup",
        "token-behaviour",
    ),
    (
        ["upgradeable token", "token proxy", "implementation change"],
        "Upgradeable token risk",
        "Token implementation can change post-deployment, altering transfer behaviour",
        "token-behaviour",
    ),
    (
        ["multi-entry", "dual address", "legacy proxy token"],
        "Multi-entry-point token risk",
        "Token with multiple addresses can cause double-counting in balance tracking",
        "token-behaviour",
    ),
    (
        ["flash mint", "flashMint", "ERC3156", "maxFlashLoan"],
        "Flash-mintable token risk",
        "Token supply inflatable within a single tx breaks totalSupply-based invariants",
        "token-behaviour",
    ),
    (
        ["liquidat"],
        "Liquidation boundary",
        "Liquidation threshold crossing allows value extraction or griefing",
        "liquidation-manipulation",
    ),
    (
        ["signature", "nonce", "permit"],
        "Signature / replay boundary",
        "Signature-based auth path lacks nonce, deadline, or domain separation",
        "signature-replay",
    ),
    (
        ["emergency", "rescue", "sweep"],
        "Emergency function misuse",
        "Emergency boundary can be used to extract user funds",
        "emergency-misuse",
    ),
    (
        ["lending"],
        "Lending protocol dependency",
        "External lending boundary introduces bad-debt or liquidation cascade risk",
        "external-dependency",
    ),
    (
        ["transient", "tstore", "tload"],
        "Transient storage misuse",
        "Transient state persists within tx but not across: reentrancy via transient slots",
        "transient-storage-misuse",
    ),
    (
        ["create2", "factory", "metamorphic"],
        "Deterministic deploy exploitation",
        "CREATE2 address pre-computation enables front-running or code replacement",
        "metamorphic-deploy",
    ),
    (
        ["flash", "flashloan"],
        "Flash loan attack surface",
        "Single-tx manipulation of protocol-observable state via borrowed liquidity",
        "flash-loan-manipulation",
    ),
    (
        ["read-only", "readonly"],
        "Read-only reentrancy",
        "View functions report stale state mid-callback that composing protocols rely on",
        "read-only-reentrancy",
    ),
    (
        ["cross-contract", "cross-function", "composab"],
        "Cross-contract reentrancy",
        "Re-entry from Protocol B back into A via a different function during external call",
        "reentrancy",
    ),
    (
        ["dos", "grief", "unbounded", "gas limit"],
        "Denial of service / griefing",
        "Unbounded loops, reverting callbacks, or dust spam exhaust gas or block operations",
        "dos-griefing",
    ),
]


def _clusters_from_value_flow(value_flow: dict) -> list[RiskCluster]:
    """Derive risk clusters from value-flow data."""
    clusters: list[RiskCluster] = []

    custody = value_flow.get("valueCustody", {})
    if custody.get("external"):
        clusters.append(RiskCluster(
            name="External value custody",
            description="Protocol holds value in external positions: insolvency if external protocol fails",
            risks=["external position becomes insolvent", "external protocol pauses withdrawals"],
            relatedBoundaries=["Strategy / vault to external position"],
        ))

    mev = value_flow.get("mevExposure", {})
    if mev.get("sandwichTargets") or mev.get("frontrunTargets"):
        targets = (mev.get("sandwichTargets", []) + mev.get("frontrunTargets", []))
        clusters.append(RiskCluster(
            name="MEV extraction surface",
            description="Identified MEV targets at boundary crossings",
            risks=[f"MEV target: {t}" for t in targets[:10]],
            relatedBoundaries=["Protocol to external DEX"],
        ))

    if value_flow.get("feeExtractionPoints"):
        clusters.append(RiskCluster(
            name="Fee extraction boundary",
            description="Fee collection points that cross trust boundaries",
            risks=["fees can exceed principal", "fee accounting diverges from actual"],
            relatedBoundaries=["User to protocol accounting"],
        ))

    # The value-flow risk lists carry the real detector evidence (they were
    # previously ignored, so oracle/token/timing detectors never fired).
    oracle = value_flow.get("oracleRisks") or {}
    oracle_signals = [
        k for k in (
            "twapShortWindows", "decimalMismatches", "multiOracleNoDeviation",
            "roundCompletenessGaps", "timeStalenessGaps", "unvalidatedZeroPrice",
            "l2GracePeriodMissing",
        )
        if oracle.get(k)
    ]
    if oracle_signals:
        clusters.append(RiskCluster(
            name="Oracle price manipulation",
            description="Oracle reads without robust validation (TWAP window, "
                        "staleness, decimals, round completeness): price-"
                        "manipulation surface",
            risks=oracle_signals,
            relatedBoundaries=["Protocol to price oracle"],
        ))

    tokens = value_flow.get("tokenSurface") or {}
    token_signals = [
        k for k in (
            "feeOnTransfer", "rebasing", "pausableRisks", "blocklistRisks",
            "flashMintRisks", "upgradeableTokenRisks", "multiEntryPointRisks",
        )
        if tokens.get(k)
    ]
    if token_signals:
        clusters.append(RiskCluster(
            name="Non-standard token behaviour",
            description="Fee-on-transfer / rebasing / pausable / blocklist / "
                        "flash-mint tokens break naive transfer & accounting "
                        "assumptions",
            risks=token_signals,
            relatedBoundaries=["Protocol to external token"],
        ))

    mev_timing = [k for k in ("uselessDeadlines", "blockStuffingRisks") if mev.get(k)]
    if mev_timing:
        clusters.append(RiskCluster(
            name="Timing / deadline manipulation",
            description="Ineffective deadlines (block.timestamp / uint max) and "
                        "block-stuffing surfaces give no MEV/timing protection",
            risks=mev_timing,
            relatedBoundaries=["User to protocol swap"],
        ))

    return clusters


def _clusters_from_attack_surface(attack_surface: dict) -> list[RiskCluster]:
    """Derive risk clusters from attack surface data."""
    clusters: list[RiskCluster] = []

    for timing in attack_surface.get("timingDeps", []):
        pattern = timing.get("pattern", "")
        if pattern:
            clusters.append(RiskCluster(
                name=f"Timing dependency: {pattern}",
                description=f"Timing-sensitive boundary: {pattern}",
                risks=["stale data exploitation", "deadline manipulation"],
            ))

    # `encodingRisks` carries seven non-encoding families too (governance,
    # bridge, flash-loan, EVM, logic, info-disclosure, upgrade). Naming every
    # one of them an "Encoding risk" and attaching `calldata decoding mismatch`
    # / `type confusion` mislabelled a proxy or bridge finding as an ABI problem
    # and sent the review lane after the wrong bug class. Each family now gets
    # its own cluster name and risk vocabulary. (#2843)
    for enc in attack_surface.get("encodingRisks") or []:
        if not isinstance(enc, dict):
            continue
        pattern = enc.get("pattern", "")
        if not pattern:
            continue
        category = enc.get("category") or "encoding"
        label, risks = _RISK_FAMILIES.get(
            category, _RISK_FAMILIES["encoding"])
        clusters.append(RiskCluster(
            name=f"{label}: {pattern}",
            description=f"{label} boundary: {pattern}",
            risks=list(risks),
        ))

    return clusters


#: risk family → (cluster label, the risks that family actually carries). (#2843)
_RISK_FAMILIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "encoding": ("Encoding risk",
                 ("calldata decoding mismatch", "type confusion")),
    "governance": ("Governance risk",
                   ("proposal manipulation", "vote escrow abuse",
                    "timelock bypass")),
    "bridge": ("Bridge risk",
               ("cross-chain replay", "trusted-remote misconfiguration",
                "unhandled failed message")),
    "flash-loan": ("Flash-loan risk",
                   ("price manipulation", "atomic composability abuse")),
    "evm": ("EVM-level risk",
            ("low-level call failure", "assembly memory safety",
             "delegatecall context confusion")),
    "logic": ("Logic risk",
              ("state-machine error", "accounting error", "edge-case handling")),
    "info-disclosure": ("Information-disclosure risk",
                        ("private data on-chain", "predictable secret")),
    "upgrade": ("Upgrade risk",
                ("storage-layout collision", "uninitialized implementation",
                 "unsafe delegatecall")),
}


# ── mitigation polarity ────────────────────────────────────────────────────
#
# Substring matching is presence-only, so a boundary whose text states a
# defence IS in place fired the cluster describing that defence's ABSENCE. p1
# `control_plane_scan` emits the literal boundary "reentrancy guard → contract
# (nonReentrant / ReentrancyGuard present)" for any repo that uses a guard, and
# 2.1.2 turned it into a "Reentrancy via token callback" cluster (plus a
# DeFiHackLabs reentrancy cluster) on protocols with no token callbacks at all
# — and that phantom boundary counted toward the >=2-boundary promotion into
# `topBugClasses`. Blanking the defence's own NAME before matching drops the
# accidental keyword and leaves the rest of the boundary text intact. (#2532)

#: Phrases that NAME a defence rather than describe a risky crossing.
_MITIGATION_PHRASES: tuple[str, ...] = (
    "reentrancy guard", "reentrancy_guard", "reentrancyguard",
    "nonreentrant", "non-reentrant",
)

#: A defence named as absent or broken is a real risk signal, so it is left in
#: place — "nonReentrant missing on withdraw" must still raise the cluster.
_ABSENCE_MARKERS: tuple[str, ...] = (
    "missing", "absent", "without", "lacks", "lacking", "unguarded",
    "removed", "bypass", "no ", "not ",
)

#: characters of local context searched for an absence marker — polarity is a
#: property of the phrase's neighbourhood, not of the whole boundary (a global
#: check would also suppress "self-destruct present — … metamorphic risk").
_POLARITY_WINDOW = 48


def _mask_mitigations(text: str) -> str:
    """Blank the spans of lower-cased *text* that only name a defence in place.

    Each phrase is replaced by spaces of the same length, so every other
    keyword keeps its position and its match. (#2532)
    """
    for phrase in _MITIGATION_PHRASES:
        start = 0
        while True:
            idx = text.find(phrase, start)
            if idx < 0:
                break
            end = idx + len(phrase)
            window = text[max(0, idx - _POLARITY_WINDOW):end + _POLARITY_WINDOW]
            if any(marker in window for marker in _ABSENCE_MARKERS):
                start = end
                continue
            text = text[:idx] + " " * len(phrase) + text[end:]
            start = end
    return text


def _boundary_text(boundary: dict | str) -> str:
    """Searchable text for a trust boundary: name + crossingData + validation +
    assumptions (2.1.1 emits generic NAMES, so the specific detector keywords —
    twap/ecrecover/answeredInRound/… — only ever appear in crossingData).

    Mitigation names are masked out first, so a boundary that merely records a
    guard as present does not read as the risk that guard defends against.
    (#2532)"""
    if not isinstance(boundary, dict):
        return _mask_mitigations(str(boundary).lower())
    parts: list[str] = [str(boundary.get("name", ""))]
    for key in ("crossingData", "validation", "assumptions"):
        v = boundary.get(key)
        if isinstance(v, list):
            parts.append(" ".join(str(x) for x in v))
        elif v:
            parts.append(str(v))
    return _mask_mitigations(" ".join(parts).lower())


def _match_boundary_to_patterns(
    boundary: dict | str,
) -> list[tuple[str, str, str]]:
    """Return (cluster_name, description, bug_class) for matching patterns."""
    matches: list[tuple[str, str, str]] = []
    text = _boundary_text(boundary)
    for keywords, cluster_name, desc, bug_class in _BOUNDARY_RISK_PATTERNS:
        # ``_boundary_text`` lower-cases the boundary, so keywords must be
        # compared lower-cased too — otherwise camelCase / upper-case keywords
        # (answeredInRound, roundId, whenNotPaused, flashMint, ERC3156,
        # maxFlashLoan, …) could never match the text and their clusters would
        # silently never fire. (#1828)
        if any(kw.lower() in text for kw in keywords):
            matches.append((cluster_name, desc, bug_class))
    return matches


# ── 2.3: risk clusters with defence polarity, from the code (#3743) ─────────


def pattern_questions() -> dict[str, Question]:
    """One Noul per risk pattern, phrased as the defence being ABSENT.

    The substring match cannot tell "nonReentrant" from "no reentrancy
    guard": both contain the word, and masking the defence names (#2532)
    only works for the phrases it lists. The question is about the code the
    boundary's functions contain, so a present guard answers "no".
    """
    return {
        f"p{i}": Noul(
            f"Does this trust boundary LACK the defence against '{cluster}' "
            f"({desc})? Judge from the function bodies that cross it: if the code "
            f"already guards against it, the answer is no. A comment or a name "
            f"that mentions the defence is not the defence.",
            true="The defence is absent or broken, so the risk is open here.",
            false="The code guards against it, or the risk does not arise here.",
        )
        for i, (_kw, cluster, desc, _bug) in enumerate(_BOUNDARY_RISK_PATTERNS)
    }


def boundary_state(repo: Path | None, boundary: dict, actors: dict | None) -> dict:
    """The boundary record plus the bodies of the functions that cross it."""
    return {"boundary": boundary_record(boundary),
            "crossingFunctions": bodies(repo, boundary_pairs(boundary, actors))}


def _model_matches(
    boundary: dict | str,
    answers: dict[str, JevAnswer],
    rejected: list[dict] | None = None,
) -> list[tuple[str, str, str, dict]]:
    """The patterns the model holds open, most probable first. Pure.

    The substring hit is kept as ``heuristicValue`` on each cluster, and a
    substring hit the model puts below the threshold is appended to
    *rejected* with its probability rather than lost.
    """
    heuristic = {c for c, _d, _b in _match_boundary_to_patterns(boundary)}
    b_name = boundary.get("name", "") if isinstance(boundary, dict) else str(boundary)
    ranked: list[tuple[float, int, tuple[str, str, str, dict]]] = []
    for i, (_kw, cluster, desc, bug) in enumerate(_BOUNDARY_RISK_PATTERNS):
        ans = answers.get(f"p{i}")
        if ans is None:
            if cluster in heuristic:
                ranked.append((-1.0, i, (cluster, desc, bug, {})))
            continue
        if ans.holds(P2_NOUL_THRESHOLD):
            ranked.append((float(ans.value), i, (
                cluster, desc, bug, {"match": stamp(ans, cluster in heuristic)})))
        elif cluster in heuristic and rejected is not None:
            rejected.append({"boundary": b_name, "cluster": cluster,
                             **stamp(ans, True)})
    ranked.sort(key=lambda r: (-r[0], r[1]))
    return [r[2] for r in ranked]


def _ask_patterns(
    repo: Path | None, boundaries: list, actors: dict | None, output_dir: Path | None,
) -> dict[int, dict[str, JevAnswer]]:
    """One request per boundary carrying every pattern Noul. The shell."""
    out: dict[int, dict[str, JevAnswer]] = {}
    with session(output_dir) as js:
        if not js.enabled:
            return out
        items = [(i, b) for i, b in enumerate(boundaries) if isinstance(b, dict)]
        qs = pattern_questions()
        results = js.ask_many(
            [(boundary_state(repo, b, actors), qs) for _, b in items],
            consumers=[f"p2_threat_modeling/threat-model.json#riskClusters"
                       f"[boundary={b.get('name', '')}]" for _, b in items],
        )
        for (i, _), res in zip(items, results, strict=True):
            if res.answers:
                out[i] = res.answers
    return out


# ── orchestrator ────────────────────────────────────────────────────────────

def run_boundary_analysis(
    repo: Path,
    threat_model: dict,
    actors: dict,
    value_flow: dict,
    attack_surface: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
) -> ThreatModel:
    """Phase 2.1.2 — boundary analysis.

    Returns a :class:`ThreatModel` with ``riskClusters`` and
    ``topBugClasses`` populated.  Other fields preserved from *existing_tm*.
    """
    _log("starting boundary analysis")

    boundaries = threat_model.get("trustBoundaries", [])
    if not boundaries and existing_tm:
        boundaries = existing_tm.get("trustBoundaries", [])

    clusters: list[RiskCluster] = []
    # bug class → set of distinct boundary names it fired on.  A class counts
    # once per boundary even when several of its patterns match on the same
    # boundary, so promotion honours the "recurs across >=2 boundaries" rule
    # (mirrors threat_tooling.run_stride_matrix, which uses a set). (#1828)
    bug_class_boundaries: dict[str, set[str]] = {}

    pattern_answers = _ask_patterns(repo, boundaries, actors, output_dir)
    rejected: list[dict] = []

    # Analyse each boundary
    for b_idx, boundary in enumerate(boundaries):
        b_name = boundary.get("name", "") if isinstance(boundary, dict) else str(boundary)
        answers = pattern_answers.get(b_idx)
        if answers:
            matches = _model_matches(boundary, answers, rejected)
        else:
            matches = [(c, d, b, {}) for c, d, b in _match_boundary_to_patterns(boundary)]
        for cluster_name, desc, bug_class, jev_stamp in matches:
            # SWC classification
            swc = _classify_swc(bug_class)
            swc_note = f" [{swc[0]}: {swc[1]}]" if swc else ""

            clusters.append(RiskCluster(
                name=f"{b_name}: {cluster_name}",
                description=f"{desc}{swc_note}",
                risks=[cluster_name],
                relatedBoundaries=[b_name],
                jev=jev_stamp,
            ))
            bug_class_boundaries.setdefault(bug_class, set()).add(b_name)

        # DeFiHackLabs exploit matching — search the full boundary text (name +
        # crossingData + validation + assumptions), not just the name, so
        # keywords that only appear in crossingData still match. (#1828)
        exploit_matches = _match_defihacklabs(_boundary_text(boundary))
        for exploit_cat, evidence in exploit_matches:
            clusters.append(RiskCluster(
                name=f"{b_name}, known exploit pattern: {exploit_cat}",
                description=evidence,
                risks=[exploit_cat],
                relatedBoundaries=[b_name],
            ))

    # Value-flow and attack-surface derived clusters
    clusters.extend(_clusters_from_value_flow(value_flow))
    clusters.extend(_clusters_from_attack_surface(attack_surface))

    # Promote bug classes that appear across ≥ 2 distinct boundaries
    top_bug_classes: list[BugClass] = []
    for bc, names in sorted(
        bug_class_boundaries.items(), key=lambda kv: (-len(kv[1]), kv[0])
    ):
        # doc 2.1.2 promotes only bug classes recurring across >=2 boundaries;
        # one-off classes dilute the "hunt these first" list. (#987) — count is
        # distinct boundaries, not pattern-matches, so a single boundary tripping
        # several patterns of one class is not spuriously promoted. (#1828)
        count = len(names)
        if count < 2:
            continue
        swc = _classify_swc(bc)
        # `bugClass` is an IDENTIFIER, not a display string. p3
        # `custom_pattern_matching.select_rule_categories` matches
        # `topBugClasses` against its category triggers by exact set
        # intersection, so the old tagged form ("price-manipulation [SWC-120]")
        # matched nothing and the oracle / signature rule packs were never
        # activated — while the sibling promoter
        # `threat_tooling.run_stride_matrix` emits the name bare, making p3's
        # behaviour depend on which producer won the dedup. The SWC id now
        # rides in the rationale, still rendered beside the class. (#2531)
        swc_note = f" [{swc[0]}: {swc[1]}]" if swc else ""
        top_bug_classes.append(BugClass(
            bugClass=bc,
            rationale=f"Appears across {count} trust boundaries{swc_note}",
        ))

    _log(f"risk clusters: {len(clusters)}, top bug classes: {len(top_bug_classes)}")

    result = ThreatModel(
        riskClusters=clusters,
        topBugClasses=top_bug_classes,
    )

    # Preserve existing fields
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "reviewQueue", "traceSpecs",
                     "flowSpecs", "specDriftFindings", "privilegeMatrix",
                     "externalStateDependencies",
                     "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)
    result.jevSuppressed = merge_suppressed(existing_tm, "riskClusters", rejected)

    lines = [
        "=== Phase 2.1.2: Boundary Analysis ===",
        "",
        f"Boundaries analysed: {len(boundaries)}",
        f"Risk clusters: {len(clusters)}",
        f"Top bug classes: {len(top_bug_classes)}",
        "",
    ]
    for i, c in enumerate(clusters, 1):
        lines.append(f"  {i}. {c.name}: {c.description}")
    lines.append("")
    for bug in top_bug_classes:
        lines.append(f"  [{bug.bugClass}] {bug.rationale}")
    save_raw(output_dir, "boundary-analysis", "\n".join(lines))

    _log("done")
    return result


# ── Post-triage synthesis ──────────────────────────────────────────────────


def score_external_state_dependency_risk(
    threat_model: dict,
    triage: dict,
) -> list[dict]:
    """Flag unvalidated, in-tx-manipulable external state dependencies with
    confirmed triage evidence — oracle manipulation / sandwich attack surfaces.

    Filters ``externalStateDependencies[]`` to entries where:
    - ``inTxManipulable=True``
    - ``validationFound=False``
    - At least one confirmed lead overlaps by file path or function keyword

    Returns a list sorted by risk descending
    (``risk="high"`` first, then ``"medium"``)::

        {
            "file": str, "function": str, "externalCall": str,
            "dependencyType": str, "risk": str,
            "confirmedFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    ext_deps: list[dict] = threat_model.get("externalStateDependencies", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    # The producer's vocabulary, not a subset of it. `environment_audit.
    # _classify_risk` returns "critical" for an unvalidated high-risk method,
    # but "critical" was missing here and fell into the default bucket — so the
    # single most severe dependency sorted *behind* every "low" one, i.e. to the
    # bottom of the list an auditor reads top-down. (#2516)
    _RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                   "info": 4, "informational": 4}

    results: list[dict] = []
    for dep in ext_deps:
        if not dep.get("inTxManipulable", False):
            continue
        if dep.get("validationFound", True):
            continue

        dep_file = dep.get("file", "").lower()
        dep_func = dep.get("function", "").lower()
        dep_call = dep.get("externalCall", "").lower()

        matching: list[dict] = []
        for lead in confirmed:
            lead_file = lead.get("file", "").lower()
            lead_text = " ".join([
                lead_file,
                lead.get("reason", ""),
                lead.get("detector", ""),
            ]).lower()

            # File overlap or function/call keyword overlap. Both paths must be
            # truthy — a file-less lead makes `dep_file.endswith("")` always
            # True, linking every dependency to it.
            file_match = bool(dep_file) and bool(lead_file) and (
                lead_file.endswith(dep_file) or dep_file.endswith(lead_file)
            )
            func_tokens = {w for w in dep_func.split() if len(w) > 3}
            call_tokens = {w for w in dep_call.replace(".", " ").split() if len(w) > 3}
            text_match = (func_tokens | call_tokens) and any(
                t in lead_text for t in (func_tokens | call_tokens)
            )

            if file_match or text_match:
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                })

        if matching:
            results.append({
                "file": dep.get("file", ""),
                "function": dep.get("function", ""),
                "externalCall": dep.get("externalCall", ""),
                "dependencyType": dep.get("dependencyType", ""),
                "risk": dep.get("risk", "medium"),
                "confirmedFindings": matching,
            })

    # Normalise case before ordering — a dependency labelled "High"/"HIGH"
    # must sort ahead of "medium", not fall into the default bucket. (#1828)
    results.sort(key=lambda e: _RISK_ORDER.get(str(e.get("risk", "")).lower(), 9))
    return results
