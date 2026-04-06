"""
Phase 2.1.2 — Boundary Analysis

For each trust boundary, applies the boundary questionnaire to generate
risk clusters and top bug classes.

→ populates ``threat-model.json  riskClusters[]``, ``topBugClasses[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import BugClass, RiskCluster, ThreatModel
from audit_core.runner import log, save_raw

PHASE = "2.1.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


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
        ["proxy", "implementation", "upgrade"],
        "Upgrade safety",
        "Implementation change can introduce storage collision or re-initialisation",
        "upgrade-safety",
    ),
    (
        ["callback", "777", "1363", "reentr"],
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
        ["user", "accounting", "deposit", "withdraw"],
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
        ["token", "erc20", "asset", "erc4626"],
        "Token behaviour mismatch",
        "Assumption about token interface (fee-on-transfer, rebasing, callbacks) violated",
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
]


def _clusters_from_value_flow(value_flow: dict) -> list[RiskCluster]:
    """Derive risk clusters from value-flow data."""
    clusters: list[RiskCluster] = []

    custody = value_flow.get("valueCustody", {})
    if custody.get("external"):
        clusters.append(RiskCluster(
            name="External value custody",
            description="Protocol holds value in external positions — insolvency if external protocol fails",
            risks=["external position becomes insolvent", "external protocol pauses withdrawals"],
            relatedBoundaries=["Strategy / vault ↔ external position"],
        ))

    mev = value_flow.get("mevExposure", {})
    if mev.get("sandwichTargets") or mev.get("frontrunTargets"):
        targets = (mev.get("sandwichTargets", []) + mev.get("frontrunTargets", []))
        clusters.append(RiskCluster(
            name="MEV extraction surface",
            description="Identified MEV targets at boundary crossings",
            risks=[f"MEV target: {t}" for t in targets[:10]],
            relatedBoundaries=["Protocol ↔ external DEX"],
        ))

    if value_flow.get("feeExtractionPoints"):
        clusters.append(RiskCluster(
            name="Fee extraction boundary",
            description="Fee collection points that cross trust boundaries",
            risks=["fees can exceed principal", "fee accounting diverges from actual"],
            relatedBoundaries=["User ↔ protocol accounting"],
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

    for enc in attack_surface.get("encodingRisks", []):
        pattern = enc.get("pattern", "")
        if pattern:
            clusters.append(RiskCluster(
                name=f"Encoding risk: {pattern}",
                description=f"Data encoding boundary: {pattern}",
                risks=["calldata decoding mismatch", "type confusion"],
            ))

    return clusters


def _match_boundary_to_patterns(
    boundary_name: str,
) -> list[tuple[str, str, str]]:
    """Return (cluster_name, description, bug_class) for matching patterns."""
    matches: list[tuple[str, str, str]] = []
    name_lower = boundary_name.lower()
    for keywords, cluster_name, desc, bug_class in _BOUNDARY_RISK_PATTERNS:
        if any(kw in name_lower for kw in keywords):
            matches.append((cluster_name, desc, bug_class))
    return matches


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
    bug_class_counts: dict[str, int] = {}

    # Analyse each boundary
    for boundary in boundaries:
        b_name = boundary.get("name", "") if isinstance(boundary, dict) else str(boundary)
        matches = _match_boundary_to_patterns(b_name)
        for cluster_name, desc, bug_class in matches:
            clusters.append(RiskCluster(
                name=f"{b_name} — {cluster_name}",
                description=desc,
                risks=[cluster_name],
                relatedBoundaries=[b_name],
            ))
            bug_class_counts[bug_class] = bug_class_counts.get(bug_class, 0) + 1

    # Value-flow and attack-surface derived clusters
    clusters.extend(_clusters_from_value_flow(value_flow))
    clusters.extend(_clusters_from_attack_surface(attack_surface))

    # Promote bug classes that appear across ≥ 2 boundaries
    top_bug_classes: list[BugClass] = []
    for bc, count in sorted(bug_class_counts.items(), key=lambda x: -x[1]):
        if count >= 2:
            top_bug_classes.append(BugClass(
                bugClass=bc,
                rationale=f"Appears across {count} trust boundaries",
            ))
        else:
            top_bug_classes.append(BugClass(
                bugClass=bc,
                rationale="Identified from boundary analysis",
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
                     "hypotheses", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.1.2 — Boundary Analysis ===",
        "",
        f"Boundaries analysed: {len(boundaries)}",
        f"Risk clusters: {len(clusters)}",
        f"Top bug classes: {len(top_bug_classes)}",
        "",
    ]
    for i, c in enumerate(clusters, 1):
        lines.append(f"  {i}. {c.name}: {c.description}")
    lines.append("")
    for bc in top_bug_classes:
        lines.append(f"  [{bc.bugClass}] {bc.rationale}")
    save_raw(output_dir, "boundary-analysis", "\n".join(lines))

    _log("done")
    return result
