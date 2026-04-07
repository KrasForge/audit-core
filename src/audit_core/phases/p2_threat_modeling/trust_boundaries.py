"""
Phase 2.1.1 — Identify Trust Boundaries

Reads actors.json, fingerprint.json, and attack-surface.json to enumerate
trust boundaries.  Each boundary becomes a threat vector for 2.1.2.

→ populates ``threat-model.json  trustBoundaries[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import ThreatModel, TrustBoundary
from audit_core.runner import log, save_raw

PHASE = "2.1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── boundary-extraction heuristics ─────────────────────────────────────────

_ACTOR_BOUNDARY_TEMPLATES: dict[str, tuple[str, str]] = {
    "owner": ("Privileged role ↔ configuration", "Owner can modify protocol parameters"),
    "admin": ("Privileged role ↔ configuration", "Admin controls operational state"),
    "governance": ("Governance ↔ protocol parameters", "Governance proposals change protocol state"),
    "keeper": ("Keeper ↔ protocol automation", "Keeper triggers automated operations"),
    "relayer": ("Relayer ↔ user transactions", "Relayer submits transactions on behalf of users"),
    "oracle": ("Protocol ↔ oracle", "Oracle provides external data that drives protocol logic"),
    "multisig": ("Multisig ↔ privileged actions", "Multisig controls critical protocol functions"),
    "timelock": ("Timelock ↔ parameter changes", "Timelock delays privileged configuration changes"),
    "proxy_admin": ("Proxy ↔ implementation", "Proxy admin controls implementation upgrades"),
    "pauser": ("Emergency role ↔ protocol state", "Pauser can halt protocol operations"),
    "minter": ("Minter ↔ token supply", "Minter controls token creation"),
    "liquidator": ("Liquidator ↔ user positions", "Liquidator can act on undercollateralised positions"),
}

_UPGRADE_BOUNDARIES: dict[str, tuple[str, str]] = {
    "uups": ("Proxy ↔ implementation (UUPS)", "Implementation self-upgrades via UUPS pattern"),
    "transparent": ("Proxy ↔ implementation (Transparent)", "ProxyAdmin controls implementation slot"),
    "beacon": ("Beacon ↔ implementations", "Beacon controls shared implementation for proxies"),
    "diamond": ("Diamond ↔ facets", "Diamond proxy routes calls to facet implementations"),
}

_COMPOSITION_BOUNDARIES: dict[str, tuple[str, str]] = {
    "vault": ("Strategy / vault ↔ external position", "Vault delegates to external strategies"),
    "router": ("Router ↔ target protocols", "Router forwards calls to external protocols"),
    "aggregator": ("Aggregator ↔ source protocols", "Aggregator combines data from multiple sources"),
    "bridge": ("Protocol ↔ bridge / message endpoint", "Bridge relays messages or value cross-chain"),
    "lending": ("Protocol ↔ external lending market", "Protocol interacts with external lending pools"),
    "dex": ("Protocol ↔ external DEX", "Protocol performs swaps via external DEX"),
}


def _boundaries_from_actors(actors: dict) -> list[TrustBoundary]:
    """Extract boundaries implied by actor roles."""
    results: list[TrustBoundary] = []

    # Explicit trust boundaries listed in actors.json
    for b_name in actors.get("trustBoundaries", []):
        results.append(TrustBoundary(
            name=b_name,
            crossingData="(from actors.json trustBoundaries)",
            riskLevel="medium",
        ))

    # Boundaries implied by actor types
    for actor in actors.get("actors", []):
        name = (actor.get("name") or "").lower().replace(" ", "_")
        trust = (actor.get("trustLevel") or "").lower()
        actor_name = actor.get("name", "")

        for key, (boundary_name, crossing_data) in _ACTOR_BOUNDARY_TEMPLATES.items():
            if key in name:
                risk = "high" if actor.get("instant") else "medium"
                if trust in ("untrusted", "external"):
                    risk = "high"
                results.append(TrustBoundary(
                    name=boundary_name,
                    crossingData=crossing_data,
                    validation=f"Actor: {actor_name}",
                    assumptions=[f"Trust level: {trust}"] if trust else [],
                    riskLevel=risk,
                ))
                break

    # Auth model → user ↔ protocol boundary
    auth_model = actors.get("authModel", "")
    if auth_model:
        results.append(TrustBoundary(
            name="User ↔ protocol accounting",
            crossingData=f"Auth model: {auth_model}",
            riskLevel="high",
        ))

    return results


def _boundaries_from_fingerprint(fingerprint: dict) -> list[TrustBoundary]:
    """Extract boundaries from upgrade and composition models."""
    results: list[TrustBoundary] = []

    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    for key, (name, crossing) in _UPGRADE_BOUNDARIES.items():
        if key in upgrade_model:
            results.append(TrustBoundary(
                name=name,
                crossingData=crossing,
                assumptions=["Implementation storage layout must be compatible"],
                riskLevel="high",
            ))
            break

    comp_model = (fingerprint.get("compositionModel") or "").lower()
    for key, (name, crossing) in _COMPOSITION_BOUNDARIES.items():
        if key in comp_model:
            results.append(TrustBoundary(
                name=name,
                crossingData=crossing,
                riskLevel="high",
            ))

    # ERC patterns that imply boundaries
    for erc in fingerprint.get("ercsDetected", []):
        erc_lower = erc.lower()
        if "4626" in erc_lower:
            results.append(TrustBoundary(
                name="Vault ↔ underlying asset",
                crossingData="ERC-4626 share/asset boundary",
                assumptions=["Share price calculation is safe from donation attacks"],
                riskLevel="high",
            ))
        if "777" in erc_lower or "1363" in erc_lower:
            results.append(TrustBoundary(
                name="Protocol ↔ token callback",
                crossingData=f"{erc} token callbacks cross trust boundary",
                assumptions=["Reentrancy guards protect callback paths"],
                riskLevel="high",
            ))

    return results


def _boundaries_from_attack_surface(attack_surface: dict) -> list[TrustBoundary]:
    """Extract boundaries from dependencies and async boundaries."""
    results: list[TrustBoundary] = []

    for dep in attack_surface.get("dependencies", []):
        dep_name = dep.get("name", "")
        dep_type = dep.get("type", "")
        if dep_name:
            results.append(TrustBoundary(
                name=f"Protocol ↔ {dep_name}",
                crossingData=f"External dependency ({dep_type})",
                assumptions=dep.get("bugFamilies", []),
                riskLevel="medium",
            ))

    for ab in attack_surface.get("asyncBoundaries", []):
        pattern = ab.get("pattern", "")
        if pattern:
            results.append(TrustBoundary(
                name=f"Async boundary: {pattern}",
                crossingData="Asynchronous state transition",
                assumptions=["Settlement ordering is correct"],
                riskLevel="medium",
            ))

    return results


def _dedup_boundaries(boundaries: list[TrustBoundary]) -> list[TrustBoundary]:
    """Remove exact-name duplicates, keeping the first occurrence."""
    seen: set[str] = set()
    result: list[TrustBoundary] = []
    for b in boundaries:
        if b.name not in seen:
            seen.add(b.name)
            result.append(b)
    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def run_trust_boundaries(
    repo: Path,
    actors: dict,
    fingerprint: dict,
    attack_surface: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
) -> ThreatModel:
    """Phase 2.1.1 — identify trust boundaries.

    Returns a :class:`ThreatModel` with ``trustBoundaries`` populated.
    Other ThreatModel fields are preserved from *existing_tm*.
    """
    _log("starting trust boundary identification")

    boundaries: list[TrustBoundary] = []
    boundaries.extend(_boundaries_from_actors(actors))
    boundaries.extend(_boundaries_from_fingerprint(fingerprint))
    boundaries.extend(_boundaries_from_attack_surface(attack_surface))
    boundaries = _dedup_boundaries(boundaries)

    _log(f"identified {len(boundaries)} trust boundaries")

    result = ThreatModel(trustBoundaries=boundaries)

    # Preserve existing fields
    if existing_tm:
        for key in ("protocol", "date", "auditor", "environmentAssumptions",
                     "riskClusters", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    # Summary
    lines = [
        "=== Phase 2.1.1 — Identify Trust Boundaries ===",
        "",
        f"Total boundaries: {len(boundaries)}",
        "",
    ]
    for i, b in enumerate(boundaries, 1):
        lines.extend([
            f"--- Boundary {i} ---",
            f"  Name: {b.name}",
            f"  Crossing data: {b.crossingData}",
            f"  Validation: {b.validation}",
            f"  Assumptions: {b.assumptions}",
            f"  Risk level: {b.riskLevel}",
            "",
        ])
    save_raw(output_dir, "trust-boundaries", "\n".join(lines))

    _log("done")
    return result
