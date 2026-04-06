"""
Phase 2.4 — Threat Modeling Outputs

Aggregates all Phase 2 subphase outputs into the final threat-model.json
and generates the privilege matrix and hypotheses.

→ writes final ``threat-model.json`` and ``invariants.json``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    Hypothesis,
    PrivilegeMatrixEntry,
    ThreatModel,
)
from audit_core.runner import log, save_raw

PHASE = "2.4"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── privilege matrix generation ────────────────────────────────────────────

_DANGEROUS_POWER_KEYWORDS: dict[str, tuple[bool, bool, bool]] = {
    # keyword → (canSteal, canFreeze, canBrick)
    "sweep": (True, False, False),
    "rescue": (True, False, False),
    "drain": (True, False, False),
    "withdraw": (True, False, False),
    "transfer": (True, False, False),
    "mint": (True, False, False),
    "upgrade": (True, True, True),
    "selfdestruct": (False, False, True),
    "pause": (False, True, False),
    "freeze": (False, True, False),
    "setfee": (True, False, False),
    "setprice": (True, False, False),
    "setoracle": (True, False, False),
    "blacklist": (False, True, False),
}


def _build_privilege_matrix(actors: dict) -> list[PrivilegeMatrixEntry]:
    """Build a privilege matrix from actors.json data."""
    entries: list[PrivilegeMatrixEntry] = []

    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        instant = actor.get("instant", False)
        timelocked = actor.get("timelocked", False)

        for power in actor.get("powers", []):
            can_steal = False
            can_freeze = False
            can_brick = False

            power_lower = power.lower().replace(" ", "").replace("_", "")
            for kw, (steal, freeze, brick) in _DANGEROUS_POWER_KEYWORDS.items():
                if kw in power_lower:
                    can_steal = can_steal or steal
                    can_freeze = can_freeze or freeze
                    can_brick = can_brick or brick

            entries.append(PrivilegeMatrixEntry(
                actor=name,
                function=power,
                instant=instant,
                timelocked=timelocked,
                canSteal=can_steal,
                canFreeze=can_freeze,
                canBrick=can_brick,
            ))

    return entries


# ── hypothesis generation ──────────────────────────────────────────────────

def _generate_hypotheses(
    risk_clusters: list[dict],
    bug_classes: list[dict],
    drift_findings: list[dict],
) -> list[Hypothesis]:
    """Generate testable hypotheses from risk clusters and drift findings."""
    hypotheses: list[Hypothesis] = []

    # From risk clusters
    for rc in risk_clusters:
        name = rc.get("name", "") if isinstance(rc, dict) else str(rc)
        risks = rc.get("risks", []) if isinstance(rc, dict) else []
        for risk in risks[:2]:
            hypotheses.append(Hypothesis(
                hypothesis=f"Can {risk} via {name}?",
                riskCluster=name,
                testStrategy="manual review + fuzzing",
            ))

    # From bug classes
    for bc in bug_classes:
        bug_class = bc.get("bugClass", "") if isinstance(bc, dict) else str(bc)
        hypotheses.append(Hypothesis(
            hypothesis=f"Are there {bug_class} vulnerabilities?",
            riskCluster=bug_class,
            testStrategy="targeted static analysis + property testing",
        ))

    # From spec-drift findings
    for sd in drift_findings:
        if isinstance(sd, dict) and sd.get("severity") in ("high", "critical"):
            hypotheses.append(Hypothesis(
                hypothesis=f"Does drift in {sd.get('layer', '')} lead to exploitable state?",
                riskCluster="spec-drift",
                testStrategy="differential testing + manual review",
            ))

    return hypotheses


# ── orchestrator ────────────────────────────────────────────────────────────

def run_threat_outputs(
    repo: Path,
    actors: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
) -> ThreatModel:
    """Phase 2.4 — threat modeling outputs.

    Aggregates all Phase 2 data, builds the privilege matrix and
    hypotheses, returns the final :class:`ThreatModel`.
    """
    _log("starting threat modeling output aggregation")

    privilege_matrix = _build_privilege_matrix(actors)
    _log(f"privilege matrix: {len(privilege_matrix)} entries")

    risk_clusters = existing_tm.get("riskClusters", [])
    bug_classes = existing_tm.get("topBugClasses", [])
    drift_findings = existing_tm.get("specDriftFindings", [])

    hypotheses = _generate_hypotheses(risk_clusters, bug_classes, drift_findings)
    _log(f"hypotheses: {len(hypotheses)}")

    result = ThreatModel(
        privilegeMatrix=privilege_matrix,
        hypotheses=hypotheses,
    )

    # Preserve all existing fields
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "riskClusters", "topBugClasses",
                     "reviewQueue", "traceSpecs", "flowSpecs",
                     "specDriftFindings", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.4 — Threat Modeling Outputs ===",
        "",
        f"Privilege matrix entries: {len(privilege_matrix)}",
        f"Hypotheses: {len(hypotheses)}",
        "",
        "--- Privilege Matrix ---",
    ]
    for pm in privilege_matrix:
        flags = []
        if pm.canSteal:
            flags.append("STEAL")
        if pm.canFreeze:
            flags.append("FREEZE")
        if pm.canBrick:
            flags.append("BRICK")
        flag_str = f" [{', '.join(flags)}]" if flags else ""
        tl = " (timelocked)" if pm.timelocked else (" (instant)" if pm.instant else "")
        lines.append(f"  {pm.actor}.{pm.function}{tl}{flag_str}")
    lines.append("")
    lines.append("--- Hypotheses ---")
    for h in hypotheses:
        lines.append(f"  [{h.riskCluster}] {h.hypothesis}")
        lines.append(f"    Strategy: {h.testStrategy}")
    save_raw(output_dir, "threat-outputs", "\n".join(lines))

    _log("done")
    return result
