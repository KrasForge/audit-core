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

def _generate_escalation_paths(
    privilege_matrix: list[PrivilegeMatrixEntry],
) -> list[Hypothesis]:
    """Chain privilege matrix entries into multi-step escalation hypotheses."""
    hypotheses: list[Hypothesis] = []
    stealers = [pm for pm in privilege_matrix if pm.canSteal]
    freezers = [pm for pm in privilege_matrix if pm.canFreeze]
    brickers = [pm for pm in privilege_matrix if pm.canBrick]

    # Instant steal without timelock
    for s in stealers:
        if not s.timelocked:
            hypotheses.append(Hypothesis(
                hypothesis=f"Compromised {s.actor} calls {s.function}() to extract value — no timelock delay",
                riskCluster="privilege-escalation",
                testStrategy="verify timelock enforcement + multisig requirement",
            ))

    # Freeze-then-drain: pause blocks users, then admin drains
    for f in freezers:
        for s in stealers:
            if f.actor == s.actor and f.function != s.function:
                hypotheses.append(Hypothesis(
                    hypothesis=f"{f.actor} calls {f.function}() then {s.function}() — freeze-then-drain",
                    riskCluster="privilege-escalation",
                    testStrategy="check if pause blocks admin extraction or only user actions",
                ))
                break  # one per actor pair

    # Drain-then-brick: steal then destroy evidence
    for s in stealers:
        for b in brickers:
            if s.actor == b.actor and s.function != b.function:
                hypotheses.append(Hypothesis(
                    hypothesis=f"{s.actor} calls {s.function}() then {b.function}() — drain then destroy evidence",
                    riskCluster="privilege-escalation",
                    testStrategy="verify brick function cannot be called after value extraction",
                ))
                break  # one per actor pair

    return hypotheses


def _generate_accumulation_hypotheses(
    value_flow: dict,
    existing_tm: dict,
) -> list[Hypothesis]:
    """Generate hypotheses for attacks that work via accumulation over time."""
    hypotheses: list[Hypothesis] = []

    fee_points = value_flow.get("feeExtractionPoints", [])
    if fee_points:
        hypotheses.append(Hypothesis(
            hypothesis="Can repeated small fee extractions accumulate to drain protocol over N epochs?",
            riskCluster="accumulation-attack",
            testStrategy="run N iterations of fee accrual, check invariant drift",
        ))

    rounding = value_flow.get("roundingStrategy", {})
    if rounding.get("sensitivePaths"):
        hypotheses.append(Hypothesis(
            hypothesis="Do accumulated rounding errors across many deposit/withdraw cycles exceed materiality threshold?",
            riskCluster="accumulation-attack",
            testStrategy="fuzz N sequential deposit+withdraw with varying amounts, check cumulative error",
        ))

    custody = value_flow.get("valueCustody", {})
    if custody.get("direct"):
        hypotheses.append(Hypothesis(
            hypothesis="Can repeated small donations shift share price to extract from other depositors?",
            riskCluster="accumulation-attack",
            testStrategy="simulate N small donations + withdrawals, track share price drift",
        ))

    env_assumptions = existing_tm.get("environmentAssumptions", [])
    for ea in env_assumptions:
        assumption = ea.get("assumption", "") if isinstance(ea, dict) else ""
        if "interest" in assumption.lower() or "accrual" in assumption.lower():
            hypotheses.append(Hypothesis(
                hypothesis="Can interest rate manipulation over many blocks accumulate to meaningful debt inflation?",
                riskCluster="accumulation-attack",
                testStrategy="simulate N blocks of interest accrual with adversarial rate changes",
            ))
            break

    return hypotheses


def _generate_state_machine_hypotheses(sm: dict) -> list[Hypothesis]:
    """Generate hypotheses from state machine analysis risks."""
    hypotheses: list[Hypothesis] = []
    risks = sm.get("risks", [])
    if not isinstance(risks, list):
        return hypotheses

    _STRATEGY: dict[str, str] = {
        "unguarded-transition": "fuzz state variable from all enum values before calling function",
        "backward-transition": "sequence test: advance to later state, attempt backward call",
        "no-access-control": "call from unauthorized address, verify revert",
        "missing-outgoing-transition": "reach state and verify protocol can still progress",
        "cross-contract-coupling": "reentrancy test on external call during transition",
        "temporal-ordering": "manipulate block.timestamp across transition boundary",
    }

    for risk in risks:
        if not isinstance(risk, dict):
            continue
        cat = risk.get("category", "")
        func = risk.get("function", "")
        desc = risk.get("description", "")
        strategy = _STRATEGY.get(cat, "manual review + property testing")
        hypotheses.append(Hypothesis(
            hypothesis=f"Can {cat.replace('-', ' ')} in {func or 'state machine'} be exploited? {desc}",
            riskCluster="state-machine",
            testStrategy=strategy,
        ))
    return hypotheses


# ── orchestrator ────────────────────────────────────────────────────────────

def run_threat_outputs(
    repo: Path,
    actors: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    value_flow: dict | None = None,
    state_machine: dict | None = None,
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

    # Escalation paths from privilege matrix
    escalation = _generate_escalation_paths(privilege_matrix)
    hypotheses.extend(escalation)
    _log(f"escalation path hypotheses: {len(escalation)}")

    # Accumulation attack hypotheses
    vf = value_flow or {}
    accumulation = _generate_accumulation_hypotheses(vf, existing_tm)
    hypotheses.extend(accumulation)
    _log(f"accumulation hypotheses: {len(accumulation)}")

    # State machine risk hypotheses
    sm = state_machine or {}
    sm_hypos = _generate_state_machine_hypotheses(sm)
    hypotheses.extend(sm_hypos)
    if sm_hypos:
        _log(f"state machine hypotheses: {len(sm_hypos)}")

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
                     "specDriftFindings", "attackTrees",
                     "externalStateDependencies", "notes"):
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
