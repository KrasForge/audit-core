"""
Phase 2.4 — Threat Modeling Outputs

Aggregates all Phase 2 subphase outputs into the final threat-model.json
and generates the privilege matrix and hypotheses.

→ writes final ``threat-model.json``
"""

from __future__ import annotations

import re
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

# Some dangerous keywords are substrings of *non*-dangerous powers; a negative
# lookahead on the trailing text suppresses the mis-fire the same way `(?<!un)`
# handles unpause/unfreeze. `transfer` must not flag `transferOwnership` — an
# ownership handover is a governance action, not a value transfer, so flagging
# it canSteal would seed a bogus instant-steal escalation path.
_KEYWORD_SUFFIX_EXCLUSIONS: dict[str, tuple[str, ...]] = {
    "transfer": ("ownership",),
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
                # `kw in power` mis-fires on negations (unpause⊃pause,
                # unfreeze⊃freeze) — a remediation power isn't a dangerous one —
                # and on longer non-dangerous words (transfer⊃transferOwnership).
                lookahead = "".join(
                    rf"(?!{re.escape(suffix)})"
                    for suffix in _KEYWORD_SUFFIX_EXCLUSIONS.get(kw, ())
                )
                if re.search(rf"(?<!un){re.escape(kw)}{lookahead}", power_lower):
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
        # A cluster may serialize ``risks`` as a non-list (dict / str); slicing
        # a dict raises ``TypeError`` — guard like the sibling at :255.
        if not isinstance(risks, list):
            risks = []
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

    # Multi-actor combo: a compromised instant actor plus a *distinct* timelocked
    # actor combine to effective admin — the timelock is the only guard, so an
    # already-compromised instant key gives full control the moment it lapses
    # (doc 2.4 §4.5 "compromised keeper + expired timelock → admin access").
    dangerous = stealers + freezers + brickers
    instant_actors = sorted({pm.actor for pm in dangerous if not pm.timelocked})
    seen_combo: set[frozenset[str]] = set()
    for tl in dangerous:
        if not tl.timelocked:
            continue
        for other in instant_actors:
            if other == tl.actor:
                continue  # multi-actor combo requires *distinct* actors
            pair = frozenset({tl.actor, other})
            if pair in seen_combo:
                continue
            seen_combo.add(pair)
            hypotheses.append(Hypothesis(
                hypothesis=f"Compromised {other} plus {tl.actor}'s timelocked {tl.function}() (once the delay lapses) combine — multi-actor combo yields effective admin access",
                riskCluster="privilege-escalation",
                testStrategy="verify timelock delay + actor separation cannot be jointly defeated by a compromised instant actor front-running an expiring timelocked power",
            ))

    # Parameter cascading: a price/oracle parameter setter feeds a downstream
    # valuation cascade (setOracle → mispriced collateral → liquidation cascade
    # → insolvency), distinct from direct single-call extraction (doc 2.4 §4.5).
    _cascade_params = ("oracle", "price")
    for pm in privilege_matrix:
        fn_norm = pm.function.lower().replace(" ", "").replace("_", "")
        if any(kw in fn_norm for kw in _cascade_params):
            hypotheses.append(Hypothesis(
                hypothesis=f"{pm.actor} calls {pm.function}() to manipulate the price/oracle feed → mispriced positions → liquidation cascade → protocol insolvency — parameter cascading",
                riskCluster="privilege-escalation",
                testStrategy="fork-simulate an adversarial oracle/price update; measure liquidation cascade depth and solvency impact",
            ))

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

    # `.get(k, {})` returns the stored value when the key is present-but-null,
    # so `None.get(...)` would crash — use `or {}` (the `vf = value_flow or {}`
    # idiom) to coerce a JSON `null` nested object to an empty dict.
    rounding = value_flow.get("roundingStrategy") or {}
    if rounding.get("sensitivePaths"):
        hypotheses.append(Hypothesis(
            hypothesis="Do accumulated rounding errors across many deposit/withdraw cycles exceed materiality threshold?",
            riskCluster="accumulation-attack",
            testStrategy="fuzz N sequential deposit+withdraw with varying amounts, check cumulative error",
        ))

    custody = value_flow.get("valueCustody") or {}
    if custody.get("direct"):
        hypotheses.append(Hypothesis(
            hypothesis="Can repeated small donations shift share price to extract from other depositors?",
            riskCluster="accumulation-attack",
            testStrategy="simulate N small donations + withdrawals, track share price drift",
        ))

    env_assumptions = existing_tm.get("environmentAssumptions") or []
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

    risk_clusters = existing_tm.get("riskClusters") or []
    bug_classes = existing_tm.get("topBugClasses") or []
    drift_findings = existing_tm.get("specDriftFindings") or []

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

    # Preserve all existing fields. NOTE: "hypotheses" is deliberately NOT in
    # this overwrite list — it is MERGED below, because the fresh set generated
    # here (risk-cluster / escalation / accumulation / state-machine) is distinct
    # from the attack-tree-derived hypotheses already in existing_tm (written by
    # 2.1.4, carried through 2.2). Overwriting silently dropped the attack-tree
    # hypotheses that Phase 5 seeds fuzz/invariant harnesses from.
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "riskClusters", "topBugClasses",
                     "reviewQueue", "traceSpecs", "flowSpecs",
                     "specDriftFindings", "attackTrees",
                     "externalStateDependencies", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

        # Merge existing hypotheses (dicts, attack-tree-derived) ahead of the
        # freshly generated ones, de-duped on the hypothesis text. asdict() in
        # ThreatModel.to_dict tolerates a mixed list of Hypothesis + dict.
        existing_hypos = existing_tm.get("hypotheses") or []
        if isinstance(existing_hypos, list) and existing_hypos:
            def _hypo_text(h: object) -> str:
                if isinstance(h, dict):
                    return str(h.get("hypothesis", ""))
                return str(getattr(h, "hypothesis", ""))

            merged = [h for h in existing_hypos if _hypo_text(h)]
            seen = {_hypo_text(h) for h in merged}
            for h in result.hypotheses:
                text = _hypo_text(h)
                if text and text not in seen:
                    seen.add(text)
                    merged.append(h)
            result.hypotheses = merged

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


# ── Post-triage synthesis helpers ──────────────────────────────────────────


def score_privilege_matrix_risk(
    threat_model: dict,
    triage: dict,
) -> list[dict]:
    """Flag privilege matrix entries that are both dangerous and confirmed.

    An entry is flagged when:
    - ``canSteal=True`` or ``canBrick=True``
    - AND at least one confirmed lead references the same function name

    Entries with ``instant=True`` and ``canSteal=True`` with a confirmed lead
    are the highest-priority manual review targets (admin key compromise
    → immediate fund loss).

    Returns a list sorted by risk descending::

        {
            "actor": str, "function": str,
            "canSteal": bool, "canBrick": bool, "instant": bool,
            "matchingFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    privilege_matrix: list[dict] = threat_model.get("privilegeMatrix", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    results: list[dict] = []
    for entry in privilege_matrix:
        can_steal = entry.get("canSteal", False)
        can_brick = entry.get("canBrick", False)
        if not (can_steal or can_brick):
            continue

        func = entry.get("function", "").lower()
        matching: list[dict] = []
        for lead in confirmed:
            lead_text = " ".join([
                lead.get("file", ""),
                lead.get("reason", ""),
                lead.get("detector", ""),
            ]).lower()
            if func and func in lead_text:
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                })

        if matching:
            results.append({
                "actor": entry.get("actor", ""),
                "function": entry.get("function", ""),
                "canSteal": can_steal,
                "canBrick": can_brick,
                "instant": entry.get("instant", False),
                "matchingFindings": matching,
            })

    # Sort: instant+canSteal first, then canSteal, then canBrick
    results.sort(
        key=lambda e: (
            not (e["instant"] and e["canSteal"]),
            not e["canSteal"],
            not e["canBrick"],
        )
    )
    return results


def find_violated_environment_assumptions(
    threat_model: dict,
    triage: dict,
) -> list[dict]:
    """Surface environment assumptions broken by confirmed triage evidence.

    An assumption is considered *violated* when:
    - ``enforcedInCode=False`` (no on-chain enforcement found)
    - AND at least one confirmed lead's file/reason text contains a keyword
      from ``enforcementLocation``

    A violated, code-unenforced assumption is a design-level bug proven by
    static analysis.

    Returns a list sorted by breakage severity (keywords: drain/steal/loss
    sorts before others)::

        {
            "assumption": str,
            "breakageConsequence": str,
            "enforcementLocation": str,
            "matchingFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    env_assumptions: list[dict] = threat_model.get("environmentAssumptions", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    _HIGH_CONSEQUENCE = frozenset({
        "drain", "steal", "loss", "theft", "arbitrary", "unauthorized",
    })

    # Keep 3-char protocol acronyms (DVN, ULN, AMM, NFT) — they are meaningful
    # enforcement locations — but drop file-extension / stop-word noise that a
    # >2 threshold would otherwise let match almost every confirmed lead (`.sol`).
    _LOC_STOPWORDS = frozenset({
        "sol", "abi", "bin", "txt", "cfg", "yml", "xml", "the", "and",
        "for", "are", "not", "via", "all", "any", "has", "was", "its",
    })

    results: list[dict] = []
    for assumption in env_assumptions:
        if assumption.get("enforcedInCode", True):
            continue  # has code enforcement — skip

        loc = assumption.get("enforcementLocation", "")
        loc_tokens = {
            w.lower()
            for w in loc.replace("/", " ").replace(".", " ").split()
            if len(w) > 2 and w.lower() not in _LOC_STOPWORDS
        }

        matching: list[dict] = []
        for lead in confirmed:
            lead_text = " ".join([
                lead.get("file", ""),
                lead.get("reason", ""),
                lead.get("detector", ""),
            ]).lower()
            if loc_tokens and any(t in lead_text for t in loc_tokens):
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                })

        if matching:
            consequence = assumption.get("breakageConsequence", "").lower()
            results.append({
                "assumption": assumption.get("assumption", ""),
                "breakageConsequence": assumption.get("breakageConsequence", ""),
                "enforcementLocation": loc,
                "matchingFindings": matching,
                "_severity": any(kw in consequence for kw in _HIGH_CONSEQUENCE),
            })

    # Sort: high-consequence first
    results.sort(key=lambda e: not e.pop("_severity"))
    return results
