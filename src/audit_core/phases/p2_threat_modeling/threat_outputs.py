"""
Phase 2.4 — Threat Modeling Outputs

Aggregates all Phase 2 subphase outputs into the final threat-model.json
and generates the privilege matrix and hypotheses.

→ writes final ``threat-model.json``
"""

from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path

from audit_core.models import (
    Hypothesis,
    PrivilegeMatrixEntry,
    ThreatModel,
)
from audit_core.phases.p2_threat_modeling.invariant_shapes import invariant_records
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
    # Oracle/price-source authority beyond the two literal spellings. On a CDP
    # protocol this is the highest-leverage privilege there is: it sets the price
    # every borrow mints against. `changeCSSR` — which swaps Mochi's ENTIRE price
    # feed in one call — came back canSteal/canFreeze/canBrick all false, and
    # `setPriceSource` matched only because `setprice` happens to be a prefix of
    # it. (#3569)
    "cssr": (True, False, False),
    "pricesource": (True, False, False),
    "priceadapter": (True, False, False),
    "pricefeed": (True, False, False),
    "setfeed": (True, False, False),
    "liquiditysource": (True, False, False),
    "delistadapter": (True, True, False),
    "setadapter": (True, False, False),
}

# Some dangerous keywords are substrings of *non*-dangerous powers; a negative
# lookahead on the trailing text suppresses the mis-fire the same way `(?<!un)`
# handles unpause/unfreeze. `transfer` must not flag `transferOwnership` — an
# ownership handover is a governance action, not a value transfer, so flagging
# it canSteal would seed a bogus instant-steal escalation path.
_KEYWORD_SUFFIX_EXCLUSIONS: dict[str, tuple[str, ...]] = {
    "transfer": ("ownership",),
}

# Phase 1 annotates every power with its defining file — `"initialize
# (contracts/upgradeable/Vault.sol)"` — so matching the dangerous keywords
# against the whole power string let *directory and file names* decide
# canSteal/canFreeze/canBrick: a plain `initialize` under `contracts/upgradeable/`
# came back STEAL+FREEZE+BRICK, `setConfig (src/mint/Params.sol)` came back
# STEAL, and the path even re-armed the exclusion above — `(?!ownership)` blocked
# the match at index 0 of `transferOwnership` and the regex then re-matched
# "transfer" inside `src/TokenTransfer.sol`, seeding exactly the bogus
# instant-steal escalation path the exclusion exists to prevent. Match the
# function part only. (#2500)
_POWER_ANNOTATION_RE = re.compile(r"\s*\([^()]*\)\s*$")


def _power_function(power: str) -> str:
    """Return *power* with Phase 1's trailing ``(path)`` annotation stripped.

    Powers arrive as ``"<function> (<relative/path.sol>)"``; unannotated forms
    (``"emergency fund movement: sweep, rescue"``) pass through untouched. A
    power that is *nothing but* an annotation normalises to the empty string —
    with no function name there is no soundly attributable keyword, so it stays
    unflagged rather than inheriting the path's words. (#2500)
    """
    return _POWER_ANNOTATION_RE.sub("", power).strip()


def substance_tally(threat_model: dict, invariants: dict | None = None) -> dict:
    """What Phase 2 decided, not what it emitted.

    Phase 5 closes on a property tally — asserted / unimplemented / decided —
    and that discipline is why its result can be trusted. Phase 2 closed on a
    tool tally, so a run that emitted 53 trust boundaries, 121 hypotheses and 2
    attack trees read as substantial work when **0** boundaries carried a stated
    assumption, the hypotheses were leaf restatements, and the only tree derived
    from the target had been dropped for being too large. Counting the same
    facts by substance makes that visible at a glance. (#3313)
    """
    boundaries = [b for b in (threat_model.get("trustBoundaries") or [])
                  if isinstance(b, dict)]
    with_assumption = [
        b for b in boundaries
        if (b.get("assumptions") or []) or str(b.get("validation") or "").strip()
    ]
    trees = [t for t in (threat_model.get("attackTrees") or [])
             if isinstance(t, dict)]
    target_trees = [
        t for t in trees
        if str(t.get("id") or "") in ("boundary-derived", "cross-cutting")
    ]
    # The shared reader, not a second copy of it: this flattener was correct and
    # `invariant_expressions._rows` was not, and nothing held them together — so
    # the same artefact read as 25 invariants here and 0 there. (#3405)
    inv_entries = invariant_records(invariants or {})
    with_expression = [i for i in inv_entries if str(i.get("expression") or "").strip()]

    return {
        "trustBoundaries": len(boundaries),
        "trustBoundariesWithAssumption": len(with_assumption),
        "attackTrees": len(trees),
        "attackTreesDerivedFromTarget": len(target_trees),
        "invariants": len(inv_entries),
        "invariantsWithExpression": len(with_expression),
        "privilegeMatrixEntries": len(threat_model.get("privilegeMatrix") or []),
        "expectedPolicies": len(threat_model.get("expectedPolicies") or []),
        "notes": (
            "Counts of substance, not of output. A boundary with no assumption "
            "was enumerated, not analysed; an attack tree with no target "
            "derivation describes the protocol class, not this contract; an "
            "invariant with no expression cannot be checked by Phase 5."
        ),
    }


def privilege_matrix_gap(actors: dict, entries: list) -> str:
    """Why an empty privilege matrix is a gap rather than a result, or ``""``.

    The matrix is how a reader sees who can move value, so an empty one is the
    quietest way for Phase 2 to lose its main output. It came out empty for a
    contract that is itself a weighted multisig, because every actor arrived
    with no powers. Anything the scan DID find about authorisation contradicts
    "nobody holds a privilege", so say so. (#3313)
    """
    if entries:
        return ""
    n_actors = len(actors.get("actors") or [])
    auth_model = str(actors.get("authModel") or "")
    missing_auth = len(actors.get("missingAuthFunctions") or [])
    boundaries = len(actors.get("trustBoundaries") or [])
    if not (n_actors or auth_model or missing_auth or boundaries):
        return ""
    return (
        f"privilege matrix is EMPTY although the control-plane scan found "
        f"{n_actors} actor(s), {boundaries} trust boundary/ies and "
        f"{missing_auth} function(s) with no auth check"
        + (f" under auth model '{auth_model}'" if auth_model else "")
        + ". No actor carries a recorded power, so nothing could be tabulated. "
        "This is UNKNOWN, not 'no privileged actors'"
    )


def _build_privilege_matrix(
    actors: dict, jev_answers: dict | None = None,
) -> list[PrivilegeMatrixEntry]:
    """Build a privilege matrix from actors.json data.

    *jev_answers* maps ``(actor, power)`` to the typed danger-flag answers
    (:func:`ask_power_flags`). A confident answer sets the flag, an unsure one
    keeps the keyword flag, and the keyword flag is recorded beside it either
    way. Absent, the matrix is the keyword one. (#3844)
    """
    entries: list[PrivilegeMatrixEntry] = []

    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        instant = actor.get("instant", False)
        timelocked = actor.get("timelocked", False)

        for power in actor.get("powers", []):
            can_steal = False
            can_freeze = False
            can_brick = False

            # The file annotation is stripped first — otherwise the path, not
            # the function, decides the danger flags. (#2500)
            fn_part = _power_function(power)
            power_lower = fn_part.lower().replace(" ", "").replace("_", "")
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

            flags = {"canSteal": can_steal, "canFreeze": can_freeze, "canBrick": can_brick}
            record: dict = {}
            answer = (jev_answers or {}).get((name, power))
            if answer:
                flags, record = _jev_flags(answer, flags)
            entries.append(PrivilegeMatrixEntry(
                actor=name,
                function=power,
                instant=instant,
                timelocked=timelocked,
                canSteal=flags["canSteal"],
                canFreeze=flags["canFreeze"],
                canBrick=flags["canBrick"],
                jev=record,
            ))

    return entries


# ── typed-model decisions (#3844, #3848, #3853) ───────────────────────────


def _jev_flags(answer: object, heuristic: dict[str, bool]) -> tuple[dict[str, bool], dict]:
    """The three danger flags from typed answers. Pure. (#3844)"""
    from audit_core import jev

    flags = dict(heuristic)
    record: dict = {}
    for flag, value in heuristic.items():
        a = answer.get(flag)  # type: ignore[attr-defined]
        if a is None:
            continue
        state = jev.noul_state(a)
        record[flag] = a.record(state=state, heuristicValue=value)
        if state != "unknown":
            flags[flag] = state == "yes"
    return flags, record


def ask_power_flags(repo: Path | None, actors: dict, value_flow: dict | None,
                    output_dir: Path | None) -> dict:
    """``{(actor, power): JevResult}``, one request per power. ``{}`` with the model off.

    State: the power's function body and contract (``jev_state``), the actor
    that holds it, and the value-flow facts for custody, oracles and pause.
    """
    from audit_core import jev
    from audit_core.jev_questions import code_state, danger_flag_questions

    if not jev.enabled() or repo is None:
        return {}
    vf = value_flow or {}
    facts = {k: vf.get(k) for k in ("valueCustody", "oracleDependencies",
                                     "pauseMechanisms", "feeExtractionPoints") if vf.get(k)}
    keys: list[tuple[str, str]] = []
    reqs: list[tuple] = []
    for actor in actors.get("actors") or []:
        if not isinstance(actor, dict):
            continue
        name = str(actor.get("name") or "")
        for power in actor.get("powers") or []:
            if not isinstance(power, str) or (name, power) in keys:
                continue
            state = code_state(repo, _power_function(power), context={
                "actor": {k: actor.get(k) for k in ("name", "enforcedBy", "instant",
                                                     "timelocked") if k in actor},
                "valueFlow": facts})
            if "skippedReason" in state:
                continue
            keys.append((name, power))
            reqs.append((state, danger_flag_questions(),
                         f"p2_threat_modeling/threat-model.json#privilegeMatrix[{name}.{power}]"))
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p2")
    return {k: r for k, r in zip(keys, results, strict=True) if r}


_HYPO_CHUNK = 40
_CALLED_RE = re.compile(r"\b([A-Za-z_]\w*)\(\)")


def _hypo_field(h: object, key: str) -> str:
    return str(h.get(key, "") if isinstance(h, dict) else getattr(h, key, ""))


def jev_order_hypotheses(hypotheses: list, repo: Path | None,
                         output_dir: Path | None) -> list:
    """*hypotheses* with an applicability Noul and a strategy Choice each. (#3848)

    One request per chunk of hypotheses. The applicability probability lands
    in the hypothesis's ``jev`` and orders the list (most applicable first,
    unscored ones in the middle); the strategy Choice ranges over the
    strategies the templates already use and overrides the template value
    only when confident. No hypothesis is removed and no text is written.
    Returns *hypotheses* unchanged with the model off.
    """
    from audit_core import jev
    from audit_core.jev import Choice, Noul
    from audit_core.jev_questions import bodies

    if not jev.enabled() or not hypotheses:
        return hypotheses
    strategies = sorted({_hypo_field(h, "testStrategy") for h in hypotheses} - {""})[:255]
    chunks = [hypotheses[i:i + _HYPO_CHUNK] for i in range(0, len(hypotheses), _HYPO_CHUNK)]
    reqs = []
    for chunk in chunks:
        names = sorted({m for h in chunk for m in _CALLED_RE.findall(_hypo_field(h, "hypothesis"))})
        qs: dict = {}
        for i, h in enumerate(chunk):
            text = _hypo_field(h, "hypothesis")
            qs[f"app_{i}"] = Noul(f"Does this hypothesis apply to this target's code: {text}")
            if len(strategies) > 1:
                qs[f"strat_{i}"] = Choice.of(
                    f"Which test strategy best checks: {text}", strategies)
        state = {"hypotheses": [{"hypothesis": _hypo_field(h, "hypothesis"),
                                 "riskCluster": _hypo_field(h, "riskCluster")} for h in chunk],
                 "functions": bodies(repo, names)}
        reqs.append((state, qs, {
            k: f"p2_threat_modeling/threat-model.json#hypotheses[{_hypo_field(chunk[int(k.split('_')[1])], 'hypothesis')[:80]}]"
            for k in qs}))
    scored: list[tuple[float, int, object]] = []
    n = 0
    for chunk, r in zip(chunks, jev.ask_many(reqs, output_dir=output_dir, phase="p2"), strict=True):
        for i, h in enumerate(chunk):
            rec: dict = {}
            a = r.get(f"app_{i}") if r else None
            if a is not None:
                rec["applicability"] = a.record(state=jev.noul_state(a))
            s = r.get(f"strat_{i}") if r else None
            template = _hypo_field(h, "testStrategy")
            if s is not None:
                rec["testStrategy"] = s.record(heuristicValue=template)
                label = jev.choice_label(s)
                if label in strategies:
                    if isinstance(h, dict):
                        h["testStrategy"] = label
                    else:
                        h.testStrategy = label
            if rec:
                if isinstance(h, dict):
                    h["jev"] = rec
                else:
                    h.jev = rec
            scored.append((a.probability if a is not None else 0.5, n, h))
            n += 1
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [h for _, _, h in scored]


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
                hypothesis=f"Compromised {s.actor} calls {s.function}() to extract value, with no timelock delay",
                riskCluster="privilege-escalation",
                testStrategy="verify timelock enforcement + multisig requirement",
            ))

    # Freeze-then-drain: pause blocks users, then admin drains
    for f in freezers:
        for s in stealers:
            if f.actor == s.actor and f.function != s.function:
                hypotheses.append(Hypothesis(
                    hypothesis=f"{f.actor} calls {f.function}() then {s.function}(): freeze-then-drain",
                    riskCluster="privilege-escalation",
                    testStrategy="check if pause blocks admin extraction or only user actions",
                ))
                break  # one per actor pair

    # Drain-then-brick: steal then destroy evidence
    for s in stealers:
        for b in brickers:
            if s.actor == b.actor and s.function != b.function:
                hypotheses.append(Hypothesis(
                    hypothesis=f"{s.actor} calls {s.function}() then {b.function}(): drain then destroy evidence",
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
                hypothesis=f"Compromised {other} plus {tl.actor}'s timelocked {tl.function}() (once the delay lapses) combine: multi-actor combo yields effective admin access",
                riskCluster="privilege-escalation",
                testStrategy="verify timelock delay + actor separation cannot be jointly defeated by a compromised instant actor front-running an expiring timelocked power",
            ))

    # Parameter cascading: a price/oracle parameter setter feeds a downstream
    # valuation cascade (setOracle → mispriced collateral → liquidation cascade
    # → insolvency), distinct from direct single-call extraction (doc 2.4 §4.5).
    _cascade_params = ("oracle", "price")
    for pm in privilege_matrix:
        # Same annotation strip as the keyword loop: without it any power
        # defined under `src/oracle/` or `contracts/pricing/` claimed a
        # price-manipulation cascade it has no part in. (#2500)
        fn_norm = _power_function(pm.function).lower().replace(" ", "").replace("_", "")
        if any(kw in fn_norm for kw in _cascade_params):
            hypotheses.append(Hypothesis(
                hypothesis=f"{pm.actor} calls {pm.function}() to manipulate the price/oracle feed, which gives mispriced positions, then a liquidation cascade, then protocol insolvency: parameter cascading",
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
    invariants: dict | None = None,
) -> ThreatModel:
    """Phase 2.4 — threat modeling outputs.

    Aggregates all Phase 2 data, builds the privilege matrix and
    hypotheses, returns the final :class:`ThreatModel`.
    """
    _log("starting threat modeling output aggregation")

    privilege_matrix = _build_privilege_matrix(
        actors, ask_power_flags(repo, actors, value_flow, output_dir))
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

    matrix_gap = privilege_matrix_gap(actors, privilege_matrix)
    if matrix_gap:
        _log(f"WARNING: {matrix_gap}")

    result = ThreatModel(
        privilegeMatrix=privilege_matrix,
        hypotheses=hypotheses,
        notes=matrix_gap,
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

    result.hypotheses = jev_order_hypotheses(result.hypotheses, repo, output_dir)

    # Computed AFTER the merge, so it counts the final artefact rather than the
    # freshly-generated slice of it. (#3313)
    if invariants is None:
        # Read the sibling artefact when the caller did not pass it, so the
        # tally is complete however the phase was driven.
        inv_path = (output_dir or Path(repo) / "audit-output"
                    / "p2_threat_modeling") / "invariants.json"
        with contextlib.suppress(OSError, ValueError):
            invariants = json.loads(inv_path.read_text(errors="replace"))
    result.substance = substance_tally(result.to_dict(), invariants)
    s = result.substance
    _log(
        f"substance: {s['trustBoundariesWithAssumption']}/{s['trustBoundaries']} "
        f"boundaries carry an assumption, "
        f"{s['attackTreesDerivedFromTarget']}/{s['attackTrees']} attack trees "
        f"derive from this target, "
        f"{s['invariantsWithExpression']}/{s['invariants']} invariants carry an "
        f"expression"
    )

    lines = [
        "=== Phase 2.4: Threat Modeling Outputs ===",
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


# Keep 3-char protocol acronyms (DVN, ULN, AMM, NFT) — they are meaningful
# enforcement locations — but drop file-extension / stop-word noise that a
# >2 threshold would otherwise let match almost every confirmed lead (`.sol`).
_LOC_STOPWORDS = frozenset({
    "sol", "abi", "bin", "txt", "cfg", "yml", "xml", "the", "and",
    "for", "are", "not", "via", "all", "any", "has", "was", "its",
})

# Assumptions are prose sentences, so their token filter has to be wider than
# the enforcement-location one: an assumption and a confirmed lead share words
# like "expected", "state" or "contract" constantly, and matching on those
# would report every assumption against every lead. (#2501)
_PROSE_STOPWORDS = _LOC_STOPWORDS | frozenset({
    "across", "actual", "after", "block", "cannot", "code", "contract",
    "data", "does", "each", "expected", "from", "function", "have", "into",
    "must", "only", "other", "over", "protocol", "same", "single", "state",
    "than", "that", "their", "them", "these", "this", "token", "tokens",
    "type", "used", "user", "users", "value", "values", "when", "which",
    "with", "within", "without",
})

_TOKEN_SPLIT_RE = re.compile(r"[^0-9a-z]+")

# Standard identifiers are written `ERC-20` in assumption prose but `erc20` in
# detector names (`erc20_scan`, `eip7702_scan`). Splitting on the hyphen yields
# `erc` + a 2-char number that the length filter then drops, so the two sides
# could never line up; collapse them to one token first. (#2501)
_STANDARD_ID_RE = re.compile(r"\b(erc|eip|sep|bip|rfc)[-_ ]?(\d+)")

# A quoted producer-supplied name (`'oracle'`), a call form (`transfer()`), a
# mixedCase identifier (`totalSupply`) or a dotted path (`block.timestamp`,
# `Vault.sol`) is a *code-shaped* mention: the assumption names a concrete
# protocol symbol, so one shared token is a real pointer. The call form
# deliberately forbids a space before `(` — otherwise an English parenthetical
# ("standard transfer behaviour (no fee-on-transfer)") promotes "behaviour" to
# a code symbol. (#2501)
_STRONG_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"['\"`]([^'\"`]{3,})['\"`]"),
    re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\("),
    re.compile(r"\b([a-z][a-z0-9]*[A-Z][A-Za-z0-9]*)\b"),
    re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b"),
)


def _text_tokens(text: str, stopwords: frozenset[str]) -> set[str]:
    """Lowercase alphanumeric tokens of *text*, minus short/noise words."""
    normalised = _STANDARD_ID_RE.sub(r"\1\2", text.lower())
    return {
        t for t in _TOKEN_SPLIT_RE.split(normalised)
        if len(t) > 2 and t not in stopwords
    }


def _assumption_match_tokens(assumption: dict) -> tuple[set[str], set[str]]:
    """Split an assumption's routing tokens into ``(strong, weak)``.

    ``enforcementLocation`` tokens are strong because a location is a direct
    pointer at the code; so are code-shaped mentions inside the assumption
    text. Everything else is prose and only counts in pairs. (#2501)
    """
    text = assumption.get("assumption") or ""
    loc = assumption.get("enforcementLocation") or ""

    strong = _text_tokens(loc, _LOC_STOPWORDS)
    for pattern in _STRONG_TOKEN_RES:
        for m in pattern.findall(text):
            strong |= _text_tokens(m, _PROSE_STOPWORDS)

    weak = _text_tokens(text, _PROSE_STOPWORDS) - strong
    return strong, weak


def ask_assumption_violations(threat_model: dict, triage: dict,
                              repo: Path | None, output_dir: Path | None) -> dict:
    """``{(assumption index, lead index): Answer}`` from one request per lead. (#3853)

    Every code-unenforced assumption is a candidate for every confirmed lead;
    the state is the lead (detector, reason, the code at its ``file:line``)
    and the assumption texts. ``{}`` with the model off.
    """
    from audit_core import jev
    from audit_core.jev import Noul
    from audit_core.jev_state import window_state

    if not jev.enabled() or repo is None:
        return {}
    assumptions = [(i, a) for i, a in enumerate(threat_model.get("environmentAssumptions") or [])
                   if isinstance(a, dict) and not a.get("enforcedInCode", True)]
    leads = [(j, ld) for j, ld in enumerate(triage.get("confirmedLeads") or [])
             if isinstance(ld, dict) and ld.get("file")]
    if not assumptions or not leads:
        return {}
    keys: list[int] = []
    reqs: list[tuple] = []
    for j, lead in leads:
        state = window_state(repo, str(lead["file"]), int(lead.get("line") or 0), context={
            "lead": {k: lead.get(k) for k in ("detector", "reason", "file", "line")},
            "assumptions": {f"a_{i}": a.get("assumption", "") for i, a in assumptions}})
        if "skippedReason" in state:
            continue
        qs = {f"a_{i}": Noul(
            f"Does this lead evidence a violation of the assumption: "
            f"{a.get('assumption', '')}") for i, a in assumptions}
        keys.append(j)
        reqs.append((state, qs, f"p2_threat_modeling/violated-assumptions#leads[{j}]"))
    out: dict = {}
    for j, r in zip(keys, jev.ask_many(reqs, output_dir=output_dir, phase="p2"), strict=True):
        for i, _a in assumptions:
            ans = r.get(f"a_{i}") if r else None
            if ans is not None:
                out[(i, j)] = ans
    return out


def find_violated_environment_assumptions(
    threat_model: dict,
    triage: dict,
    *,
    pair_answers: dict | None = None,
) -> list[dict]:
    """Surface environment assumptions broken by confirmed triage evidence.

    An assumption is considered *violated* when:
    - ``enforcedInCode=False`` (no on-chain enforcement found)
    - AND at least one confirmed lead's file/reason/detector text shares
      routing tokens with the assumption

    Matching used to key off ``enforcementLocation`` alone. That field is only
    ever written at the moment ``enforcedInCode`` is flipped True
    (``environment_audit._detect_enforcement``), so every assumption that
    survived the first filter carried ``""``, produced no tokens, and the
    function returned ``[]`` unconditionally — a false all-clear on every real
    artifact, which is worse than no helper at all. Unenforced assumptions are
    now matched on their own text too. (#2501)

    Tokens are graded, because one shared English word is not evidence:

    - *strong* — an ``enforcementLocation`` token, or a code-shaped token in
      the assumption text (see ``_assumption_match_tokens``). One suffices.
    - *weak* — any other content word. Two distinct ones must line up, so a
      lead about an unchecked ``transfer`` no longer drags in all dozen
      ERC-20 behaviour assumptions on the shared word "erc20" alone.

    A violated, code-unenforced assumption is a design-level bug proven by
    static analysis.

    *pair_answers* (:func:`ask_assumption_violations`) adds a typed answer per
    (assumption, lead) pair: a confident yes joins a pair the token grade
    missed, the grade is kept beside it as ``heuristicValue``, and the
    probability orders the list. It never sets a lead's bucket or status;
    a token-graded pair is never dropped by a model no. Absent, the join is
    the token one. (#3853)

    Returns a list sorted by breakage severity (keywords: drain/steal/loss
    sorts before others)::

        {
            "assumption": str,
            "breakageConsequence": str,
            "enforcementLocation": str,
            "matchedOn": [str],
            "matchingFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    env_assumptions: list[dict] = threat_model.get("environmentAssumptions") or []
    confirmed: list[dict] = triage.get("confirmedLeads") or []

    _HIGH_CONSEQUENCE = frozenset({
        "drain", "steal", "loss", "theft", "arbitrary", "unauthorized",
    })

    from audit_core import jev

    answers = pair_answers or {}
    results: list[dict] = []
    for ai, assumption in enumerate(env_assumptions):
        if assumption.get("enforcedInCode", True):
            continue  # has code enforcement — skip

        strong, weak = _assumption_match_tokens(assumption)
        modelled = any(k[0] == ai for k in answers)
        if not strong and not weak and not modelled:
            continue  # nothing to route on — withhold rather than guess

        matched_on: set[str] = set()
        matching: list[dict] = []
        best = -1.0
        for li, lead in enumerate(confirmed):
            answer = answers.get((ai, li))
            if answer is not None:
                lead_text = " ".join([
                    lead.get("file") or "", lead.get("reason") or "",
                    lead.get("detector") or ""])
                lead_tokens = _text_tokens(lead_text, frozenset())
                hit_strong = strong & lead_tokens
                hit_weak = weak & lead_tokens
                graded = bool(hit_strong) or len(hit_weak) >= 2
                state = jev.noul_state(answer)
                if not graded and state != "yes":
                    continue
                matched_on |= hit_strong | hit_weak if graded else set()
                best = max(best, answer.probability)
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                    "jev": {"violation": answer.record(state=state, heuristicValue=graded)},
                })
                continue
            lead_text = " ".join([
                lead.get("file") or "",
                lead.get("reason") or "",
                lead.get("detector") or "",
            ])
            # Token equality, not substring containment: `.sol`-style
            # fragments used to match half the corpus by accident.
            lead_tokens = _text_tokens(lead_text, frozenset())
            hit_strong = strong & lead_tokens
            hit_weak = weak & lead_tokens
            if not hit_strong and len(hit_weak) < 2:
                continue
            matched_on |= hit_strong | hit_weak
            matching.append({
                "detector": lead.get("detector", ""),
                "file": lead.get("file", ""),
                "line": lead.get("line", 0),
            })

        if matching:
            consequence = (assumption.get("breakageConsequence") or "").lower()
            results.append({
                "assumption": assumption.get("assumption", ""),
                "breakageConsequence": assumption.get("breakageConsequence", ""),
                "enforcementLocation": assumption.get("enforcementLocation", ""),
                "matchedOn": sorted(matched_on),
                "matchingFindings": matching,
                "_severity": any(kw in consequence for kw in _HIGH_CONSEQUENCE),
                "_p": best,
            })

    # Sort: high-consequence first; within that, the typed probability when
    # there is one (it is -1 for every row without, so keyless order holds).
    results.sort(key=lambda e: (not e.pop("_severity"), -e.pop("_p")))
    return results
