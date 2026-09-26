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
from typing import Any

from audit_core import jev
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


# ── Jev 2.23: danger flags from the power's body ────────────────────────────

#: P(flag) at or above which a danger flag reads True. A provisional default
#: until measured on bugbench (docs/jev-integration.md §2.7). The keyword flag
#: is kept as ``heuristicValue`` beside it. (#3844)
DANGER_THRESHOLD = 0.5
DANGER_FLAGS: dict[str, str] = {
    "canSteal": ("Can the holder of this power use it to move value out of the "
                 "protocol or to itself, directly or by changing what value is "
                 "measured by (a price feed, an oracle, a rate)?"),
    "canFreeze": ("Can the holder of this power use it to stop users from "
                  "withdrawing, transferring or otherwise using their funds?"),
    "canBrick": ("Can the holder of this power use it to leave the protocol "
                 "permanently unusable (destroyed, locked, or upgraded to "
                 "something broken)?"),
}

_POWER_FILE_RE = re.compile(r"^(?P<fn>.*?)\s*\((?P<file>[^()]*\.(?:sol|vy))\)\s*$")


def power_label(power: str) -> str:
    """A ``SourceIndex`` label for a power: ``file#fn`` when annotated."""
    m = _POWER_FILE_RE.match(str(power or ""))
    if m:
        return f"{m.group('file').strip()}#{m.group('fn').strip()}"
    return _power_function(str(power or ""))


def ask_power_flags(repo: Path, actors: dict, value_flow: dict | None,
                    output_dir: Path | None) -> dict[tuple[str, str], dict]:
    """One request per power with the three danger Nouls. The shell. (#3844)"""
    from audit_core.jev import Noul
    from audit_core.phases.p2_threat_modeling.jev_index import (
        SourceIndex,
        askable,
        function_state,
        output_root,
    )

    index = SourceIndex(repo)
    vf = value_flow or {}
    facts = {k: vf.get(k) for k in ("valueCustody", "feeExtractionPoints",
                                     "oracleDependencies") if vf.get(k)}
    qs = {k: Noul(v) for k, v in DANGER_FLAGS.items()}
    keys, items, consumers = [], [], []
    for actor in actors.get("actors", []) or []:
        name = actor.get("name", "")
        for power in actor.get("powers", []) or []:
            if not isinstance(power, str):
                continue
            state = function_state(repo, index, power_label(power),
                                   {"actor": name, "power": power, "valueFlow": facts})
            if not askable(state):
                continue
            keys.append((name, power))
            items.append((state, qs))
            consumers.append(
                f"p2_threat_modeling/threat-model.json#privilegeMatrix[{name}.{power}]")
    if not items:
        return {}
    with jev.session(output_root(output_dir), phase="p2") as js:
        results = js.ask_many(items, consumers=consumers)
    return {k: r.answers for k, r in zip(keys, results, strict=True) if r.answers}


def _build_privilege_matrix(
    actors: dict, answers: dict[tuple[str, str], dict] | None = None,
) -> list[PrivilegeMatrixEntry]:
    """Build a privilege matrix from actors.json data.

    *answers* maps ``(actor, power)`` to the 2.23 danger Nouls; a flag then
    reads the Noul at :data:`DANGER_THRESHOLD` and keeps the keyword flag as
    ``heuristicValue``. ``None`` leaves the keyword flags. (#3844)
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

            flags = {"canSteal": can_steal, "canFreeze": can_freeze,
                     "canBrick": can_brick}
            prov: dict[str, Any] = {}
            ans = (answers or {}).get((name, power)) or {}
            for flag, heuristic in list(flags.items()):
                a = ans.get(flag)
                if a is None:
                    continue
                flags[flag] = a.holds(DANGER_THRESHOLD)
                prov[flag] = {**a.provenance(), "heuristicValue": heuristic}
            entries.append(PrivilegeMatrixEntry(
                actor=name,
                function=power,
                instant=instant,
                timelocked=timelocked,
                canSteal=flags["canSteal"],
                canFreeze=flags["canFreeze"],
                canBrick=flags["canBrick"],
                jev=prov or None,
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


# ── Jev 2.24: hypothesis applicability ──────────────────────────────────────

#: Confidence the test-strategy Choice must clear to replace the template's
#: strategy. Provisional until measured on bugbench (§2.7). (#3848)
STRATEGY_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE
#: Hypotheses asked about per request; a longer list is split into chunks.
_HYPOTHESES_PER_REQUEST = 60


def _h_get(h: object, key: str) -> Any:
    return h.get(key) if isinstance(h, dict) else getattr(h, key, None)


def _h_set(h: object, key: str, value: Any) -> None:
    if isinstance(h, dict):
        h[key] = value
    else:
        setattr(h, key, value)


def hypothesis_request(chunk: list, contracts: dict) -> tuple[dict, dict]:
    """``(state, questions)`` over one chunk of hypotheses. (#3848)"""
    from audit_core.jev import Choice, Noul

    strategies = sorted({str(_h_get(h, "testStrategy") or "") for h in chunk} - {""})
    state = {"hypotheses": [{"n": i, "hypothesis": str(_h_get(h, "hypothesis") or ""),
                             "riskCluster": str(_h_get(h, "riskCluster") or "")}
                            for i, h in enumerate(chunk)],
             "contracts": contracts}
    qs: dict[str, Any] = {}
    for i in range(len(chunk)):
        qs[f"applies{i}"] = Noul(
            f"Does hypothesis #{i} apply to this target: does the code have the "
            f"surface it is about, so testing it could find a real bug?")
        if len(strategies) > 1:
            qs[f"strategy{i}"] = Choice(
                f"Which test strategy fits hypothesis #{i} best?",
                dict.fromkeys(strategies))
    return state, qs


def apply_hypothesis_answers(hypotheses: list, answers: list[dict | None]) -> list:
    """Stamp applicability and order the list, most applicable first. Pure.

    *answers* is aligned with *hypotheses*. No hypothesis is removed and no
    text is generated; an unanswered one keeps its place relative to the
    others. (#3848)
    """
    for h, ans in zip(hypotheses, answers, strict=True):
        if not ans:
            continue
        prov: dict[str, Any] = {}
        a = ans.get("applies")
        if a is not None:
            _h_set(h, "applicability", round(float(a.value), 4))
            prov["applicability"] = a.provenance()
        st = ans.get("strategy")
        if st is not None:
            label = st.label(STRATEGY_CONFIDENCE)
            current = str(_h_get(h, "testStrategy") or "")
            if label != "unknown" and label != current:
                prov["testStrategy"] = {**st.provenance(), "heuristicValue": current}
                _h_set(h, "testStrategy", label)
        if prov:
            _h_set(h, "jev", {**(_h_get(h, "jev") or {}), **prov})

    def key(h: object) -> float:
        v = _h_get(h, "applicability")
        return -float(v) if v is not None else -0.5

    return sorted(hypotheses, key=key)


def score_hypotheses(hypotheses: list, repo: Path, output_dir: Path | None) -> list:
    """Ask the 2.24 applicability questions over the final list. The shell."""
    from audit_core.phases.p2_threat_modeling.jev_index import SourceIndex, output_root

    contracts = {c: i["functions"] for c, i in SourceIndex(repo).contracts().items()}
    chunks = [hypotheses[i:i + _HYPOTHESES_PER_REQUEST]
              for i in range(0, len(hypotheses), _HYPOTHESES_PER_REQUEST)]
    items = [hypothesis_request(c, contracts) for c in chunks]
    with jev.session(output_root(output_dir), phase="p2") as js:
        results = js.ask_many(items, consumers=[
            "p2_threat_modeling/threat-model.json#hypotheses"] * len(items))
    aligned: list[dict | None] = []
    for chunk, res in zip(chunks, results, strict=True):
        for i in range(len(chunk)):
            if not res.answers:
                aligned.append(None)
                continue
            aligned.append({k: res.answers.get(f"{k}{i}")
                            for k in ("applies", "strategy")
                            if res.answers.get(f"{k}{i}") is not None})
    return apply_hypothesis_answers(hypotheses, aligned)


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

    power_answers = (ask_power_flags(repo, actors, value_flow, output_dir)
                     if jev.enabled() else None)
    privilege_matrix = _build_privilege_matrix(actors, power_answers)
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

    if jev.enabled() and result.hypotheses:
        result.hypotheses = score_hypotheses(result.hypotheses, repo, output_dir)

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


def find_violated_environment_assumptions(
    threat_model: dict,
    triage: dict,
    *,
    answers: dict[tuple[int, int], Any] | None = None,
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

    *answers* maps ``(assumption index, lead index)`` to the Jev 2.25 Noul
    "does this lead evidence a violation of this assumption?". An answered
    pair is joined at :data:`VIOLATION_THRESHOLD` instead of by the token
    grade, which is kept as ``heuristicValue``; the probability orders the
    list. It never sets a lead's triage bucket or ``status``. (#3853)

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

    results: list[dict] = []
    for a_idx, assumption in enumerate(env_assumptions):
        if assumption.get("enforcedInCode", True) is True:
            continue  # has code enforcement — skip

        strong, weak = _assumption_match_tokens(assumption)
        modelled = any(k[0] == a_idx for k in (answers or {}))
        if not strong and not weak and not modelled:
            continue  # nothing to route on — withhold rather than guess

        matched_on: set[str] = set()
        matching: list[dict] = []
        best = 0.0
        for l_idx, lead in enumerate(confirmed):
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
            token_hit = bool(hit_strong) or len(hit_weak) >= 2
            ans = (answers or {}).get((a_idx, l_idx))
            if ans is not None:
                if not ans.holds(VIOLATION_THRESHOLD):
                    continue
            elif not token_hit:
                continue
            if token_hit:
                matched_on |= hit_strong | hit_weak
            row = {
                "detector": lead.get("detector", ""),
                "file": lead.get("file", ""),
                "line": lead.get("line", 0),
            }
            if ans is not None:
                row["jev"] = {"violation": {**ans.provenance(), "heuristicValue": token_hit}}
                best = max(best, float(ans.value))
            matching.append(row)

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

    # Sort: high-consequence first, then (with the model) the most probable
    # violation first. Without answers every `_p` is 0 and the order is the
    # one it always was.
    results.sort(key=lambda e: (not e.pop("_severity"), -e.pop("_p")))
    return results


#: P(lead evidences the violation) at or above which a (lead, assumption) pair
#: is joined. A provisional default until measured on bugbench
#: (docs/jev-integration.md §2.7). (#3853)
VIOLATION_THRESHOLD = 0.5


def ask_violation_answers(threat_model: dict, triage: dict, repo: Path | None,
                          jev_root: Path | None) -> dict[tuple[int, int], Any]:
    """One request per confirmed lead over every unenforced assumption. (#3853)

    State: the lead, the function body at its locus when one resolves, and the
    assumption texts. Returns ``{(assumption index, lead index): answer}``.
    """
    from audit_core.jev import Noul
    from audit_core.jev_state import function_state
    from audit_core.phases.p2_threat_modeling.jev_index import output_root

    envs = threat_model.get("environmentAssumptions") or []
    open_idx = [i for i, a in enumerate(envs)
                if isinstance(a, dict) and a.get("enforcedInCode", True) is not True]
    leads = triage.get("confirmedLeads") or []
    if not open_idx or not leads:
        return {}
    items, consumers = [], []
    for li, lead in enumerate(leads):
        body: dict = {}
        if repo is not None and lead.get("file") and lead.get("line"):
            st = function_state(repo, lead["file"], int(lead["line"]))
            if not st.get("skippedReason"):
                body = {"function": st.get("function"), "name": st.get("name")}
        state = {"lead": {k: lead.get(k) for k in ("detector", "file", "line", "reason",
                                                   "snippet") if lead.get(k)},
                 **body,
                 "assumptions": {str(i): envs[i].get("assumption", "") for i in open_idx}}
        qs = {f"a{i}": Noul(
            f"Does this lead evidence a violation of assumption {i} "
            f"({str(envs[i].get('assumption', ''))[:200]!r})?") for i in open_idx}
        items.append((state, qs))
        consumers.append(f"p2_threat_modeling/violated-assumptions#leads[{li}]")
    with jev.session(output_root(jev_root), phase="p2") as js:
        results = js.ask_many(items, consumers=consumers)
    out: dict[tuple[int, int], Any] = {}
    for li, res in enumerate(results):
        for i in open_idx:
            a = res.get(f"a{i}")
            if a is not None:
                out[(i, li)] = a
    return out
