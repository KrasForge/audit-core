"""Phase 2.14 — review-effort allocation over the review plan, under a budget.

``review_planning`` produces the review queue: *what* Phase 4 should look at, in
priority tiers. The question one step on — given N reviewer-hours, *how much* of
that queue gets covered and in what order — was written as an exact 0/1 knapsack
in ``logic/review_allocation.py`` (#2094) and then imported by nothing, so a
finite review budget was spent by feel. This orchestrator gives it the queue and
the budget. (#3378)

Two derived numbers drive the solve, and both are reported with their reasons
attached, because an unexplained weight is a number the reviewer cannot argue
with:

* **risk** — the queue entry's own priority tier, plus one contribution per
  hazard signal the entry carries (an external call, no access control, an
  untested path, a confirmed triage lead).
* **hours** — a cost estimate from the same entry: the call chain it spans, the
  external calls it makes, the state it touches.

The knapsack then maximises covered risk within the budget, which is exactly
"cover the highest-risk surface first when time is finite". Halving the budget
concentrates the funded set on the highest risk-density loci.

Functional core / imperative shell: :func:`build_allocation` is pure and
:func:`run_review_allocation` does the I/O. Pure Python, so there is no optional
solver binary to degrade on; an empty review queue records ``status="skipped"``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.artifact_io import atomic_write_text
from audit_core.logic.review_allocation import allocate, lanes_from_specs
from audit_core.models import (
    AllocatedLocus,
    LaneBudget,
    LaneCoverage,
    ReviewAllocation,
)
from audit_core.runner import log

PHASE = "2.14"

DEFAULT_BUDGET_HOURS = 40

#: The knapsack DP is O(budget x loci) *cells*, and each cell concatenates the
#: chosen-id tuple, so the real cost is O(budget x loci x |chosen|). Unbounded,
#: a fat-fingered ``--budget-hours 100000`` turns a planning tool into a hang.
#: These bounds cap the worst case at roughly 500 x 200 x 200 pointer copies (a
#: few seconds), and sit well above anything a real engagement uses: the largest
#: observed review queue is 76 loci, and 500 reviewer-hours is twelve weeks.
#: The clamp is recorded in ``coverageLimitation`` rather than applied silently,
#: because an allocation over a truncated queue is an allocation over a
#: different problem.
_MAX_BUDGET_HOURS = 500
_MAX_LOCI = 200

#: Per-locus hour cost ceiling. Past this the estimate says "large" rather than a
#: number the queue entry cannot support.
_MAX_LOCUS_HOURS = 6

#: P(lane) at or above which a Jev lane Noul routes the locus to that lane.
#: A provisional default until measured on bugbench (docs/jev-integration.md
#: §2.7); the substring table's answer is kept beside it either way. (#3802)
LANE_THRESHOLD = 0.5

#: Confidence the primary-lane Choice must clear to name the primary lane.
#: Provisional until measured on bugbench (§2.7). (#3802)
PRIMARY_LANE_CONFIDENCE = jev.DEFAULT_CHOICE_CONFIDENCE

#: The two Jev Scores that stand in for the additive risk stack and the hours
#: estimate. Level *i* maps to ``RISK_BY_LEVEL[i]`` / ``i + 1`` hours, spread
#: over the same range the additive terms span, so the knapsack reads a scored
#: locus and an unscored one on one scale. (#3810, #3570)
RISK_LEVELS: tuple[str, ...] = (
    "negligible: nothing of value is reachable from this locus",
    "low: touches value only through well-guarded or read-only paths",
    "moderate: moves or accounts for value under ordinary guards",
    "elevated: moves value, calls out, or is reachable by any caller",
    "high: a mistake here loses or locks user funds",
    "critical: a mistake here drains the protocol or hands over control",
)
RISK_BY_LEVEL: tuple[int, ...] = (1, 4, 7, 10, 13, 16)
HOURS_LEVELS: tuple[str, ...] = (
    "about one reviewer-hour", "about two reviewer-hours",
    "about three reviewer-hours", "about four reviewer-hours",
    "about five reviewer-hours", "six or more reviewer-hours",
)

#: A queue entry's ``accessControl`` label that marks the entry as unguarded
#: rather than naming a guard. ``review_planning`` writes the label, not a
#: modifier, for these.
_UNGUARDED_LABELS = frozenset({"", "none", "public", "external", "unprotected"})

#: accessControl label or entry-point substring, to the p4 lane that owns it.
#: First match wins, so the specific labels come before the generic name tests.
_LANE_TABLE: tuple[tuple[str, str], ...] = (
    ("dos-vector", "business-logic"),
    ("upgrade", "upgradeability"),
    ("implementation", "upgradeability"),
    ("proxy", "upgradeability"),
    ("bridge", "cross-chain"),
    ("relay", "cross-chain"),
    ("message", "cross-chain"),
    ("oracle", "oracle-pricing"),
    ("price", "oracle-pricing"),
    ("swap", "mev-ordering"),
    ("auction", "mev-ordering"),
    ("liquidat", "mev-ordering"),
    ("withdraw", "accounting"),
    ("deposit", "accounting"),
    ("mint", "accounting"),
    ("burn", "accounting"),
    ("transfer", "accounting"),
    ("claim", "accounting"),
    ("fee", "accounting"),
    ("owner", "access-control"),
    ("admin", "access-control"),
    ("role", "access-control"),
    ("pause", "access-control"),
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: object, key: str) -> list[dict]:
    if not isinstance(payload, dict):
        return []
    items = payload.get(key)
    if not isinstance(items, list):
        return []
    return [i for i in items if isinstance(i, dict)]


def _str_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if str(v).strip()]


#: The ten p4 review lanes that exist as subagents in `.claude/agents/`. Written
#: down so a lane no routing rule can produce is a test failure here rather than
#: a discovery two phases later. Three of them — reentrancy-composition,
#: spec-conformance, account-abstraction — had no entry in `_LANE_TABLE` at all,
#: so allocation could never emit them and every locus that belonged to them
#: landed in business-logic. (#3413)
P4_LANES: tuple[str, ...] = (
    "access-control", "accounting", "oracle-pricing", "reentrancy-composition",
    "upgradeability", "cross-chain", "mev-ordering", "business-logic",
    "spec-conformance", "account-abstraction",
)

#: Entry points that belong to the account-abstraction lane — consulted only
#: when the target actually has an AA surface, which is the same conditional
#: that decides whether the `account-abstraction-reviewer` subagent is
#: dispatched at all.
_AA_ENTRY_POINTS = (
    "validateuserop", "validatepaymasteruserop", "executeuserop", "postop",
    "installmodule", "uninstallmodule", "isvalidsignature", "executebatch",
    "validatesignature", "oninstall", "onuninstall", "executefromexecutor",
)

#: Fingerprint / surface signals that the target has an AA surface at all.
_AA_SURFACE_MARKERS = (
    "4337", "6900", "7579", "7702", "account-abstraction", "accountabstraction",
    "entrypoint", "paymaster", "smart-account",
)


def has_aa_surface(fingerprint: dict | None) -> bool:
    """True when p1 found an account-abstraction surface. Pure. (#3413)"""
    if not isinstance(fingerprint, dict):
        return False
    haystack = " ".join([
        str(fingerprint.get("category") or ""),
        str(fingerprint.get("specialistModule") or ""),
        " ".join(str(e) for e in (fingerprint.get("ercsDetected") or [])),
        " ".join(str(e) for e in (fingerprint.get("standardsDetected") or [])),
    ]).lower()
    return any(marker in haystack for marker in _AA_SURFACE_MARKERS)


def policy_targets(expected_policies: dict | None) -> frozenset[str]:
    """Every locus a reconstructed policy makes a claim about. Pure. (#3413)

    Spec conformance is not a property of an entry point's *name* — no function
    is called ``wrongPolicyTransfer`` — so a substring table cannot route it. The
    signal is that a reconstructed policy speaks about the locus, which is
    exactly what `expected-policies.json` records.
    """
    if not isinstance(expected_policies, dict):
        return frozenset()
    out: set[str] = set()
    for policy in expected_policies.get("policies") or []:
        if not isinstance(policy, dict):
            continue
        for key in ("function", "entryPoint", "locus", "target"):
            value = str(policy.get(key) or "").strip()
            if value:
                out.add(value.rsplit(".", 1)[-1].split("(", 1)[0])
        for value in policy.get("functions") or []:
            if isinstance(value, str) and value.strip():
                out.add(value.strip().rsplit(".", 1)[-1].split("(", 1)[0])
    return frozenset(o for o in out if o)


def lanes_for(
    entry: dict,
    *,
    policies: frozenset[str] = frozenset(),
    aa_surface: bool = False,
) -> list[str]:
    """Every p4 review lane that owns this locus, most specific first. Pure.

    ``lane_for`` returned a single string on the first keyword match, so a
    ``settleAuction`` that is simultaneously an MEV locus, an accounting locus
    and a reentrancy locus was filed under exactly one. Multi-lane loci are the
    norm, not the exception.

    Three lanes are routed structurally rather than by name, because their
    signal is not in the name and the keyword table actively absorbs them:
    ``mint``, ``burn``, ``transfer``, ``withdraw`` and ``deposit`` are precisely
    the functions where reentrancy lives and they all match ``accounting``
    first — so the lane most likely to hold a reentrancy bug was the lane
    guaranteed to claim it. The structural routes go ahead of the keyword table
    for that reason: a detected AA surface, an external call beside a state
    write, and a reconstructed policy are evidence; a substring is a guess.
    (#3413)
    """
    entry_point = str(entry.get("entryPoint") or "")
    access = str(entry.get("accessControl") or "")
    lanes: list[str] = []

    bare = entry_point.rsplit(".", 1)[-1].split("(", 1)[0]
    if aa_surface and bare.lower() in _AA_ENTRY_POINTS:
        lanes.append("account-abstraction")
    if _str_list(entry.get("externalCalls")) and _str_list(
        entry.get("stateVarsReadWritten")
    ):
        lanes.append("reentrancy-composition")
    if bare and bare in policies:
        lanes.append("spec-conformance")

    haystack = f"{access} {entry_point}".lower()
    for needle, lane in _LANE_TABLE:
        if needle in haystack and lane not in lanes:
            lanes.append(lane)

    return lanes or ["business-logic"]


# ── typed-model routing and scoring (Jev 2.16 / 2.17) ───────────────────────

#: Fingerprint signals that the target has a bridge / messaging surface.
_BRIDGE_SURFACE_MARKERS = (
    "bridge", "cross-chain", "crosschain", "messaging", "omnichain", "layerzero",
    "oapp", "ccip", "wormhole", "hyperlane", "axelar",
)


def has_bridge_surface(fingerprint: dict | None) -> bool:
    """True when p1 found a bridge / messaging surface. Pure. (#3802)"""
    if not isinstance(fingerprint, dict):
        return False
    haystack = " ".join([
        str(fingerprint.get("category") or ""),
        str(fingerprint.get("protocolType") or ""),
        " ".join(str(e) for e in (fingerprint.get("categories") or [])),
        " ".join(str(e) for e in (fingerprint.get("standardsDetected") or [])),
    ]).lower()
    return any(marker in haystack for marker in _BRIDGE_SURFACE_MARKERS)


def lane_facts(
    entry_point: str,
    *,
    fingerprint: dict | None = None,
    expected_policies: dict | None = None,
) -> dict[str, Any]:
    """The p1/p2 facts that go into the shared lane-routing state. Pure.

    ``jev_questions.review_lane_request`` puts these facts INTO the state, so
    the decision id is a digest over them: p4's ``lane_briefing`` (row 4.16)
    shares this answer only if it passes the identical facts. Both consumers
    therefore build them here rather than each assembling its own dict, which
    would fork one decision into two that can disagree. (#3802)
    """
    fp = fingerprint if isinstance(fingerprint, dict) else {}
    bare = str(entry_point or "").rsplit(".", 1)[-1].split("(", 1)[0]
    return {
        "ercs": sorted({str(e) for e in (fp.get("ercsDetected") or []) if str(e).strip()}),
        "accountAbstractionSurface": has_aa_surface(fp),
        "bridgeSurface": has_bridge_surface(fp),
        "policyTarget": bool(bare) and bare in policy_targets(expected_policies),
    }


def model_lanes(
    heuristic: list[str],
    answers: dict | None,
    *,
    hard_includes: tuple[str, ...] | list[str] = (),
) -> tuple[list[str], dict | None]:
    """``(lanes, provenance)`` from the lane Nouls and the primary Choice. Pure.

    *answers* is the ``JevResult.answers`` of a ``review_lane_request``, or
    ``None`` when the model did not run — the substring table's answer then
    stands unchanged. A lane is included at :data:`LANE_THRESHOLD`; the
    structural routes (*hard_includes*: a reconstructed policy, a detected AA
    surface) stay included whatever the model says, because they are evidence
    and not a guess. When no lane clears the threshold the table's answer
    stands rather than an empty routing. (#3802)
    """
    if not answers:
        return heuristic, None
    per_lane = {
        lane: answers[lane] for lane in P4_LANES
        if lane in answers and answers[lane].primitive == "noul"
    }
    above = sorted(
        (lane for lane, a in per_lane.items() if a.holds(LANE_THRESHOLD)),
        key=lambda lane: (-float(per_lane[lane].value), P4_LANES.index(lane)),
    )
    primary_ans = answers.get("primaryLane")
    primary = (primary_ans.label(PRIMARY_LANE_CONFIDENCE)
               if primary_ans is not None and primary_ans.primitive == "choice"
               else "unknown")
    lanes: list[str] = []
    if primary in P4_LANES:
        lanes.append(primary)
    for lane in [*hard_includes, *above]:
        if lane not in lanes:
            lanes.append(lane)
    if not lanes:
        lanes = list(heuristic)
    prov: dict[str, Any] = {
        "lanes": {
            "heuristicValue": list(heuristic),
            "byLane": {lane: a.provenance() for lane, a in per_lane.items()},
        },
    }
    if primary_ans is not None and primary_ans.primitive == "choice":
        prov["lane"] = {**primary_ans.provenance(), "heuristicValue": heuristic[0],
                        "label": primary}
    return lanes, prov


def model_score(
    risk: int, hours: int, answers: dict | None,
) -> tuple[int, int, dict | None]:
    """``(risk, hours, provenance)`` from the two Scores. Pure. (#3810)

    The additive stack's values are kept as ``heuristicValue``. Only the two
    numbers change; the knapsack that consumes them does not.
    """
    if not answers:
        return risk, hours, None
    prov: dict[str, Any] = {}
    r_ans = answers.get("risk")
    if r_ans is not None and r_ans.primitive == "score":
        lvl = max(0, min(r_ans.level(), len(RISK_BY_LEVEL) - 1))
        prov["risk"] = {**r_ans.provenance(), "heuristicValue": risk, "level": lvl}
        risk = RISK_BY_LEVEL[lvl]
    h_ans = answers.get("hours")
    if h_ans is not None and h_ans.primitive == "score":
        lvl = max(0, min(h_ans.level(), _MAX_LOCUS_HOURS - 1))
        prov["hours"] = {**h_ans.provenance(), "heuristicValue": hours, "level": lvl}
        hours = lvl + 1
    return risk, hours, (prov or None)


def score_questions() -> dict:
    """The two Scores asked over a locus's state beside the lane request.

    Asked as a SECOND request over the identical state rather than folded into
    the lane request: the lane request's questions are fixed by
    ``jev_questions.review_lane_request`` so p4 shares its decision, and adding
    two questions to it would change the digest and fork the lane answer. The
    state is memoised, so the body is still assembled once. (#3810)
    """
    from audit_core.jev import Score

    return {
        "risk": Score(
            "How much review risk does this function carry: what can a bug in "
            "it lose, lock or hand over, and who can reach it?", RISK_LEVELS),
        "hours": Score(
            "How long would a careful reviewer need to review this function "
            "and everything it calls?", HOURS_LEVELS),
    }


def lane_for(entry_point: str, access_control: str) -> str:
    """The p4 review lane that owns *entry_point*, by name alone. Pure.

    The keyword half of :func:`lanes_for`, kept for callers that have only the
    two strings. Falls back to ``business-logic``, which is the lane that takes
    anything no specialist lane claims. A locus is never dropped for want of a
    lane — though before #3413 that was true only in the weak sense: the locus
    survived, routed to a lane that was not the one that would find its bug.
    """
    haystack = f"{access_control} {entry_point}".lower()
    for needle, lane in _LANE_TABLE:
        if needle in haystack:
            return lane
    return "business-logic"


def triage_signal(triage: dict | None) -> tuple[frozenset[str], frozenset[str]]:
    """``(functions, files)`` a p3 triage lead already points at. Pure. (#3315)

    A confirmed lead is evidence the locus is worth hours, so it lifts the risk
    weight. Optional by design: the allocator sits at the p2 to p4 seam and must
    still work when run before triage, which is the common case.

    The two sets exist because the two producers carry different keys, and
    conflating them would fabricate matches. ``ExtraReviewTarget`` carries a
    ``function``, which joins the review queue's ``entryPoint`` exactly.
    ``ConfirmedLead`` carries only ``file`` and ``line`` — no function name — so
    it can only lift a locus whose ``entryPoint`` names that file, which is the
    shape ``review_planning`` writes for DoS vectors. A lead in a file whose
    functions are queued by bare name therefore contributes nothing here; that is
    a limit of the triage schema, not a judgement about the locus.
    """
    functions = {
        str(row.get("function") or "").strip()
        for row in _rows(triage, "extraReviewTargets")
        if str(row.get("function") or "").strip()
    }
    files = {
        str(row.get("file") or "").strip()
        for key in ("confirmedLeads", "extraReviewTargets")
        for row in _rows(triage, key)
        if str(row.get("file") or "").strip()
    }
    return frozenset(functions), frozenset(files)


def score_locus(
    entry: dict,
    confirmed_functions: frozenset[str] = frozenset(),
    confirmed_files: frozenset[str] = frozenset(),
) -> tuple[int, int, list[str]]:
    """``(risk, hours, drivers)`` for one review-queue entry. Pure.

    ``priority`` is the queue's own tier and is inverted here: ``review_planning``
    writes 1 for the most urgent, and a knapsack maximises, so the weight has to
    grow as the priority number shrinks.
    """
    entry_point = str(entry.get("entryPoint") or "")
    access = str(entry.get("accessControl") or "").strip().lower()
    call_chain = _str_list(entry.get("callChain"))
    state_vars = _str_list(entry.get("stateVarsReadWritten"))
    external = _str_list(entry.get("externalCalls"))
    cross_fn = _str_list(entry.get("crossFunctionDeps"))

    try:
        priority = int(entry.get("priority") or 3)
    except (TypeError, ValueError):
        priority = 3
    priority = max(1, min(priority, 5))
    risk = 6 - priority
    drivers = [f"priority tier {priority}"]

    # "no access control recorded" is only a risk signal on a symbol that has
    # something to protect. On an event and on a `pure` function returning a
    # constant it is trivially true, and with terms 5-7 unpopulated it was the
    # ONLY discriminating term left — so it actively promoted exactly the
    # entries that cannot carry a bug. On the Mochi run `Settled` (an event) and
    # `MochiProfileV0.baseFee` (`public pure`, returns 5/1000) each scored 6 and
    # each took an hour, while the oracle-pricing lane received zero. (#3570)
    has_evidence = bool(call_chain or state_vars or external or cross_fn)
    if access in _UNGUARDED_LABELS and has_evidence:
        risk += 1
        drivers.append("no access control recorded")
    if access == "untested":
        risk += 2
        drivers.append("path has no test coverage")
    if access == "dos-vector":
        risk += 1
        drivers.append("flagged as a DoS or griefing vector")
    if external:
        risk += 2
        drivers.append(f"{len(external)} external call(s)")
    if state_vars:
        risk += 1
        drivers.append(f"writes or reads {len(state_vars)} state var(s)")
    if cross_fn:
        risk += 1
        drivers.append(f"{len(cross_fn)} cross-function dependency/ies")
    if entry_point and (
        entry_point in confirmed_functions
        or any(f and f in entry_point for f in confirmed_files)
    ):
        risk += 3
        drivers.append("a phase-3 triage lead already points here")

    hours = 1
    hours += len(call_chain) // 4
    if external:
        hours += 1
    if len(state_vars) >= 3:
        hours += 1
    if cross_fn:
        hours += 1
    hours = max(1, min(hours, _MAX_LOCUS_HOURS))
    return risk, hours, drivers


def build_allocation(
    threat_model: dict | None,
    *,
    budget_hours: int = DEFAULT_BUDGET_HOURS,
    triage: dict | None = None,
    expected_policies: dict | None = None,
    fingerprint: dict | None = None,
    model_answers: dict[str, dict] | None = None,
) -> ReviewAllocation:
    """The whole ``review-allocation.json`` payload. Pure.

    *model_answers* maps an ``entryPoint`` to ``{"lanes": answers, "scores":
    answers}`` from the Jev shell (:func:`ask_model`); ``None`` — the no-key
    default — leaves every lane and weight exactly as the heuristics set
    them. (#3802, #3810)

    *threat_model* is a ``threat-model.json`` payload; its ``reviewQueue`` is the
    locus list. *triage* is an optional p3 ``triage.json``, used only to lift the
    weight of a locus a confirmed lead already points at.

    *expected_policies* and *fingerprint* are what make the spec-conformance and
    account-abstraction lanes reachable; both optional, and their absence narrows
    the routing rather than failing it. (#3413)
    """
    queue = _rows(threat_model, "reviewQueue")
    if not queue:
        reason = (
            "threat-model.json is absent. Run review-planning first; its review "
            "queue is what the budget is spent on"
            if not threat_model else
            "the threat model carries an empty review queue, so there is no "
            "locus to fund. This is UNKNOWN about what needs reviewing, not an "
            "allocation"
        )
        return ReviewAllocation(
            status="skipped", skippedReason=reason,
            budgetHours=max(int(budget_hours or 0), 0),
            notes="no review-effort allocation computed",
        )

    try:
        budget = int(budget_hours)
    except (TypeError, ValueError):
        budget = DEFAULT_BUDGET_HOURS
    budget = max(budget, 0)

    limitations: list[str] = []
    if budget > _MAX_BUDGET_HOURS:
        limitations.append(
            f"budget clamped from {budget} to {_MAX_BUDGET_HOURS} hour(s); the "
            f"allocation is over the clamped budget"
        )
        budget = _MAX_BUDGET_HOURS

    confirmed_functions, confirmed_files = triage_signal(triage)
    policies = policy_targets(expected_policies)
    aa_surface = has_aa_surface(fingerprint)
    scored: list[dict] = []
    seen: set[str] = set()
    for entry in queue:
        entry_point = str(entry.get("entryPoint") or "").strip()
        if not entry_point or entry_point in seen:
            continue
        seen.add(entry_point)
        risk, hours, drivers = score_locus(
            entry, confirmed_functions, confirmed_files)
        try:
            priority = int(entry.get("priority") or 3)
        except (TypeError, ValueError):
            priority = 3
        lanes = lanes_for(entry, policies=policies, aa_surface=aa_surface)
        answered = (model_answers or {}).get(entry_point) or {}
        jev_prov: dict | None = None
        if answered:
            bare = entry_point.rsplit(".", 1)[-1].split("(", 1)[0]
            hard = [lane for lane in lanes if (
                (lane == "spec-conformance" and bare in policies)
                or (lane == "account-abstraction" and aa_surface))]
            lanes, lane_prov = model_lanes(
                lanes, answered.get("lanes"), hard_includes=hard)
            risk, hours, score_prov = model_score(
                risk, hours, answered.get("scores"))
            jev_prov = {**(lane_prov or {}), **(score_prov or {})} or None
        scored.append({
            "id": entry_point,
            "priority": priority,
            "risk": risk,
            "hours": hours,
            "drivers": drivers,
            # The primary lane is what the knapsack groups by and what
            # `laneBudget` attributes hours to, so it stays single-valued and
            # the hours still sum to the budget. `lanes` carries the rest.
            "lane": lanes[0],
            "lanes": lanes,
            "jev": jev_prov,
        })

    if not scored:
        # A queue whose every entry is nameless is a broken queue, not an empty
        # one. Reporting "0 of 0 loci funded" with status=run would read as a
        # completed allocation over a target that needs no review.
        return ReviewAllocation(
            status="skipped",
            skippedReason=(
                f"the review queue holds {len(queue)} entry/entries and none "
                f"carries an entryPoint, so there is nothing to allocate against. "
                f"Re-run review-planning"
            ),
            budgetHours=budget,
            notes="no review-effort allocation computed",
            coverageLimitation="; ".join(limitations),
        )

    # Highest risk density first, so a clamp keeps the loci worth the hours.
    scored.sort(key=lambda s: (-(s["risk"] / s["hours"]), -s["risk"], s["id"]))
    if len(scored) > _MAX_LOCI:
        limitations.append(
            f"review queue clamped from {len(scored)} to {_MAX_LOCI} locus/loci, "
            f"keeping the highest risk-density ones; the deferred list is "
            f"therefore incomplete"
        )
        scored = scored[:_MAX_LOCI]

    result = allocate(lanes_from_specs(scored), budget)
    funded = set(result.chosen)

    allocations = [
        AllocatedLocus(
            entryPoint=s["id"],
            priority=s["priority"],
            risk=s["risk"],
            hours=s["hours"],
            riskDensity=round(s["risk"] / s["hours"], 4),
            funded=s["id"] in funded,
            lane=s["lane"],
            lanes=s["lanes"],
            drivers=s["drivers"],
            jev=s["jev"],
        )
        for s in scored
    ]

    rollup: dict[str, list[int]] = {}
    for locus in allocations:
        if not locus.funded:
            continue
        bucket = rollup.setdefault(locus.lane, [0, 0, 0])
        bucket[0] += locus.hours
        bucket[1] += 1
        bucket[2] += locus.risk
    lane_budget = [
        LaneBudget(lane=lane, hours=hours, loci=loci, risk=risk)
        for lane, (hours, loci, risk) in sorted(rollup.items())
    ]

    # Every lane, including the ones that got nothing. The allocation report used
    # to look complete because every locus was placed somewhere, so a lane with
    # zero loci was invisible: on the reported engagement, reentrancy-composition
    # and spec-conformance each got zero on a target whose worst bugs live in
    # exactly those two lanes, and p2's own synthesis had to flag it by hand.
    # An absence a reader can see is one they can question. (#3413)
    lane_coverage = []
    for lane in P4_LANES:
        carrying = [a for a in allocations if lane in (a.lanes or [a.lane])]
        lane_coverage.append(LaneCoverage(
            lane=lane,
            loci=len(carrying),
            funded=sum(1 for a in carrying if a.funded),
            primaryLoci=sum(1 for a in allocations if a.lane == lane),
        ))
    unfunded_lanes = [c.lane for c in lane_coverage if not c.funded]

    risk_total = sum(locus.risk for locus in allocations)
    notes = (
        f"{result.hours_used} of {budget} budgeted hour(s) allocated to "
        f"{len(funded)} of {len(allocations)} locus/loci, covering "
        f"{result.total_risk} of {risk_total} risk weight"
    )
    if not funded and allocations:
        notes += (
            ". No locus fits the budget, so the whole queue is deferred; raise "
            "the budget or accept that this surface goes unreviewed"
        )
    elif result.hours_left > 0 and len(funded) == len(allocations):
        notes += (
            f". The whole queue fits with {result.hours_left} hour(s) to spare, "
            f"so the budget is not the binding constraint"
        )
    lifted = sum(
        1 for locus in allocations
        if "a phase-3 triage lead already points here" in locus.drivers
    )
    if triage is None:
        notes += (
            ". No phase-3 triage was supplied, so every weight comes from the "
            "threat model alone"
        )
    elif not lifted:
        notes += (
            ". Phase-3 triage was supplied and lifted no locus: either it found "
            "nothing, or its leads carry a file and line that no queue entry "
            "names. Read triage.json to tell those apart"
        )

    if unfunded_lanes:
        notes += (
            ". Lanes with no funded locus: " + ", ".join(unfunded_lanes)
            + ". A lane at zero is either genuinely absent from this target or "
            "a routing gap; it is stated here so it can be questioned rather "
            "than read off as covered"
        )

    # Four of `score_locus`'s seven terms read queue fields `review_planning`
    # does not populate — `callChain`, `stateVarsReadWritten`, `externalCalls`,
    # `crossFunctionDeps` were 0/260 on the Mochi run — so the formula collapsed
    # to `6 - priority` and every funded locus scored 6. A 0/1 knapsack over a
    # constant weight is arbitrary tie-breaking, and the artefact read as
    # risk-weighted. Say when it is not. (#3570)
    distinct_risks = {locus.risk for locus in allocations}
    if len(allocations) > 1 and len(distinct_risks) < 2:
        limitations.append(
            f"every one of the {len(allocations)} scored loci carries the same "
            f"risk weight, so the knapsack had nothing to rank and the funded "
            f"set is arbitrary tie-breaking rather than a risk decision. The "
            f"queue populated none of callChain / stateVarsReadWritten / "
            f"externalCalls / crossFunctionDeps, which are four of the seven "
            f"scoring terms. Treat the allocation as priority-ordered only"
        )

    return ReviewAllocation(
        status="run",
        budgetHours=budget,
        hoursAllocated=result.hours_used,
        hoursUnallocated=max(result.hours_left, 0),
        lociTotal=len(allocations),
        lociFunded=len(funded),
        riskTotal=risk_total,
        riskCovered=result.total_risk,
        riskCoverage=round(result.total_risk / risk_total, 4) if risk_total else 0.0,
        allocations=allocations,
        laneBudget=lane_budget,
        laneCoverage=lane_coverage,
        unfundedLanes=unfunded_lanes,
        deferred=[locus.entryPoint for locus in allocations if not locus.funded],
        coverageLimitation="; ".join(limitations),
        notes=notes,
    )


def run_review_allocation(
    threat_model: dict | None = None,
    *,
    budget_hours: int = DEFAULT_BUDGET_HOURS,
    triage: dict | None = None,
    expected_policies: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
    repo: Path | None = None,
    jev_root: Path | None = None,
) -> ReviewAllocation:
    """Allocate the review budget and write ``review-allocation.json``. The shell.

    *repo* and *jev_root* (the audit-output root) enable the typed-model lane
    routing and locus scoring when ``TYPESAFE_API_KEY`` is set. Without the key
    nothing is read or asked, and the artefact is byte-identical to the
    heuristic one. (#3802, #3810)
    """
    _log(f"allocating {budget_hours} reviewer-hour(s) across the review queue")
    answers = None
    if repo is not None and jev.enabled():
        answers = ask_model(
            repo, threat_model, expected_policies=expected_policies,
            fingerprint=fingerprint,
            jev_root=jev_root if jev_root is not None else output_dir)
    result = build_allocation(
        threat_model, budget_hours=budget_hours, triage=triage,
        expected_policies=expected_policies, fingerprint=fingerprint,
        model_answers=answers,
    )
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{result.lociFunded} of {result.lociTotal} locus/loci funded with "
            f"{result.hoursAllocated} hour(s)"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "review-allocation.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result


def ask_model(
    repo: Path,
    threat_model: dict | None,
    *,
    expected_policies: dict | None = None,
    fingerprint: dict | None = None,
    jev_root: Path | None = None,
) -> dict[str, dict]:
    """Ask the lane routing (2.16) and the two locus Scores (2.17). The shell.

    One lane request per locus, built by the shared
    ``jev_questions.review_lane_request`` so p4's briefing (4.16) reads the
    same decision, and one Score request over the identical state. Returns
    ``{entryPoint: {"lanes": answers, "scores": answers}}`` for the loci the
    model answered. A locus with no resolvable body (a DoS-vector label, a
    risk-cluster name) is left to the heuristics. (#3802, #3810)
    """
    from audit_core.jev_questions import review_lane_request
    from audit_core.phases.p2_threat_modeling.jev_support import (
        SourceIndex,
        askable,
        output_root,
    )

    index = SourceIndex(repo)
    items: list[tuple[Any, dict]] = []
    consumers: list[str | dict[str, str]] = []
    keys: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entry in _rows(threat_model, "reviewQueue"):
        ep = str(entry.get("entryPoint") or "").strip()
        if not ep or ep in seen:
            continue
        seen.add(ep)
        loc = index.locate(ep)
        if loc is None:
            continue
        facts = lane_facts(ep, fingerprint=fingerprint,
                           expected_policies=expected_policies)
        state, lane_qs = review_lane_request(repo, loc[0], loc[1], facts)
        if not askable(state):
            continue
        where = f"p2_threat_modeling/review-allocation.json#allocations[{ep}]"
        items.append((state, lane_qs))
        consumers.append(f"{where}.lanes")
        keys.append((ep, "lanes"))
        items.append((state, score_questions()))
        consumers.append({"risk": f"{where}.risk", "hours": f"{where}.hours"})
        keys.append((ep, "scores"))
    if not items:
        return {}
    out: dict[str, dict] = {}
    with jev.session(output_root(jev_root), phase="p2") as js:
        results = js.ask_many(items, consumers=consumers)
    for (ep, kind), res in zip(keys, results, strict=True):
        if res.answers:
            out.setdefault(ep, {})[kind] = res.answers
    return out
