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


def structural_lanes(
    entry: dict,
    *,
    policies: frozenset[str] = frozenset(),
    aa_surface: bool = False,
) -> list[str]:
    """The lanes routed by evidence rather than by name. Pure. (#3413)

    Split out of :func:`lanes_for` so the typed-model routing (#3802) can keep
    them as hard includes: a detected AA surface, an external call beside a
    state write and a reconstructed policy are evidence, and a model answer
    sits beside evidence, it does not replace it.
    """
    entry_point = str(entry.get("entryPoint") or "")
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
    return lanes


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
    lanes = structural_lanes(entry, policies=policies, aa_surface=aa_surface)

    haystack = f"{access} {entry_point}".lower()
    for needle, lane in _LANE_TABLE:
        if needle in haystack and lane not in lanes:
            lanes.append(lane)

    return lanes or ["business-logic"]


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


# ── typed-model routing and scoring (#3802, #3810) ────────────────────────
#
# The keyword table routes on the function's NAME and four of the seven risk
# terms read queue fields nothing fills, so on a real run every funded locus
# scored the same and the knapsack tie-broke (#3570). One typed request per
# locus asks the code itself: a Noul per lane, a Choice of the primary lane, a
# Score for risk and one for hours. The answers are ranking inputs to the same
# deterministic knapsack; the keyword answers ride beside them as
# ``heuristicValue``, and the structural routes stay hard includes.


def jev_lanes(
    heuristic: list[str], structural: list[str], result: object,
) -> tuple[list[str], dict]:
    """``(lanes, record)`` for one locus from its typed answers. Pure. (#3802)

    A lane the model says yes to is added; a keyword lane it says a confident
    no to is dropped; a keyword lane it is unsure about stays, because an
    unsure answer is not evidence that the lane is wrong. Structural lanes are
    never dropped. With no lane answered the heuristic routing is returned
    unchanged and the record is empty.
    """
    from audit_core import jev
    from audit_core.jev_questions import lane_key

    get = getattr(result, "get", None)
    if get is None:
        return heuristic, {}
    answered: dict[str, dict] = {}
    yes: list[str] = []
    no: set[str] = set()
    for lane in P4_LANES:
        a = get(lane_key(lane))
        if a is None:
            continue
        state = jev.noul_state(a)
        answered[lane] = a.record(state=state)
        if state == "yes":
            yes.append(lane)
        elif state == "no":
            no.add(lane)
    if not answered:
        return heuristic, {}
    record: dict = {"heuristicValue": list(heuristic), "lanes": answered}
    primary = get("primaryLane")
    first: list[str] = []
    if primary is not None:
        label = jev.choice_label(primary)
        record["primaryLane"] = primary.record(
            heuristicValue=heuristic[0] if heuristic else "")
        if label in P4_LANES and label not in no:
            first.append(label)
    lanes: list[str] = []
    for lane in [*first, *structural, *yes, *(h for h in heuristic if h not in no)]:
        if lane not in lanes:
            lanes.append(lane)
    return lanes or ["business-logic"], record


def jev_scores(
    risk: int, hours: int, drivers: list[str], result: object,
) -> tuple[int, int, list[str], dict]:
    """``(risk, hours, drivers, record)`` with the typed Scores applied. Pure. (#3810)

    The model risk level replaces the additive stack, but a phase-3 triage
    lead still lifts it: a confirmed lead is evidence, not a guess. Hours come
    from the effort Score, clamped to the same per-locus ceiling.
    """
    from audit_core.jev_questions import LOCUS_HOURS_LEVELS, LOCUS_RISK_LEVELS

    get = getattr(result, "get", None)
    if get is None:
        return risk, hours, drivers, {}
    record: dict = {}
    a = get("risk")
    if a is not None:
        lifted = "a phase-3 triage lead already points here" in drivers
        new_risk = 1 + round(float(a.value) * 3) + (3 if lifted else 0)
        record["risk"] = a.record(heuristicValue=risk)
        drivers = [*drivers, (
            f"typed-model risk level {float(a.value):.2f} of "
            f"{len(LOCUS_RISK_LEVELS) - 1} replaces the additive weight {risk}")]
        risk = new_risk
    b = get("hours")
    if b is not None:
        new_hours = max(1, min(1 + round(float(b.value)), _MAX_LOCUS_HOURS,
                               len(LOCUS_HOURS_LEVELS)))
        record["hours"] = b.record(heuristicValue=hours)
        hours = new_hours
    return risk, hours, drivers, record


def ask_locus_questions(
    threat_model: dict | None,
    repo: Path | None,
    *,
    expected_policies: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
) -> dict:
    """``{entryPoint: JevResult}`` for every locus whose code could be read.

    The shell half of #3802 / #3810: one request per locus, all of them
    concurrent. Returns ``{}`` with the model off, so the caller's keyless
    path is the code path it always was.
    """
    from audit_core import jev
    from audit_core.jev import Score
    from audit_core.jev_questions import (
        LOCUS_HOURS_LEVELS,
        LOCUS_RISK_LEVELS,
        code_state,
        lane_questions,
    )

    if not jev.enabled() or repo is None:
        return {}
    fp = fingerprint or {}
    facts = {
        "category": fp.get("category") or "",
        "ercsDetected": list(fp.get("ercsDetected") or []),
        "accountAbstractionSurface": has_aa_surface(fingerprint),
        "policyTargets": sorted(policy_targets(expected_policies))[:60],
    }
    questions = {
        **lane_questions(),
        "risk": Score("How much review risk does this function carry?",
                      LOCUS_RISK_LEVELS),
        "hours": Score("How many reviewer-hours does a careful review of this "
                       "function take?", LOCUS_HOURS_LEVELS),
    }
    ids: list[str] = []
    reqs: list[tuple] = []
    for entry in _rows(threat_model, "reviewQueue"):
        ep = str(entry.get("entryPoint") or "").strip()
        if not ep or ep in ids:
            continue
        state = code_state(repo, ep, context={"queueEntry": entry, "facts": facts})
        if "skippedReason" in state:
            continue
        ids.append(ep)
        reqs.append((state, questions,
                     f"p2_threat_modeling/review-allocation.json#allocations[{ep}]"))
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p2")
    return {ep: r for ep, r in zip(ids, results, strict=True) if r}


def build_allocation(
    threat_model: dict | None,
    *,
    budget_hours: int = DEFAULT_BUDGET_HOURS,
    triage: dict | None = None,
    expected_policies: dict | None = None,
    fingerprint: dict | None = None,
    jev_answers: dict | None = None,
) -> ReviewAllocation:
    """The whole ``review-allocation.json`` payload. Pure.

    *threat_model* is a ``threat-model.json`` payload; its ``reviewQueue`` is the
    locus list. *triage* is an optional p3 ``triage.json``, used only to lift the
    weight of a locus a confirmed lead already points at.

    *expected_policies* and *fingerprint* are what make the spec-conformance and
    account-abstraction lanes reachable; both optional, and their absence narrows
    the routing rather than failing it. (#3413)

    *jev_answers* is :func:`ask_locus_questions`' output: per entry point, the
    typed routing and scores (#3802, #3810). Absent or empty, the allocation is
    the keyword one, byte for byte.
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
        jev_record: dict = {}
        answer = (jev_answers or {}).get(entry_point)
        if answer:
            lanes, routing = jev_lanes(
                lanes,
                structural_lanes(entry, policies=policies, aa_surface=aa_surface),
                answer)
            risk, hours, drivers, scores = jev_scores(risk, hours, drivers, answer)
            if routing:
                jev_record["routing"] = routing
            jev_record.update(scores)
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
            "jev": jev_record,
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
    jev_output_dir: Path | None = None,
) -> ReviewAllocation:
    """Allocate the review budget and write ``review-allocation.json``. The shell.

    *repo* is what the typed model reads the loci's code from, and
    *jev_output_dir* (else *output_dir*) is where its answers are recorded.
    Both are inert with the model off. (#3802, #3810)
    """
    _log(f"allocating {budget_hours} reviewer-hour(s) across the review queue")
    answers = ask_locus_questions(
        threat_model, repo, expected_policies=expected_policies,
        fingerprint=fingerprint, output_dir=jev_output_dir or output_dir,
    )
    result = build_allocation(
        threat_model, budget_hours=budget_hours, triage=triage,
        expected_policies=expected_policies, fingerprint=fingerprint,
        jev_answers=answers,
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
