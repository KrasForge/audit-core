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
from audit_core.models import AllocatedLocus, LaneBudget, ReviewAllocation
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


def lane_for(entry_point: str, access_control: str) -> str:
    """The p4 review lane that owns *entry_point*. Pure.

    Falls back to ``business-logic``, which is the lane that takes anything no
    specialist lane claims. A locus is never dropped for want of a lane.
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

    if access in _UNGUARDED_LABELS:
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
) -> ReviewAllocation:
    """The whole ``review-allocation.json`` payload. Pure.

    *threat_model* is a ``threat-model.json`` payload; its ``reviewQueue`` is the
    locus list. *triage* is an optional p3 ``triage.json``, used only to lift the
    weight of a locus a confirmed lead already points at.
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
        scored.append({
            "id": entry_point,
            "priority": priority,
            "risk": risk,
            "hours": hours,
            "drivers": drivers,
            "lane": lane_for(entry_point, str(entry.get("accessControl") or "")),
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
            drivers=s["drivers"],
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
        deferred=[locus.entryPoint for locus in allocations if not locus.funded],
        coverageLimitation="; ".join(limitations),
        notes=notes,
    )


def run_review_allocation(
    threat_model: dict | None = None,
    *,
    budget_hours: int = DEFAULT_BUDGET_HOURS,
    triage: dict | None = None,
    output_dir: Path | None = None,
) -> ReviewAllocation:
    """Allocate the review budget and write ``review-allocation.json``. The shell."""
    _log(f"allocating {budget_hours} reviewer-hour(s) across the review queue")
    result = build_allocation(threat_model, budget_hours=budget_hours, triage=triage)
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
