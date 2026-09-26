"""Phase 10.9 — optimal monitor placement under a cost budget.

p10 stands up monitors, and *which* ones to run has always been picked by hand.
Under a finite budget of on-chain reads and alert volume that is a budgeted
maximum-coverage problem, and ``logic/monitor_placement.py`` (#2092) solved it
and was imported by nothing. (#3367)

The two inputs the solver needs are assembled here from artefacts that already
exist, and only one of them is recorded anywhere:

* **flows** — the value paths worth watching, taken from ``value-flow.json``:
  every custody ledger, every custodied asset, every fee-extraction point, and
  every oracle the protocol prices against. These are recorded facts.
* **cost** — NOT recorded. Nothing in the pipeline measures what a monitor costs
  to run. What *is* observable is the monitor's own type, and the cost profiles
  differ by an order of magnitude between them: an event watcher is a
  subscription, while a per-block invariant check reads state every block
  forever. So cost is a **type proxy** (:data:`TYPE_COST`), every row carries
  ``costBasis`` naming the type it came from, and ``costMeasured`` is False
  everywhere. A budget spent against a proxy is a planning aid, not a bill.

Coverage is a name match: a monitor covers a flow when the flow's name appears
in the monitor's trigger, threshold or description. That is deliberately
conservative — an unnamed flow is reported as uncovered rather than assumed
watched, because the uncovered set is the output an operator acts on and
inflating coverage is the one error that makes this tool worse than nothing.

Functional core / imperative shell: :func:`build_monitor_placement` is pure and
:func:`run_monitor_placement` does the I/O. Pure Python; the clingo path in
``logic/monitor_placement`` is not reached from here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.logic.monitor_placement import monitors_from_specs, place_monitors
from audit_core.models import (
    MonitorCandidate,
    MonitorPlacement,
    UncoveredFlow,
)
from audit_core.runner import log

PHASE = "10.9"

#: Monitor type to its relative running cost. An event subscription is cheap; a
#: per-block state read is not. The scale is relative units, not currency, which
#: is why the budget is expressed in the same units.
TYPE_COST: dict[str, int] = {
    "failed-tx": 1,
    "privileged-action": 1,
    "upgrade": 1,
    "value-movement": 2,
    "oracle-deviation": 3,
    "invariant": 5,
}
#: What an unrecognised type costs. Deliberately the most expensive tier rather
#: than the cheapest: under-pricing an unknown monitor buys it a place in the
#: plan the budget cannot actually afford.
DEFAULT_COST = 5

#: The default budget, in the same relative units. Roughly "ten cheap watchers".
DEFAULT_BUDGET = 10


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: object, *path: str) -> list[dict]:
    """The well-formed dict rows at ``payload[path...]``."""
    node: object = payload
    for key in path:
        if not isinstance(node, dict):
            return []
        node = node.get(key)
    if not isinstance(node, list):
        return []
    return [r for r in node if isinstance(r, dict)]


def _strings(payload: object, *path: str) -> list[str]:
    node: object = payload
    for key in path:
        if not isinstance(node, dict):
            return []
        node = node.get(key)
    if not isinstance(node, list):
        return []
    return [str(x) for x in node if isinstance(x, str) and x.strip()]


def value_flows(value_flow: dict | None) -> list[str]:
    """The value paths worth watching, from ``value-flow.json``. Pure.

    Ledgers and custodied assets are where value rests, fee-extraction points
    are where it leaves, and an oracle is what the protocol prices all of it
    against. A monitor set that covers those covers the money.
    """
    out: list[str] = []
    out += _strings(value_flow, "valueCustody", "ledgers")
    out += _strings(value_flow, "valueCustody", "custodiedAssets")
    out += _strings(value_flow, "feeExtractionPoints")
    for risk in _rows(value_flow, "oracleRisks", "feeds"):
        name = str(risk.get("feed") or risk.get("name") or "")
        if name:
            out.append(name)
    # Order-preserving dedup: the artefact reads as a plan, so a stable order
    # matters more than a sorted one.
    seen: set[str] = set()
    ordered: list[str] = []
    for flow in out:
        if flow not in seen:
            seen.add(flow)
            ordered.append(flow)
    return ordered


def monitor_cost(monitor: dict) -> tuple[int, str]:
    """A monitor's relative running cost, and the basis for it. Pure."""
    kind = str(monitor.get("type") or "").strip().lower()
    if kind in TYPE_COST:
        return TYPE_COST[kind], f"type '{kind}'"
    return DEFAULT_COST, (
        f"unrecognised type '{kind or 'none'}', priced at the most expensive "
        f"tier so it cannot buy a place the budget cannot afford"
    )


def _covers(monitor: dict, flows: list[str]) -> list[str]:
    """The flows this monitor names, in its trigger / threshold / description."""
    blob = " ".join(
        str(monitor.get(k) or "")
        for k in ("trigger", "threshold", "description", "id", "type")
    ).lower()
    return [f for f in flows if f and re.escape(f.lower()) and f.lower() in blob]


def candidate_rows(monitoring: dict | None, patterns: dict | None) -> list[tuple[str, dict]]:
    """``(source, row)`` for every proposed monitor, first id wins. Pure."""
    out: list[tuple[str, dict]] = []
    seen: set[str] = set()
    for src, rows in (
        ("monitoring-plan", _rows(monitoring, "monitoringPlan", "monitors")),
        ("monitor-patterns", _rows(patterns, "patterns")),
    ):
        for row in rows:
            mid = str(row.get("id") or row.get("name") or "")
            if not mid or mid in seen:
                continue
            seen.add(mid)
            out.append((src, row))
    return out


def candidate_monitors(
    monitoring: dict | None, patterns: dict | None, flows: list[str],
    answers: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[MonitorCandidate]:
    """Every monitor the pipeline has proposed, priced and mapped to flows. Pure.

    Two sources: the p10 monitoring plan, and the patterns the #2115 / #2116
    lowering produced. A pattern that has not been placed yet is still a
    candidate — that is the point of placing them.

    *answers* (10.11, keyed by monitor id) carry a ``covers:<i>`` Noul per flow
    and a ``cost`` Score. The name match undercounts whenever a monitor
    describes a flow in other words, and the type proxy prices every monitor
    of a type the same. A confident coverage answer adds (P >= τ) or removes
    (P <= 1-τ) a pair, and a confident cost tier replaces the type proxy as
    the solver's cost input; the name match and the proxy stay as
    ``heuristicValue``. The solver itself is untouched. ``None`` is today's
    placement exactly. (#3894)
    """
    out: list[MonitorCandidate] = []
    for src, row in candidate_rows(monitoring, patterns):
        mid = str(row.get("id") or row.get("name") or "")
        cost, basis = monitor_cost(row)
        covers = _covers(row, flows)
        jev_rec: dict = {}
        a = (answers or {}).get(mid)
        if a:
            covers, cost, basis, jev_rec = _apply_answers(a, flows, covers, cost, basis)
        out.append(MonitorCandidate(
            id=mid,
            source=src,
            type=str(row.get("type") or ""),
            tool=str(row.get("tool") or ""),
            severity=str(row.get("severity") or ""),
            cost=cost,
            costBasis=basis,
            covers=covers,
            jev=jev_rec,
        ))
    return out


def _apply_answers(
    a: Mapping[str, Any], flows: list[str], covers: list[str], cost: int, basis: str,
) -> tuple[list[str], int, str, dict]:
    from audit_core.phases.p10_monitoring import jev_signals as _js

    named = set(covers)
    kept: list[str] = []
    rows: list[dict] = []
    for i, flow in enumerate(flows):
        ans = a.get(f"covers:{i}")
        has = flow in named
        if ans is not None:
            p = float(ans.value)
            verdict = True if p >= _js.COVERAGE_TAU else False if p <= 1 - _js.COVERAGE_TAU else None
            rows.append({"flow": flow, **_js.stamp(ans, has, applied=verdict is not None)})
            if verdict is not None:
                has = verdict
        if has:
            kept.append(flow)
    rec: dict = {"covers": rows} if rows else {}
    c = a.get("cost")
    if c is not None:
        label = _js.score_label(c, _js.COST_TIER_LEVELS, _js.COST_TIER_TAU)
        rec["cost"] = _js.stamp(c, cost, applied=label is not None,
                                value=label or "unknown")
        if label is not None:
            new = _js.COST_TIER_LEVELS.index(label) + 1
            basis = (f"Jev cost-tier score '{label}' (the type proxy said {cost}: {basis}); "
                     f"estimated, not measured")
            cost = new
    return kept, cost, basis, rec


def build_monitor_placement(
    value_flow: dict | None,
    monitoring: dict | None = None,
    patterns: dict | None = None,
    *,
    budget: int = DEFAULT_BUDGET,
    answers: Mapping[str, Mapping[str, Any]] | None = None,
) -> MonitorPlacement:
    """The whole ``monitor-placement.json`` payload. Pure."""
    flows = value_flows(value_flow)
    if not flows:
        return MonitorPlacement(
            status="skipped", budget=budget,
            skippedReason=(
                "value-flow.json is absent. Run value-flow-scan first; the "
                "flows it records are what the placement covers"
                if not value_flow else
                "the value-flow scan recorded no ledger, custodied asset, fee "
                "sink or oracle, so there is no value path to cover. This is "
                "UNKNOWN about what needs watching, not a target with nothing "
                "to watch"
            ),
        )

    candidates = candidate_monitors(monitoring, patterns, flows, answers)
    if not candidates:
        return MonitorPlacement(
            status="skipped", budget=budget, flows=flows,
            skippedReason=(
                "no monitor has been proposed yet, so there is nothing to place. "
                "Run monitor-scaffold or invariant-monitor first"
            ),
        )

    placement = place_monitors(
        set(flows),
        monitors_from_specs([
            {"id": c.id, "covers": c.covers, "cost": c.cost} for c in candidates
        ]),
        budget,
    )
    chosen = set(placement.chosen)
    by_id = {c.id: c for c in candidates}
    uncovered = [
        UncoveredFlow(
            flow=f,
            reason=(
                "no proposed monitor names this flow"
                if not any(f in c.covers for c in candidates) else
                "a monitor covers it, but the budget did not reach that monitor"
            ),
            coveredBy=[c.id for c in candidates if f in c.covers],
        )
        for f in sorted(placement.uncovered)
    ]
    return MonitorPlacement(
        status="run",
        budget=budget,
        spent=placement.total_cost,
        withinBudget=placement.within_budget,
        fullCoverage=placement.full_coverage,
        flows=flows,
        chosen=[by_id[m] for m in placement.chosen if m in by_id],
        rejected=[c for c in candidates if c.id not in chosen],
        covered=sorted(placement.covered),
        uncovered=uncovered,
        notes=(
            "flows are measured from value-flow.json; monitor cost is a proxy "
            "derived from the monitor's type and is not measured anywhere in "
            "the pipeline. Read costBasis before spending against this budget. "
            "A flow no monitor names is reported uncovered rather than assumed "
            "watched"
        ),
    )


def run_monitor_placement(
    value_flow: dict | None = None,
    monitoring: dict | None = None,
    patterns: dict | None = None,
    *,
    budget: int = DEFAULT_BUDGET,
    output_dir: Path | None = None,
    repo: Path | None = None,
    audit_output: Path | None = None,
) -> MonitorPlacement:
    """Place monitors under *budget* and write the artefact. The shell.

    With the typed model on, each candidate gets one request (10.11): a
    coverage Noul per flow and a cost-tier Score. *audit_output* is the
    audit-output root the Jev session records under. (#3894)
    """
    _log(f"placing monitors under a budget of {budget}")
    from audit_core.phases.p10_monitoring import jev_signals as _js

    answers = None
    with _js.session(audit_output if audit_output is not None else output_dir) as js:
        flows = value_flows(value_flow)
        if js.enabled and flows:
            answers = _js.ask_monitor_coverage(
                js, [r for _s, r in candidate_rows(monitoring, patterns)], flows,
                value_flow=value_flow,
                index=_js.SourceIndex(repo) if repo is not None else None).answers
    result = build_monitor_placement(
        value_flow, monitoring, patterns, budget=budget, answers=answers)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{len(result.chosen)} monitor(s) for {result.spent}/{result.budget}, "
            f"{len(result.covered)} flow(s) covered, "
            f"{len(result.uncovered)} left unwatched"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "monitor-placement.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
