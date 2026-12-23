"""Multi-objective exploit selection — the Pareto frontier (#2095).

``optimal_exploit_chains`` (#2011) and ``economic_optimum`` (#2012) optimize a
*single* objective (net profit). But an exploit trades off several axes — profit,
attacker capital required, and detectability — and the interesting answer is the
**Pareto frontier**: the exploits that are not dominated on every axis, so a
reader sees the whole trade-off surface rather than one arbitrary scalarization.

Logos computes the frontier. :func:`is_dominated` stays here, because it explains a
single comparison to the reader rather than searching for anything.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from audit_core.logic import logos


@dataclass(frozen=True, slots=True)
class Objective:
    """One optimization axis: its key and whether more is better."""

    key: str
    maximize: bool


def _dominates(a: dict, b: dict, objectives: list[Objective]) -> bool:
    """Whether *a* dominates *b*: at least as good on all axes, strictly better on one."""
    at_least_as_good = True
    strictly_better = False
    for obj in objectives:
        av, bv = a.get(obj.key, 0), b.get(obj.key, 0)
        if obj.maximize:
            if av < bv:
                at_least_as_good = False
            if av > bv:
                strictly_better = True
        else:
            if av > bv:
                at_least_as_good = False
            if av < bv:
                strictly_better = True
    return at_least_as_good and strictly_better


def pareto_front(items: Iterable[dict], objectives: list[Objective]) -> list[dict]:
    """The non-dominated subset of *items* under *objectives* (order preserved)."""
    pool = list(items)
    result = logos.optimize(
        "pareto", "pareto-front",
        items=[{"id": str(i), "scores": {o.key: item[o.key] for o in objectives if o.key in item}} for i, item in enumerate(pool)],
        objectives=[{"key": o.key, "direction": "max" if o.maximize else "min"} for o in objectives],
    )
    return [pool[int(i)] for i in result["picked"]]


# The exploit trade-off: more profit is better; less capital and less
# detectability are better.
EXPLOIT_OBJECTIVES = [
    Objective("profit", maximize=True),
    Objective("capital", maximize=False),
    Objective("detectability", maximize=False),
]


def exploit_frontier(exploits: Iterable[dict]) -> list[dict]:
    """The Pareto-optimal exploits over (profit ↑, capital ↓, detectability ↓)."""
    return pareto_front(exploits, EXPLOIT_OBJECTIVES)


def is_dominated(item: dict, others: Iterable[dict], objectives: list[Objective]) -> bool:
    """Whether *item* is dominated by any of *others*."""
    return any(_dominates(o, item, objectives) for o in others)
