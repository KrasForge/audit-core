"""Multi-objective exploit selection — the Pareto frontier (#2095).

``optimal_exploit_chains`` (#2011) and ``economic_optimum`` (#2012) optimize a
*single* objective (net profit). But an exploit trades off several axes — profit,
attacker capital required, and detectability — and the interesting answer is the
**Pareto frontier**: the exploits that are not dominated on every axis, so a
reader sees the whole trade-off surface rather than one arbitrary scalarization.

Logos computes the frontier (AUDIT-210). What stays here is the comparison of two
exploits, which names the ones that dominate a given exploit.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from audit_core import logos_client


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
    """The non-dominated subset of *items*, in their order, from Logos.

    Raises :class:`~audit_core.logos_client.LogosUnavailable` when there is no answer.
    """
    pool = list(items)
    if not pool:
        return []
    result = logos_client.solve_opt({
        "name": "pareto-front", "kind": "pareto",
        "items": [{"id": str(n), "scores": {o.key: item.get(o.key, 0) for o in objectives}}
                  for n, item in enumerate(pool)],
        "objectives": [{"key": o.key, "direction": "max" if o.maximize else "min"}
                       for o in objectives],
    })
    return [pool[int(n)] for n in result["picked"]]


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
