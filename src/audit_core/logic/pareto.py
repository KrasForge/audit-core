"""Multi-objective exploit selection — the Pareto frontier (#2095).

``optimal_exploit_chains`` (#2011) and ``economic_optimum`` (#2012) optimize a
*single* objective (net profit). But an exploit trades off several axes — profit,
attacker capital required, and detectability — and the interesting answer is the
**Pareto frontier**: the exploits that are not dominated on every axis, so a
reader sees the whole trade-off surface rather than one arbitrary scalarization.

This is the pure-Python frontier solver (an O(n²) domination scan, ample for the
handful of exploits a target yields); clingo enumerates the frontier under extra
constraints when present.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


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
    front: list[dict] = []
    for i, cand in enumerate(pool):
        if not any(
            _dominates(other, cand, objectives)
            for j, other in enumerate(pool)
            if j != i
        ):
            front.append(cand)
    return front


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
