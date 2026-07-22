"""Optimal monitor placement under a cost budget (ASP, p10) (#2092).

p10 stands up post-deployment monitors, but *which* invariants to watch — under a
finite budget of on-chain reads / alert volume, covering every high-value flow —
is a **budgeted set-cover / maximum-coverage** problem, chosen by hand today. This
is the pure-Python solver: each candidate monitor covers a set of value-flows at a
cost; pick a set that covers all flows within budget, or — when full coverage is
unaffordable — the set that maximizes coverage within budget, reporting what is
left unwatched (never a silent gap).

Greedy by marginal coverage-per-cost (the standard budgeted-cover heuristic);
clingo does the exact optimum at scale when present.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Monitor:
    id: str
    covers: frozenset[str]
    cost: int


@dataclass(frozen=True, slots=True)
class Placement:
    """The chosen monitors, their cost, and coverage under the budget."""

    chosen: tuple[str, ...]
    total_cost: int
    covered: frozenset[str]
    uncovered: frozenset[str]
    within_budget: bool

    @property
    def full_coverage(self) -> bool:
        return not self.uncovered

    def to_dict(self) -> dict:
        return {
            "chosen": list(self.chosen),
            "totalCost": self.total_cost,
            "covered": sorted(self.covered),
            "uncovered": sorted(self.uncovered),
            "withinBudget": self.within_budget,
            "fullCoverage": self.full_coverage,
        }


def place_monitors(flows: set[str], monitors: list[Monitor], budget: int) -> Placement:
    """Select monitors to cover *flows* within *budget* (max-coverage if unaffordable)."""
    remaining = set(flows)
    spent = 0
    chosen: list[str] = []
    pool = [m for m in monitors if m.cost <= budget]

    while remaining:
        # Best marginal coverage per unit cost among affordable monitors.
        best: Monitor | None = None
        best_ratio = 0.0
        for m in pool:
            if m.id in chosen or spent + m.cost > budget:
                continue
            gain = len(m.covers & remaining)
            if gain == 0:
                continue
            ratio = gain / max(m.cost, 1)
            if ratio > best_ratio or (ratio == best_ratio and best and m.id < best.id):
                best, best_ratio = m, ratio
        if best is None:
            break
        chosen.append(best.id)
        spent += best.cost
        remaining -= best.covers

    covered = set(flows) - remaining
    return Placement(
        chosen=tuple(chosen),
        total_cost=spent,
        covered=frozenset(covered),
        uncovered=frozenset(remaining),
        within_budget=spent <= budget,
    )


def monitors_from_specs(specs: list[dict]) -> list[Monitor]:
    """Build :class:`Monitor` list from ``{id, covers, cost}`` dicts."""
    return [
        Monitor(str(s["id"]), frozenset(str(x) for x in s.get("covers", [])), int(s.get("cost", 1)))
        for s in specs
    ]
