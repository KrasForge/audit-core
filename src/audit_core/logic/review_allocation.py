"""Review-effort allocation under a time budget (ASP, p4) (#2094).

#2073 makes lane *selection* declarative ("cross-chain lane because bridge fact
X"). The next question — given N reviewer-hours, *how much* to spend where to
**maximize risk coverage** — is a 0/1 knapsack over the lanes (each lane has a
risk weight and an hour cost). This is the pure-Python exact solver (a DP over
integer hours, which the small lane counts and budgets a review uses make cheap);
clingo generalises it to fractional / multi-reviewer allocation when present.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Lane:
    id: str
    risk: int
    hours: int


@dataclass(frozen=True, slots=True)
class Allocation:
    """The chosen lanes under the time budget."""

    chosen: tuple[str, ...]
    total_risk: int
    hours_used: int
    budget: int
    skipped: tuple[str, ...]

    @property
    def hours_left(self) -> int:
        return self.budget - self.hours_used

    def to_dict(self) -> dict:
        return {
            "chosen": list(self.chosen),
            "totalRisk": self.total_risk,
            "hoursUsed": self.hours_used,
            "hoursLeft": self.hours_left,
            "budget": self.budget,
            "skipped": list(self.skipped),
        }


def allocate(lanes: list[Lane], budget: int) -> Allocation:
    """Select lanes to maximize covered risk within *budget* reviewer-hours.

    Exact 0/1 knapsack (DP over integer hours). Ties in risk are broken toward
    fewer hours, then lexicographically, for a deterministic plan.
    """
    if budget <= 0 or not lanes:
        return Allocation((), 0, 0, max(budget, 0), tuple(sorted(x.id for x in lanes)))

    # dp[h] = (best_risk, chosen_ids_tuple, hours_used) achievable within h hours.
    dp: list[tuple[int, tuple[str, ...], int]] = [(0, (), 0)] * (budget + 1)
    for lane in lanes:
        if lane.hours <= 0:
            continue
        for h in range(budget, lane.hours - 1, -1):
            cand_risk = dp[h - lane.hours][0] + lane.risk
            cand_ids = dp[h - lane.hours][1] + (lane.id,)
            cand_hours = dp[h - lane.hours][2] + lane.hours
            cur = dp[h]
            better = cand_risk > cur[0] or (
                cand_risk == cur[0] and cand_hours < cur[2]
            )
            if better:
                dp[h] = (cand_risk, cand_ids, cand_hours)

    best = max(dp, key=lambda e: (e[0], -e[2]))
    chosen = tuple(sorted(best[1]))
    skipped = tuple(sorted(x.id for x in lanes if x.id not in set(chosen)))
    return Allocation(chosen, best[0], best[2], budget, skipped)


def lanes_from_specs(specs: list[dict]) -> list[Lane]:
    """Build :class:`Lane` list from ``{id, risk, hours}`` dicts."""
    return [Lane(str(s["id"]), int(s.get("risk", 0)), int(s.get("hours", 1))) for s in specs]
