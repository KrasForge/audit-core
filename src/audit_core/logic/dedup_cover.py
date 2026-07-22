"""Finding dedup as minimal set-cover over root causes (#2093).

p7 dedup collapses duplicate findings; choosing the **minimal representative set**
that still covers every distinct root cause / affected locus is a **set-cover** —
approximated today by grouping. This is the exact/greedy solver: given each
candidate finding and the root causes it covers, pick the fewest findings whose
union covers every root cause, so the report carries one representative per cause
without dropping coverage.

Pure-Python (exact for the small finding sets a review produces, greedy beyond a
limit); clingo does the optimal cover at scale when present.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

_EXACT_LIMIT = 18


@dataclass(frozen=True, slots=True)
class Cover:
    """A minimal representative set of findings covering every root cause."""

    chosen: tuple[str, ...]
    optimal: bool
    method: str

    def covers(self, candidates: dict[str, set[str]]) -> set[str]:
        covered: set[str] = set()
        for f in self.chosen:
            covered |= candidates.get(f, set())
        return covered

    def to_dict(self) -> dict:
        return {"chosen": list(self.chosen), "size": len(self.chosen),
                "optimal": self.optimal, "method": self.method}


def _greedy(candidates: dict[str, set[str]], universe: set[str]) -> tuple[str, ...]:
    remaining = set(universe)
    chosen: list[str] = []
    pool = dict(candidates)
    while remaining:
        best = max(pool, key=lambda f: (len(pool[f] & remaining), f))
        if not (pool[best] & remaining):
            break
        chosen.append(best)
        remaining -= pool[best]
        del pool[best]
    return tuple(sorted(chosen))


def minimal_representatives(candidates: dict[str, set[str]]) -> Cover:
    """Fewest findings whose covered root causes union to the full universe.

    *candidates* maps ``finding_id -> {root causes it covers}``.
    """
    universe: set[str] = set().union(*candidates.values()) if candidates else set()
    if not universe:
        return Cover((), optimal=True, method="trivial")

    keys = sorted(candidates)
    if len(keys) > _EXACT_LIMIT:
        return Cover(_greedy(candidates, universe), optimal=False, method="greedy")

    for k in range(1, len(keys) + 1):
        for combo in combinations(keys, k):
            covered: set[str] = set()
            for f in combo:
                covered |= candidates[f]
            if covered >= universe:
                return Cover(tuple(sorted(combo)), optimal=True, method="exact")
    return Cover(tuple(keys), optimal=True, method="exact")  # pragma: no cover


def candidates_from_findings(findings: list[dict], *, id_key: str = "id",
                             cause_key: str = "rootCause") -> dict[str, set[str]]:
    """Build the ``finding -> {root cause}`` map from finding dicts.

    A finding with no explicit root cause covers a singleton keyed by its own id,
    so it is never silently dropped from the cover.
    """
    out: dict[str, set[str]] = {}
    for f in findings:
        fid = str(f.get(id_key, ""))
        if not fid:
            continue
        cause = f.get(cause_key)
        out.setdefault(fid, set()).add(str(cause) if cause else f"self:{fid}")
    return out
