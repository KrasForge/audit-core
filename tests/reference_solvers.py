"""The solvers AUDIT-210 removed from ``src``, kept as the oracle for Logos.

They are the shipped code as it was, so ``test_logos_parity.py`` compares Logos
with what audit-core used to answer. :func:`answer` puts them behind the Logos
contracts, for the tests of the callers on a machine without Logos.
"""

from __future__ import annotations

from collections.abc import Iterable
from itertools import combinations

from audit_core.logic.mitigation import EXACT_LIMIT as _EXACT_LIMIT
from audit_core.logic.mitigation import CutSet
from audit_core.logic.pareto import Objective

PORTFOLIO = """
{ pick(A) : attack(A) }.
:- #sum { U,A : pick(A), upfront(A, U) } > B, capital(B).
:- pick(A), margin(A, M), M <= 0.
#maximize { M,A : pick(A), margin(A, M) }.
#show pick/1.
"""


def _greedy(paths: list[set[str]]) -> frozenset[str]:
    remaining = [set(p) for p in paths if p]
    chosen: set[str] = set()
    while remaining:
        # Pick the leaf that hits the most still-uncovered paths.
        counts: dict[str, int] = {}
        for p in remaining:
            for leaf in p:
                counts[leaf] = counts.get(leaf, 0) + 1
        best = max(counts, key=lambda k: (counts[k], k))
        chosen.add(best)
        remaining = [p for p in remaining if best not in p]
    return frozenset(chosen)


def minimal_cut_set(paths: list[set[str]]) -> CutSet:
    """The smallest set of mitigations that intersects every path.

    A path with no leaves (unconditionally reachable) means the tree cannot be
    fully cut; it is reported via ``breaks_all`` being satisfiable only when every
    path is non-empty. Exact for small candidate sets, greedy beyond ``_EXACT_LIMIT``.
    """
    nonempty = [p for p in paths if p]
    if not nonempty:
        return CutSet(frozenset(), optimal=True, method="trivial")

    candidates = sorted(set().union(*nonempty))
    if len(candidates) > _EXACT_LIMIT:
        return CutSet(_greedy(nonempty), optimal=False, method="greedy")

    # Exact: smallest k such that some k-subset hits every path.
    for k in range(1, len(candidates) + 1):
        for combo in combinations(candidates, k):
            cut = set(combo)
            if all(cut & path for path in nonempty):
                return CutSet(frozenset(cut), optimal=True, method="exact")
    return CutSet(frozenset(candidates), optimal=True, method="exact")  # pragma: no cover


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


def knapsack(facts: str) -> list[int]:
    """Return the finding indices in one profit-maximal portfolio."""
    import clingo

    ctl = clingo.Control()
    solve_cfg = ctl.configuration.solve
    solve_cfg.models = 0
    solve_cfg.opt_mode = "opt"  # a single proven-optimal model suffices
    ctl.add("base", [], f"{PORTFOLIO}\n{facts}")
    ctl.ground([("base", [])])

    best: list[int] | None = None
    best_cost: list[int] | None = None
    with ctl.solve(yield_=True) as handle:
        for m in handle:
            picks = sorted(a.arguments[0].number
                           for a in m.symbols(shown=True) if a.name == "pick")
            cost = list(m.cost)
            if best_cost is None or cost < best_cost:
                best_cost, best = cost, picks
    return best or []


def answer(document: dict) -> dict:
    """A receipt for a ``logos.opt-problem-v1``, in the shape Logos gives it."""
    kind = document["kind"]
    if kind == "cutset":
        cut = minimal_cut_set([set(p["elements"]) for p in document["paths"]])
        result: dict = {"picked": sorted(cut.mitigations), "optimal": cut.optimal, "method": cut.method}
        status = "PROVEN_UNBOUNDED" if cut.optimal else "UNKNOWN_OR_TIMEOUT"
    elif kind == "pareto":
        rows = [{**i["scores"], "id": i["id"]} for i in document["items"]]
        front = pareto_front(rows, [
            Objective(o["key"], o["direction"] == "max") for o in document["objectives"]])
        result, status = {"picked": [r["id"] for r in front]}, "PROVEN_UNBOUNDED"
    else:
        best: tuple[int, tuple] = (0, ())
        items = document["items"]
        for k in range(len(items) + 1):
            for combo in combinations(items, k):
                if sum(i["cost"] for i in combo) <= document["budget"]:
                    best = max(best, (sum(i["value"] for i in combo), tuple(i["id"] for i in combo)))
        result, status = {"picked": list(best[1]), "value": best[0]}, "PROVEN_UNBOUNDED"
    return {"status": status, "result": result, "claims": [], "counterexample": None, "error": None,
            "backend": {"name": "reference", "version": "0"}}
