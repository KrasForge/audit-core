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


def attack_tree_sets(facts: str) -> list[list[int]]:
    """Pure-Python reference evaluator for the flattened attack-tree fact language."""
    leaves: set[int] = set()
    or_nodes: set[int] = set()
    and_nodes: set[int] = set()
    children: dict[int, list[int]] = {}
    root: int | None = None
    for raw in facts.splitlines():
        line = raw.strip().rstrip(".")
        for name, sink in (("leaf", leaves), ("or_node", or_nodes),
                           ("and_node", and_nodes)):
            if line.startswith(f"{name}("):
                sink.add(int(line[len(name) + 1:-1]))
                break
        else:
            if line.startswith("child("):
                parent, child = line[len("child("):-1].split(",")
                children.setdefault(int(parent), []).append(int(child))
            elif line.startswith("root("):
                root = int(line[len("root("):-1])

    def achieve(node: int) -> list[frozenset[int]]:
        if node in leaves:
            return [frozenset({node})]
        kids = children.get(node, [])
        if node in or_nodes:
            return [s for k in kids for s in achieve(k)]
        if node in and_nodes:
            combos: list[frozenset[int]] = [frozenset()]
            for k in kids:
                ksets = achieve(k)
                if not ksets:
                    return []
                combos = [c | s for c in combos for s in ksets]
            return combos
        return []

    if root is None:
        return []
    return [sorted(s) for s in achieve(root)]


def exploit_chain_seqs(facts: str, maxlen: int) -> list[list[int]]:
    """Pure-Python reference solver matching the deleted ``exploit_chain.lp`` semantics."""
    findings: list[int] = []
    impact: dict[int, int] = {}
    provides: dict[int, set[int]] = {}
    requires: dict[int, set[int]] = {}
    initial: set[int] = set()

    for raw in facts.splitlines():
        line = raw.strip().rstrip(".")
        if line.startswith("finding("):
            f = int(line[len("finding("):-1])
            findings.append(f)
            provides.setdefault(f, set())
            requires.setdefault(f, set())
        elif line.startswith("impact("):
            f_s, w_s = line[len("impact("):-1].split(",")
            impact[int(f_s)] = int(w_s)
        elif line.startswith("provides("):
            f_s, c_s = line[len("provides("):-1].split(",")
            provides.setdefault(int(f_s), set()).add(int(c_s))
        elif line.startswith("requires("):
            f_s, c_s = line[len("requires("):-1].split(",")
            requires.setdefault(int(f_s), set()).add(int(c_s))
        elif line.startswith("initial("):
            initial.add(int(line[len("initial("):-1]))

    best_score: tuple[int, int] | None = None
    best_chains: list[list[int]] = []

    def dfs(chain: list[int], used: set[int], have: set[int], earned: set[int], total_w: int) -> None:
        nonlocal best_score, best_chains
        if len(chain) >= 2:
            score = (total_w, -len(chain))
            if best_score is None or score > best_score:
                best_score = score
                best_chains = [list(chain)]
            elif score == best_score and chain not in best_chains:
                best_chains.append(list(chain))
        if len(chain) >= maxlen:
            return
        for f in findings:
            if f in used:
                continue
            req = requires.get(f, set())
            if not (req <= have):
                continue
            if chain and not (req & earned):
                continue
            prov = provides.get(f, set())
            chain.append(f)
            used.add(f)
            dfs(chain, used, have | prov, earned | prov, total_w + impact.get(f, 0))
            used.remove(f)
            chain.pop()

    dfs([], set(), set(initial), set(), 0)
    return best_chains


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
    elif kind == "attack-tree":
        result = {"sets": attack_tree_sets(document["facts"])}
        status = "PROVEN_UNBOUNDED"
    elif kind == "exploit-chain":
        result = {"chains": exploit_chain_seqs(document["facts"], int(document["maxlen"]))}
        status = "PROVEN_UNBOUNDED"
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
