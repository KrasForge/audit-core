"""Phase 1 — graph reachability / cycle / diamond as declarative Datalog (#2016).

`graph_analysis.py` hand-rolls the graph algorithms that are, structurally,
native Datalog — transitive closure and cycle detection over the call /
inheritance graph. This module expresses those as the ``logic/rules/graph.dl``
ruleset and exposes them as a **reusable reachability relation**: the shared
substrate the state-machine / message-lifecycle rules build on (#2017), with
each derivation carrying its facts (why-provenance, #1989).

Deliberate scope — the *small* graphs. The linear-time call-graph algorithms
(iterative Tarjan SCC, BFS depth, longest-path DP, betweenness centrality) stay
in ``graph_analysis.py``: their numeric / ordered / path outputs are not
Datalog-expressible, and transitive closure over a large call graph is O(V^2)
where the hand-rolled versions are O(V+E) (there is a 3000-node SCC stress test).
The ADR (``docs/adr-001-datalog-engine.md``) scopes the pure-Python engine to
tiny fact volumes. These helpers are equivalence-tested against the hand-rolled
algorithms on small fixtures, so the rule is provably the same relation.

The one consumer folded onto the rules is :func:`find_diamonds` — inheritance
lattices are tiny and its shared-ancestor join *is* a Datalog rule; see
:func:`find_diamonds_datalog`.
"""

from __future__ import annotations

from collections import deque

from audit_core.logic import Datalog
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset

RULESET = "graph"


def _engine(adj: dict[str, list[str]]) -> Datalog:
    """Build a Datalog engine with ``edge``/``node`` facts for *adj*."""
    eng = Datalog().add_rules(load_ruleset(RULESET))
    for src, targets in adj.items():
        eng.add_fact("node", (src,))
        for tgt in targets:
            eng.add_fact("node", (tgt,))
            eng.add_fact("edge", (src, tgt))
    return eng


def reachable_from(adj: dict[str, list[str]], start: str) -> set[str]:
    """Nodes reachable from *start* (excluding *start* itself).

    The declarative twin of ``graph_analysis.bfs_reachable(adj, start)[0]``.
    """
    model = _engine(adj).run()
    return {str(y) for (x, y) in model.query("reachable")
            if str(x) == start and str(y) != start}


def nodes_in_cycles(adj: dict[str, list[str]]) -> set[str]:
    """Every node that lies on a cycle (self-loop or larger SCC).

    Equivalent to flattening ``graph_analysis.tarjan_scc(adj)`` (which returns
    only the cyclic components).
    """
    model = _engine(adj).run()
    return {str(x) for (x,) in model.query("in_cycle")}


def diamond_pairs(adj: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Sorted ``(descendant, sharedAncestor)`` diamond apex pairs over *adj*."""
    model = _engine(adj).run()
    pairs = {(str(d), str(a)) for (d, a) in model.query("diamond")}
    return sorted(pairs)


def _parents_of(adj: dict[str, list[str]]) -> dict[str, list[str]]:
    parents: dict[str, list[str]] = {}
    for parent, kids in adj.items():
        for kid in kids:
            parents.setdefault(kid, []).append(parent)
    return parents


def _path_up(parents: dict[str, list[str]], start: str, target: str) -> list[str]:
    """A shortest reversed-edge path ``[start, …, target]`` (or ``[]`` if none)."""
    if start == target:
        return [start]
    seen = {start}
    queue: deque[list[str]] = deque([[start]])
    while queue:
        path = queue.popleft()
        for parent in parents.get(path[-1], []):
            if parent == target:
                return path + [parent]
            if parent not in seen:
                seen.add(parent)
                queue.append(path + [parent])
    return []


def find_diamonds_datalog(
    adj: dict[str, list[str]],
) -> list[tuple[str, str, list[list[str]]]]:
    """Diamond inheritance patterns, decided by the ``graph.dl`` ``diamond`` rule.

    Returns ``[(descendant, sharedAncestor, [path1, path2, …])]`` — the same shape
    as ``graph_analysis.find_diamonds``. The *decision* (which apex/ancestor pairs
    are diamonds) comes from the rule's shared-ancestor join; the paths are one
    representative ``descendant → parent → … → ancestor`` per qualifying parent
    branch, so every diamond carries its ≥2 witnessing paths.
    """
    parents = _parents_of(adj)
    out: list[tuple[str, str, list[list[str]]]] = []
    for desc, ancestor in diamond_pairs(adj):
        paths: list[list[str]] = []
        for parent in parents.get(desc, []):
            up = _path_up(parents, parent, ancestor)
            if up:
                paths.append([desc, *up])
        out.append((desc, ancestor, paths))
    return out


def why_reachable(adj: dict[str, list[str]], src: str, dst: str) -> list[str]:
    """The leaf ``edge(...)`` facts proving ``reachable(src, dst)`` (why-provenance)."""
    model = _engine(adj).run(provenance=True)
    if not model.contains("reachable", (src, dst)):
        return []
    return leaf_facts(model.why("reachable", (src, dst)))
