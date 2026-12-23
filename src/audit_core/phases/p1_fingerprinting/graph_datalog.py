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
The ADR (``openwiki/architecture/logic-layer.md``) scopes the pure-Python engine to
tiny fact volumes. ``reachable``/``in_cycle`` are equivalence-tested against the
hand-rolled ``bfs_reachable``/``tarjan_scc``, so the rule is provably the same
relation. ``diamond`` has no hand-rolled twin left — ``find_diamonds`` *is* this
module — so the docstring's blanket "equivalence-tested against the hand-rolled
algorithms" was false for it, and the one test that related the two read
``g(x) == g(x)``. It is now diffed against an independent brute-force
ancestor-set oracle on random DAGs instead. (#3063)

The one consumer folded onto the rules is :func:`find_diamonds` — inheritance
lattices are tiny and its shared-ancestor join *is* a Datalog rule; see
:func:`find_diamonds_datalog`.
"""

from __future__ import annotations

from collections import deque
from functools import cache, lru_cache

from audit_core.logic import Datalog
from audit_core.logic.datalog import Model, parse_program
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset

RULESET = "graph"

#: How many materialised models to keep. A model holds every derived tuple, so
#: the memo is deliberately small — it exists to stop the *same* graph being
#: re-derived (``why_reachable`` per explained pair, a state machine revisited),
#: not to be a session-wide store. (#2894)
_MODEL_CACHE_SIZE = 8


@cache
def _ruleset_for(wanted: frozenset[str]) -> str:
    """The ``graph.dl`` rules needed to derive *wanted*, and nothing else. (#2894)

    A rule whose head predicate cannot appear in a derivation of *wanted* cannot
    change the *wanted* relations, so dropping it is equivalence-preserving: the
    slice is the backward closure of *wanted* over head → body predicates
    (negated and comparison literals included, so stratification is unchanged).
    Loading the whole ruleset regardless of the query made ``reachable_from``
    pay for the 4-literal ``diamond`` join it never reads — on the *cyclic*
    graphs p2 hands it, ``up`` is the dense V^2 relation and a 60-state
    lifecycle took 93.8 s where the reachable-only rules take 0.33 s (and
    symmetrically ``diamond_pairs`` derived a transitive closure it discards).
    """
    _, rules = parse_program(load_ruleset(RULESET))
    needed = set(wanted)
    changed = True
    while changed:
        changed = False
        for rule in rules:
            if rule.head.pred not in needed:
                continue
            for lit in rule.body:
                if lit.atom.pred not in needed:
                    needed.add(lit.atom.pred)
                    changed = True
    return "\n".join(f"{r.source}." for r in rules if r.head.pred in needed)


def _engine(adj: dict[str, list[str]], wanted: frozenset[str] | None = None) -> Datalog:
    """Build a Datalog engine with ``edge``/``node`` facts for *adj*.

    *wanted* names the relations the caller will actually query; only the rules
    those relations depend on are loaded (#2894). ``None`` keeps the whole
    ruleset — the reference program the sliced ones are equivalence-tested
    against.
    """
    eng = Datalog().add_rules(load_ruleset(RULESET) if wanted is None
                              else _ruleset_for(wanted))
    for src, targets in adj.items():
        eng.add_fact("node", (src,))
        for tgt in targets:
            eng.add_fact("node", (tgt,))
            eng.add_fact("edge", (src, tgt))
    return eng


_GraphKey = tuple[frozenset[str], frozenset[tuple[str, str]]]


def _graph_key(adj: dict[str, list[str]]) -> _GraphKey:
    """A hashable, order-independent identity for *adj*: its sources and edges.

    The engine's facts are sets, so two dicts with the same sources and edges —
    whatever their key order or duplicate targets — have the same model. Node
    ids are kept as-is (not stringified) so the memo cannot merge two graphs
    that the engine would treat as different.
    """
    return (
        frozenset(adj),
        frozenset((src, tgt) for src, targets in adj.items() for tgt in targets),
    )


@lru_cache(maxsize=_MODEL_CACHE_SIZE)
def _model_cached(key: _GraphKey, wanted: frozenset[str], provenance: bool) -> Model:
    """The least model of the *wanted* slice over the graph *key* describes."""
    sources, edges = key
    adj: dict[str, list[str]] = {n: [] for n in sources}
    for src, tgt in edges:
        adj.setdefault(src, []).append(tgt)
    return _engine(adj, wanted).run(provenance=provenance)


def _model(
    adj: dict[str, list[str]],
    wanted: frozenset[str],
    *,
    provenance: bool = False,
) -> Model:
    """Materialise (or reuse) the model of *adj* restricted to *wanted*. (#2894)

    Every entry point rebuilt the engine and re-ran the whole fixpoint, so
    explaining n reachability pairs over one graph cost n evaluations of it.
    """
    return _model_cached(_graph_key(adj), wanted, provenance)


def reachable_from(adj: dict[str, list[str]], start: str) -> set[str]:
    """Nodes reachable from *start* (excluding *start* itself).

    The declarative twin of ``graph_analysis.bfs_reachable(adj, start)[0]``.
    """
    model = _model(adj, frozenset({"reachable"}))
    return {str(y) for (x, y) in model.query("reachable")
            if str(x) == start and str(y) != start}


def nodes_in_cycles(adj: dict[str, list[str]]) -> set[str]:
    """Every node that lies on a cycle (self-loop or larger SCC).

    Equivalent to flattening ``graph_analysis.tarjan_scc(adj)`` (which returns
    only the cyclic components).
    """
    model = _model(adj, frozenset({"in_cycle"}))
    return {str(x) for (x,) in model.query("in_cycle")}


#: Above this many nodes the unindexed 4-literal `diamond` join in graph.dl is
#: too slow to run on a whole-project inheritance graph (measured: 57 s on 222
#: contracts). The direct computation below is the same relation, evaluated with
#: an explicit index. (#2723)
_DATALOG_DIAMOND_MAX_NODES = 60


def diamond_pairs(adj: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Sorted ``(descendant, sharedAncestor)`` diamond apex pairs over *adj*.

    Semantics are exactly ``graph.dl``'s ``diamond(D, A) :- edge(P1, D),
    edge(P2, D), ne(P1, P2), up(P1, A), up(P2, A)`` with ``up`` reflexive. The
    rule engine evaluates that join with no indexing, and production
    ``graph_analysis.find_diamonds`` runs it on an uncapped whole-project
    inheritance graph — 57 s on a 222-contract input. Small graphs still go
    through the ruleset (so the declarative definition stays the reference and
    why-provenance keeps working); larger ones use the indexed equivalent
    below. (#2723)
    """
    if len(_nodes_of(adj)) <= _DATALOG_DIAMOND_MAX_NODES:
        model = _model(adj, frozenset({"diamond"}))
        return sorted({(str(d), str(a)) for (d, a) in model.query("diamond")})
    return _diamond_pairs_indexed(adj)


def _nodes_of(adj: dict[str, list[str]]) -> set[str]:
    nodes = set(adj)
    for kids in adj.values():
        nodes.update(kids)
    return nodes


def _up_sets(adj: dict[str, list[str]]) -> dict[str, set[str]]:
    """``node -> {itself} | ancestors`` over reversed edges (reflexive ``up``)."""
    parents = _parents_of(adj)
    up: dict[str, set[str]] = {}

    def walk(n: str) -> set[str]:
        cached = up.get(n)
        if cached is not None:
            return cached
        up[n] = {n}                      # guards cycles while expanding
        acc = {n}
        for parent in parents.get(n, []):
            acc |= walk(parent)
        up[n] = acc
        return acc

    for n in _nodes_of(adj):
        walk(n)
    return up


def _diamond_pairs_indexed(adj: dict[str, list[str]]) -> list[tuple[str, str]]:
    """``diamond`` evaluated with an ancestor index instead of a blind join. (#2723)"""
    parents = _parents_of(adj)
    up = _up_sets(adj)
    pairs: set[tuple[str, str]] = set()
    for desc, ps in parents.items():
        uniq = sorted(set(ps))
        if len(uniq) < 2:
            continue
        for i, p1 in enumerate(uniq):
            for p2 in uniq[i + 1:]:
                pairs.update((desc, a) for a in up.get(p1, set()) & up.get(p2, set()))
    return sorted(pairs)


def _parents_of(adj: dict[str, list[str]]) -> dict[str, list[str]]:
    parents: dict[str, list[str]] = {}
    for parent, kids in adj.items():
        for kid in kids:
            parents.setdefault(kid, []).append(parent)
    return parents


def _minimal_shared_ancestors(
    pairs: list[tuple[str, str]], up: dict[str, set[str]]
) -> list[tuple[str, str]]:
    """Keep only each descendant's *most-derived* shared ancestors. (#3064)

    The ``diamond`` rule is a plain join, so it emits one row per common ancestor
    of a parent pair — including every ancestor a nearer one already implies. On
    a stock OpenZeppelin-upgradeable contract (``MyToken is Initializable,
    ERC20Upgradeable, OwnableUpgradeable``) that is two rows for ``MyToken``:
    ``ContextUpgradeable`` and ``Initializable``, which is merely an ancestor of
    ``ContextUpgradeable``. ``_xref_diamond_upgrade`` turns each row into its own
    ``riskLevel="high"`` entry with no per-contract dedup, so one benign
    linearisation shape inflated ``summary.highCount`` — and a generated false
    alarm costs an auditor as much as a missed bug.

    ``A`` is dropped only when another reported ancestor ``A'`` of the *same*
    descendant is *strictly* more derived (``A in up[A']`` and ``A' not in
    up[A]``). The strictness matters on a malformed cyclic graph, where two
    mutually reachable ancestors imply each other: neither dominates, so both
    survive rather than the diamond vanishing entirely.
    """
    by_descendant: dict[str, list[str]] = {}
    for desc, ancestor in pairs:
        by_descendant.setdefault(desc, []).append(ancestor)
    kept: set[tuple[str, str]] = set()
    for desc, ancestors in by_descendant.items():
        for ancestor in ancestors:
            dominated = any(
                other != ancestor
                and ancestor in up.get(other, set())
                and other not in up.get(ancestor, set())
                for other in ancestors
            )
            if not dominated:
                kept.add((desc, ancestor))
    return sorted(kept)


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

    The raw relation is reduced to each descendant's most-derived shared
    ancestors first (:func:`_minimal_shared_ancestors`) — reporting an apex twice
    because the nearer ancestor's own ancestor also joins is duplicate signal,
    not a second finding. ``diamond_pairs`` stays the faithful rule relation so
    the declarative definition remains the equivalence reference. (#3064)
    """
    parents = _parents_of(adj)
    out: list[tuple[str, str, list[list[str]]]] = []
    for desc, ancestor in _minimal_shared_ancestors(diamond_pairs(adj),
                                                    _up_sets(adj)):
        paths: list[list[str]] = []
        for parent in parents.get(desc, []):
            up = _path_up(parents, parent, ancestor)
            if up:
                paths.append([desc, *up])
        out.append((desc, ancestor, paths))
    return out


def why_reachable(adj: dict[str, list[str]], src: str, dst: str) -> list[str]:
    """The leaf ``edge(...)`` facts proving ``reachable(src, dst)`` (why-provenance)."""
    model = _model(adj, frozenset({"reachable"}), provenance=True)
    if not model.contains("reachable", (src, dst)):
        return []
    return leaf_facts(model.why("reachable", (src, dst)))
