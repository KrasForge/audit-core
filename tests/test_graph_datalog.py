"""Tests for the declarative graph reachability / cycle / diamond rules (#2016).

The `graph.dl` ruleset re-expresses graph_analysis's reachability, cycle
detection, and shared-ancestor diamond join as Datalog. These assert the rule
relations are *equivalent* to the hand-rolled linear-time algorithms (so the rule
is provably the same relation, the reusable substrate #2017 builds on) plus the
why-provenance the rules carry.
"""

from __future__ import annotations

import random
import time
from collections import deque

from audit_core.phases.p1_fingerprinting.graph_analysis import (
    bfs_reachable,
    find_diamonds,
    tarjan_scc,
)
from audit_core.phases.p1_fingerprinting.graph_datalog import (
    _DATALOG_DIAMOND_MAX_NODES,
    _engine,
    _model,
    _model_cached,
    _ruleset_for,
    diamond_pairs,
    find_diamonds_datalog,
    nodes_in_cycles,
    reachable_from,
    why_reachable,
)


def _cyclic_nodes(adj: dict[str, list[str]]) -> set[str]:
    return {n for scc in tarjan_scc(adj) for n in scc}


def _random_graph(rng: random.Random) -> dict[str, list[str]]:
    nodes = [chr(65 + i) for i in range(rng.randint(2, 7))]
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for n in nodes:
        for m in nodes:
            if rng.random() < 0.3:
                adj[n].append(m)
    return adj


# ── reachability ─────────────────────────────────────────────────────────────

def test_reachable_from_matches_bfs() -> None:
    adj = {"A": ["B"], "B": ["C"], "C": []}
    assert reachable_from(adj, "A") == {"B", "C"}
    assert reachable_from(adj, "C") == set()


def test_reachable_from_excludes_start_even_in_cycle() -> None:
    adj = {"A": ["B"], "B": ["A"]}
    # bfs_reachable discards the start node; the rule twin must too.
    assert reachable_from(adj, "A") == bfs_reachable(adj, "A")[0] == {"B"}


def test_reachability_equivalence_random() -> None:
    rng = random.Random(1234)
    for _ in range(150):
        adj = _random_graph(rng)
        for start in adj:
            assert reachable_from(adj, start) == bfs_reachable(adj, start)[0]


# ── cycle membership ─────────────────────────────────────────────────────────

def test_in_cycle_self_loop_and_scc() -> None:
    assert nodes_in_cycles({"A": ["A", "B"], "B": []}) == {"A"}
    assert nodes_in_cycles({"A": ["B"], "B": ["C"], "C": ["A"], "D": []}) == {
        "A", "B", "C"}
    assert nodes_in_cycles({"A": ["B"], "B": ["C"], "C": []}) == set()


def test_cycle_equivalence_random() -> None:
    rng = random.Random(99)
    for _ in range(150):
        adj = _random_graph(rng)
        assert nodes_in_cycles(adj) == _cyclic_nodes(adj)


# ── diamonds ─────────────────────────────────────────────────────────────────

def test_diamond_pairs_classic() -> None:
    adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
           "Child": []}
    assert diamond_pairs(adj) == [("Child", "Base")]


def test_find_diamonds_datalog_shape() -> None:
    adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
           "Child": []}
    diamonds = find_diamonds_datalog(adj)
    assert len(diamonds) == 1
    desc, ancestor, paths = diamonds[0]
    assert (desc, ancestor) == ("Child", "Base")
    assert len(paths) >= 2
    assert all(p[0] == "Child" and p[-1] == "Base" for p in paths)


def test_no_diamond() -> None:
    assert find_diamonds_datalog({"A": ["B"], "B": ["C"], "C": []}) == []


def test_public_find_diamonds_matches_an_independent_oracle() -> None:
    # This asserted `find_diamonds(adj) == find_diamonds_datalog(adj)`, but
    # graph_analysis.find_diamonds *is* find_diamonds_datalog — the assertion
    # read `g(x) == g(x)` and passed for any implementation, broken ones
    # included, while standing in for the module docstring's equivalence
    # guarantee. The expectation is now computed independently of the engine.
    # (#3063)
    for adj in (_CLASSIC_DIAMOND_ADJ, _OZ_UPGRADEABLE_ADJ):
        assert [(d, a) for d, a, _ in find_diamonds(adj)] == _oracle_minimal(adj)


# ── provenance ───────────────────────────────────────────────────────────────

def test_why_reachable_lists_edge_facts() -> None:
    adj = {"A": ["B"], "B": ["C"], "C": []}
    why = why_reachable(adj, "A", "C")
    assert 'edge("A", "B")' in why
    assert 'edge("B", "C")' in why


def test_why_reachable_empty_when_unreachable() -> None:
    assert why_reachable({"A": ["B"], "C": []}, "A", "C") == []


# ── rule slicing: only the queried relation is evaluated (#2894) ─────────────

def _dense_cycle(n: int, fanout: int = 3) -> dict[str, list[str]]:
    """An n-state cyclic graph shaped like the lifecycles p2 hands the engine."""
    nodes = [f"S{i}" for i in range(n)]
    return {s: [nodes[(i + k) % n] for k in range(1, fanout + 1)]
            for i, s in enumerate(nodes)}


def test_reachable_slice_drops_the_diamond_join() -> None:
    # The engine loaded the whole graph.dl ruleset whatever the caller queried,
    # so reachable_from paid for the `up` + `diamond` join it never reads — on
    # the cyclic graphs p2 hands it `up` is the dense V^2 relation. (#2894)
    text = _ruleset_for(frozenset({"reachable"}))
    assert "reachable(X, Y) :- edge(X, Z), reachable(Z, Y)." in text
    assert "diamond" not in text
    assert "up(" not in text


def test_in_cycle_slice_keeps_its_closure_but_not_the_diamond_join() -> None:
    # in_cycle is defined over reachable, so slicing must keep the closure it
    # depends on — a slice that dropped it would read as "no cycles". (#2894)
    text = _ruleset_for(frozenset({"in_cycle"}))
    assert "in_cycle(X) :- reachable(X, X)." in text
    assert "reachable(X, Y) :- edge(X, Y)." in text
    assert "diamond" not in text


def test_diamond_slice_drops_the_transitive_closure() -> None:
    # Symmetrically, diamond_pairs derived a whole transitive closure it throws
    # away (1152 `reachable` tuples on a 122-contract inheritance graph). (#2894)
    text = _ruleset_for(frozenset({"diamond"}))
    assert "diamond(D, A) :- edge(P1, D)" in text
    assert "up(N, N) :- node(N)." in text
    assert "reachable" not in text
    assert "in_cycle" not in text


def test_sliced_models_derive_the_same_relations_as_the_full_ruleset() -> None:
    # Slicing is only legitimate if it is equivalence-preserving: each sliced
    # relation must be tuple-for-tuple the one the whole ruleset derives. (#2894)
    rng = random.Random(4242)
    for _ in range(60):
        adj = _random_graph(rng)
        full = _engine(adj).run()
        for rel in ("reachable", "in_cycle", "diamond"):
            assert (set(_model(adj, frozenset({rel})).query(rel))
                    == set(full.query(rel)))


def test_sliced_model_does_not_derive_the_relations_it_was_not_asked_for() -> None:
    # The point of the slice: nothing is materialised for the unqueried
    # relations, so the wasted derivations really are gone. (#2894)
    adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
           "Child": []}
    model = _model(adj, frozenset({"reachable"}))
    assert model.query("reachable")
    assert model.query("up") == []
    assert model.query("diamond") == []


def test_full_ruleset_still_available_for_the_equivalence_reference() -> None:
    # `_engine(adj)` with no wanted set stays the reference program every slice
    # is checked against, so it must still derive every relation. (#2894)
    adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
           "Child": []}
    model = _engine(adj).run()
    assert model.query("diamond")
    assert model.query("reachable")


def test_reachable_from_on_a_cyclic_graph_is_not_dominated_by_the_diamond_join() -> None:
    # A 30-state cyclic machine took 7 s of `up`/`diamond` derivation that
    # reachable_from discards; p2 calls it once per state machine, so a repo
    # with ~30 machines lost tens of seconds of wall-clock to it. (#2894)
    _model_cached.cache_clear()
    adj = _dense_cycle(30)
    started = time.perf_counter()
    reached = reachable_from(adj, "S0")
    elapsed = time.perf_counter() - started
    assert reached == bfs_reachable(adj, "S0")[0]
    assert elapsed < 2.0, f"reachable_from took {elapsed:.2f}s"


def test_model_is_memoised_per_graph_and_relation() -> None:
    # Every entry point rebuilt the engine and re-ran the whole fixpoint, so
    # explaining n reachability pairs over one graph cost n evaluations. (#2894)
    _model_cached.cache_clear()
    adj = {"M1": ["M2"], "M2": ["M3"], "M3": []}
    assert why_reachable(adj, "M1", "M3")
    assert why_reachable(adj, "M1", "M2")
    # An equal graph built in a different order is the same graph.
    assert why_reachable({"M3": [], "M2": ["M3"], "M1": ["M2"]}, "M1", "M3")
    info = _model_cached.cache_info()
    assert (info.misses, info.hits) == (1, 2)


# ── diamond oracle: a reference the rule can actually disagree with (#3063) ──

_CLASSIC_DIAMOND_ADJ = {"Base": ["Left", "Right"], "Left": ["Child"],
                        "Right": ["Child"], "Child": []}

#: Stock OpenZeppelin-upgradeable lattice — `MyToken is Initializable,
#: ERC20Upgradeable, OwnableUpgradeable`, both of those are `Initializable,
#: ContextUpgradeable`, and `ContextUpgradeable is Initializable`.
_OZ_UPGRADEABLE_ADJ = {
    "Initializable": ["ContextUpgradeable", "ERC20Upgradeable",
                      "OwnableUpgradeable", "MyToken"],
    "ContextUpgradeable": ["ERC20Upgradeable", "OwnableUpgradeable"],
    "ERC20Upgradeable": ["MyToken"],
    "OwnableUpgradeable": ["MyToken"],
    "MyToken": [],
}


def _oracle_ancestors(adj: dict[str, list[str]], node: str) -> set[str]:
    """`{node}` plus every node with a path *to* it (reflexive `up`).

    Deliberately rebuilt from *adj* by BFS on each call rather than reusing
    graph_datalog's own `_up_sets`, so the oracle shares no code with the thing
    it checks.
    """
    parents: dict[str, list[str]] = {}
    for parent, kids in adj.items():
        for kid in kids:
            parents.setdefault(kid, []).append(parent)
    seen = {node}
    queue: deque[str] = deque([node])
    while queue:
        for parent in parents.get(queue.popleft(), []):
            if parent not in seen:
                seen.add(parent)
                queue.append(parent)
    return seen


def _oracle_pairs(adj: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Brute-force `diamond`: intersect the ancestor sets of every parent pair."""
    parents: dict[str, list[str]] = {}
    for parent, kids in adj.items():
        for kid in kids:
            parents.setdefault(kid, []).append(parent)
    out: set[tuple[str, str]] = set()
    for child, ps in parents.items():
        uniq = sorted(set(ps))
        for i, p1 in enumerate(uniq):
            for p2 in uniq[i + 1:]:
                shared = _oracle_ancestors(adj, p1) & _oracle_ancestors(adj, p2)
                out.update((child, a) for a in shared)
    return sorted(out)


def _oracle_minimal(adj: dict[str, list[str]]) -> list[tuple[str, str]]:
    """`_oracle_pairs` minus every ancestor a strictly nearer one implies."""
    by_descendant: dict[str, list[str]] = {}
    for desc, ancestor in _oracle_pairs(adj):
        by_descendant.setdefault(desc, []).append(ancestor)
    out: list[tuple[str, str]] = []
    for desc, ancestors in by_descendant.items():
        for ancestor in ancestors:
            if not any(
                other != ancestor
                and ancestor in _oracle_ancestors(adj, other)
                and other not in _oracle_ancestors(adj, ancestor)
                for other in ancestors
            ):
                out.append((desc, ancestor))
    return sorted(out)


def _random_dag(rng: random.Random) -> dict[str, list[str]]:
    """A random parent→child DAG — edges only run forward in the node order."""
    nodes = [chr(65 + i) for i in range(rng.randint(2, 8))]
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for i, n in enumerate(nodes):
        for m in nodes[i + 1:]:
            if rng.random() < 0.4:
                adj[n].append(m)
    return adj


def test_diamond_pairs_equivalence_random() -> None:
    # reachable_from/nodes_in_cycles are diffed against bfs_reachable/tarjan_scc,
    # but `diamond` had no differential test at all — only three hand-written
    # fixtures, none multi-ancestor — so a regression in which ancestors the join
    # emits would have been caught by nothing. (#3063)
    rng = random.Random(20260725)
    for _ in range(150):
        adj = _random_dag(rng)
        assert diamond_pairs(adj) == _oracle_pairs(adj)


def test_indexed_diamond_pairs_equivalence_above_the_datalog_cap() -> None:
    # Above _DATALOG_DIAMOND_MAX_NODES the relation is computed by the indexed
    # twin instead of the ruleset, and that path had no oracle either. (#3063)
    rng = random.Random(31337)
    nodes = [f"N{i}" for i in range(_DATALOG_DIAMOND_MAX_NODES + 20)]
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    for i in range(2, len(nodes)):
        for parent in rng.sample(nodes[:i], k=2):
            adj[parent].append(nodes[i])
    assert len(adj) > _DATALOG_DIAMOND_MAX_NODES
    assert diamond_pairs(adj) == _oracle_pairs(adj)


# ── one row per apex, not per implied ancestor (#3064) ───────────────────────

def test_find_diamonds_keeps_only_the_most_derived_shared_ancestor() -> None:
    # A stock OZ-upgradeable contract produced two diamond rows for `MyToken` —
    # `ContextUpgradeable` and `Initializable`, the latter merely an ancestor of
    # the former — and _xref_diamond_upgrade emits one riskLevel="high" entry per
    # row with no per-contract dedup, so one benign linearisation shape inflated
    # the audit's headline high count. (#3064)
    rows = find_diamonds_datalog(_OZ_UPGRADEABLE_ADJ)
    assert [(d, a) for d, a, _ in rows] == [
        ("ERC20Upgradeable", "Initializable"),
        ("MyToken", "ContextUpgradeable"),
        ("OwnableUpgradeable", "Initializable"),
    ]
    # The raw relation still carries the implied ancestor — the rule is unchanged,
    # only what find_diamonds_datalog reports is reduced.
    assert ("MyToken", "Initializable") in diamond_pairs(_OZ_UPGRADEABLE_ADJ)


def test_find_diamonds_still_carries_witnessing_paths_after_the_reduction() -> None:
    # The surviving row must keep its ≥2 `descendant → parent → … → ancestor`
    # witnesses; a reduction that dropped the wrong row would leave an apex with
    # no evidence an auditor can follow. (#3064)
    rows = {(d, a): paths for d, a, paths in
            find_diamonds_datalog(_OZ_UPGRADEABLE_ADJ)}
    paths = rows[("MyToken", "ContextUpgradeable")]
    assert len(paths) >= 2
    assert all(p[0] == "MyToken" and p[-1] == "ContextUpgradeable" for p in paths)


def test_incomparable_shared_ancestors_are_both_reported() -> None:
    # The reduction drops an ancestor only when a *strictly* more derived
    # reported one implies it; two unrelated shared ancestors are two distinct
    # linearisation hazards and must both survive. (#3064)
    adj = {"A1": ["P1", "P2"], "A2": ["P1", "P2"], "P1": ["D"], "P2": ["D"],
           "D": []}
    assert [(d, a) for d, a, _ in find_diamonds_datalog(adj)] == [
        ("D", "A1"), ("D", "A2")]


def test_mutually_reachable_shared_ancestors_do_not_cancel_each_other() -> None:
    # A malformed (cyclic) inheritance graph must degrade, not vanish: when two
    # shared ancestors imply each other neither is strictly more derived, so both
    # are kept rather than the diamond disappearing entirely. (#3064)
    adj = {"X": ["Y", "P1", "P2"], "Y": ["X", "P1", "P2"], "P1": ["D"],
           "P2": ["D"], "D": []}
    pairs = [(d, a) for d, a, _ in find_diamonds_datalog(adj)]
    assert ("D", "X") in pairs
    assert ("D", "Y") in pairs
