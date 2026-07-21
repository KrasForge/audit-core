"""Tests for the declarative graph reachability / cycle / diamond rules (#2016).

The `graph.dl` ruleset re-expresses graph_analysis's reachability, cycle
detection, and shared-ancestor diamond join as Datalog. These assert the rule
relations are *equivalent* to the hand-rolled linear-time algorithms (so the rule
is provably the same relation, the reusable substrate #2017 builds on) plus the
why-provenance the rules carry.
"""

from __future__ import annotations

import random

from audit_core.phases.p1_fingerprinting.graph_analysis import (
    bfs_reachable,
    find_diamonds,
    tarjan_scc,
)
from audit_core.phases.p1_fingerprinting.graph_datalog import (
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


def test_public_find_diamonds_delegates() -> None:
    # graph_analysis.find_diamonds now routes through the rule engine.
    adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
           "Child": []}
    assert find_diamonds(adj) == find_diamonds_datalog(adj)


# ── provenance ───────────────────────────────────────────────────────────────

def test_why_reachable_lists_edge_facts() -> None:
    adj = {"A": ["B"], "B": ["C"], "C": []}
    why = why_reachable(adj, "A", "C")
    assert 'edge("A", "B")' in why
    assert 'edge("B", "C")' in why


def test_why_reachable_empty_when_unreachable() -> None:
    assert why_reachable({"A": ["B"], "C": []}, "A", "C") == []
