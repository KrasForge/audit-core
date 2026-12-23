"""The cutover to Logos: the same answers as the solvers it replaced, and a stated reason when it is absent."""

from __future__ import annotations

import random
from collections import deque
from itertools import combinations

import pytest

from audit_core.logic import logos
from audit_core.logic.mitigation import minimal_cut_set
from audit_core.logic.pareto import EXPLOIT_OBJECTIVES, is_dominated, pareto_front
from audit_core.logic.reachability import is_reachable
from audit_core.modelcheck.ctl import check_machine
from audit_core.phases.p0_scoping.rule_equivalence import run_rule_equivalence
from audit_core.phases.p2_threat_modeling.mitigation_cutset import build_cut_set
from audit_core.phases.p6_exploit_development import economic_portfolio_asp as epa
from audit_core.phases.p6_exploit_development.exploit_frontier import build_exploit_frontier

SCENARIOS = {"scenarios": [{"id": "S1", "leaves": ["a", "b"]}, {"id": "S2", "leaves": ["b"]}]}
CHAINS = {"chains": [{"id": "c1", "title": "drain", "steps": [{"action": "call"}]}]}
LEDGER = {"entries": [{"findingId": "c1", "assumption": "c1", "attackCost": 10, "attackProfit": 100, "confidence": "high"}]}
MACHINE = {"enumName": "Vault", "enumMembers": ["Open", "Paused"], "transitions": [{"fromState": "Open", "toState": "Paused", "function": "pause"}]}

needs_logos = pytest.mark.skipif(not logos.HAS_LOGOS, reason="logos not installed")


def _cut(paths: list[set[str]]) -> tuple[set[str], str]:
    full = [p for p in paths if p]
    leaves = sorted(set().union(*full)) if full else []
    if not full:
        return set(), "trivial"
    if len(leaves) > 20:
        chosen: set[str] = set()
        while full:
            best = max(leaves, key=lambda leaf: (sum(leaf in p for p in full), leaf))
            chosen.add(best)
            full = [p for p in full if best not in p]
        return chosen, "greedy"
    return next((set(c), "exact") for k in range(1, len(leaves) + 1) for c in combinations(leaves, k) if all(set(c) & p for p in full))


def _path(edges: dict[str, set[str]], source: str, sink: str) -> tuple[str, ...]:
    queue, seen = deque([(source,)]), {source}
    while queue:
        path = queue.popleft()
        if path[-1] == sink:
            return path
        for following in sorted(edges.get(path[-1], set()) - seen):
            seen.add(following)
            queue.append((*path, following))
    return ()


@needs_logos
def test_cut_sets_and_frontiers_are_the_same_as_before():
    rng = random.Random(11)
    leaves = [f"leaf {i:02}" for i in range(24)]
    for _ in range(120):
        pool = leaves[: rng.choice([4, 9, 24])]
        paths = [set(rng.sample(pool, rng.randint(0, 4))) for _ in range(rng.randint(0, 10))]
        cut = minimal_cut_set(paths)
        assert (set(cut.mitigations), cut.method) == _cut(paths)
        rows = [{k: rng.choice([0, 1, 2.5, 1e12]) for k in ("profit", "capital", "detectability") if rng.random() < 0.9} for _ in range(rng.randint(0, 8))]
        assert pareto_front(rows, EXPLOIT_OBJECTIVES) == [r for r in rows if not is_dominated(r, rows, EXPLOIT_OBJECTIVES)]


@needs_logos
def test_reachability_gives_the_same_witness_as_before():
    rng = random.Random(5)
    for _ in range(150):
        nodes = [f"V.{name}()" for name in "gfedcba"[: rng.randint(1, 7)]]
        edges = {n: set(rng.sample(nodes, rng.randint(0, min(3, len(nodes))))) for n in nodes if rng.random() < 0.9}
        source, sink = rng.choice(nodes), rng.choice([*nodes, "elsewhere"])
        assert is_reachable(edges, source, sink).witness == _path(edges, source, sink), (edges, source, sink)


@needs_logos
def test_the_portfolio_is_optimal():
    rng = random.Random(2)
    for _ in range(40):
        rows = [(rng.randint(1, 50), rng.randint(0, 30)) for _ in range(rng.randint(1, 7))]
        budget = rng.randint(0, 60)
        picks = epa._solve([m for m, _ in rows], [u for _, u in rows], budget)
        assert sum(rows[i][1] for i in picks) <= budget
        assert sum(rows[i][0] for i in picks) == max(
            sum(rows[i][0] for i in c) for k in range(len(rows) + 1) for c in combinations(range(len(rows)), k) if sum(rows[i][1] for i in c) <= budget)


@needs_logos
def test_a_number_clingo_cannot_hold_is_a_reason_not_a_result():
    huge = {"entries": [{"assumption": "x", "attackCost": 1, "attackProfit": 5e9, "confidence": "high"}]}
    result = epa.run_economic_portfolio(huge)
    assert result.status == "skipped"
    assert "NUMBER_RANGE" in result.skippedReason


def test_without_logos_every_phase_says_so(monkeypatch):
    monkeypatch.setattr(logos, "HAS_LOGOS", False)
    monkeypatch.setattr(epa, "HAS_CLINGO", False)
    for result in (build_cut_set(SCENARIOS), build_exploit_frontier(CHAINS, LEDGER), epa.run_economic_portfolio(LEDGER)):
        assert result.status == "skipped"
        assert "logos not installed" in result.skippedReason
    reports = check_machine(MACHINE)
    assert [r.status for r in reports] == ["skipped", "skipped"]
    assert all("logos not installed" in r.skipped_reason and not r.holds() for r in reports)
    # The goldens are checked by the engine in this repository either way.
    rules = run_rule_equivalence()
    assert rules.status == "run" and rules.packsFailing == 0
    assert all("logos not installed" in p.skippedReason for p in rules.packs)


@pytest.mark.skipif(not logos.souffle_available(), reason="no Soufflé in Logos' toolchain")
def test_with_souffle_the_backends_are_compared():
    rules = run_rule_equivalence()
    assert rules.packsFailing == 0
    assert {p.comparedBackend for p in rules.packs} == {"souffle"}
