"""Multi-objective exploit selection — the Pareto frontier (#2095)."""

from __future__ import annotations

import pytest

from audit_core.logic.pareto import (
    EXPLOIT_OBJECTIVES,
    Objective,
    exploit_frontier,
    is_dominated,
    pareto_front,
)

pytestmark = pytest.mark.usefixtures("reference_logos")


class TestParetoFront:
    def test_dominated_item_excluded(self):
        items = [
            {"id": "A", "profit": 100, "capital": 10, "detectability": 1},
            {"id": "B", "profit": 50, "capital": 20, "detectability": 3},  # dominated by A
        ]
        front = exploit_frontier(items)
        assert {i["id"] for i in front} == {"A"}

    def test_trade_off_both_kept(self):
        items = [
            {"id": "big", "profit": 100, "capital": 90, "detectability": 5},   # high profit, high cost
            {"id": "cheap", "profit": 40, "capital": 5, "detectability": 1},    # low profit, low cost
        ]
        front = exploit_frontier(items)
        # Neither dominates the other → both on the frontier.
        assert {i["id"] for i in front} == {"big", "cheap"}

    def test_equal_items_both_kept(self):
        items = [
            {"id": "x", "profit": 10, "capital": 2, "detectability": 1},
            {"id": "y", "profit": 10, "capital": 2, "detectability": 1},
        ]
        # Neither strictly dominates → both survive.
        assert len(exploit_frontier(items)) == 2

    def test_single_item(self):
        assert len(exploit_frontier([{"id": "a", "profit": 1, "capital": 1, "detectability": 1}])) == 1

    def test_empty(self):
        assert exploit_frontier([]) == []


class TestGenericObjectives:
    def test_custom_objectives(self):
        objs = [Objective("speed", maximize=True), Objective("cost", maximize=False)]
        items = [
            {"id": "fast-cheap", "speed": 10, "cost": 1},
            {"id": "slow-pricey", "speed": 1, "cost": 10},
        ]
        front = pareto_front(items, objs)
        assert {i["id"] for i in front} == {"fast-cheap"}

    def test_is_dominated(self):
        a = {"profit": 100, "capital": 1, "detectability": 1}
        b = {"profit": 10, "capital": 10, "detectability": 5}
        assert is_dominated(b, [a], EXPLOIT_OBJECTIVES)
        assert not is_dominated(a, [b], EXPLOIT_OBJECTIVES)
