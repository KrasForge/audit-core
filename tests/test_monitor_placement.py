"""Optimal monitor placement under a cost budget (#2092)."""

from __future__ import annotations

from audit_core.logic.monitor_placement import (
    Monitor,
    monitors_from_specs,
    place_monitors,
)


class TestPlacement:
    def test_covers_all_within_budget(self):
        flows = {"f1", "f2", "f3"}
        monitors = [
            Monitor("m1", frozenset({"f1", "f2"}), cost=2),
            Monitor("m2", frozenset({"f3"}), cost=1),
            Monitor("m3", frozenset({"f1"}), cost=1),
        ]
        p = place_monitors(flows, monitors, budget=5)
        assert p.full_coverage
        assert p.within_budget
        assert set(p.covered) == flows

    def test_prefers_cost_effective_monitor(self):
        flows = {"f1", "f2"}
        monitors = [
            Monitor("cheap", frozenset({"f1", "f2"}), cost=1),
            Monitor("pricey", frozenset({"f1", "f2"}), cost=10),
        ]
        p = place_monitors(flows, monitors, budget=10)
        assert p.chosen == ("cheap",)
        assert p.total_cost == 1

    def test_budget_limits_coverage(self):
        flows = {"f1", "f2", "f3"}
        monitors = [
            Monitor("m1", frozenset({"f1"}), cost=1),
            Monitor("m2", frozenset({"f2"}), cost=1),
            Monitor("m3", frozenset({"f3"}), cost=1),
        ]
        p = place_monitors(flows, monitors, budget=2)
        assert not p.full_coverage
        assert p.total_cost <= 2
        assert len(p.uncovered) == 1  # one flow left unwatched, reported

    def test_unaffordable_monitor_skipped(self):
        flows = {"f1"}
        monitors = [Monitor("m1", frozenset({"f1"}), cost=100)]
        p = place_monitors(flows, monitors, budget=5)
        assert p.chosen == ()
        assert p.uncovered == frozenset({"f1"})

    def test_no_flows(self):
        p = place_monitors(set(), [Monitor("m", frozenset(), 1)], budget=5)
        assert p.full_coverage and p.chosen == ()


class TestHelpers:
    def test_monitors_from_specs(self):
        monitors = monitors_from_specs([{"id": "m1", "covers": ["a", "b"], "cost": 3}])
        assert monitors[0].id == "m1" and monitors[0].cost == 3
        assert monitors[0].covers == frozenset({"a", "b"})

    def test_to_dict(self):
        p = place_monitors({"f1"}, [Monitor("m1", frozenset({"f1"}), 1)], budget=5)
        d = p.to_dict()
        assert d["fullCoverage"] is True and d["withinBudget"] is True
