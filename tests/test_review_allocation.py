"""Review-effort allocation under a time budget (#2094)."""

from __future__ import annotations

from audit_core.logic.review_allocation import Lane, allocate, lanes_from_specs


class TestAllocation:
    def test_fits_all_within_budget(self):
        lanes = [Lane("oracle", 5, 2), Lane("reentrancy", 4, 3)]
        a = allocate(lanes, budget=5)
        assert set(a.chosen) == {"oracle", "reentrancy"}
        assert a.total_risk == 9
        assert a.hours_used == 5

    def test_maximizes_risk_under_budget(self):
        # Budget 3: pick the higher-risk lane, not both.
        lanes = [Lane("high", 10, 3), Lane("low", 4, 3)]
        a = allocate(lanes, budget=3)
        assert a.chosen == ("high",)
        assert a.total_risk == 10
        assert "low" in a.skipped

    def test_prefers_more_risk_per_hour(self):
        # Two cheap lanes (risk 6 total, 2h) beat one pricey lane (risk 5, 3h) at budget 2.
        lanes = [Lane("a", 3, 1), Lane("b", 3, 1), Lane("c", 5, 3)]
        a = allocate(lanes, budget=2)
        assert set(a.chosen) == {"a", "b"}
        assert a.total_risk == 6

    def test_zero_budget(self):
        a = allocate([Lane("x", 5, 1)], budget=0)
        assert a.chosen == () and a.skipped == ("x",)

    def test_hours_left(self):
        a = allocate([Lane("x", 5, 2)], budget=5)
        assert a.hours_left == 3

    def test_to_dict(self):
        d = allocate([Lane("x", 5, 2)], budget=5).to_dict()
        assert d["totalRisk"] == 5 and d["hoursLeft"] == 3


class TestHelpers:
    def test_lanes_from_specs(self):
        lanes = lanes_from_specs([{"id": "oracle", "risk": 5, "hours": 2}])
        assert lanes[0].id == "oracle" and lanes[0].risk == 5 and lanes[0].hours == 2
