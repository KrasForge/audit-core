"""Relational-domain state-invariant synthesizer (#2104)."""

from __future__ import annotations

from audit_core.logic.absint.invariant_synth import (
    bounds,
    conservation,
    monotonic,
    orderings,
    synthesize,
    synthesized_seeds,
)


class TestConservation:
    def test_constant_sum(self):
        # totalAssets + fees == 100 across all states.
        samples = [
            {"totalAssets": 100, "fees": 0},
            {"totalAssets": 70, "fees": 30},
            {"totalAssets": 40, "fees": 60},
        ]
        invs = conservation(samples)
        # Vars are emitted in sorted order.
        assert any(i.predicate == "fees + totalAssets == 100" for i in invs)

    def test_no_conservation_when_sum_varies(self):
        samples = [{"a": 1, "b": 1}, {"a": 2, "b": 3}]
        assert conservation(samples) == []


class TestOrderings:
    def test_le_ordering(self):
        samples = [{"debt": 1, "collateral": 10}, {"debt": 5, "collateral": 8}]
        assert any(i.predicate == "debt <= collateral" for i in orderings(samples))

    def test_equality(self):
        samples = [{"a": 3, "b": 3}, {"a": 7, "b": 7}]
        assert any(i.predicate == "a == b" and i.kind == "equality" for i in orderings(samples))


class TestBounds:
    def test_non_negative(self):
        samples = [{"x": 0}, {"x": 5}, {"x": 100}]
        assert any(i.predicate == "x >= 0" for i in bounds(samples))

    def test_constant(self):
        samples = [{"cap": 1000}, {"cap": 1000}]
        assert any(i.predicate == "cap == 1000" for i in bounds(samples))


class TestMonotonic:
    def test_non_decreasing(self):
        trace = [{"nonce": 0}, {"nonce": 1}, {"nonce": 3}]
        assert any("nonce is non-decreasing" in i.predicate for i in monotonic(trace))

    def test_not_monotonic(self):
        trace = [{"x": 5}, {"x": 3}]
        assert monotonic(trace) == []


class TestSynthesize:
    def test_combines_families(self):
        samples = [
            {"assets": 100, "liabilities": 0},
            {"assets": 40, "liabilities": 60},
        ]
        invs = synthesize(samples)
        preds = {i.predicate for i in invs}
        assert "assets + liabilities == 100" in preds

    def test_seeds_shape(self):
        seeds = synthesized_seeds([{"a": 1, "b": 1}])
        assert all(s["source"] == "invariant-synthesis" for s in seeds)

    def test_ordered_adds_monotonic(self):
        trace = [{"supply": 0}, {"supply": 10}]
        invs = synthesize(trace, ordered=True)
        assert any(i.kind == "monotonic" for i in invs)
