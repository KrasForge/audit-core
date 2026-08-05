"""refinement_check — refinement types discharged by interval / z3 (#2107)."""

from __future__ import annotations

from unittest.mock import patch

from audit_core.logic.absint.interval import Interval
from audit_core.logic.refinement import (
    RefinementType,
    check_refinement,
    entails,
    predicate_to_interval,
)


class TestPredicateToInterval:
    def test_conjunction(self):
        iv = predicate_to_interval("v > 0 && v <= 100", "v", bits=256)
        assert iv == Interval(1, 100)

    def test_equality(self):
        assert predicate_to_interval("v == 42", "v") == Interval(42, 42)

    def test_disjunction_is_not_intervalizable(self):
        assert predicate_to_interval("v < 0 || v > 10", "v") is None

    def test_cross_variable_is_not_intervalizable(self):
        assert predicate_to_interval("v <= cap", "v") is None


class TestEntails:
    def test_stronger_entails_weaker(self):
        # v in [1, 10] entails v >= 0.
        r = entails("v > 0 && v < 11", "v >= 0", "v")
        assert r.ok and r.discharged_by == "interval"

    def test_non_entailment(self):
        # v >= 0 does NOT entail v >= 5.
        r = entails("v >= 0", "v >= 5", "v")
        assert not r.ok and r.discharged_by == "interval"

    def test_outside_fragment_degrades(self):
        # A cross-variable goal is not interval-decidable. z3's absence is the
        # fixture; asserting it was absent from the machine made this fail
        # wherever z3 is installed.
        with patch("audit_core.logic.refinement._z3_available", return_value=False):
            r = entails("v > 0", "v <= cap", "v")
        assert not r.ok and r.discharged_by == "unknown"
        assert "z3 is not installed" in r.reason


class TestCheckRefinement:
    def test_value_satisfies_expected(self):
        value = RefinementType("uint256", "amount", "amount > 0 && amount <= 50")
        expected = RefinementType("uint256", "amount", "amount >= 1")
        assert check_refinement(value, expected).ok

    def test_value_violates_expected(self):
        value = RefinementType("uint256", "amount", "amount >= 0")
        expected = RefinementType("uint256", "amount", "amount > 0")
        assert not check_refinement(value, expected).ok

    def test_variable_rename(self):
        value = RefinementType("uint256", "a", "a >= 5 && a <= 9")
        expected = RefinementType("uint256", "x", "x >= 0")
        assert check_refinement(value, expected).ok

    def test_to_dict(self):
        d = entails("v >= 0", "v >= 0", "v").to_dict()
        assert set(d) == {"ok", "dischargedBy", "reason"}
