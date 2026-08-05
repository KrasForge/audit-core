"""Concolic coverage extension — fuzz-then-solve (p5) (#2112)."""

from __future__ import annotations

from unittest.mock import patch

from audit_core.concolic import (
    PathConstraint,
    Seed,
    fuzz_then_solve,
    plateaued,
    solve,
)


class TestPlateaued:
    def test_still_growing(self):
        assert not plateaued([10, 20, 30])

    def test_flat_tail_is_plateau(self):
        assert plateaued([10, 20, 30, 30, 30])

    def test_needs_enough_history(self):
        assert not plateaued([30, 30])  # patience=2 needs > 3 samples

    def test_growing_then_flat(self):
        # patience=2 examines the last 3 samples; they must all be flat.
        assert plateaued([1, 5, 12, 12, 12])
        # ...but a growth transition inside that window is not yet a plateau.
        assert not plateaued([1, 5, 12, 12])


class TestSolve:
    def test_equality_magic_value(self):
        s = solve(PathConstraint("b1", "magic", "magic == 305419896"))
        assert s == Seed("magic", "305419896", "b1", "interval")

    def test_strict_gt_picks_next(self):
        s = solve(PathConstraint("b2", "amount", "amount > 1000"))
        assert s is not None and s.value == "1001"

    def test_range_picks_low_bound(self):
        s = solve(PathConstraint("b3", "x", "x >= 10 && x <= 20"))
        assert s is not None and s.value == "10"

    def test_unsatisfiable_returns_none(self):
        # empty interval: x > 20 && x < 10
        assert solve(PathConstraint("b4", "x", "x > 20 && x < 10")) is None

    def test_non_interval_returns_none(self):
        assert solve(PathConstraint("b5", "x", "x == y")) is None


class TestFuzzThenSolve:
    def test_noop_while_growing(self):
        res = fuzz_then_solve([PathConstraint("b", "x", "x > 1")], [1, 2, 3])
        assert not res.plateaued
        assert res.seeds == ()
        assert "keep fuzzing" in res.skipped_reason

    def test_solves_on_plateau(self):
        constraints = [
            PathConstraint("hit_magic", "magic", "magic == 42"),
            PathConstraint("dead", "x", "x > 20 && x < 10"),
            PathConstraint("cross_var", "a", "a == b"),
        ]
        res = fuzz_then_solve(constraints, [5, 5, 5, 5])
        assert res.plateaued
        assert [s.branch for s in res.seeds] == ["hit_magic"]
        assert res.unsatisfiable == ("dead",)
        assert res.needs_symbolic == ("cross_var",)

    def test_symbolic_degradation_reason(self):
        # Absence is the fixture, not a property of the machine running this.
        with patch("audit_core.concolic.which", return_value=None):
            res = fuzz_then_solve([PathConstraint("c", "a", "a == b")], [1, 1, 1, 1])
        assert "halmos/hevm" in res.skipped_reason

    def test_to_dict_shape(self):
        res = fuzz_then_solve([PathConstraint("m", "x", "x == 7")], [3, 3, 3, 3])
        d = res.to_dict()
        assert d["summary"]["seeds"] == 1
        assert d["seeds"][0]["value"] == "7"
        assert d["seeds"][0]["solvedBy"] == "interval"
