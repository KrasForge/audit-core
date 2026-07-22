"""Sound wrapped-interval arithmetic & bounds (#2103)."""

from __future__ import annotations

from audit_core.logic.absint.interval import (
    Interval,
    IntervalDomain,
    prove_no_overflow,
)


class TestLattice:
    def test_join(self):
        d = IntervalDomain(8)
        assert d.join(Interval(1, 3), Interval(5, 7)) == Interval(1, 7)

    def test_join_with_bottom(self):
        d = IntervalDomain(8)
        assert d.join(d.bottom(), Interval(2, 4)) == Interval(2, 4)

    def test_leq_containment(self):
        d = IntervalDomain(8)
        assert d.leq(Interval(2, 3), Interval(1, 5))
        assert not d.leq(Interval(0, 6), Interval(1, 5))

    def test_widen_extrapolates(self):
        d = IntervalDomain(8)
        # hi grows → widen jumps to the max (255 for 8 bits).
        w = d.widen(Interval(0, 3), Interval(0, 7))
        assert w.hi == 255

    def test_widen_stable_when_not_growing(self):
        d = IntervalDomain(8)
        assert d.widen(Interval(0, 5), Interval(0, 5)) == Interval(0, 5)


class TestCheckedArithmetic:
    def test_add_safe(self):
        d = IntervalDomain(8)  # max 255
        r = d.add(Interval(10, 20), Interval(1, 5))
        assert r.safe
        assert r.interval == Interval(11, 25)

    def test_add_overflow_detected(self):
        d = IntervalDomain(8)
        r = d.add(Interval(200, 250), Interval(10, 50))  # up to 300 > 255
        assert r.overflows and not r.safe

    def test_sub_underflow_detected(self):
        d = IntervalDomain(8)
        r = d.sub(Interval(0, 5), Interval(3, 10))  # 0 - 10 < 0
        assert r.underflows and not r.safe

    def test_sub_safe(self):
        d = IntervalDomain(8)
        assert d.sub(Interval(10, 20), Interval(1, 5)).safe

    def test_mul_overflow(self):
        d = IntervalDomain(8)
        assert d.mul(Interval(20, 30), Interval(20, 30)).overflows  # up to 900

    def test_mul_safe(self):
        d = IntervalDomain(8)
        assert d.mul(Interval(2, 3), Interval(2, 4)).safe  # up to 12


class TestProveNoOverflow:
    def test_proves_safe(self):
        assert prove_no_overflow("+", Interval(1, 10), Interval(1, 10), bits=8)

    def test_reports_unsafe(self):
        assert not prove_no_overflow("+", Interval(200, 255), Interval(1, 100), bits=8)

    def test_uint256_default(self):
        # A small addition is trivially safe in uint256.
        assert prove_no_overflow("+", Interval(0, 1000), Interval(0, 1000))
