"""Sound wrapped-interval arithmetic & bounds — the interval domain (#2103).

``arithmetic_scan`` / ``array_length_scan`` are heuristic — they flag suspicious
sites and can miss. An **interval domain** computes value ranges soundly, so an
overflow/underflow/out-of-bounds is either *proven impossible* or *reported*, not
guessed. This is the interval :class:`~audit_core.logic.absint.engine.Lattice`
over an unsigned bit-width, with join / widening / order and checked arithmetic
(add / sub / mul) that reports when the true result can leave ``[0, 2^bits)`` —
the wrapped semantics Solidity's ``unchecked`` blocks expose.
"""

from __future__ import annotations

from dataclasses import dataclass

_DEFAULT_BITS = 256


@dataclass(frozen=True, slots=True)
class Interval:
    """An inclusive integer range ``[lo, hi]``; ``lo > hi`` means empty (bottom)."""

    lo: int
    hi: int

    @property
    def is_empty(self) -> bool:
        return self.lo > self.hi

    def contains(self, value: int) -> bool:
        return self.lo <= value <= self.hi

    def __str__(self) -> str:
        return "⊥" if self.is_empty else f"[{self.lo}, {self.hi}]"


@dataclass(frozen=True, slots=True)
class CheckedResult:
    """The result of a checked operation: the (unwrapped) interval + overflow flag."""

    interval: Interval
    overflows: bool
    underflows: bool = False

    @property
    def safe(self) -> bool:
        return not self.overflows and not self.underflows


class IntervalDomain:
    """A sound interval lattice + checked arithmetic over ``uint<bits>``."""

    def __init__(self, bits: int = _DEFAULT_BITS) -> None:
        self.bits = bits
        self.max = (1 << bits) - 1

    # ── Lattice ─────────────────────────────────────────────────────────────
    def bottom(self) -> Interval:
        return Interval(1, 0)

    def top(self) -> Interval:
        return Interval(0, self.max)

    def join(self, x: Interval, y: Interval) -> Interval:
        if x.is_empty:
            return y
        if y.is_empty:
            return x
        return Interval(min(x.lo, y.lo), max(x.hi, y.hi))

    def leq(self, x: Interval, y: Interval) -> bool:
        if x.is_empty:
            return True
        if y.is_empty:
            return False
        return y.lo <= x.lo and x.hi <= y.hi

    def widen(self, old: Interval, new: Interval) -> Interval:
        """Extrapolate a growing bound to an extreme so a loop terminates."""
        if old.is_empty:
            return new
        if new.is_empty:
            return old
        lo = old.lo if new.lo >= old.lo else 0
        hi = old.hi if new.hi <= old.hi else self.max
        return Interval(lo, hi)

    def narrow(self, old: Interval, new: Interval) -> Interval:
        """Recover precision a widening threw away, without losing soundness.

        The descending companion of :meth:`widen` (#3090). A bound `widen`
        pushed to an extreme (0 / ``max``) may be pulled back to the value the
        next iterate computed; a bound it left alone must stay put, because only
        the extrapolated ones are known to be imprecise rather than real. This
        never moves a bound outward, so the result is still a post-fixpoint.
        """
        if old.is_empty:
            return new
        if new.is_empty:
            return old
        lo = new.lo if old.lo == 0 else old.lo
        hi = new.hi if old.hi == self.max else old.hi
        return Interval(lo, hi) if lo <= hi else self.bottom()

    def const(self, value: int) -> Interval:
        return Interval(value, value)

    # ── Checked arithmetic ──────────────────────────────────────────────────
    def add(self, x: Interval, y: Interval) -> CheckedResult:
        result = Interval(x.lo + y.lo, x.hi + y.hi)
        return CheckedResult(result, overflows=result.hi > self.max)

    def sub(self, x: Interval, y: Interval) -> CheckedResult:
        result = Interval(x.lo - y.hi, x.hi - y.lo)
        return CheckedResult(result, overflows=False, underflows=result.lo < 0)

    def mul(self, x: Interval, y: Interval) -> CheckedResult:
        corners = [x.lo * y.lo, x.lo * y.hi, x.hi * y.lo, x.hi * y.hi]
        result = Interval(min(corners), max(corners))
        return CheckedResult(result, overflows=result.hi > self.max)


def prove_no_overflow(op: str, x: Interval, y: Interval, *, bits: int = _DEFAULT_BITS) -> bool:
    """Whether ``x op y`` is *provably* in-range for ``uint<bits>`` (sound)."""
    dom = IntervalDomain(bits)
    fn = {"+": dom.add, "-": dom.sub, "*": dom.mul}[op]
    return fn(x, y).safe
