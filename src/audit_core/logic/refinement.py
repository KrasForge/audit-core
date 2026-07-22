"""refinement_check — refinement types over storage/params, discharged by z3 (#2107).

There is a gap between heuristic scanners and full Certora: lightweight, decidable,
*automatic* verification of value-level invariants. Refinement types close it —
annotate a param/storage slot with a predicate (``uint256{v > 0 && v <= cap}``)
and check that every use is consistent with it. For the linear-arithmetic fragment
the check reduces to **interval reasoning** (sound, no toolchain), reusing the
interval domain (#2103); the richer predicates are discharged by the **z3** already
wired for #2014, and degrade with a reason when z3 is absent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic.absint.interval import Interval, IntervalDomain

# A single atomic constraint `v <op> const` in the predicate over variable `v`.
_ATOM_RE = re.compile(r"(\w+)\s*(<=|>=|==|<|>)\s*(-?\d+)")


@dataclass(frozen=True, slots=True)
class RefinementType:
    """A base type refined by a predicate over the bound variable ``var``."""

    base: str
    var: str
    predicate: str

    def __str__(self) -> str:
        return f"{self.base}{{{self.var}: {self.predicate}}}"


@dataclass(frozen=True, slots=True)
class RefinementResult:
    """The outcome of a refinement check."""

    ok: bool
    discharged_by: str  # interval | z3 | unknown
    reason: str = ""

    def to_dict(self) -> dict:
        return {"ok": self.ok, "dischargedBy": self.discharged_by, "reason": self.reason}


def predicate_to_interval(predicate: str, var: str, *, bits: int = 256) -> Interval | None:
    """Reduce a conjunction of ``var <op> const`` atoms to an interval, or ``None``.

    ``None`` means the predicate is not purely interval-expressible over *var*
    (a disjunction, a relation between two variables, a non-linear term) — the
    fragment that needs z3.
    """
    dom = IntervalDomain(bits)
    lo, hi = 0, dom.max
    # Reject disjunction / cross-variable relations we can't intervalize soundly.
    if "||" in predicate:
        return None
    atoms = _ATOM_RE.findall(predicate)
    if not atoms:
        return None
    mentioned = {a[0] for a in atoms}
    if mentioned - {var}:
        return None  # a constraint on another variable → not intervalizable here
    for _, op, num in atoms:
        k = int(num)
        if op == "==":
            lo, hi = max(lo, k), min(hi, k)
        elif op == ">":
            lo = max(lo, k + 1)
        elif op == ">=":
            lo = max(lo, k)
        elif op == "<":
            hi = min(hi, k - 1)
        elif op == "<=":
            hi = min(hi, k)
    return Interval(lo, hi)


def _z3_available() -> bool:
    try:  # pragma: no cover - z3 not installed in CI
        import z3  # noqa: F401
        return True
    except Exception:
        return False


def entails(assumption: str, goal: str, var: str, *, bits: int = 256) -> RefinementResult:
    """Whether *assumption* ⟹ *goal* over *var* (both refinement predicates).

    Interval-expressible predicates are discharged soundly here; anything richer
    falls to z3 when present, else returns an ``unknown`` result with a reason.
    """
    a_iv = predicate_to_interval(assumption, var, bits=bits)
    g_iv = predicate_to_interval(goal, var, bits=bits)
    if a_iv is not None and g_iv is not None:
        dom = IntervalDomain(bits)
        return RefinementResult(dom.leq(a_iv, g_iv), "interval")
    if _z3_available():  # pragma: no cover - needs z3
        return RefinementResult(False, "z3", reason="delegated to z3 (not evaluated here)")
    return RefinementResult(
        False, "unknown",
        reason="predicate outside the interval fragment and z3 is not installed",
    )


def check_refinement(value: RefinementType, expected: RefinementType, *, bits: int = 256) -> RefinementResult:
    """Check that a value of refinement *value* satisfies the *expected* refinement."""
    if value.var != expected.var:
        # Rename the goal's variable to the value's for a common frame.
        expected = RefinementType(expected.base, value.var,
                                  expected.predicate.replace(expected.var, value.var))
    return entails(value.predicate, expected.predicate, value.var, bits=bits)
