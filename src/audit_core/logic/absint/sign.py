"""A finite-height sign domain — the reference :class:`Lattice` for the engine (#2100).

Values are one of ``bottom`` (unreachable) / ``neg`` / ``zero`` / ``pos`` / ``top``
(unknown). Finite height, so ``widen`` is just ``join``. It exists to exercise and
document the abstract-domain interface; the load-bearing domains are the interval
(#2103) and relational (#2104) ones.
"""

from __future__ import annotations

from audit_core.logic.absint.engine import Lattice

BOTTOM = "bottom"
TOP = "top"
_ELEMS = (BOTTOM, "neg", "zero", "pos", TOP)


class SignDomain(Lattice[str]):
    """A :class:`~audit_core.logic.absint.engine.Lattice` over signs.

    The conformance is declared, not merely structural: the domain interface had
    no importer outside its own tests, so a drifting signature broke nothing and
    the engine core read as dead code. (#3079)
    """

    def bottom(self) -> str:
        return BOTTOM

    def top(self) -> str:
        return TOP

    def join(self, x: str, y: str) -> str:
        if x == BOTTOM:
            return y
        if y == BOTTOM:
            return x
        if x == y:
            return x
        return TOP

    def leq(self, x: str, y: str) -> bool:
        if x == BOTTOM or y == TOP:
            return True
        return x == y

    def widen(self, old: str, new: str) -> str:
        # Finite height → widening coincides with join (always terminates).
        return self.join(old, new)

    @staticmethod
    def of(value: int) -> str:
        if value < 0:
            return "neg"
        if value == 0:
            return "zero"
        return "pos"
