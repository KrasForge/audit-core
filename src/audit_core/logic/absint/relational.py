"""Relational lanes for the Houdini inductiveness check (#3356).

Houdini (#3093) checks ``I ∧ transition ⟹ I'`` and splits a candidate pool
proven / refuted / unknown. Its algorithm is domain-agnostic; what it ran in was
not. The interval domain is **non-relational** — it bounds each variable alone
and cannot represent a relation between two — so the dominant accounting
candidate could never be certified:

- ``userShares <= totalShares`` is preserved *because* of the ordering, and an
  interval post-image sees two independent ranges that overlap.
- ``totalSupply == balanceA + balanceB`` is not even in the comparison grammar.
- ``borrowed + reserved <= supplied`` survives a transition *because* of the sum
  bound, which is exactly the information a store of independent ranges lacks.

Every one of those landed ``unknown`` and went to the fuzz lane unproven, which
inverts the triage the filter exists for: the candidates most worth discharging
statically were the ones it structurally could not touch.

The three relational domains were already here. This is the wiring: a **lane** is
one domain the check runs in, chosen by candidate shape.

- :class:`ZoneLane` — the difference-bound matrix (#3099): pairwise ordering
  ``vᵢ - vⱼ <= c``, which is the ``a <= b`` fragment.
- :class:`OctagonLane` — zone on a doubled variable set (#3351): the sum fragment
  ``a + b <= c`` that neither zone nor Karr can hold.
- :class:`KarrLane` — the affine-equality domain (#3098): conservation
  ``Σ aᵢvᵢ == c``, decided exactly over ℚ.

**Why combining lanes is sound.** Every lane over-approximates the *same*
concrete state set (the states satisfying the initial abstraction and every live
candidate) and applies the *same* transition model. So a candidate proven in one
lane is proven, full stop, and lanes combine by first decision rather than by
needing a reduced product between the domains. A refutation keeps the contract it
always had: an over-approximating domain cannot witness a concrete state, so it
is a p6 lead, never a finding.

**What a lane will not do.** A candidate it cannot represent is skipped, not
approximated — reading ``require(a <= b)`` into an equality domain, or a
three-variable relation into an octagon, is how a domain comes to "prove"
something the code does not do. A transition with no structured effect model
leaves a relational lane at ⊤, which decides nothing. Intervals stay in the lane
set unconditionally, so the filter never becomes *less* capable than it was.

**Cost.** DBM closure is O(n³) and the octagon doubles that, so both lanes are
capped on variable count (:data:`MAX_ZONE_VARIABLES`,
``octagon.MAX_PACK_VARIABLES``) and simply are not selected above it. A pool too
wide to relate falls back to intervals rather than running a closure nobody
budgeted for. The per-target *pack* that keeps a real contract under those caps
is the backward slice (#3360).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from fractions import Fraction
from math import inf
from typing import Any

from audit_core.logic.absint.houdini import (
    ASSIGN,
    ASSIGN_CONST,
    FORGET,
    HOLDS,
    SHIFT,
    UNDECIDED,
    VIOLATED,
    Candidate,
    IntervalLane,
    Lane,
    Store,
    Transition,
)
from audit_core.logic.absint.interval import IntervalDomain
from audit_core.logic.absint.karr import Affine, KarrDomain
from audit_core.logic.absint.octagon import MAX_PACK_VARIABLES, Octagon, OctagonDomain
from audit_core.logic.absint.zone import Zone, ZoneDomain, format_bound

__all__ = [
    "MAX_ZONE_VARIABLES",
    "ZoneLane",
    "OctagonLane",
    "KarrLane",
    "candidate_variables",
    "select_lanes",
]

#: The zone lane's variable cap. 24 variables is a 25x25 DBM (~15.6k operations
#: per Floyd-Warshall pass), the same budget the octagon's pack cap was set from.
#: A pool wider than this is not silently truncated to fit: the lane is simply not
#: selected, and the pool falls back to intervals. A truncated pack would relate
#: an arbitrary subset and report the result as if it covered the pool. (#3356)
MAX_ZONE_VARIABLES = 24

#: ``a - b <= c`` with ``None`` naming the constant zero. The zone and octagon
#: lanes both speak this; it is what a comparison candidate lowers to.
_Difference = tuple[str | None, str | None, int]


def candidate_variables(candidates: Sequence[Candidate]) -> tuple[str, ...]:
    """Every cell the pool mentions, in first-seen order.

    Order is structural (the order the candidates arrived in), not alphabetical:
    #3091 took the analysis's dependence on what a variable happens to be *called*
    out of the engine's iteration order, and a lane that re-introduced it through
    its variable indexing would put it straight back.
    """
    seen: dict[str, None] = {}
    for cand in candidates:
        for name in cand.variables():
            if name:
                seen.setdefault(name, None)
    return tuple(seen)


def _differences(c: Candidate) -> list[_Difference] | None:
    """A comparison candidate as difference constraints, or None if it is not one.

    ``==`` lowers to *both* bounds, which is what lets a relational domain refute
    it: one entailed strict bound in either direction contradicts the equality.
    The strict operators are tightened by one because a storage cell is an
    integer, so ``a < b`` is exactly ``a - b <= -1``.
    """
    if c.terms or c.addends:
        return None
    left = c.left
    if not left:
        return None
    if c.right_is_const:
        k = c.constant
        by_op: dict[str, list[_Difference]] = {
            "<=": [(left, None, k)],
            "<": [(left, None, k - 1)],
            ">=": [(None, left, -k)],
            ">": [(None, left, -k - 1)],
            "==": [(left, None, k), (None, left, -k)],
        }
        return by_op.get(c.op)
    right = c.right
    if not right:
        return None
    by_pair: dict[str, list[_Difference]] = {
        "<=": [(left, right, 0)],
        "<": [(left, right, -1)],
        ">=": [(right, left, 0)],
        ">": [(right, left, -1)],
        "==": [(left, right, 0), (right, left, 0)],
    }
    return by_pair.get(c.op)


def _decide_differences(
    bound, constraints: Sequence[_Difference],
) -> str:
    """``holds`` / ``violated`` / ``undecided`` for a conjunction of differences.

    *bound* answers "the tightest known upper bound on ``a - b``". Holding means
    every conjunct is entailed. Violation means some conjunct's *negation* is
    entailed — ``a - b <= c`` is refuted exactly when ``b - a <= -(c + 1)``, i.e.
    when the domain has proven ``a - b`` is at least one above the limit.
    """
    holds = True
    for a, b, c in constraints:
        if bound(a, b) > c:
            holds = False
        if bound(b, a) <= -(c + 1):
            return VIOLATED
    return HOLDS if holds else UNDECIDED


class ZoneLane:
    """Pairwise ordering, as a difference-bound matrix (#3099).

    Expresses the comparison fragment without a sum: ``a <= b``, ``a < k``,
    ``a == b``. That is the ordering class — ``userShares <= totalShares``,
    ``withdrawn <= deposited`` — which is where most accounting bugs manifest and
    which an interval store structurally cannot preserve across a transition.
    """

    name = "zone"

    def __init__(self, variables: Sequence[str],
                 domain: IntervalDomain | None = None) -> None:
        self.variables = tuple(dict.fromkeys(variables))
        self.interval = domain or IntervalDomain()
        self.zones = ZoneDomain(self.variables)

    def initial(self, init: Store | None) -> Zone:
        """⊤ refined by exactly what the initial store says about each cell.

        A cell the store *names* contributes its own bounds and nothing else. A
        cell it does not name is ⊤, which in this filter means
        ``IntervalDomain.top()`` — ``[0, max]`` — because that is what
        ``houdini._cell`` returns for an absent cell, so ``v >= 0`` is the
        universe already in force rather than an extra assumption. Anchoring to
        the constant-zero row is also what lets a difference bound be derived at
        all: a DBM with nothing tied to zero relates nothing.

        The two cases must not be mixed. Blanket-assuming ``v >= 0`` and *then*
        layering the store on top would drop every state below zero for a cell
        the store bounds at ``[-5, 5]``, and dropping reachable states is how a
        domain comes to manufacture proofs. A sampled cell can be negative:
        ``invariant_synth`` mines ``v <= 0`` precisely for those.
        """
        state = self.zones.top()
        store = init or {}
        for name in self.variables:
            value = store.get(name)
            if value is None:
                state = self.zones.assume(state, None, name, 0)
                continue
            if value.is_empty:
                # A ⊥ cell says the state is unreachable, not that a bound holds,
                # and Houdini withholds a verdict there rather than proving.
                continue
            state = self.zones.assume(state, None, name, -value.lo)
            if value.hi < self.interval.max:
                state = self.zones.assume(state, name, None, value.hi)
        return state

    def expresses(self, c: Candidate) -> bool:
        constraints = _differences(c)
        if not constraints:
            return False
        return all(
            name is None or name in self.zones.variables
            for a, b, _ in constraints for name in (a, b))

    def assume(self, state: Zone, c: Candidate) -> Zone:
        for a, b, limit in _differences(c) or ():
            state = self.zones.assume(state, a, b, limit)
        return state

    def check(self, state: Zone, c: Candidate) -> str:
        if state.is_empty:
            return UNDECIDED  # empty is not clean: ⊥ entails everything
        constraints = _differences(c)
        if not constraints:
            return UNDECIDED
        return _decide_differences(
            lambda a, b: self.zones.bound(state, a, b), constraints)

    def post(self, state: Zone, t: Transition) -> tuple[Zone, bool]:
        if t.effects is None:
            return self.zones.top(), False
        for effect in t.effects:
            if effect.kind == FORGET:
                state = self.zones.forget(state, effect.target)
            elif effect.kind == ASSIGN_CONST:
                state = self.zones.assign_const(state, effect.target, effect.value)
            elif effect.kind == ASSIGN:
                state = self.zones.assign(
                    state, effect.target, effect.source, effect.value)
            elif effect.kind == SHIFT:
                state = self.zones.shift(state, effect.target, effect.value)
        return state, True

    def witness(self, state: Zone, c: Candidate) -> dict[str, str]:
        return {name: _range(self.zones.lower(state, name),
                             self.zones.upper(state, name))
                for name in c.variables() if name}


class OctagonLane:
    """Sum bounds, as zone on a doubled variable set (#3351).

    Adds the one shape zone cannot hold: ``a + b <= c``. Differences go through
    the octagon too, so this lane subsumes :class:`ZoneLane` in expressiveness —
    but not always in precision, because the octagon here is closed and not
    *strongly* closed. Both lanes are therefore selected when both apply, and the
    first proof wins.
    """

    name = "octagon"

    def __init__(self, variables: Sequence[str],
                 domain: IntervalDomain | None = None) -> None:
        self.variables = tuple(dict.fromkeys(variables))
        self.interval = domain or IntervalDomain()
        self.octagons = OctagonDomain(self.variables)

    def initial(self, init: Store | None) -> Octagon:
        """⊤ refined by exactly what the initial store says — see :meth:`ZoneLane.initial`.

        Same rule and for the same reason: a named cell contributes its own
        bounds, an unnamed one gets the ``[0, max]`` universe that
        ``houdini._cell`` already reads it as, and the two are never layered.
        """
        state = self.octagons.top()
        store = init or {}
        for name in self.variables:
            value = store.get(name)
            if value is None:
                state = self.octagons.assume_lower(state, name, 0)
                continue
            if value.is_empty:
                continue
            state = self.octagons.assume_lower(state, name, value.lo)
            if value.hi < self.interval.max:
                state = self.octagons.assume_upper(state, name, value.hi)
        return state

    def expresses(self, c: Candidate) -> bool:
        tracked = self.octagons.variables
        if c.terms:
            return False
        if c.addends:
            # `a + b + c <= d` is a three-summand relation and outside
            # `±vᵢ ± vⱼ <= c`; a polyhedron would hold it, this cannot.
            if len(c.addends) != 1 or c.op == "==":
                return False
            names = [*c.summands()] + ([] if c.right_is_const else [c.right])
            return all(name in tracked for name in names)
        constraints = _differences(c)
        if not constraints:
            return False
        return all(
            name is None or name in tracked
            for a, b, _ in constraints for name in (a, b))

    def assume(self, state: Octagon, c: Candidate) -> Octagon:
        if c.addends:
            return self._assume_sum(state, c)
        for a, b, limit in _differences(c) or ():
            state = self._assume_difference(state, a, b, limit)
        return state

    def _assume_difference(self, state: Octagon, a: str | None, b: str | None,
                           limit: int) -> Octagon:
        if a is not None and b is not None:
            return self.octagons.assume_diff(state, a, b, limit)
        if a is not None:
            return self.octagons.assume_upper(state, a, limit)
        if b is not None:
            return self.octagons.assume_lower(state, b, -limit)
        return state

    def _assume_sum(self, state: Octagon, c: Candidate) -> Octagon:
        """``a + b op k``. A *variable* limit is three variables, so it is skipped.

        ``a + b <= totalShares`` is outside the octagonal fragment: the domain can
        only *decide* it through the constant that separates the two sides, never
        assume it. Assuming an approximation of it would be the exact move that
        turns an over-approximating domain into one that manufactures proofs.
        """
        if not c.right_is_const:
            return state
        a, b = c.summands()
        k = c.constant
        if c.op == "<=":
            return self.octagons.assume_sum(state, a, b, k)
        if c.op == "<":
            return self.octagons.assume_sum(state, a, b, k - 1)
        if c.op == ">=":
            return self.octagons.assume_sum_lower(state, a, b, k)
        if c.op == ">":
            return self.octagons.assume_sum_lower(state, a, b, k + 1)
        return state

    def check(self, state: Octagon, c: Candidate) -> str:
        if state.is_empty:
            return UNDECIDED
        if c.addends:
            return self._check_sum(state, c)
        constraints = _differences(c)
        if not constraints:
            return UNDECIDED
        return _decide_differences(
            lambda a, b: self._bound(state, a, b), constraints)

    def _bound(self, state: Octagon, a: str | None, b: str | None) -> float:
        """The tightest known upper bound on ``a - b``, ``None`` naming zero."""
        if a is not None and b is not None:
            return self.octagons.bound_diff(state, a, b)
        if a is not None:
            return self.octagons.upper(state, a)
        if b is not None:
            low = self.octagons.lower(state, b)
            return inf if low == -inf else -low
        return 0

    def _check_sum(self, state: Octagon, c: Candidate) -> str:
        a, b = c.summands()
        limit: float | str = c.constant if c.right_is_const else c.right
        if c.op in ("<=", ">="):
            return self.octagons.decide_sum(state, a, b, limit, c.op)
        if c.right_is_const:
            # Strict against a literal is the same question one apart, so the
            # tested non-strict path decides it rather than a second code path.
            if c.op == "<":
                return self.octagons.decide_sum(state, a, b, c.constant - 1, "<=")
            if c.op == ">":
                return self.octagons.decide_sum(state, a, b, c.constant + 1, ">=")
            return UNDECIDED
        high, low = (self.octagons.bound_sum(state, a, b),
                     self.octagons.lower_sum(state, a, b))
        limit_lo = self.octagons.lower(state, c.right)
        limit_hi = self.octagons.upper(state, c.right)
        if c.op == "<":
            if high < limit_lo:
                return HOLDS
            return VIOLATED if low >= limit_hi else UNDECIDED
        if c.op == ">":
            if low > limit_hi:
                return HOLDS
            return VIOLATED if high <= limit_lo else UNDECIDED
        return UNDECIDED

    def post(self, state: Octagon, t: Transition) -> tuple[Octagon, bool]:
        if t.effects is None:
            return self.octagons.top(), False
        for effect in t.effects:
            if effect.kind == FORGET:
                state = self.octagons.forget(state, effect.target)
            elif effect.kind == ASSIGN_CONST:
                state = self.octagons.assign_const(
                    state, effect.target, effect.value)
            elif effect.kind == ASSIGN:
                state = self.octagons.assign(
                    state, effect.target, effect.source, effect.value)
            elif effect.kind == SHIFT:
                state = self.octagons.shift(state, effect.target, effect.value)
        return state, True

    def witness(self, state: Octagon, c: Candidate) -> dict[str, str]:
        return {name: _range(self.octagons.lower(state, name),
                             self.octagons.upper(state, name))
                for name in c.variables() if name}


class KarrLane:
    """Affine equalities, decided exactly over ℚ (#3098).

    This is the conservation lane: ``totalSupply == balanceA + balanceB``,
    ``totalIdle + totalDebt == totalAssets``. It expresses *only* equalities, and
    that boundary is where its soundness is — an inequality guard refines nothing
    here, because reading ``a <= b`` as ``a == b`` would drop reachable states and
    so manufacture proofs.
    """

    name = "karr"

    def __init__(self, variables: Sequence[str]) -> None:
        self.variables = tuple(dict.fromkeys(variables))
        self.affine = KarrDomain(self.variables)

    def initial(self, init: Store | None) -> Affine:
        """⊤ plus every initial cell the store pins to a single value.

        A range is not an equality, so a cell the initial store only bounds
        contributes nothing here. That is the domain declining to approximate,
        not a gap: the zone and interval lanes hold the ranges.
        """
        state = self.affine.top()
        for name, value in (init or {}).items():
            if name in self.affine.variables and not value.is_empty \
                    and value.lo == value.hi:
                state = self.affine.constrain(state, {name: 1}, value.lo)
        return state

    def _terms(self, c: Candidate) -> tuple[dict[str, int], int] | None:
        """*c* as ``Σ terms·v == constant``, or None when it is not an equality."""
        if c.terms:
            return dict(c.terms), c.constant
        if c.op != "==" or c.addends or not c.left:
            return None
        if c.right_is_const:
            return {c.left: 1}, c.constant
        if not c.right or c.right == c.left:
            return None
        return {c.left: 1, c.right: -1}, 0

    def expresses(self, c: Candidate) -> bool:
        terms = self._terms(c)
        return terms is not None and all(
            name in self.affine.variables for name in terms[0])

    def assume(self, state: Affine, c: Candidate) -> Affine:
        terms = self._terms(c)
        if terms is None:
            return state
        return self.affine.constrain(state, terms[0], terms[1])

    def check(self, state: Affine, c: Candidate) -> str:
        if state.is_empty:
            return UNDECIDED
        terms = self._terms(c)
        if terms is None:
            return UNDECIDED
        pinned = self.affine.evaluate(state, terms[0])
        if pinned is None:
            return UNDECIDED
        return HOLDS if pinned == Fraction(terms[1]) else VIOLATED

    def post(self, state: Affine, t: Transition) -> tuple[Affine, bool]:
        if t.effects is None:
            return self.affine.top(), False
        for effect in t.effects:
            if effect.kind == FORGET:
                state = self.affine.forget(state, effect.target)
            elif effect.kind == ASSIGN_CONST:
                state = self.affine.assign_const(
                    state, effect.target, effect.value)
            elif effect.kind == ASSIGN:
                state = self.affine.assign(
                    state, effect.target, {effect.source: 1}, effect.value)
            elif effect.kind == SHIFT:
                state = self.affine.shift(state, effect.target, effect.value)
        return state, True

    def witness(self, state: Affine, c: Candidate) -> dict[str, str]:
        out: dict[str, str] = {}
        for name in c.variables():
            if not name:
                continue
            value = self.affine.value_of(state, name)
            # "unpinned" rather than a range: this domain holds equalities, and
            # reporting a bound it never computed would misattribute the evidence.
            out[name] = "unpinned" if value is None else _number(value)
        terms = self._terms(c)
        if terms is not None:
            # The counterexample that matters for a conservation law is the value
            # the state pins the WHOLE sum to. Karr routinely refutes
            # `a + b == 100` while pinning neither `a` nor `b`, and a witness of
            # two "unpinned" cells would then read as no evidence at all.
            total = self.affine.evaluate(state, terms[0])
            if total is not None:
                out[_affine_label(terms[0])] = _number(total)
        return out


def _range(low: float, high: float) -> str:
    return f"[{format_bound(low)}, {format_bound(high)}]"


def _number(value: Fraction) -> str:
    return str(value.numerator) if value.denominator == 1 else str(value)


def _affine_label(terms: Mapping[str, int]) -> str:
    """``{a: 1, b: -1}`` rendered as ``a - b`` — the sum a witness names."""
    out = ""
    for name, coeff in terms.items():
        magnitude = abs(coeff)
        term = name if magnitude == 1 else f"{magnitude}*{name}"
        if not out:
            out = f"-{term}" if coeff < 0 else term
        else:
            out = f"{out} {'-' if coeff < 0 else '+'} {term}"
    return out


def select_lanes(
    candidates: Sequence[Candidate],
    *,
    domain: IntervalDomain | None = None,
) -> list[Lane[Any]]:
    """The relational lanes *candidates* call for, by shape (#3356).

    Shape drives selection because a domain that no candidate can use is pure
    cost: a zone over a pool of constant bounds proves nothing an interval store
    did not already have. So a lane is selected only when at least one candidate
    is in the fragment it adds, and only when the pool is narrow enough for its
    closure. Intervals are added by the caller and are always present, which is
    what makes the fallback total.
    """
    names = candidate_variables(candidates)
    if not names:
        return []
    relational = [c for c in candidates
                  if not c.is_affine and not c.addends and not c.right_is_const]
    sums = [c for c in candidates if not c.is_affine and c.addends]
    equalities = [c for c in candidates
                  if c.is_affine or (not c.addends and c.op == "=="
                                     and not c.right_is_const)]
    lanes: list[Lane[Any]] = []
    if relational and len(names) <= MAX_ZONE_VARIABLES:
        lanes.append(ZoneLane(names, domain=domain))
    if sums and len(names) <= MAX_PACK_VARIABLES:
        lanes.append(OctagonLane(names, domain=domain))
    if equalities:
        lanes.append(KarrLane(names))
    return lanes


def interval_only(domain: IntervalDomain | None = None) -> list[Lane[Any]]:
    """The pre-#3356 lane set, for a caller that wants the old filter verbatim."""
    return [IntervalLane(domain)]


def lane_names(lanes: Sequence[Lane[Any]]) -> tuple[str, ...]:
    """The lanes' identifiers, for an artifact that records what actually ran."""
    return tuple(lane.name for lane in lanes)
