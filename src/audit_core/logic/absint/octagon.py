"""Octagon domain — sum bounds as a zone over a doubled variable set (#3351).

The abstract-interpretation suite covered the *difference* fragment of the
octagon family and not the *sum* one. ``zone`` (#3099) is a difference-bound
matrix — the conjunction of ``v_i - v_j <= c`` — so it decides pairwise
**ordering** (``userShares <= totalShares``, ``withdrawn <= deposited``) and
nothing about a sum. Karr (#3098) holds affine *equalities*
(``totalSupply == Σ balances``). The residue between them is the
unit-coefficient **inequality involving a sum** — ``borrowed + reserved <=
supplied``, ``userShares + pendingFees <= totalShares`` — which is where a real
accounting class lives and which neither domain can represent.

Octagon is not a new domain. It is the existing zone DBM run on a **doubled
variable set**: each tracked ``v`` splits into a positive component ``+v`` and a
negative one ``-v``, whose value is ``-v``'s. A difference bound over the doubled
set then encodes every octagonal constraint::

    m[+a][+b] <= c   ≡   a - b <= c        (the zone fragment)
    m[+a][-b] <= c   ≡   a + b <= c        (the fragment this adds)
    m[-a][+b] <= c   ≡   -(a + b) <= c
    m[+a][ 0] <= c   ≡   a <= c

So :class:`ZoneDomain` is used *verbatim* — its Floyd–Warshall closure, its
pointwise ``join``/``leq``, and above all its terminating ``widen`` (drop any
bound that grew, do not re-close). No widening operator is written here, which
is the part that would otherwise be delicate: the octagon inherits zone's
termination argument rather than restating it.

**Coherence** is the one obligation the doubling adds. ``a + b <= c`` is the same
constraint as ``b + a <= c``, and they land in *different* matrix cells
(``m[+a][-b]`` and ``m[+b][-a]``). Closure of an incoherent matrix will not
restore the twin — there is no path to derive it from — so every constraint is
written to both cells, and every operation that forgets a variable forgets both
of its components. A destructive write (``assign``/``assign_const``) forgets both
*before* the new value goes in: pinning ``+v`` while a stale bound on ``-v`` still
stands would let closure derive ``2v <= old + new``, a bound that holds of no
state the program can reach.

**No strong closure.** Miné's octagon uses a tightening step
(``m[i][j] <= (m[i][ī] + m[j̄][j]) / 2``) that plain Floyd–Warshall does not
perform, so the matrix here is closed but not *strongly* closed: a bound may be
weaker than the tightest one denoting the same state set, and an empty octagon
may not be detected as ⊥. Both directions are sound — a weaker bound is a larger
state set, and calling an empty set non-empty over-approximates it — and both are
only ever imprecise, which is the trade this file takes in exchange for reusing
zone's closure and widening unchanged.

**Variable-packed only.** DBM closure is O(n³) and doubling makes it O((2n)³), so
a whole-contract instantiation is not a slow path, it is an infeasible one:
:data:`MAX_PACK_VARIABLES` packed variables is a 25×25 matrix (~15.6k operations
per closure), where a 200-slot contract would be 401×401 (~64M) — *per sample*.
:class:`OctagonDomain` therefore refuses to be constructed over more than the cap,
and :func:`pack_from_custody` selects the pack from the value-bearing slots
``custody_structure`` (#3323) already identifies, so the sums it derives are
exactly the accounting relations worth checking.

Derived sum bounds are candidates, never proofs. They go out as seeds
(:func:`sum_bound_seeds`) and through the :mod:`~audit_core.logic.absint.houdini`
inductiveness filter (:func:`mine_sum_bounds`), which splits them
proven / refuted / unknown; the ``unknown`` residue *is* the p5 fuzz queue. That
is the same derivation path zone and Karr take, and it is deliberately not a p3
overflow scan.

**Three variables is a polyhedron, not an octagon.** ``a + b <= t`` with *t* a
variable is a three-variable relation and is outside ``±v_i ± v_j <= c``. The
octagon decides it only through the constant that separates the two sides — the
derived ``a + b <= k`` against the derived ``t >= k`` — so a HOLDS is a real proof
and an UNDECIDED says only that this domain could not close the gap. Polyhedra
would decide it in general and are out of scope (#3351); the nonlinear relations
that would justify them (``x·y >= k``, share price) escape every linear domain
anyway and stay the fuzz/SMT lane's job.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from math import inf

from audit_core.logic.absint.engine import Condition, Lattice
from audit_core.logic.absint.houdini import (
    HOLDS,
    PROVEN,
    REFUTED,
    UNDECIDED,
    UNKNOWN,
    VIOLATED,
    HoudiniResult,
    Store,
    Transition,
    Verdict,
    filter_candidates,
    havoc_transition,
    normalize_cell,
)
from audit_core.logic.absint.interval import IntervalDomain
from audit_core.logic.absint.zone import Zone, ZoneDomain, format_bound

#: The hard cap on a pack. 12 variables is a 25×25 matrix — ~15.6k operations per
#: Floyd–Warshall pass, which a per-sample loop can afford. It is a *cap*, not a
#: default: :class:`OctagonDomain` refuses to be built over more, so there is no
#: whole-contract path to fall into by accident. (#3351)
MAX_PACK_VARIABLES = 12

_TOO_MANY = (
    "the octagon is a variable-packed domain: closure over {n} variables is a "
    "{size}x{size} matrix, and the cap is {limit}. Select a pack with "
    "pack_from_custody() rather than instantiating over a whole contract")

#: Ledger classes :func:`pack_from_custody` will pack, best first. A ledger that is
#: never written holds no relation worth deriving and is recorded as dropped.
_PACK_RANK = ("value-ledger", "counter-or-config")


def _positive(name: str) -> str:
    return f"+{name}"


def _negative(name: str) -> str:
    return f"-{name}"


def _doubled(variables: Sequence[str]) -> tuple[str, ...]:
    """*variables* as their ± components, in pack order."""
    out: list[str] = []
    for name in variables:
        out.append(_positive(name))
        out.append(_negative(name))
    return tuple(out)


def _sum_of(a: float, b: float) -> float:
    """``a + b`` with the infinities that cannot arise here left unhandled.

    Both operands are *upper* bounds (or both lower), so ``inf + -inf`` — the one
    combination that is not a number — cannot occur: an unbounded side makes the
    sum unbounded on the same side, which is what Python's float arithmetic
    already gives.
    """
    return a + b


@dataclass(frozen=True, slots=True)
class Octagon:
    """An octagon over *variables*, carried as a :class:`Zone` over ``±v``.

    The zone is the whole abstract value — there is no second representation to
    keep in step — so equality, and therefore the engine's "did this node stop
    moving?" test, is the zone's.
    """

    variables: tuple[str, ...]
    zone: Zone

    @property
    def is_empty(self) -> bool:
        return self.zone.is_empty

    def constraints(self) -> list[str]:
        """The finite bounds as predicates (``[]`` for ⊤, ``["false"]`` for ⊥).

        Rendered in the octagon's own vocabulary — ``a + b <= 40``, not the
        doubled-variable difference ``+a - -b <= 40`` the matrix actually holds.
        """
        if self.zone.is_empty:
            return ["false"]
        dom = OctagonDomain(self.variables)
        out: list[str] = []
        for name in self.variables:
            above, below = dom.upper(self, name), dom.lower(self, name)
            if above != inf:
                out.append(f"{name} <= {format_bound(above)}")
            if below != -inf:
                out.append(f"{name} >= {format_bound(below)}")
        for i, a in enumerate(self.variables):
            for j, b in enumerate(self.variables):
                if i == j:
                    continue
                diff = dom.bound_diff(self, a, b)
                if diff != inf:
                    out.append(f"{a} - {b} <= {format_bound(diff)}")
                if i < j:
                    high = dom.bound_sum(self, a, b)
                    if high != inf:
                        out.append(f"{a} + {b} <= {format_bound(high)}")
                    low = dom.lower_sum(self, a, b)
                    if low != -inf:
                        out.append(f"{a} + {b} >= {format_bound(low)}")
        return out

    def __str__(self) -> str:
        if self.zone.is_empty:
            return "⊥"
        return " ∧ ".join(self.constraints()) or "⊤"


class OctagonDomain(Lattice[Octagon]):
    """The octagonal :class:`~audit_core.logic.absint.engine.Lattice`.

    Constructed over a fixed — and *packed* — variable set, as
    :class:`ZoneDomain` and :class:`KarrDomain` are. A name the domain does not
    track carries no information, so an operation naming one degrades (a guard
    over it is dropped, a query over it answers "unbounded") rather than raising:
    an analysis must not fall over because a state sample gained a field.

    Construction over more than :data:`MAX_PACK_VARIABLES` variables *does*
    raise. That is not a state sample gaining a field, it is a caller handing the
    domain a whole contract, and the O((2n)³) closure that would follow is the
    one failure mode this domain has to make impossible rather than slow.
    """

    def __init__(self, variables: Sequence[str]) -> None:
        # Duplicates would collide in the index map and silently alias two rows.
        names = tuple(dict.fromkeys(variables))
        if len(names) > MAX_PACK_VARIABLES:
            size = 2 * len(names) + 1
            raise ValueError(_TOO_MANY.format(
                n=len(names), size=size, limit=MAX_PACK_VARIABLES))
        self.variables = names
        # Signing is injective — `+x` can never equal `-y`, and `+x == +y` only
        # when the names were already equal, which `dict.fromkeys` collapsed —
        # so two variables can never come to share a row.
        self._zone = ZoneDomain(_doubled(names))

    def _wrap(self, zone: Zone) -> Octagon:
        return Octagon(self.variables, zone)

    def _forget_both(self, zone: Zone, v: str) -> Zone:
        """Drop every bound on *both* components of *v*.

        Forgetting only ``+v`` would leave ``-v``'s bounds standing, and closure
        would then re-derive a bound on ``+v`` from them through the constant-zero
        row — a stale fact surviving the write that invalidated it.
        """
        return self._zone.forget(self._zone.forget(zone, _positive(v)), _negative(v))

    # ── Lattice ─────────────────────────────────────────────────────────────
    def bottom(self) -> Octagon:
        return self._wrap(self._zone.bottom())

    def top(self) -> Octagon:
        return self._wrap(self._zone.top())

    def join(self, x: Octagon, y: Octagon) -> Octagon:
        """Zone's pointwise join. Coherent inputs give a coherent result.

        ``m[i][j]`` and its twin ``m[j̄][ī]`` are equal in both operands, so the
        pointwise max writes the same value into both cells.
        """
        return self._wrap(self._zone.join(x.zone, y.zone))

    def leq(self, x: Octagon, y: Octagon) -> bool:
        return self._zone.leq(x.zone, y.zone)

    def widen(self, old: Octagon, new: Octagon) -> Octagon:
        """Zone's widening, unchanged — drop any bound that grew, do not re-close.

        This is the whole reason the octagon is expressed as a doubled zone. The
        termination argument is zone's: the finite entries only ever shrink, and
        an entry sent to ``inf`` is never brought back, so the ascending chain is
        finite. Writing a bespoke octagon widening would mean restating that
        argument, and a widening that re-closes climbs forever. (#3099, #3351)
        """
        return self._wrap(self._zone.widen(old.zone, new.zone))

    # ── Transfer functions ──────────────────────────────────────────────────
    def assume(self, state: Octagon, condition: Condition) -> Octagon:
        """*state* refined by a branch guard — the :class:`Refinable` protocol (#3087).

        Both guard shapes Solidity actually writes are interpreted: against a
        literal (``require(price > 0)``) and against another variable
        (``require(amount <= balance)``). The relational one is the load-bearing
        case — a domain that can only refine against literals analyses
        ``require(a <= b)`` at full range on both arms — and it is the reason the
        octagon is worth plugging into the engine rather than only reading
        relations off samples. ``!=`` is not a convex set and refines nothing.
        """
        rhs = condition.rhs
        literal = rhs if isinstance(rhs, int) else _as_int(str(rhs))
        if literal is not None:
            return self._assume_literal(state, condition.lhs, condition.op, literal)
        other = str(rhs).strip()
        if not other or other == condition.lhs:
            return state  # `a <= a` is vacuous; `a < a` is handled by assume_diff
        return self._assume_relational(state, condition.lhs, condition.op, other)

    def _assume_literal(self, state: Octagon, v: str, op: str, k: int) -> Octagon:
        if op == "<=":
            return self.assume_upper(state, v, k)
        if op == "<":
            return self.assume_upper(state, v, k - 1)
        if op == ">=":
            return self.assume_lower(state, v, k)
        if op == ">":
            return self.assume_lower(state, v, k + 1)
        if op == "==":
            return self.assume_lower(self.assume_upper(state, v, k), v, k)
        return state

    def _assume_relational(self, state: Octagon, a: str, op: str, b: str) -> Octagon:
        if op == "<=":
            return self.assume_diff(state, a, b, 0)
        if op == "<":
            return self.assume_diff(state, a, b, -1)
        if op == ">=":
            return self.assume_diff(state, b, a, 0)
        if op == ">":
            return self.assume_diff(state, b, a, -1)
        if op == "==":
            return self.assume_diff(self.assume_diff(state, a, b, 0), b, a, 0)
        return state

    def assume_sum(self, state: Octagon, a: str, b: str, c: float = 0) -> Octagon:
        """The guard ``a + b <= c`` — the constraint zone cannot represent.

        Written to both coherent cells: ``a + b <= c`` and ``b + a <= c`` are one
        constraint, and closure cannot derive either from the other.
        """
        zone = self._zone.assume(state.zone, _positive(a), _negative(b), c)
        if a != b:
            zone = self._zone.assume(zone, _positive(b), _negative(a), c)
        return self._wrap(zone)

    def assume_sum_lower(self, state: Octagon, a: str, b: str, c: float = 0) -> Octagon:
        """The guard ``a + b >= c``, i.e. ``-a - b <= -c``."""
        zone = self._zone.assume(state.zone, _negative(a), _positive(b), -c)
        if a != b:
            zone = self._zone.assume(zone, _negative(b), _positive(a), -c)
        return self._wrap(zone)

    def assume_diff(self, state: Octagon, a: str, b: str, c: float = 0) -> Octagon:
        """The guard ``a - b <= c`` — zone's constraint, on the doubled matrix."""
        zone = self._zone.assume(state.zone, _positive(a), _positive(b), c)
        if a != b:
            zone = self._zone.assume(zone, _negative(b), _negative(a), c)
        return self._wrap(zone)

    def assume_upper(self, state: Octagon, v: str, c: float) -> Octagon:
        """The guard ``v <= c``."""
        zone = self._zone.assume(state.zone, _positive(v), None, c)
        zone = self._zone.assume(zone, None, _negative(v), c)
        return self._wrap(zone)

    def assume_lower(self, state: Octagon, v: str, c: float) -> Octagon:
        """The guard ``v >= c``."""
        zone = self._zone.assume(state.zone, _negative(v), None, -c)
        zone = self._zone.assume(zone, None, _positive(v), -c)
        return self._wrap(zone)

    def assign_const(self, state: Octagon, v: str, value: float) -> Octagon:
        """``v := value``."""
        zone = self._forget_both(state.zone, v)
        zone = self._zone.assign_const(zone, _positive(v), value)
        zone = self._zone.assign_const(zone, _negative(v), -value)
        return self._wrap(zone)

    def assign(self, state: Octagon, target: str, source: str,
               offset: float = 0) -> Octagon:
        """``target := source + offset`` — exact, and the relation is kept."""
        if target == source:
            return self.shift(state, target, offset)
        zone = self._forget_both(state.zone, target)
        zone = self._zone.assign(zone, _positive(target), _positive(source), offset)
        zone = self._zone.assign(zone, _negative(target), _negative(source), -offset)
        return self._wrap(zone)

    def shift(self, state: Octagon, v: str, delta: float) -> Octagon:
        """``v := v + delta`` — invertible, so no bound is lost.

        The two components move opposite ways, which is what keeps every sum and
        difference through *v* exact: a sum bound gains ``delta``, and ``2v <= c``
        gains ``2·delta``.
        """
        zone = self._zone.shift(state.zone, _positive(v), delta)
        zone = self._zone.shift(zone, _negative(v), -delta)
        return self._wrap(zone)

    def forget(self, state: Octagon, v: str) -> Octagon:
        """Drop everything known about *v* — an unmodelled write (havoc)."""
        return self._wrap(self._forget_both(state.zone, v))

    # ── Queries ─────────────────────────────────────────────────────────────
    def bound_sum(self, state: Octagon, a: str, b: str) -> float:
        """The tightest known upper bound on ``a + b`` (``inf`` when unbounded)."""
        return self._zone.bound(state.zone, _positive(a), _negative(b))

    def lower_sum(self, state: Octagon, a: str, b: str) -> float:
        """The tightest known *lower* bound on ``a + b`` (``-inf`` when unbounded)."""
        above = self._zone.bound(state.zone, _negative(a), _positive(b))
        return -inf if above == inf else -above

    def bound_diff(self, state: Octagon, a: str, b: str) -> float:
        """The tightest known upper bound on ``a - b`` — zone's query."""
        return self._zone.bound(state.zone, _positive(a), _positive(b))

    def upper(self, state: Octagon, v: str) -> float:
        return self._zone.bound(state.zone, _positive(v), None)

    def lower(self, state: Octagon, v: str) -> float:
        above = self._zone.bound(state.zone, _negative(v), None)
        return -inf if above == inf else -above

    def entails_sum(self, state: Octagon, a: str, b: str, c: float) -> bool:
        """Whether ``a + b <= c`` is *proven* by *state* — never a guess."""
        return self.decide_sum(state, a, b, c) == HOLDS

    def decide_sum(self, state: Octagon, a: str, b: str, limit: float | str,
                   op: str = "<=") -> str:
        """``holds`` / ``violated`` / ``undecided`` for ``a + b op limit``.

        *op* is ``<=`` or ``>=``. *limit* is a number, or the name of a third
        variable — the accounting shape ``userShares + fees <= totalShares``.
        The three-variable case is outside the octagonal fragment and is decided
        through the constant that separates the sides: the derived
        ``a + b <= k`` against the derived ``limit >= k``. A HOLDS is therefore a
        real proof and an UNDECIDED means only that this domain could not close
        the gap; a polyhedron could.

        ⊥ answers ``undecided``, not ``holds``. Every relation is vacuously true
        of an unreachable state, and a degenerate abstraction that collapsed to ⊥
        must not thereby discharge the pool — empty ≠ clean, as Houdini (#3093)
        and Karr (#3098) both read it.
        """
        if state.is_empty or op not in ("<=", ">="):
            return UNDECIDED
        if isinstance(limit, str):
            # `a + b <= b` is `a <= 0`. Routing it through `bound_sum` would
            # compare max(a + b) against min(b) and lose to the magnitudes of
            # *b*, a needless imprecision on a relation the domain holds
            # outright.
            if limit == a:
                return self._decide_unary(state, b, op)
            if limit == b:
                return self._decide_unary(state, a, op)
            # The limit's own range. `a + b <= limit` is proven only against the
            # limit's *smallest* value and violated only against its largest, so
            # the two sides of the question read opposite ends of it.
            limit_lo, limit_hi = self.lower(state, limit), self.upper(state, limit)
        else:
            limit_lo = limit_hi = float(limit)
        if op == "<=":
            if self.bound_sum(state, a, b) <= limit_lo:
                return HOLDS
            return VIOLATED if self.lower_sum(state, a, b) > limit_hi else UNDECIDED
        if self.lower_sum(state, a, b) >= limit_hi:
            return HOLDS
        return VIOLATED if self.bound_sum(state, a, b) < limit_lo else UNDECIDED

    def _decide_unary(self, state: Octagon, v: str, op: str) -> str:
        if op == "<=":
            if self.upper(state, v) <= 0:
                return HOLDS
            return VIOLATED if self.lower(state, v) > 0 else UNDECIDED
        if self.lower(state, v) >= 0:
            return HOLDS
        return VIOLATED if self.upper(state, v) < 0 else UNDECIDED

    # ── Sampling ────────────────────────────────────────────────────────────
    def of_sample(self, sample: Mapping) -> Octagon:
        """The single state *sample* as a point octagon; absent variables stay ⊤.

        A bool is excluded rather than read as 0/1: a flag is not a quantity, and
        a sum bound over one is an artifact of Python's integer subtype rather
        than an accounting relation.
        """
        doubled: dict[str, float] = {}
        for name in self.variables:
            value = sample.get(name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            # Exact: an int stays an int all the way into the DBM. `float(v)`
            # rounds any magnitude past 2**53, which is below a single
            # 1e18-scaled token, and a rounded-down sample makes the derived sum
            # bound strictly tighter than the state it came from. (#3351)
            doubled[_positive(name)] = value
            doubled[_negative(name)] = -value
        return self._wrap(self._zone.of_sample(doubled))

    def from_samples(self, samples: Iterable[Mapping]) -> Octagon:
        """The tightest octagon containing every state in *samples* — their join.

        Sound relative to the states sampled, on the same footing as the rest of
        the synthesizer: a sum bound read off this octagon held on every observed
        state, and nothing is claimed about a state outside the sample set. No
        samples is ⊥, not ⊤ — "empty ≠ clean" holds here too.
        """
        out = self.bottom()
        for sample in samples:
            out = self.join(out, self.of_sample(sample))
        return out


def _as_int(text: str) -> int | None:
    stripped = text.strip()
    try:
        return int(stripped)
    except ValueError:
        return None


# ── The variable pack ────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class VariablePack:
    """The packed variable set, and everything that did not make it.

    ``dropped`` carries a reason per name. A cap that silently truncated would
    make a partial pack read as full coverage, which is the "no silent caps" rule
    every bounded pass in this repo follows.
    """

    variables: tuple[str, ...] = ()
    dropped: tuple[str, ...] = ()
    limit: int = MAX_PACK_VARIABLES

    @property
    def notes(self) -> str:
        if not self.variables:
            note = ("no value-bearing slot was packed, so no sum bound can be "
                    "derived. This is 'nothing was selected', not 'no relation "
                    "holds'")
        else:
            note = (f"octagon packed over {len(self.variables)} of at most "
                    f"{self.limit} slot(s): {', '.join(self.variables)}")
        if self.dropped:
            note += f"; {len(self.dropped)} not packed: {'; '.join(self.dropped)}"
        return note

    def to_dict(self) -> dict:
        return {
            "variables": list(self.variables),
            "dropped": list(self.dropped),
            "limit": self.limit,
            "notes": self.notes,
        }


def pack_from_custody(
    custody: Mapping | None,
    *,
    observed: Iterable[str] = (),
    limit: int = MAX_PACK_VARIABLES,
) -> VariablePack:
    """The octagon's variable pack, from ``custody_structure``'s ledgers (#3323).

    *custody* is the block :func:`~audit_core.phases.p1_fingerprinting.custody_structure.extract_custody`
    emits. Value-ledgers — credited *and* debited, so value demonstrably moves
    through them — are packed first; counters and config knobs fill whatever
    capacity is left, because a supply-like slot frequently classifies as one and
    is the other half of the accounting relation. A ledger nothing writes is not
    packed at all: it holds no relation the sum fragment can be wrong about.

    *observed*, when non-empty, is the set of cell names the samples actually
    carry. A packed variable with no observed value contributes nothing but
    matrix size, and the matrix size is the whole reason this function exists.
    """
    # A malformed artifact must degrade, not raise: `value-flow.json` is read
    # from disk and a `valueCustody` that is a list (or a `ledgers` that is not
    # a sequence of rows) would otherwise take the whole p5 derivation down.
    block = custody if isinstance(custody, Mapping) else {}
    raw = block.get("ledgers")
    ledgers = list(raw) if isinstance(raw, (list, tuple)) else []
    seen: set[str] = set()
    ranked: list[tuple[int, str]] = []
    dropped: list[str] = []
    for entry in ledgers:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        classification = str(entry.get("classification") or "")
        if classification not in _PACK_RANK:
            dropped.append(f"{name} (never written, so it carries no relation)")
            continue
        ranked.append((_PACK_RANK.index(classification), name))

    watched = {str(name) for name in observed}
    if watched:
        kept: list[tuple[int, str]] = []
        for rank, name in ranked:
            if name in watched:
                kept.append((rank, name))
            else:
                dropped.append(f"{name} (no observed value in the samples)")
        ranked = kept

    # Stable: rank first, declaration order within a rank. Sorting by name would
    # make the pack depend on what the slots are called, the dependence #3091
    # removed from the engine's iteration order.
    ordered = [name for _, name in sorted(ranked, key=lambda item: item[0])]
    # Clamped at BOTH ends. Only the upper clamp was there, so a negative limit
    # reached the slices as a negative index: `ordered[:-1]` kept all but the
    # last slot and reported one dropped "over the -1-slot pack cap" — a pack
    # silently one short of what was asked for, explained by a sentence that
    # means nothing.
    capped = max(0, min(limit, MAX_PACK_VARIABLES))
    for name in ordered[capped:]:
        dropped.append(f"{name} (over the {capped}-slot pack cap)")
    return VariablePack(
        variables=tuple(ordered[:capped]), dropped=tuple(dropped), limit=capped)


def pack_from_slice(
    cone: Mapping | Sequence[str] | None,
    *,
    observed: Iterable[str] = (),
    limit: int = MAX_PACK_VARIABLES,
) -> VariablePack:
    """The octagon's variable pack, from a backward slice's dependency cone (#3360).

    :func:`pack_from_custody` packs the *ledgers* value flows through. That is a
    good seed set and a poor pack: the other half of an accounting relation is
    frequently a supply counter or a config knob that custody ranks last or drops
    entirely, and it is exactly the cell the sum bound has to relate. A backward
    slice answers the question a pack actually asks — which variables can
    *influence* the target — and hands them back ordered by def-use distance, so
    a cap keeps the nearest influences rather than an arbitrary prefix.

    *cone* is the block
    :meth:`~audit_core.phases.p3_automated_triage.backward_slice.BackwardSlice.to_dict`
    emits, or a bare sequence of names in pack order. Reading the artifact shape
    rather than importing the slicer keeps this module free of a p3 dependency,
    the same way :func:`pack_from_custody` reads ``value-flow.json``.

    The slice is a scoping heuristic and never a soundness boundary (#3360). A
    pack built from it can be *short* — a dependency through assembly the model
    cannot follow is simply not in it — which costs derived candidates and
    nothing else. Nothing here may read "outside the pack" as "cannot affect".
    """
    # A malformed artifact must degrade, not raise: this block is read from disk.
    if isinstance(cone, Mapping):
        raw = cone.get("pack")
        names = list(raw) if isinstance(raw, (list, tuple)) else []
    elif isinstance(cone, (list, tuple)):
        names = list(cone)
    else:
        names = []
    ordered = list(dict.fromkeys(
        str(name).strip() for name in names if str(name).strip()))

    dropped: list[str] = []
    watched = {str(name) for name in observed}
    if watched:
        kept: list[str] = []
        for name in ordered:
            if name in watched:
                kept.append(name)
            else:
                dropped.append(f"{name} (no observed value in the samples)")
        ordered = kept

    capped = max(0, min(limit, MAX_PACK_VARIABLES))
    for name in ordered[capped:]:
        dropped.append(f"{name} (over the {capped}-slot pack cap)")
    return VariablePack(
        variables=tuple(ordered[:capped]), dropped=tuple(dropped), limit=capped)


# ── Seeds: the derived sum bounds, as candidates ─────────────────────────────


@dataclass(frozen=True, slots=True)
class SumBound:
    """One derived octagonal relation, kept structured as well as rendered.

    The predicate is what travels to Houdini and into an artifact; the parts are
    what :func:`preservation_verdicts` needs to re-ask the octagon whether a
    transition keeps the relation. Re-parsing the rendered string to recover them
    would be a second grammar to keep in step with the first.
    """

    a: str
    b: str
    op: str  # <= | >=
    limit: float | str
    predicate: str

    def seed(self, *, established: bool = False) -> dict:
        return {
            "invariant": self.predicate,
            "kind": "sum-bound",
            "source": "octagon",
            "verified": established,
            "confidence": "high" if established else "low",
        }


def derive_sum_bounds(state: Octagon, dom: OctagonDomain) -> list[SumBound]:
    """The state's **sum** relations — the fragment neither zone nor Karr holds.

    Only the sum fragment is emitted, and only where it is *not* already implied
    by the unary bounds: ``a <= 3 ∧ b <= 4`` entails ``a + b <= 7``, which the
    interval and zone domains both hold, so re-emitting it would be noise dressed
    as a new relation. A bound survives here exactly when it is strictly tighter
    than ``upper(a) + upper(b)`` — i.e. exactly when zone provably cannot
    represent it.

    Four shapes go out: ``a + b <= k`` and ``a + b >= k``, plus the accounting
    forms ``a + b <= t`` / ``a + b >= t`` over a third packed variable (see
    :meth:`OctagonDomain.decide_sum` for what proves those and what it does not).

    ⊥ derives nothing — an unreachable state entails everything, and emitting
    that pool would be the loudest possible false green. (#3098, #3351)
    """
    if state.is_empty:
        return []
    names = dom.variables
    out: list[SumBound] = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            high = dom.bound_sum(state, a, b)
            if high != inf and high < _sum_of(dom.upper(state, a), dom.upper(state, b)):
                out.append(SumBound(a, b, "<=", high,
                                    f"{a} + {b} <= {format_bound(high)}"))
            low = dom.lower_sum(state, a, b)
            if low != -inf and low > _sum_of(dom.lower(state, a), dom.lower(state, b)):
                out.append(SumBound(a, b, ">=", low,
                                    f"{a} + {b} >= {format_bound(low)}"))
            for t in names:
                if t in (a, b):
                    continue
                for op in ("<=", ">="):
                    if dom.decide_sum(state, a, b, t, op) != HOLDS:
                        continue
                    # Implied by the unary bounds alone, so the interval domain
                    # already has it: not this domain's contribution, not a seed.
                    if _implied_by_ranges(state, dom, a, b, t, op):
                        continue
                    out.append(SumBound(a, b, op, t, f"{a} + {b} {op} {t}"))
    return out


def _implied_by_ranges(state: Octagon, dom: OctagonDomain, a: str, b: str,
                       t: str, op: str) -> bool:
    """Whether ``a + b op t`` follows from the three variables' ranges alone."""
    if op == "<=":
        return _sum_of(dom.upper(state, a), dom.upper(state, b)) <= dom.lower(state, t)
    return _sum_of(dom.lower(state, a), dom.lower(state, b)) >= dom.upper(state, t)


def sum_bound_seeds(
    state: Octagon,
    dom: OctagonDomain,
    *,
    established: bool = False,
) -> list[dict]:
    """:func:`derive_sum_bounds` as candidate seeds for the Houdini pool.

    ``established`` says where the state came from and defaults to False, which
    is the honest reading of the common case: an octagon read off observed
    samples held on the states that were sampled, exactly like a mined candidate,
    and must reach ``filter_candidates`` as one. Only a state computed by the
    engine fixpoint over a transition abstraction is proven over all reachable
    states. (#3098, #3351)
    """
    return [bound.seed(established=established)
            for bound in derive_sum_bounds(state, dom)]


# ── The derivation path: samples → pack → octagon → Houdini → fuzz queue ─────


_NO_WRITE_MODEL = (
    "no write model supplied, so preservation was never checked in the octagon")
_EMPTY_WRITE_MODEL = (
    "the write model is empty: every relation is vacuously preserved when "
    "nothing can change, so nothing is proven")


def preservation_verdicts(
    bounds: Sequence[SumBound],
    state: Octagon,
    dom: OctagonDomain,
    writes_by_function: Mapping[str, Iterable[str]] | None,
) -> tuple[Verdict, ...]:
    """Each derived bound re-asked of the octagon after every modelled write.

    Houdini's interval domain is **non-relational**, so it can never *prove* a
    sum bound that is worth deriving: a bound survives :func:`derive_sum_bounds`
    exactly when it is tighter than ``upper(a) + upper(b)``, which is precisely
    the information a store of independent ranges does not hold. Left at that,
    every octagon candidate would land ``unknown`` because the filter's domain
    could not express it — a true verdict, and a useless one.

    So the octagon discharges its own, exactly as Karr's ``discharge_affine``
    (#3268) does for the affine shape: forget the cells a function writes — the
    same coarse havoc ``havoc_transition`` uses — and ask whether the relation is
    still entailed. Preserved across every modelled function means inductive
    **relative to the sampled envelope**, not established from deployment, and
    the reason string says so; a write that destroys the relation leaves it a
    fuzz target rather than turning it into a refutation, because forgetting a
    cell is an over-approximation and cannot witness a violation.
    """
    if writes_by_function is None:
        return tuple(Verdict(_ident(i), b.predicate, UNKNOWN, _NO_WRITE_MODEL)
                     for i, b in enumerate(bounds))
    if not writes_by_function:
        return tuple(Verdict(_ident(i), b.predicate, UNKNOWN, _EMPTY_WRITE_MODEL)
                     for i, b in enumerate(bounds))
    # Materialised once, up front. Each write set is walked once per bound, and a
    # caller who supplied a generator would have it exhausted by the first one —
    # after which every later bound would see a function that writes *nothing*
    # and come back proven. A silently empty havoc is the false green this whole
    # pass exists to avoid.
    # Cell names go through the SAME identity rule Houdini's `havoc_transition`
    # applies. `forget` degrades silently on a name the domain does not track, so
    # an un-normalised `totalShares()` would forget nothing, leave the state
    # untouched, and report the relation preserved — a false green out of a
    # spelling difference, and one the Houdini lane would not have made.
    model = {fn: tuple(normalize_cell(str(w)) for w in writes)
             for fn, writes in sorted(writes_by_function.items())}
    out: list[Verdict] = []
    for i, bound in enumerate(bounds):
        broken: str | None = None
        for fn, writes in model.items():
            post = state
            for cell in writes:
                post = dom.forget(post, cell)
            if dom.decide_sum(post, bound.a, bound.b, bound.limit, bound.op) != HOLDS:
                broken = fn
                break
        if broken is not None:
            out.append(Verdict(
                _ident(i), bound.predicate, UNKNOWN,
                f"not preserved once {broken} writes {sorted(set(model[broken]))}: "
                "the relation may hold anyway, so it stays a fuzz target rather "
                "than a refutation",
                transition=broken))
        else:
            out.append(Verdict(
                _ident(i), bound.predicate, PROVEN,
                f"entailed by the octagon of the sampled states and preserved "
                f"across all {len(writes_by_function)} modelled function(s), so "
                "inductive relative to that envelope rather than established "
                "from deployment"))
    return tuple(out)


def _ident(index: int) -> str:
    return f"octagon-{index + 1:03d}"


@dataclass(frozen=True, slots=True)
class SumBoundRun:
    """One octagon derivation, from the pack to the three-way split.

    An empty ``seeds`` with ``status == "skipped"`` is a run that never happened;
    an empty one with ``status == "run"`` is a run that derived nothing.
    Collapsing the two would let an unpacked target read as a clean one.

    Two filters ran, and both reports are kept. ``result`` is Houdini's own —
    the interval domain's split, which is where a *refutation* comes from, since
    only a transition post-image can escape a relation. ``preservation`` is the
    octagon's, which is where a *proof* comes from, since only a relational
    domain can hold a sum bound in the first place. :attr:`verdicts` merges them
    without rewriting either, the way ``discharge_and_render`` (#3268) merges the
    interval and Karr lanes.
    """

    pack: VariablePack = field(default_factory=VariablePack)
    bounds: tuple[SumBound, ...] = ()
    result: HoudiniResult = field(default_factory=HoudiniResult)
    preservation: tuple[Verdict, ...] = ()
    samples: int = 0
    status: str = "run"  # run | skipped
    skippedReason: str = ""

    @property
    def seeds(self) -> tuple[dict, ...]:
        return tuple(bound.seed() for bound in self.bounds)

    @property
    def verdicts(self) -> tuple[Verdict, ...]:
        """One verdict per derived bound: Houdini's, unless the octagon did better.

        Houdini decides first — a refutation carries an abstract counterexample
        and the octagon's havoc abstraction cannot produce one — and the octagon
        only ever upgrades an ``unknown``, which is the residue Houdini's domain
        could not express rather than one it decided against.

        Matched by position, not by predicate text: ``filter_candidates``
        preserves input order and both lists were built from :attr:`bounds`, so
        the index *is* the identity. Matching on the rendered string would tie
        the merge to the renderer.
        """
        out: list[Verdict] = []
        for i, verdict in enumerate(self.result.verdicts):
            better = self.preservation[i] if i < len(self.preservation) else None
            if verdict.verdict == UNKNOWN and better is not None \
                    and better.verdict == PROVEN:
                out.append(better)
            else:
                out.append(verdict)
        return tuple(out)

    def _of(self, verdict: str) -> tuple[str, ...]:
        return tuple(v.expression for v in self.verdicts if v.verdict == verdict)

    @property
    def proven(self) -> tuple[str, ...]:
        """Bounds shown inductive — droppable from the harness."""
        return self._of(PROVEN)

    @property
    def refuted(self) -> tuple[str, ...]:
        """Bounds an abstract post-image escapes — p6 leads, never findings."""
        return self._of(REFUTED)

    @property
    def fuzz_queue(self) -> tuple[str, ...]:
        """The undecided residue — this *is* what reaches the p5 harness."""
        return self._of(UNKNOWN)

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"octagon sum-bound derivation not run: {self.skippedReason}"
        return (
            f"octagon derived {len(self.bounds)} sum-bound candidate(s) from "
            f"{self.samples} sampled state(s) over {len(self.pack.variables)} "
            f"packed slot(s), then split them {len(self.proven)} proven / "
            f"{len(self.refuted)} refuted / {len(self.fuzz_queue)} unknown (the "
            f"p5 fuzz queue); {self.result.notes}")

    def discharged_seeds(self) -> list[dict]:
        """The surviving candidates, each carrying its verdict (#3083's shape).

        A refuted candidate is dropped here: the abstract post-image escapes it,
        so seeding it would put a predicate the code contradicts into a harness
        as a check that fails for the wrong reason. Everything else keeps its
        verdict — ``proven`` (inductive relative to the sampled envelope) or
        ``unknown`` (the fuzz queue) — and stays ``verified: False`` either way.
        """
        out: list[dict] = []
        for seed, verdict in zip(self.seeds, self.verdicts, strict=False):
            if verdict.verdict == REFUTED:
                continue
            out.append({**seed, "dischargeVerdict": verdict.verdict,
                        "dischargeReason": verdict.reason})
        return out

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "samples": self.samples,
            "pack": self.pack.to_dict(),
            "candidates": [dict(seed) for seed in self.seeds],
            "verdicts": [v.to_dict() for v in self.verdicts],
            "houdini": self.result.to_dict(),
            "proven": list(self.proven),
            "refuted": list(self.refuted),
            "fuzzQueue": list(self.fuzz_queue),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


def mine_sum_bounds(
    samples: Sequence[Mapping],
    pack: VariablePack | Sequence[str],
    writes_by_function: Mapping[str, Iterable[str]] | None = None,
    *,
    transitions: Sequence[Transition] | None = None,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
) -> SumBoundRun:
    """Derive sum bounds over *pack* and route them through the filters (#3351).

    The whole derivation path in one call: pack → octagon over the samples →
    :func:`derive_sum_bounds` →
    :func:`~audit_core.logic.absint.houdini.filter_candidates` and
    :func:`preservation_verdicts`. The ``unknown`` verdicts come back as
    :attr:`SumBoundRun.fuzz_queue`, which is the p5 harness's queue; ``refuted``
    is a p6 lead to confirm dynamically, never a finding, because an
    over-approximating domain cannot witness a concrete state.

    *writes_by_function* is the storage-write model p1/p3 already extract. It
    drives both filters: Houdini gets one :func:`havoc_transition` per function,
    the octagon forgets the same cells. Passing *transitions* overrides the
    Houdini half for a caller that has a richer post-image than a havoc.

    Supplying no model at all is not the same as supplying one that changes
    nothing: Houdini refuses to run without a transition abstraction — every
    candidate would be vacuously inductive — so the whole pool comes back
    ``unknown``, i.e. entirely in the fuzz queue. That is the honest degradation,
    and it is what stops a filter that could not run from reading as a discharged
    pool.
    """
    selected = pack if isinstance(pack, VariablePack) else VariablePack(
        variables=tuple(dict.fromkeys(pack)))
    if len(selected.variables) < 2:
        return SumBoundRun(
            pack=selected, samples=len(samples), status="skipped",
            skippedReason=(
                "a sum bound relates two variables and the pack holds "
                f"{len(selected.variables)}, so there is no pair to bound"))
    dom = OctagonDomain(selected.variables)
    state = dom.from_samples(samples)
    if state.is_empty:
        return SumBoundRun(
            pack=selected, samples=len(samples), status="skipped",
            skippedReason=(
                "no sampled state reached the packed slots. An empty abstract "
                "state entails every relation, so emitting that pool would be a "
                "false green"))
    bounds = derive_sum_bounds(state, dom)
    # Materialised before either filter reads it: both walk every write set, and
    # a one-shot iterable would be empty by the time the second one looked.
    if writes_by_function is not None:
        writes_by_function = {fn: tuple(writes)
                              for fn, writes in writes_by_function.items()}
    if transitions is None:
        transitions = [havoc_transition(fn, writes)
                       for fn, writes in sorted((writes_by_function or {}).items())]
    result = filter_candidates(
        [bound.seed() for bound in bounds], transitions, domain=domain, init=init)
    return SumBoundRun(
        pack=selected, bounds=tuple(bounds), result=result,
        preservation=preservation_verdicts(bounds, state, dom, writes_by_function),
        samples=len(samples))
