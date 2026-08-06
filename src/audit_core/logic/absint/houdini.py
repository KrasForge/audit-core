"""Houdini — the inductiveness filter over the candidate invariant pool (#3093).

audit-core generates candidate invariants from four independent sources — the
``invariant_library`` templates, ``derive_invariants``' Datalog rules, p2
reasoning via ``add_untested_invariant``, and dynamic mining — and discharges
almost none of them. ``invariant_discharge`` (#2014) is the only filter and by
design "does not reconstruct function bodies": it abstracts every opaque call
term as a fresh non-negative real, which catches tautologies and vacuities but
cannot decide any property whose truth depends on the transition semantics. So
every real candidate went to p5 as a fuzz target and the harness was as large as
the candidate pool.

This uses abstract interpretation for what it is best at here — *filtering*, not
generating. Given the abstract post-image of a transition it checks whether a
candidate is inductive (``I ∧ transition ⟹ I'``) and splits the pool three ways:

- **proven** — inductive relative to the survivors; drop it from the harness
- **refuted** — the abstract post-image escapes ``I``, with a counterexample
  state; a p6 lead. An over-approximating domain cannot witness a *concrete*
  violation, so a refutation is a lead to confirm dynamically, never a finding.
- **unknown** — the domain cannot decide; *this* is the fuzz queue

The algorithm is **Houdini**: start with the whole candidate set as one
conjunction and repeatedly drop every conjunct that is not inductive relative to
the survivors, until the remainder is mutually inductive. That fixpoint is the
strongest inductive subset of the candidates, which is what makes a large, cheap,
partly-wrong pool useful — a candidate that is not inductive alone is frequently
inductive in the presence of the others, and a one-at-a-time check would discard
it.

Nothing here guesses. A candidate the domain cannot express, a transition whose
post-image cannot be computed, an abstract state that collapses to ⊥, and a run
with no transition abstraction at all all yield ``unknown``: a filter that could
not run must never read as a discharged pool.

**The check runs in a relational domain, not only in intervals (#3356).** The
algorithm above is domain-agnostic; only the abstract cell type and the
post-image transfer ever were interval-specific. Intervals are *non-relational* —
they bound each variable alone — and the dominant accounting candidate
(``userShares <= totalShares``, ``withdrawn <= deposited``,
``totalSupply == Σ balances``) is preserved by a transition precisely *because*
of a relation an interval store cannot hold. Such a candidate could therefore
never be certified and went to the fuzz lane unproven, which is the opposite of
the intended triage. Two generalisations fix that:

- a **lane** (:mod:`~audit_core.logic.absint.relational`) is one domain the check
  runs in. The pool is checked in every applicable lane and a candidate holds
  when *any* sound over-approximation proves it: intervals stay the fallback,
  zone (#3099) certifies pairwise ordering, Karr (#3098) certifies conservation,
  the octagon (#3351) certifies sum bounds. Selection is by candidate shape.
- a transition may carry a structured :class:`Effect` model beside its interval
  ``post`` callable. ``forget`` / ``assign`` / ``assign-const`` / ``shift`` is the
  intersection of what all four domains apply exactly, so one written transition
  drives every lane. A transition with no effect model leaves the relational
  lanes at ⊤ (sound, and decides nothing) rather than being guessed at.

The unit-coefficient sum shape (``a + b <= c``) is representable in the
comparison fragment because a sum of two ranges is a range; the affine equality
(``a + 2*b == c``) is not, and :func:`parse_affine_candidate` gives it its own
reading so Karr can decide it exactly instead of the pool losing it to the
parser.
not run must never read as a discharged pool. The only domain contact points are
:meth:`Candidate.check` / :meth:`Candidate.assume`, so the affine (#3098), zone
(#3099) and octagon (#3351) domains slot in without touching the loop — the
octagon's unit-coefficient sum shape (``a + b <= c``) is the one addition the
representable fragment has needed, since a sum of two ranges is a range and the
interval domain decides it outright.

The opaque external call, and how a callee guarantee lifts it (#3365)
---------------------------------------------------------------------
A function that makes an external call has no sound *narrow* transition: the
callee can reenter and write any cell, so the honest abstraction forgets the
whole store (:func:`opaque_call_transition`) and every candidate over any cell
lands ``unknown``. That is the ceiling ``invariant_discharge`` hits by modelling
each opaque term as a fresh real, and it is why a filter run over such a
function decided nothing at all.

Assume-guarantee is the principled lift. Where the interface-contract
representation (#3364) has a ``(callee, assume, guarantee)`` triple for the
call, :func:`guarantee_transition` uses the *guarantee* as the call's transition
abstraction: cells the callee guarantees not to move survive the call, and a
guaranteed bound lands as a real interval instead of ⊤. Soundness then rests on
the guarantee, so the result has to say so — a candidate that survives only
because of a guarantee is :data:`PROVEN_UNDER`, never :data:`PROVEN`, and
carries the assumptions it depended on. Attribution is measured rather than
assumed: each proven candidate is re-checked against the same transition with
its guarantee stripped, so an assumption is named only where removing it
actually breaks the proof. Removing the contract entirely puts the call back to
:func:`opaque_call_transition` and the candidate back to ``unknown``, which is
the one degradation direction that can never manufacture a false proven.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fractions import Fraction
from typing import Any, Protocol, TypeVar

from audit_core.logic.absint.interval import Interval, IntervalDomain
from audit_core.logic.absint.karr import parse_affine

#: An abstract state: one abstract value per named storage cell. A cell that is
#: absent from the store is ⊤ (nothing is known about it), never ⊥.
Store = Mapping[str, Interval]

# Three-way split of the candidate pool.
PROVEN = "proven"
REFUTED = "refuted"
UNKNOWN = "unknown"
#: The fourth landing site, and the only one #3365 adds: inductive, but only
#: because a callee guarantee stood in for an opaque call. It is kept apart from
#: PROVEN because the two are different claims — one is a proof, the other is a
#: proof conditional on a trust assumption the audit has not discharged — and
#: collapsing them is exactly how "proven under assumption X" would silently
#: become "proven".
PROVEN_UNDER = "proven-under-assumption"

# Outcome of checking one candidate against one abstract state.
HOLDS = "holds"
VIOLATED = "violated"
UNDECIDED = "undecided"

_NO_TRANSITIONS = (
    "no transition abstraction supplied, so inductiveness was never checked")
_UNPARSED = (
    "not expressible in the interval domain, and not readable as an affine "
    "equality either. The domain's inability to read a candidate says nothing "
    "about its truth")

# Longest-first: `<=` must win over `<` at the same index.
_OPS = ("<=", ">=", "==", "<", ">")
#: Operators a *sum* left-hand side is accepted under — the octagon fragment
#: (#3351). `==` is deliberately absent: `a + b == k` is an affine equality, and
#: Karr (#3098) decides those exactly where the interval domain would need both
#: sides pinned to a point. Letting this parser claim it would swap an exact
#: filter for a much weaker one.
_SUM_OPS = ("<=", ">=", "<", ">")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_INT_RE = re.compile(r"^-?\d+$")

#: Assumption passes per round. Assuming `a <= b` can tighten `b`, which can then
#: tighten `c` through another candidate; a handful of passes reaches the
#: reduced product in practice and bounds the work regardless.
_MAX_REDUCTION_PASSES = 4


def normalize_cell(name: str) -> str:
    """``totalSupply()`` and ``totalSupply`` name the same abstract cell.

    Public because it *is* the cell-identity rule, and every lane that consumes
    a write set has to apply the same one. The octagon's preservation pass
    (#3351) forgets cells by name against a domain that degrades silently on a
    name it does not track, so a lane that skipped this would forget nothing and
    report the relation preserved — a false green out of a spelling difference.
    """
    name = name.strip()
    return name[:-2].strip() if name.endswith("()") else name


#: The pre-#3351 spelling, kept because it reads better at the call sites here.
_normalize = normalize_cell


def _cell(store: Store, name: str, dom: IntervalDomain) -> Interval:
    """The abstract value of *name* — an absent cell is ⊤, never ⊥.

    A store that does not mention a variable knows nothing about it; reading a
    missing cell as ⊥ would make every candidate over it hold vacuously.
    """
    value = store.get(name)
    return dom.top() if value is None else value


@dataclass(frozen=True, slots=True)
class Candidate:
    """A candidate invariant parsed into one of the two representable readings.

    The **comparison** reading is the interval fragment: ``var op var`` and
    ``var op literal`` over ``<= >= == < >``, plus a unit-coefficient **sum** on
    the left under an inequality (``a + b <= c``). Everything else is withheld by
    :func:`parse_candidate` rather than approximated.

    The sum shape is the octagon domain's output (#3351). Intervals decide it
    perfectly well — a sum of two ranges is a range — and without it every
    derived sum bound would land ``unknown`` for want of a parser rather than for
    want of a decision, which would make the three-way split a formality.

    The **affine** reading (:attr:`terms` non-empty, from
    :func:`parse_affine_candidate`) is ``Σ cᵢ·vᵢ == d`` — the conservation shape
    ``totalSupply == balanceA + balanceB``, which the comparison grammar rejects
    outright because it puts a sum under ``==``. Karr (#3098) decides it exactly,
    so before #3356 the pool lost the single most audit-relevant candidate class
    to the *parser* rather than to a domain that had looked at it. The interval
    lane can still evaluate it — the range of ``Σ cᵢ·vᵢ`` against a point — which
    is imprecise but never wrong, and keeps the fallback total.
    """

    id: str
    expression: str
    left: str
    op: str
    right: str
    right_is_const: bool
    constant: int = 0
    #: The remaining summands of the left-hand side; empty for ``var op …``.
    addends: tuple[str, ...] = ()
    #: ``((name, coefficient), …)`` of the affine reading ``Σ cᵢ·vᵢ == constant``.
    #: Empty for every comparison candidate, which is what discriminates the two.
    terms: tuple[tuple[str, int], ...] = ()

    @property
    def is_affine(self) -> bool:
        """Whether this is the ``Σ cᵢ·vᵢ == d`` reading rather than a comparison."""
        return bool(self.terms)

    def summands(self) -> tuple[str, ...]:
        """Every term of the left-hand side, in written order.

        Comparison-only by design. An affine candidate answers ``("",)`` here,
        which every consumer that binds summands to getters (``render_predicate``)
        already treats as unbindable — so the affine reading fails closed rather
        than being rendered as if its coefficients were all 1.
        """
        return (self.left, *self.addends)

    def variables(self) -> tuple[str, ...]:
        if self.terms:
            return tuple(name for name, _ in self.terms)
        names = self.summands()
        return names if self.right_is_const else (*names, self.right)

    def _left(self, store: Store, dom: IntervalDomain) -> Interval:
        """The left-hand side's range — the sum of its summands' ranges.

        ``dom.add`` reports whether the sum leaves ``uint<bits>``; that flag is
        deliberately dropped. The candidate is a statement about the values, and
        whether their sum can overflow is ``interval_scan``'s question, not this
        one. An empty summand makes the whole side empty rather than shifting a
        ⊥ into a range, which would read as information.
        """
        left = _cell(store, self.left, dom)
        if not self.addends:
            return left  # the pre-#3351 path, byte for byte: no canonicalisation
        parts = [left, *(_cell(store, name, dom) for name in self.addends)]
        if any(part.is_empty for part in parts):
            return dom.bottom()
        total = parts[0]
        for part in parts[1:]:
            total = dom.add(total, part).interval
        return total

    def _operands(self, store: Store, dom: IntervalDomain) -> tuple[Interval, Interval]:
        left = self._left(store, dom)
        right = (dom.const(self.constant) if self.right_is_const
                 else _cell(store, self.right, dom))
        return left, right

    def _affine_range(self, store: Store, dom: IntervalDomain) -> Interval:
        """The range of ``Σ cᵢ·vᵢ`` — a negative coefficient swaps the endpoints."""
        lo = hi = 0
        for name, coeff in self.terms:
            cell = _cell(store, name, dom)
            if cell.is_empty:
                return dom.bottom()
            if coeff >= 0:
                lo += coeff * cell.lo
                hi += coeff * cell.hi
            else:
                lo += coeff * cell.hi
                hi += coeff * cell.lo
        return Interval(lo, hi)

    def check(self, store: Store, dom: IntervalDomain) -> str:
        """``holds`` / ``violated`` / ``undecided`` for *store*."""
        if self.terms:
            total = self._affine_range(store, dom)
            if total.is_empty:
                return UNDECIDED  # a ⊥ cell says unreachable, not proven
            return self._decide(total, dom.const(self.constant))
        left, right = self._operands(store, dom)
        if left.is_empty or right.is_empty:
            # A ⊥ cell means the abstract state is unreachable, under which every
            # candidate holds vacuously. Counting that as a proof would let one
            # degenerate transition abstraction discharge the entire pool, so the
            # verdict is withheld instead — empty ≠ clean. (#3093)
            return UNDECIDED
        return self._decide(left, right)

    def _decide(self, a: Interval, b: Interval) -> str:
        op = self.op
        if op == "<=":
            if a.hi <= b.lo:
                return HOLDS
            if a.lo > b.hi:
                return VIOLATED
        elif op == "<":
            if a.hi < b.lo:
                return HOLDS
            if a.lo >= b.hi:
                return VIOLATED
        elif op == ">=":
            if a.lo >= b.hi:
                return HOLDS
            if a.hi < b.lo:
                return VIOLATED
        elif op == ">":
            if a.lo > b.hi:
                return HOLDS
            if a.hi <= b.lo:
                return VIOLATED
        elif op == "==":
            if a.lo == a.hi == b.lo == b.hi:
                return HOLDS
            if a.hi < b.lo or b.hi < a.lo:
                return VIOLATED
        return UNDECIDED

    def assume(self, store: dict[str, Interval], dom: IntervalDomain) -> None:
        """Refine *store* in place with the states this candidate admits.

        This is the ``I`` of ``I ∧ transition ⟹ I'`` — the pre-state a candidate
        is checked against is the one where every survivor already holds, which
        is where the mutual formulation gets its strength.
        """
        if self.terms:
            self._assume_affine(store, dom)
            return
        if self.addends:
            self._assume_sum(store, dom)
            return
        a, b = self._operands(store, dom)
        op = self.op
        if op in ("<=", "<"):
            ceiling = b.hi if op == "<=" else b.hi - 1
            store[self.left] = Interval(a.lo, min(a.hi, ceiling))
            if not self.right_is_const:
                store[self.right] = Interval(
                    max(b.lo, a.lo if op == "<=" else a.lo + 1), b.hi)
        elif op in (">=", ">"):
            floor = b.lo if op == ">=" else b.lo + 1
            store[self.left] = Interval(max(a.lo, floor), a.hi)
            if not self.right_is_const:
                store[self.right] = Interval(
                    b.lo, min(b.hi, a.hi if op == ">=" else a.hi - 1))
        else:  # ==  → both cells meet
            met = Interval(max(a.lo, b.lo), min(a.hi, b.hi))
            store[self.left] = met
            if not self.right_is_const:
                store[self.right] = met

    def _assume_sum(self, store: dict[str, Interval], dom: IntervalDomain) -> None:
        """Refine *store* with the states ``Σ summands op right`` admits (#3351).

        Each summand is capped by what the others' *opposite* extremes leave it:
        ``a + b <= c`` gives ``a <= c.hi - b.lo``, which is valid for any ``b`` in
        its range and so drops no state the candidate permits. The right-hand
        side gains the mirror bound. ``==`` never reaches here — the parser keeps
        an equality sum out of this fragment — and is left unrefined if it ever
        does: imprecise, never unsound.
        """
        names = self.summands()
        parts = [_cell(store, name, dom) for name in names]
        right = (dom.const(self.constant) if self.right_is_const
                 else _cell(store, self.right, dom))
        if right.is_empty or any(part.is_empty for part in parts):
            return  # a ⊥ operand says the state is unreachable, not that a bound holds
        op = self.op
        if op in ("<=", "<"):
            ceiling = right.hi if op == "<=" else right.hi - 1
            floor = sum(part.lo for part in parts)
            for name, part in zip(names, parts, strict=True):
                cap = ceiling - (floor - part.lo)
                store[name] = Interval(part.lo, min(part.hi, cap))
            if not self.right_is_const:
                store[self.right] = Interval(
                    max(right.lo, floor if op == "<=" else floor + 1), right.hi)
        elif op in (">=", ">"):
            base = right.lo if op == ">=" else right.lo + 1
            ceiling = sum(part.hi for part in parts)
            for name, part in zip(names, parts, strict=True):
                least = base - (ceiling - part.hi)
                store[name] = Interval(max(part.lo, least), part.hi)
            if not self.right_is_const:
                store[self.right] = Interval(
                    right.lo, min(right.hi, ceiling if op == ">=" else ceiling - 1))

    def _assume_affine(self, store: dict[str, Interval], dom: IntervalDomain) -> None:
        """Refine *store* with the states ``Σ cᵢ·vᵢ == d`` admits (#3356).

        Each variable is solved for against what the others' extremes leave it:
        ``cⱼ·vⱼ == d - Σ_{i≠j} cᵢ·vᵢ``, and the right-hand side's range gives
        ``vⱼ``'s. The bounds are rounded *inward* — ceil on the low side, floor on
        the high — which is valid because a storage cell is an integer, and which
        is what turns ``a + b == 100 ∧ b <= 40`` into ``a >= 60`` rather than
        leaving it at ``a >= 60.0`` and losing the tightening to a float.
        ⊥ operands leave the store alone: an unreachable state says nothing.
        """
        cells = {name: _cell(store, name, dom) for name, _ in self.terms}
        if any(cell.is_empty for cell in cells.values()):
            return
        lo = hi = 0
        for name, coeff in self.terms:
            cell = cells[name]
            if coeff >= 0:
                lo += coeff * cell.lo
                hi += coeff * cell.hi
            else:
                lo += coeff * cell.hi
                hi += coeff * cell.lo
        for name, coeff in self.terms:
            if coeff == 0:
                continue
            cell = cells[name]
            own_lo = coeff * (cell.lo if coeff > 0 else cell.hi)
            own_hi = coeff * (cell.hi if coeff > 0 else cell.lo)
            # What the equality leaves for `coeff * name`, given the rest.
            rest_lo, rest_hi = lo - own_lo, hi - own_hi
            share_lo = self.constant - rest_hi
            share_hi = self.constant - rest_lo
            if coeff > 0:
                bound_lo = math.ceil(Fraction(share_lo, coeff))
                bound_hi = math.floor(Fraction(share_hi, coeff))
            else:
                bound_lo = math.ceil(Fraction(share_hi, coeff))
                bound_hi = math.floor(Fraction(share_lo, coeff))
            store[name] = Interval(max(cell.lo, bound_lo), min(cell.hi, bound_hi))


def parse_candidate(expression: str, *, id: str = "") -> Candidate | None:
    """Parse a candidate into the interval fragment, or None when it does not fit.

    A product (``reserve0() * reserve1() >= kLast()``), a conjunction, or a call
    with arguments is *not* approximated — an unrepresentable candidate is
    ``unknown`` downstream, which keeps it in the fuzz queue where it belongs.

    A unit-coefficient sum on the left (``userShares + fees <= totalShares``) is
    accepted under an inequality only. That is the octagon fragment (#3351); the
    same shape under ``==`` is an affine equality and stays with Karr, which
    decides it exactly.
    """
    split = _split(expression or "")
    if split is None:
        return None
    left_s, op, right_s = split
    summands = [_normalize(part) for part in left_s.split("+")]
    if len(summands) > 1 and op not in _SUM_OPS:
        return None
    if not all(_IDENT_RE.match(part) for part in summands):
        return None
    left, addends = summands[0], tuple(summands[1:])
    right = _normalize(right_s)
    if _INT_RE.match(right):
        return Candidate(id=id, expression=expression.strip(), left=left, op=op,
                         right=right, right_is_const=True, constant=int(right),
                         addends=addends)
    if not _IDENT_RE.match(right):
        return None
    return Candidate(id=id, expression=expression.strip(), left=left, op=op,
                     right=right, right_is_const=False, addends=addends)


def _split(expression: str) -> tuple[str, str, str] | None:
    """Split on the first comparison operator; None when there is none."""
    for i in range(len(expression)):
        for op in _OPS:
            if expression.startswith(op, i):
                return expression[:i], op, expression[i + len(op):]
    return None


#: A zero-arg getter call, normalised away before the affine grammar sees it.
#: ``karr.parse_affine`` rejects any parenthesis outright, so ``totalSupply()``
#: would fail the affine reading for punctuation rather than for shape.
_CALL_RE = re.compile(r"\(\s*\)")


def _affine_side(text: str) -> tuple[dict[str, Fraction], Fraction] | None:
    """One side of an equality as ``(terms, constant)``; None when not affine.

    ``parse_affine`` reports None for a bare literal (it parses no *term*), so a
    numeric side is handled here — ``totalSupply == 0`` is a perfectly good
    conservation statement and losing it to that asymmetry would be silly.
    """
    stripped = _CALL_RE.sub("", str(text or "")).strip()
    if not stripped:
        return None
    parsed = parse_affine(stripped)
    if parsed is not None:
        return parsed
    if _INT_RE.match(stripped):
        return {}, Fraction(int(stripped))
    return None


def parse_affine_candidate(expression: str, *, id: str = "") -> Candidate | None:
    """Parse a candidate into the affine reading ``Σ cᵢ·vᵢ == d``, or None (#3356).

    This is the conservation shape — ``totalSupply == balanceA + balanceB``,
    ``totalIdle + totalDebt == totalAssets`` — that :func:`parse_candidate`
    rejects by design: it puts a sum under ``==``, and reading that in the
    interval domain alone would swap Karr's exact decision for a much weaker one.
    Karr (#3098) decides it exactly, so with a Karr lane in the pool the shape is
    worth parsing rather than dropping.

    Only *integer* coefficients are accepted. A rational one (``a == b / 2``
    arriving as ``1/2·b``) has no integer storage reading, and rounding it would
    make the domain decide a relation the auditor did not write.
    """
    text = str(expression or "")
    if text.count("==") != 1:
        return None
    left_side, right_side = text.split("==")
    left, right = _affine_side(left_side), _affine_side(right_side)
    # BOTH sides must parse. Treating an unreadable side as zero would rewrite
    # `totalIdle == totalAssets / 2` into `totalIdle == 0` — a different, false
    # relation, and exactly the guess `karr.parse_affine` refuses to make.
    if left is None or right is None:
        return None
    left_terms, left_const = left
    right_terms, right_const = right
    combined: dict[str, Fraction] = {}
    for name, coeff in left_terms.items():
        combined[_normalize(name)] = combined.get(_normalize(name), Fraction(0)) + coeff
    for name, coeff in right_terms.items():
        combined[_normalize(name)] = combined.get(_normalize(name), Fraction(0)) - coeff
    terms = {name: coeff for name, coeff in combined.items() if coeff != 0}
    constant = right_const - left_const
    if not terms:
        return None  # `a == a`: no variable survives, so there is nothing to check
    if any(coeff.denominator != 1 for coeff in terms.values()):
        return None
    if constant.denominator != 1:
        return None
    return Candidate(
        id=id, expression=text.strip(), left="", op="==", right="",
        right_is_const=True, constant=int(constant),
        terms=tuple(sorted((name, int(coeff)) for name, coeff in terms.items())))


#: Effect kinds. The vocabulary is deliberately the *intersection* of what
#: :class:`IntervalDomain`, ``ZoneDomain``, ``OctagonDomain`` and ``KarrDomain``
#: all apply exactly, so one written transition model drives every lane rather
#: than each domain needing its own. (#3356)
FORGET = "forget"
ASSIGN_CONST = "assign-const"
ASSIGN = "assign"
SHIFT = "shift"


@dataclass(frozen=True, slots=True)
class Effect:
    """One primitive storage update, in the vocabulary every domain implements.

    - ``forget`` — ``target`` becomes ⊤ (an unmodelled write).
    - ``assign-const`` — ``target := value``.
    - ``assign`` — ``target := source + value``.
    - ``shift`` — ``target := target + value``.

    Arithmetic is exact over ℤ, which is the reading Solidity's *checked*
    arithmetic gives: an execution that would leave ``uint<bits>`` reverts, so it
    contributes no post-state. An ``unchecked`` block that can wrap is therefore
    outside this vocabulary and must be modelled as a :data:`FORGET`, exactly as
    an opaque write is. That obligation sits with whoever writes the model,
    because only they know which arithmetic was unchecked.
    """

    kind: str
    target: str
    source: str = ""
    value: int = 0


@dataclass(frozen=True, slots=True)
class Transition:
    """One abstract transition: a named function's post-image over the store.

    ``post`` is the interval post-image and is what the interval lane reads.
    ``effects``, when present, is the *same* transition written in the primitive
    vocabulary above, and is what the relational lanes read (#3356) — they cannot
    run an interval-typed callable. ``None`` means no structured model, under
    which a relational lane sits at ⊤ and decides nothing; that is sound and it
    is why an existing caller that only has a callable loses nothing.

    A hand-built transition whose ``post`` and ``effects`` describe *different*
    updates is caller error and nothing here can detect it. Build one with
    :func:`havoc_transition` or :func:`update_transition` and both halves come
    from a single description.

    ``external_calls`` names the calls that make this transition relation **not
    closed** (#3357). Reentrancy means an opaque call can re-enter before the
    function finishes, so no effect list describes what actually happened; a
    consumer that needs a closed transition — the ICE loop — reads this and
    reports the function out-of-fragment instead of proving an invariant of the
    abstraction and calling it an invariant of the contract. Houdini itself does
    not read it: a havoc over the written cells is sound whether or not the call
    is opaque.

    ``assumptions`` names the trust assumptions ``post`` rests on — empty for
    every abstraction built from the target's own code, non-empty only where a
    callee guarantee stood in for an opaque call (#3365). ``unguaranteed`` is
    the same transition with those guarantees stripped; it exists so a proof can
    be *attributed* by measurement (re-check without the guarantee) rather than
    by assuming every candidate leaned on every assumption in the run.
    """

    name: str
    post: Callable[[Store], Store]
    effects: tuple[Effect, ...] | None = None
    external_calls: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    unguaranteed: Callable[[Store], Store] | None = None

    def without_guarantees(self) -> Transition:
        """This transition with every callee guarantee dropped.

        Returns ``self`` when there is nothing to drop, so a caller can apply it
        unconditionally. ``effects`` and ``external_calls`` travel with it: the
        relational lanes read them, and a re-check without the guarantee is only
        an attribution measurement if everything else about the transition is
        held fixed.
        """
        if self.unguaranteed is None:
            return self
        return Transition(
            name=self.name, post=self.unguaranteed, effects=self.effects,
            external_calls=self.external_calls,
        )


def forget(target: str) -> Effect:
    """``target`` becomes ⊤ — the unmodelled write."""
    return Effect(FORGET, _normalize(target))


def assign_const(target: str, value: int) -> Effect:
    """``target := value``."""
    return Effect(ASSIGN_CONST, _normalize(target), value=int(value))


def assign(target: str, source: str, offset: int = 0) -> Effect:
    """``target := source + offset``."""
    return Effect(ASSIGN, _normalize(target), source=_normalize(source),
                  value=int(offset))


def shift(target: str, delta: int) -> Effect:
    """``target := target + delta``."""
    return Effect(SHIFT, _normalize(target), value=int(delta))


def apply_effects(
    store: Store, effects: Sequence[Effect], dom: IntervalDomain,
) -> dict[str, Interval]:
    """*effects* applied to an interval store, in order (#3356).

    An absent cell is ⊤, so a shift of one stays ⊤ and an assignment from one
    makes the target ⊤: the update is modelled, the operand simply is not known.
    Dropping the cell rather than writing a bound derived from ⊤ is what keeps
    "nothing is known about this" distinct from "this is anywhere in range".
    """
    out = dict(store)
    for effect in effects:
        if effect.kind == FORGET:
            out.pop(effect.target, None)
        elif effect.kind == ASSIGN_CONST:
            out[effect.target] = dom.const(effect.value)
        elif effect.kind == ASSIGN:
            source = out.get(effect.source)
            if source is None:
                out.pop(effect.target, None)
            else:
                out[effect.target] = Interval(
                    source.lo + effect.value, source.hi + effect.value)
        elif effect.kind == SHIFT:
            current = out.get(effect.target)
            if current is not None:
                out[effect.target] = Interval(
                    current.lo + effect.value, current.hi + effect.value)
    return out


def havoc_transition(name: str, writes: Iterable[str]) -> Transition:
    """The coarse single-function abstraction: written cells become ⊤ (#3093).

    Sound and buildable from the storage-write facts p1/p3 already extract, so
    the filter is useful before the storage-transition relation (#3096) lands: a
    candidate over cells no function writes is inductive, and one over a written
    cell stays in the fuzz queue rather than being guessed either way.

    The same write set also goes out as a :data:`FORGET` effect per cell, so the
    relational lanes forget exactly what the interval store drops (#3356). Before
    that the havoc reached the relational lanes as "no model at all", and every
    ordering candidate over an unwritten cell stayed ``unknown`` even though a
    zone could see straight through the havoc.
    Sound only where the function's effect is confined to *writes*. A function
    that makes an external call is not: the callee can reenter and write cells
    this function never names, which is what :func:`opaque_call_transition`
    models.
    """
    cells = tuple(dict.fromkeys(_normalize(w) for w in writes))
    written = frozenset(cells)
    return Transition(
        name=name,
        post=lambda store: {k: v for k, v in store.items() if k not in written},
        effects=tuple(Effect(FORGET, cell) for cell in cells))


def update_transition(name: str, effects: Sequence[Effect]) -> Transition:
    """A transition written once, in the vocabulary every lane reads (#3356).

    Both halves come from the same effect list, so the interval post-image and
    the relational post-image cannot drift apart.
    """
    model = tuple(effects)
    dom = IntervalDomain()
    return Transition(
        name=name,
        post=lambda store: apply_effects(store, model, dom),
        effects=model)


def _havoc_all(_store: Store) -> dict[str, Interval]:
    """Forget everything. The sound post-image of an unconstrained callee."""
    return {}


def opaque_call_transition(name: str) -> Transition:
    """A function with an unconstrained external call: the whole store is ⊤ (#3365).

    The narrow write-set abstraction is unsound here. An opaque callee may
    reenter and write any cell, so anything short of forgetting the whole store
    would let the filter prove a candidate the callee can break. Nothing is
    decidable under this abstraction, which is the ceiling assume-guarantee
    exists to lift, and it is the state a call degrades back to the moment its
    interface contract is removed.
    """
    return Transition(name=name, post=_havoc_all)


def guarantee_transition(
    name: str,
    *,
    writes: Iterable[str] = (),
    preserves: Iterable[str] = (),
    bounds: Mapping[str, tuple[int, int]] | None = None,
    assumptions: Iterable[str] = (),
) -> Transition:
    """An external call modelled through its callee guarantee (#3365).

    Starts from :func:`opaque_call_transition`'s sound-but-useless all-⊤ store
    and adds back exactly what the guarantee buys:

    * ``preserves`` — cells the callee guarantees not to move, minus anything
      the calling function writes itself. A preserved cell keeps its pre-value,
      which is what makes a relation over it decidable across the call.
    * ``bounds`` — a cell the callee guarantees to answer within ``[lo, hi]``,
      the oracle-price and exchange-rate shape. It lands as a real interval
      rather than ⊤.

    ``assumptions`` is what the resulting post-image rests on, and is carried
    onto every verdict the transition contributes to. A guarantee-backed
    transition with an empty ``assumptions`` would be indistinguishable from a
    proof about the target's own code, so callers state it.
    """
    kept = frozenset(_normalize(c) for c in preserves) - frozenset(
        _normalize(w) for w in writes)
    ranges = {
        _normalize(cell): Interval(lo, hi)
        for cell, (lo, hi) in (bounds or {}).items() if lo <= hi
    }

    def _post(store: Store) -> dict[str, Interval]:
        out = {k: v for k, v in store.items() if k in kept}
        out.update(ranges)
        return out

    return Transition(
        name=name, post=_post,
        assumptions=tuple(str(a) for a in assumptions),
        unguaranteed=_havoc_all)


@dataclass(frozen=True, slots=True)
class Verdict:
    """Where one candidate landed, and why.

    ``domain`` names the lane that decided it (#3356). A proven candidate that
    only the zone lane could certify and one the interval store settled outright
    are both ``proven``, and a reader deciding whether to trust the verdict needs
    to know which — an over-approximating relational domain is a different kind
    of evidence from a range check.
    """

    id: str
    expression: str
    verdict: str
    reason: str
    transition: str = ""
    counterexample: dict[str, str] = field(default_factory=dict)
    domain: str = ""
    #: The trust assumptions this verdict rests on, measured rather than
    #: assumed: an assumption is listed only where dropping the guarantee it
    #: names actually breaks the check. Non-empty exactly on
    #: :data:`PROVEN_UNDER`.
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "expression": self.expression,
            "verdict": self.verdict,
            "reason": self.reason,
            "transition": self.transition,
            "counterexample": dict(self.counterexample),
            "domain": self.domain,
            "assumptions": list(self.assumptions),
        }


@dataclass(frozen=True, slots=True)
class HoudiniResult:
    """The three-way split of a candidate pool, plus how the run went."""

    verdicts: tuple[Verdict, ...] = ()
    rounds: int = 0
    transitions: int = 0
    status: str = "run"
    skipped_reason: str = ""
    initiation_checked: bool = False
    degraded: tuple[str, ...] = ()
    #: The domains the check actually ran in (#3356). A pool that reached only
    #: the interval lane and one a zone certified are different results, and
    #: without this the artifact could not tell them apart.
    domains: tuple[str, ...] = ()

    def _of(self, verdict: str) -> tuple[Verdict, ...]:
        return tuple(v for v in self.verdicts if v.verdict == verdict)

    @property
    def proven(self) -> tuple[Verdict, ...]:
        """Proven outright. A guarantee-backed proof is NOT in here (#3365)."""
        return self._of(PROVEN)

    @property
    def proven_under(self) -> tuple[Verdict, ...]:
        """Inductive only through a callee guarantee the audit has not discharged."""
        return self._of(PROVEN_UNDER)

    @property
    def refuted(self) -> tuple[Verdict, ...]:
        return self._of(REFUTED)

    @property
    def unknown(self) -> tuple[Verdict, ...]:
        return self._of(UNKNOWN)

    @property
    def assumptions(self) -> tuple[str, ...]:
        """Every trust assumption any verdict in this run depended on."""
        return tuple(sorted({a for v in self.verdicts for a in v.assumptions}))

    @property
    def fuzz_queue(self) -> tuple[str, ...]:
        """The residue that still needs a harness — the unknown set *is* the queue."""
        return tuple(v.expression for v in self.unknown)

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"houdini not run: {self.skipped_reason}"
        note = (
            f"houdini over {self.transitions} transition(s) in {self.rounds} round(s): "
            f"{len(self.proven)} proven inductive (dropped from the harness), "
            f"{len(self.refuted)} refuted with an abstract counterexample, "
            f"{len(self.unknown)} unknown (the fuzz queue)")
        if self.domains:
            note += f"; domains: {', '.join(self.domains)}"
        conditional = self.proven_under
        if conditional:
            note += (
                f"; {len(conditional)} inductive only under callee guarantee(s) "
                f"{', '.join(self.assumptions)}, so each is proven under those "
                f"trust assumptions and not proven")
        if not self.initiation_checked:
            note += ("; initiation not checked (no initial state supplied), so "
                     "'proven' means inductive, not established from deployment")
        if self.degraded:
            note += (f"; {len(self.degraded)} transition abstraction(s) could not be "
                     f"evaluated and were treated as ⊤: {', '.join(self.degraded)}")
        return note

    def to_dict(self) -> dict:
        """The split as an artifact block for the p5 payload."""
        out = {
            "status": self.status,
            "candidatesConsidered": len(self.verdicts),
            "proven": len(self.proven),
            "provenUnderAssumption": len(self.proven_under),
            "refuted": len(self.refuted),
            "unknown": len(self.unknown),
            "rounds": self.rounds,
            "transitions": self.transitions,
            "initiationChecked": self.initiation_checked,
            "domains": list(self.domains),
            "fuzzQueue": list(self.fuzz_queue),
            "assumptions": list(self.assumptions),
            "verdicts": [v.to_dict() for v in self.verdicts],
            "notes": self.notes,
        }
        if self.skipped_reason:
            out["skippedReason"] = self.skipped_reason
        if self.degraded:
            out["degraded"] = list(self.degraded)
        return out


def _post_image(t: Transition, pre: Store) -> tuple[dict[str, Interval], bool]:
    """The abstract post-image of *t*, and whether it could be computed.

    A transition abstraction that raises degrades to the all-⊤ store — under
    which nothing is decidable — instead of aborting the run: a filter that
    cannot evaluate a transition must not go on to prove the candidates that
    transition would have broken.
    """
    try:
        post = dict(t.post(dict(pre)))
    except Exception:
        return {}, False
    return {k: v for k, v in post.items() if isinstance(v, Interval)}, True


def _witness(c: Candidate, store: Store, dom: IntervalDomain) -> dict[str, str]:
    """The abstract counterexample state, restricted to the candidate's cells."""
    return {name: str(_cell(store, name, dom)) for name in c.variables()}


# ── Lanes: the domains the inductiveness check runs in (#3356) ───────────────


#: A lane's abstract state. Invariant: it is both an argument and a return, and
#: every lane speaks only its own (a zone DBM, an affine system, an interval
#: store). The loop never inspects one, it only hands a lane back the state that
#: same lane produced, which is exactly what a generic protocol says and what
#: `state: object` could not: an implementation narrowing `object` to its own
#: type is a contravariance violation, and mypy was right to reject it.
S = TypeVar("S")


class Lane(Protocol[S]):
    """One abstract domain the Houdini loop runs its check in.

    The loop is domain-agnostic; a lane is the whole of what is not. Every lane
    over-approximates the *same* concrete state set — the states satisfying the
    initial abstraction and every live candidate — so a candidate that ``HOLDS``
    in any one lane holds on all of them, and lanes combine by taking the first
    decision rather than by needing a reduced product.

    A lane never raises. A candidate it cannot express is reported through
    :meth:`expresses` and skipped; a transition it cannot read is answered ⊤,
    which decides nothing rather than deciding wrongly.
    """

    #: Short, stable identifier written into :attr:`Verdict.domain`.
    name: str

    def initial(self, init: Store | None) -> S:
        """The abstract state before any candidate is assumed."""

    def expresses(self, c: Candidate) -> bool:
        """Whether this domain can represent *c* at all."""

    def assume(self, state: S, c: Candidate) -> S:
        """*state* refined by *c* holding; unchanged when it cannot be read."""

    def check(self, state: S, c: Candidate) -> str:
        """``holds`` / ``violated`` / ``undecided`` for *c* in *state*."""

    def post(self, state: S, t: Transition) -> tuple[S, bool]:
        """*t*'s post-image, and whether the lane could actually evaluate it.

        ``False`` means the lane fell back to a sound but contentless state. It
        is not an error — the interval lane is the one that reads an opaque
        ``post`` callable, and a relational lane with no effect model legitimately
        knows nothing. Only a transition *no* lane could evaluate is degraded.
        """

    def witness(self, state: S, c: Candidate) -> dict[str, str]:
        """The abstract counterexample state, restricted to *c*'s cells."""


class IntervalLane:
    """The non-relational fallback: one range per cell (#2103).

    Total — it expresses every parsed candidate, including the affine reading,
    which is what keeps the lane set from ever being empty. It is also the only
    lane that reads :attr:`Transition.post`, so a caller with nothing but an
    opaque callable still gets exactly the filter it had before #3356.
    """

    name = "interval"

    def __init__(self, domain: IntervalDomain | None = None) -> None:
        self.domain = domain or IntervalDomain()

    def initial(self, init: Store | None) -> dict[str, Interval]:
        return dict(init) if init is not None else {}

    def expresses(self, c: Candidate) -> bool:
        return True

    def assume(self, state: dict[str, Interval], c: Candidate) -> dict[str, Interval]:
        # Copied rather than refined in place: the caller compares the state
        # before and after a reduction pass to detect the fixpoint, and mutating
        # the argument would make every pass compare equal to itself.
        out = dict(state)
        c.assume(out, self.domain)
        return out

    def check(self, state: dict[str, Interval], c: Candidate) -> str:
        return c.check(state, self.domain)

    def post(self, state: dict[str, Interval],
             t: Transition) -> tuple[dict[str, Interval], bool]:
        return _post_image(t, state)

    def witness(self, state: dict[str, Interval], c: Candidate) -> dict[str, str]:
        return _witness(c, state, self.domain)


def default_lanes(
    candidates: Sequence[Candidate],
    *,
    domain: IntervalDomain | None = None,
) -> list[Lane[Any]]:
    """The lanes to run *candidates* in: intervals plus whatever their shape needs.

    Selection lives in :mod:`~audit_core.logic.absint.relational`, which imports
    the zone / octagon / Karr domains. Importing it here at module scope would
    close a cycle (the octagon imports this module), so it is pulled in on use;
    an environment where it cannot be imported falls back to the interval lane
    alone rather than taking the filter down.
    """
    interval = IntervalLane(domain)
    try:
        from audit_core.logic.absint.relational import select_lanes
    except ImportError:  # pragma: no cover - defensive; both modules ship together
        return [interval]
    return [interval, *select_lanes(candidates, domain=interval.domain)]


def _lane_pre(
    lane: Lane[Any],
    cands: Sequence[Candidate],
    live: set[int],
    init: Store | None,
) -> object:
    """*lane*'s pre-state: the one in which every live candidate holds."""
    state = lane.initial(init)
    for _ in range(_MAX_REDUCTION_PASSES):
        before = state
        for k in sorted(live):
            if lane.expresses(cands[k]):
                state = lane.assume(state, cands[k])
        if state == before:
            break
    return state


def _decide(lanes: Sequence[Lane[Any]], states: Sequence[object], c: Candidate) -> tuple[str, str]:
    """The pool-wide outcome for *c*, and the lane that reached it.

    ``holds`` from any lane wins outright: every lane over-approximates the same
    concrete states, so one proof is a proof. ``violated`` is only reported when
    no lane could prove it, which keeps a domain that merely lost precision from
    outvoting one that decided.
    """
    refuting = ""
    for lane, state in zip(lanes, states, strict=False):
        if not lane.expresses(c):
            continue
        outcome = lane.check(state, c)
        if outcome == HOLDS:
            return HOLDS, lane.name
        if outcome == VIOLATED and not refuting:
            refuting = lane.name
    return (VIOLATED, refuting) if refuting else (UNDECIDED, "")


def _lane_posts(
    lanes: Sequence[Lane[Any]], pres: Sequence[object], t: Transition,
) -> tuple[list[object], bool]:
    """Every lane's post-image of *t*, and whether *any* lane evaluated it."""
    posts: list[object] = []
    evaluated = False
    for lane, pre in zip(lanes, pres, strict=False):
        state, ok = lane.post(pre, t)
        evaluated = evaluated or ok
        posts.append(state)
    return posts, evaluated


def _diagnose(
    c: Candidate,
    trans: Sequence[Transition],
    lanes: Sequence[Lane[Any]],
    finals: Sequence[object],
) -> Verdict:
    """Why a dropped candidate did not survive, judged against the final survivors.

    Re-checking after the fixpoint rather than at the round it fell out matters:
    a candidate dropped early was measured against assumptions that later
    disappeared, so an early failure is not evidence of anything.
    """
    pres = [lane.assume(state, c) if lane.expresses(c) else state
            for lane, state in zip(lanes, finals, strict=False)]
    undecided = ""
    unevaluated = ""
    for t in trans:
        posts, evaluated = _lane_posts(lanes, pres, t)
        if not evaluated and not unevaluated:
            unevaluated = t.name
        outcome, who = _decide(lanes, posts, c)
        if outcome == VIOLATED:
            index = next(i for i, lane in enumerate(lanes) if lane.name == who)
            return Verdict(
                id=c.id, expression=c.expression, verdict=REFUTED,
                reason=(f"the abstract post-image of {t.name} escapes the candidate; "
                        "an over-approximation cannot witness a concrete state, so "
                        "this is a p6 lead to confirm dynamically, not a finding"),
                transition=t.name,
                counterexample=lanes[index].witness(posts[index], c),
                domain=who)
        if outcome == UNDECIDED and not undecided:
            undecided = t.name
    if unevaluated:
        reason = (f"the transition abstraction for {unevaluated} could not be "
                  "evaluated, so preservation was never checked")
    else:
        reason = (f"the interval domain cannot decide preservation across "
                  f"{undecided or 'the supplied transitions'}"
                  f"{_also_tried(lanes)}")
    return Verdict(id=c.id, expression=c.expression, verdict=UNKNOWN, reason=reason)


def _also_tried(lanes: Sequence[Lane[Any]]) -> str:
    """The relational lanes that also failed to decide, for the unknown reason.

    Naming them is the difference between "the cheap domain could not do it" and
    "every domain we have could not do it": only the second is a real handover to
    the fuzz lane, and a reader cannot tell them apart from a bare interval
    verdict. (#3356)
    """
    others = [lane.name for lane in lanes if lane.name != IntervalLane.name]
    return f", and neither can {', '.join(others)}" if others else ""
def _needed_assumptions(
    c: Candidate,
    trans: Sequence[Transition],
    lanes: Sequence[Lane[Any]],
    finals: Sequence[object],
) -> tuple[str, ...]:
    """The trust assumptions this survivor actually leaned on (#3365).

    Measured, not assumed: for every guarantee-backed transition the candidate
    is re-checked against the same transition with the guarantee stripped. Only
    where that breaks the check does the assumption get named. Attributing every
    assumption in the run to every survivor would relabel proofs about the
    target's own code as conditional, which is as misleading in its own
    direction as dropping the caveat.

    In practice a candidate that survived a guaranteed call is nearly always
    attributed to it, because the stripped fallback forgets the whole store.
    That is not the check being coarse — a survivor had to be preserved by
    *every* transition, so it genuinely rests on every guarantee it crossed. The
    measurement earns its keep on the mixed model, where the write-set
    transitions carry no assumption and a proof that never met a guaranteed call
    comes back unconditional.
    """
    needed: list[str] = []
    for t in trans:
        if not t.assumptions:
            continue
        # Re-checked in the SAME lane set that made the proof (#3356 + #3365).
        # Attributing against the interval lane alone would name an assumption
        # for every survivor a relational lane had already proved without it.
        posts, _evaluated = _lane_posts(lanes, finals, t.without_guarantees())
        outcome, _who = _decide(lanes, posts, c)
        if outcome != HOLDS:
            needed.extend(a for a in t.assumptions if a not in needed)
    return tuple(needed)


def _survivor_verdict(
    c: Candidate,
    trans: Sequence[Transition],
    lanes: Sequence[Lane[Any]],
    finals: Sequence[object],
    live_count: int,
    domain: str,
) -> Verdict:
    """PROVEN, or PROVEN_UNDER when a callee guarantee carried the proof.

    *domain* names the lane(s) that reached ``holds`` (#3356) and rides on both
    outcomes: which domain proved it and what it rests on are separate facts,
    and a conditional proof still came from a specific abstraction.
    """
    needed = _needed_assumptions(c, trans, lanes, finals)
    if not needed:
        return Verdict(
            id=c.id, expression=c.expression, verdict=PROVEN,
            reason=(f"inductive relative to the {live_count} mutually inductive "
                    "survivor(s), so no harness needed"),
            domain=domain)
    return Verdict(
        id=c.id, expression=c.expression, verdict=PROVEN_UNDER,
        reason=(
            f"inductive relative to the {live_count} mutually inductive "
            f"survivor(s), but only through the callee guarantee(s) "
            f"{', '.join(needed)}. Dropping the guarantee sends it back to "
            f"unknown, so this is proven under those trust assumptions and not "
            f"proven"),
        assumptions=needed, domain=domain)


def houdini(
    candidates: Sequence[Candidate],
    transitions: Sequence[Transition],
    *,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
    lanes: Sequence[Lane[Any]] | None = None,
) -> HoudiniResult:
    """Drop every conjunct that is not inductive until the rest are mutually so.

    *init*, when given, is the abstract initial state: a candidate that does not
    already hold there is not an invariant however inductive it is, and assuming
    it would be unsound — so it leaves the pool before the loop starts. Without
    an *init* the survivors are inductive, not proven from deployment, and
    :attr:`HoudiniResult.notes` says exactly that.

    *lanes* selects the domains the check runs in (#3356); the default is
    intervals plus whatever the candidates' shape calls for. Passing an explicit
    list is how a caller pins the domain — ``[IntervalLane()]`` reproduces the
    pre-#3356 filter exactly.
    """
    dom = domain or IntervalDomain()
    cands = list(candidates)
    trans = list(transitions)
    if not trans:
        # No transition makes every candidate vacuously inductive. Reporting a
        # fully discharged pool there would be the loudest possible false green,
        # so the run is skipped instead. (#3093)
        return HoudiniResult(
            verdicts=tuple(Verdict(c.id, c.expression, UNKNOWN, _NO_TRANSITIONS)
                           for c in cands),
            status="skipped", skipped_reason=_NO_TRANSITIONS,
            initiation_checked=init is not None)
    active = list(lanes) if lanes is not None else default_lanes(cands, domain=dom)

    fixed: dict[int, Verdict] = {}
    live = set(range(len(cands)))
    if init is not None:
        starts = [lane.initial(init) for lane in active]
        for k in sorted(live):
            c = cands[k]
            outcome, who = _decide(active, starts, c)
            if outcome == HOLDS:
                continue
            live.discard(k)
            index = next((i for i, lane in enumerate(active) if lane.name == who),
                         0)
            fixed[k] = Verdict(
                id=c.id, expression=c.expression,
                verdict=REFUTED if outcome == VIOLATED else UNKNOWN,
                reason=("the initial state violates the candidate. It is not an "
                        "invariant of this protocol at all" if outcome == VIOLATED
                        else "the candidate cannot be established in the initial "
                             "state, so it cannot be assumed"),
                transition="<init>",
                counterexample=active[index].witness(starts[index], c),
                domain=who)

    rounds = 0
    degraded: set[str] = set()
    proving: dict[int, set[str]] = {}
    while True:
        rounds += 1
        pres = [_lane_pre(lane, cands, live, init) for lane in active]
        posts: list[list[object]] = []
        for t in trans:
            per_lane, evaluated = _lane_posts(active, pres, t)
            if not evaluated:
                degraded.add(t.name)
            posts.append(per_lane)
        falsified: set[int] = set()
        proving = {}
        for k in live:
            # The set of lanes that proved this candidate, distinct from the
            # single deciding lane name the initiation pass above binds.
            provers: set[str] = set()
            for per_lane in posts:
                outcome, lane_name = _decide(active, per_lane, cands[k])
                if outcome != HOLDS:
                    falsified.add(k)
                    break
                provers.add(lane_name)
            else:
                proving[k] = provers
        if not falsified:
            break
        live -= falsified

    finals = [_lane_pre(lane, cands, live, init) for lane in active]
    verdicts: list[Verdict] = []
    for k, c in enumerate(cands):
        if k in fixed:
            verdicts.append(fixed[k])
        elif k in live:
            verdicts.append(_survivor_verdict(
                c, trans, active, finals, len(live),
                ", ".join(sorted(proving.get(k, ())))))
        else:
            verdicts.append(_diagnose(c, trans, active, finals))
    return HoudiniResult(
        verdicts=tuple(verdicts), rounds=rounds, transitions=len(trans),
        initiation_checked=init is not None, degraded=tuple(sorted(degraded)),
        domains=tuple(lane.name for lane in active))


def filter_candidates(
    candidates: Sequence[Mapping],
    transitions: Sequence[Transition],
    *,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
    lanes: Sequence[Lane[Any]] | None = None,
) -> HoudiniResult:
    """Split a raw candidate-invariant pool three ways (#3093).

    Reads the dict shapes the four candidate sources emit — ``expression``
    (``derive_invariants`` / ``invariant_library``), ``invariant``
    (``invariant_synth`` seeds, ``add_untested_invariant``) or ``predicate`` —
    so the pool can be filtered whatever produced it. A candidate the domain
    cannot parse is ``unknown``, never proven, and input order is preserved so
    the caller can zip the verdicts back onto its own records.

    A candidate the comparison grammar rejects gets a second reading as an affine
    equality (#3356) before it is written off. ``totalSupply == balanceA +
    balanceB`` is the shape a conservation bug breaks, and it used to land
    ``unknown`` for want of a parser rather than for want of a domain that could
    decide it.
    """
    parsed: list[Candidate] = []
    unparsed: list[Verdict] = []
    order: list[tuple[bool, int]] = []  # (was_parsed, index into that list)
    for i, raw in enumerate(candidates):
        entry = raw if isinstance(raw, Mapping) else {}
        text = str(entry.get("expression") or entry.get("invariant")
                   or entry.get("predicate") or "").strip()
        ident = str(entry.get("id") or "") or f"cand-{i + 1}"
        cand = parse_candidate(text, id=ident) if text else None
        if cand is None and text:
            cand = parse_affine_candidate(text, id=ident)
        if cand is None:
            unparsed.append(Verdict(ident, text, UNKNOWN, _UNPARSED))
            order.append((False, len(unparsed) - 1))
        else:
            parsed.append(cand)
            order.append((True, len(parsed) - 1))
    result = houdini(parsed, transitions, domain=domain, init=init, lanes=lanes)
    merged = tuple(result.verdicts[i] if was_parsed else unparsed[i]
                   for was_parsed, i in order)
    return replace(result, verdicts=merged)
