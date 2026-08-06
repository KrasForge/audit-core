"""Karr's affine-equality domain — conservation and accounting invariants (#3098).

The dominant class of audit-relevant invariants is an *affine equality* over
storage — ``totalSupply == Σ balances``, ``totalAssets == deposits - withdrawals
+ yield``, ``Σ userShares == totalShares`` — and violating one of them *is* the
inflation / phantom-balance / burn-without-debit bug family. Nothing in the repo
decided that question soundly: ``conservation_scan`` (#2105) attacks it with a
regex for legitimate inflows, and ``invariant_synth.conservation`` (#3083) tests
whether ``a + b`` is constant across concrete samples — pairwise, sample-bound,
and blind to any relation over three or more variables or with a coefficient
other than 1.

An abstract state here is an **affine subspace**: the solution set of a system
``A·v == b`` over the tracked storage variables, kept in reduced row-echelon form
over :class:`fractions.Fraction`. Exact rationals, so a relation is never lost to
floating point, and no optional binary — the whole domain is stdlib.

- ``join`` is the affine hull of the two subspaces, computed over the generator
  view (a point plus a direction basis) and read back as constraints, so a merge
  keeps exactly the equalities both branches entail and never one branch's.
- ``leq`` is row-space inclusion: *x* is below *y* when every constraint of *y*
  reduces to zero against *x*'s echelon form.
- ``widen`` is ``join``. The domain has finite height — a strictly ascending
  chain strictly increases the dimension of the subspace, bounded by the variable
  count — so the ascending chain condition holds and the fixpoint terminates with
  no extrapolation at all. Intervals (#2103) and zones (#3099) must throw a bound
  away to converge; here the loop-carried relation survives the loop.
- the transfer functions are Gaussian elimination: an invertible update
  substitutes the old value out of every row, a destructive one projects the
  column away (existential quantification for equalities) before the new
  definition goes in, so a relation a write invalidates cannot outlive it.

Only *equalities* live here, and that boundary is where the soundness is. An
inequality guard refines nothing — reading ``require(a <= b)`` as ``a == b``
would drop reachable states, i.e. manufacture proofs — and a non-linear relation
(the constant-product ``reserve0 * reserve1 == k``) is recorded in
:attr:`Affine.unknown` and left to the fuzz lane rather than approximated by
something the domain could then "prove".

The domain plugs into :class:`~audit_core.logic.absint.engine.Lattice`
unchanged, so over a storage-transition abstraction the engine's fixpoint
synthesizes these invariants over all reachable states; :meth:`KarrDomain.
from_samples` reads the same relations off observed states, which is sound about
the samples only — :func:`affine_seeds` keeps the two apart rather than letting a
sampled hull travel as a proof.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from math import gcd, inf

from audit_core.logic.absint.engine import Condition, Lattice

#: One constraint over *n* tracked variables: the coefficients followed by the
#: right-hand side, i.e. ``(c_1, …, c_n, d)`` meaning ``Σ c_i·v_i == d``.
_Row = tuple[Fraction, ...]

_INT_RE = re.compile(r"^-?\d+$")
#: A term of an affine expression: ``v``, ``2*v`` or ``v*2``. Anything else — a
#: product of two variables, a division, a call, a parenthesised subexpression —
#: is deliberately not matched; see :func:`parse_affine`.
_TERM_RE = re.compile(r"^(?:(?P<lead>\d+)\s*\*\s*)?(?P<name>[A-Za-z_][A-Za-z0-9_.]*)"
                      r"(?:\s*\*\s*(?P<trail>\d+))?$")
#: Operators that put an expression outside the affine fragment outright.
_NON_AFFINE_RE = re.compile(r"[()\[\]{}/%&|^?!~<>=,]|\*\*")

#: Denominator cap when a sampled state carries a float. The exact binary
#: expansion of ``0.1`` is 3602879701896397/36028797018963968, which would make
#: every relation over it unreadable and effectively unprovable; audit
#: quantities are integers anyway, so the decimal reading is the useful one.
_FLOAT_DENOMINATOR = 10**9


def _fraction(value: object) -> Fraction | None:
    """*value* as an exact rational, or None when it is not a quantity at all.

    A cell holding a string, an address, ``None`` or a NaN carries no affine
    meaning; returning None lets the caller withhold the relation instead of
    coercing something that is not a number into one.
    """
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value)
    if isinstance(value, float):
        if value != value or value in (inf, -inf):
            return None
        return Fraction(value).limit_denominator(_FLOAT_DENOMINATOR)
    return None


def exact(value: object) -> Fraction | None:
    """The public reading of :func:`_fraction`, for callers that build rows here.

    ``invariant_synth`` computes the constant of a candidate relation from a
    sample and then asks :meth:`KarrDomain.entails` whether the hull pins it
    there (#3385). That question is only meaningful if both sides coerce a cell
    the same way: a float turned into its exact binary expansion on one side and
    ``limit_denominator``-ed on the other compares unequal, and the query would
    answer "not entailed" for a relation that does hold. Re-implementing the
    coercion in the caller is exactly the drift this alias removes.
    """
    return _fraction(value)


# ── Exact linear algebra over ℚ ─────────────────────────────────────────────


def _echelon(rows: list[list[Fraction]], pivot_cols: int) -> tuple[list[list[Fraction]], list[int]]:
    """Reduced row-echelon form over the first *pivot_cols* columns, with the pivots.

    Columns past *pivot_cols* are carried along but never pivoted on — that is
    what separates the coefficient columns of a constraint from its right-hand
    side, and it lets the same routine serve both the constraint view and the
    null-space computation ``join`` needs.
    """
    out = [list(row) for row in rows]
    pivots: list[int] = []
    rank = 0
    for col in range(pivot_cols):
        found = next((i for i in range(rank, len(out)) if out[i][col] != 0), None)
        if found is None:
            continue
        out[rank], out[found] = out[found], out[rank]
        lead = out[rank][col]
        out[rank] = [value / lead for value in out[rank]]
        for i, row in enumerate(out):
            if i != rank and row[col] != 0:
                factor = row[col]
                out[i] = [a - factor * b for a, b in zip(row, out[rank], strict=True)]
        pivots.append(col)
        rank += 1
        if rank == len(out):
            break
    return out, pivots


def _reduce(rows: Iterable[Sequence[Fraction]], n: int) -> tuple[_Row, ...] | None:
    """*rows* as one canonical system, or None when it is unsatisfiable.

    A row whose coefficients all vanish reads ``0 == d``: vacuous when *d* is
    zero (dropped, so the representation stays canonical and two states denoting
    the same subspace compare equal), and unsatisfiable otherwise — which is ⊥,
    the state of an unreachable program point, not "no relation known".
    """
    reduced, _ = _echelon([list(row) for row in rows], n)
    out: list[_Row] = []
    for row in reduced:
        if any(row[c] != 0 for c in range(n)):
            out.append(tuple(row))
        elif row[n] != 0:
            return None
    return tuple(out)


def _pivot_of(row: Sequence[Fraction], n: int) -> int:
    """The index of *row*'s leading coefficient (``n`` when it has none)."""
    return next((c for c in range(n) if row[c] != 0), n)


def _residual(rows: tuple[_Row, ...], row: Sequence[Fraction], n: int) -> list[Fraction]:
    """*row* with every pivot of *rows* eliminated — all zero iff *rows* entail it.

    One pass suffices because *rows* is in reduced echelon form: each pivot
    column appears in exactly one row.
    """
    out = list(row)
    for basis in rows:
        p = _pivot_of(basis, n)
        if p < n and out[p] != 0:
            factor = out[p]
            out = [a - factor * b for a, b in zip(out, basis, strict=True)]
    return out


def _nullspace(rows: list[list[Fraction]], width: int) -> list[list[Fraction]]:
    """A basis of ``{x : rows·x == 0}`` — one vector per free column."""
    reduced, pivots = _echelon(rows, width)
    basis: list[list[Fraction]] = []
    for free in (c for c in range(width) if c not in pivots):
        vector = [Fraction(0)] * width
        vector[free] = Fraction(1)
        for i, pivot in enumerate(pivots):
            vector[pivot] = -reduced[i][free]
        basis.append(vector)
    return basis


def _generators(rows: tuple[_Row, ...], n: int) -> tuple[list[Fraction], list[list[Fraction]]]:
    """The subspace as a point plus a basis of its directions.

    ``join`` is a hull, which is stated over generators, while everything else is
    stated over constraints; the echelon form makes the conversion a read-off
    (free variables at zero, each pivot at its row's right-hand side) rather than
    a solve.
    """
    point = [Fraction(0)] * n
    for row in rows:
        p = _pivot_of(row, n)
        if p < n:
            point[p] = row[n]
    directions = _nullspace([list(row[:n]) for row in rows], n)
    return point, directions


def _project(rows: tuple[_Row, ...], j: int, n: int) -> list[list[Fraction]]:
    """Existentially quantify column *j* away — eliminate, then drop the pivot row.

    What remains is exactly the consequences of the system that do not mention
    the variable, which is what a destructive write to it leaves standing.
    """
    idx = next((i for i, row in enumerate(rows) if row[j] != 0), None)
    if idx is None:
        return [list(row) for row in rows]
    pivot = rows[idx]
    out: list[list[Fraction]] = []
    for i, row in enumerate(rows):
        if i == idx:
            continue
        if row[j] == 0:
            out.append(list(row))
        else:
            scale = row[j] / pivot[j]
            out.append([a - scale * b for a, b in zip(row, pivot, strict=True)])
    return out


# ── Rendering ───────────────────────────────────────────────────────────────


def _format(value: Fraction) -> str:
    return str(value.numerator) if value.denominator == 1 else str(value)


def _integral(row: _Row) -> tuple[Fraction, ...]:
    """*row* scaled to integer coefficients — ``2*a == b``, not ``a == 1/2*b``."""
    scale = 1
    for value in row:
        scale = scale * value.denominator // gcd(scale, value.denominator)
    return tuple(value * scale for value in row)


def _term(coeff: Fraction, name: str) -> str:
    return name if coeff == 1 else f"{_format(coeff)}*{name}"


def _side(terms: list[tuple[Fraction, str]], constant: Fraction) -> str:
    text = " + ".join(_term(coeff, name) for coeff, name in terms)
    if constant > 0:
        text = f"{text} + {_format(constant)}" if text else _format(constant)
    elif constant < 0:
        text = f"{text} - {_format(-constant)}" if text else _format(constant)
    return text or "0"


def _predicate(row: _Row, variables: tuple[str, ...]) -> str:
    """One row as the equality an auditor would write — ``totalSupply == a + b``.

    Negative coefficients move to the right-hand side, so the predicate reads as
    a conservation law rather than as a row of a matrix. The leading coefficient
    is positive by construction (echelon form normalises the pivot to 1), so the
    left-hand side is never empty.
    """
    scaled = _integral(row)
    n = len(variables)
    lhs = [(c, name) for c, name in zip(scaled[:n], variables, strict=True) if c > 0]
    rhs = [(-c, name) for c, name in zip(scaled[:n], variables, strict=True) if c < 0]
    return f"{_side(lhs, Fraction(0))} == {_side(rhs, scaled[n])}"


# ── The affine-expression fragment ──────────────────────────────────────────


def parse_affine(expression: str) -> tuple[dict[str, Fraction], Fraction] | None:
    """``"a + 2*b - 3"`` → its terms and constant; None when it is not affine.

    Deliberately conservative: a product of two variables, a division, a call or
    a parenthesised subexpression comes back None, and the caller must then treat
    the relation as *unknown* rather than model it. Guessing at the shape of a
    non-affine right-hand side is how a domain ends up "proving" something the
    code does not do. (#3098)
    """
    text = " ".join(str(expression or "").replace(";", " ").split())
    if not text or _NON_AFFINE_RE.search(text):
        return None
    terms: dict[str, Fraction] = {}
    constant = Fraction(0)
    sign = Fraction(1)
    pending = False  # a sign with no term after it yet
    for chunk in re.split(r"([+-])", text):
        piece = chunk.strip()
        if not piece:
            continue
        if piece in ("+", "-"):
            if pending:
                return None  # two operators in a row — not a shape to guess at
            sign = Fraction(1) if piece == "+" else Fraction(-1)
            pending = True
            continue
        if _INT_RE.match(piece):
            constant += sign * Fraction(int(piece))
        else:
            match = _TERM_RE.match(piece)
            if match is None or (match.group("lead") and match.group("trail")):
                return None  # `a * b` and `2*b*3` are not affine terms
            coeff = Fraction(int(match.group("lead") or match.group("trail") or 1))
            name = match.group("name")
            terms[name] = terms.get(name, Fraction(0)) + sign * coeff
        sign, pending = Fraction(1), False
    if pending:
        return None  # a trailing operator — the expression is not complete
    return (terms, constant) if terms or constant else None


# ── The domain ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Affine:
    """An affine subspace over *variables*; ``rows is None`` means ⊥ (unreachable).

    ``rows`` is the constraint system in reduced row-echelon form, which makes
    the representation canonical: two states denoting the same subspace compare
    equal, and that is what lets the engine's fixpoint see that a node stopped
    moving.

    ``unknown`` records the relations the domain *declined* to model — a
    non-linear assignment such as ``k := reserve0 * reserve1``. It is
    bookkeeping, not part of the abstract value: ``leq`` ignores it and ``join``
    unions it, so the hand-off to the fuzz lane survives a merge instead of being
    quietly dropped there. (#3098)
    """

    variables: tuple[str, ...]
    rows: tuple[_Row, ...] | None
    unknown: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return self.rows is None

    def constraints(self) -> list[str]:
        """The equalities as predicates (``[]`` for ⊤, ``["false"]`` for ⊥)."""
        if self.rows is None:
            return ["false"]
        return [_predicate(row, self.variables) for row in self.rows]

    def __str__(self) -> str:
        if self.rows is None:
            return "⊥"
        return " ∧ ".join(self.constraints()) or "⊤"


def _with_unknown(state: Affine, note: str) -> Affine:
    if note in state.unknown:
        return state
    return Affine(state.variables, state.rows, tuple(sorted({*state.unknown, note})))


def _merged_unknown(x: Affine, y: Affine) -> tuple[str, ...]:
    return tuple(sorted({*x.unknown, *y.unknown}))


class KarrDomain(Lattice[Affine]):
    """The affine-equality :class:`~audit_core.logic.absint.engine.Lattice`.

    Constructed over a fixed variable set, as :class:`ZoneDomain` is. A name the
    domain does not track carries no information, so an operation naming one
    degrades — a guard over it is dropped, an assignment from it havocs its
    target, a query over it answers "not proven" — rather than raising: an
    analysis must not fall over because a state sample gained a field.
    """

    def __init__(self, variables: Sequence[str]) -> None:
        # Duplicates would collide in the index map and silently alias a column.
        self.variables = tuple(dict.fromkeys(variables))
        self.n = len(self.variables)
        self._index = {name: i for i, name in enumerate(self.variables)}

    def _rows(self, a: Affine) -> tuple[_Row, ...] | None:
        """*a*'s system, or None when it is ⊥ or was built over another variable set."""
        if a.rows is None:
            return None
        if any(len(row) != self.n + 1 for row in a.rows):
            return None
        return a.rows

    def _row(self, terms: Mapping[str, object], constant: object) -> list[Fraction] | None:
        """``Σ terms·v == constant`` as a row, or None when it is not expressible."""
        row = [Fraction(0)] * (self.n + 1)
        for name, coeff in terms.items():
            i = self._index.get(name)
            value = _fraction(coeff)
            if i is None or value is None:
                return None
            row[i] += value
        rhs = _fraction(constant)
        if rhs is None:
            return None
        row[self.n] = rhs
        return row

    def _rebuild(self, state: Affine, rows: Iterable[Sequence[Fraction]]) -> Affine:
        """*rows* as the successor of *state*, carrying its unknown-relation notes."""
        reduced = _reduce(rows, self.n)
        return Affine(self.variables, reduced, state.unknown)

    # ── Lattice ─────────────────────────────────────────────────────────────
    def bottom(self) -> Affine:
        return Affine(self.variables, None)

    def top(self) -> Affine:
        return Affine(self.variables, ())

    def join(self, x: Affine, y: Affine) -> Affine:
        """The affine hull of the two subspaces — the equalities *both* entail."""
        if x.is_empty:
            return y
        if y.is_empty:
            return x
        left, right = self._rows(x), self._rows(y)
        unknown = _merged_unknown(x, y)
        if left is None or right is None:
            return Affine(self.variables, (), unknown)  # incompatible shapes — ⊤ is sound
        p1, d1 = _generators(left, self.n)
        p2, d2 = _generators(right, self.n)
        # The hull of `p1 + span(d1)` and `p2 + span(d2)` is
        # `p1 + span(d1 ∪ d2 ∪ {p2 - p1})`, and the equalities valid on it are
        # exactly the `(c, d)` annihilating that point and every direction — one
        # null-space computation, so a relation only one branch has cannot leak
        # through the merge.
        gap = [b - a for a, b in zip(p1, p2, strict=True)]
        matrix = [[*p1, Fraction(-1)]]
        matrix += [[*direction, Fraction(0)] for direction in (*d1, *d2, gap)]
        hull = _reduce(_nullspace(matrix, self.n + 1), self.n)
        # The hull contains p1, so its constraint system is satisfiable by
        # construction; ⊤ is the sound reading if it somehow were not.
        return Affine(self.variables, hull if hull is not None else (), unknown)

    def leq(self, x: Affine, y: Affine) -> bool:
        """Row-space inclusion: is *x*'s subspace inside *y*'s?"""
        if x.is_empty:
            return True
        if y.is_empty:
            return False
        left, right = self._rows(x), self._rows(y)
        if left is None or right is None:
            return False  # cannot compare — claim nothing
        return all(all(v == 0 for v in _residual(left, row, self.n)) for row in right)

    def widen(self, old: Affine, new: Affine) -> Affine:
        """``join`` — the domain has finite height, so nothing is extrapolated.

        A strictly ascending chain of affine subspaces strictly increases the
        dimension, and the dimension is bounded by the number of tracked
        variables, so the ascending chain condition holds and the fixpoint
        terminates on its own. Intervals and zones must throw a growing bound
        away to converge and lose the relation for the rest of the run; here the
        loop-carried equality — which is the accounting invariant — survives.
        (#3098)
        """
        return self.join(old, new)

    # ── Transfer functions ──────────────────────────────────────────────────
    def assume(self, state: Affine, condition: Condition) -> Affine:
        """Refine *state* by a branch guard (the :class:`Refinable` protocol, #3087).

        Only ``==`` carries into an equality domain. An inequality is *not*
        approximated as one — reading ``require(a <= b)`` as ``a == b`` would drop
        reachable states, i.e. manufacture proofs — and ``!=`` is not an affine
        set at all, so both leave the state unrefined: imprecise and sound.
        """
        if condition.op != "==":
            return state
        rhs = condition.rhs
        if isinstance(rhs, int):
            return self.constrain(state, {condition.lhs: 1}, rhs)
        text = str(rhs).strip()
        if _INT_RE.match(text):
            return self.constrain(state, {condition.lhs: 1}, int(text))
        if text == condition.lhs:
            return state  # `a == a` is vacuous, and would cancel itself in one row
        return self.constrain(state, {condition.lhs: 1, text: -1}, 0)

    def constrain(self, state: Affine, terms: Mapping[str, object],
                  constant: object = 0) -> Affine:
        """Add the equality ``Σ terms[v]·v == constant`` — what a ``require`` gives.

        A guard naming a variable the domain does not track is *dropped*: a guard
        only ever shrinks the state, so forgetting one is imprecise but sound,
        while guessing at it would not be. A guard that contradicts the state
        yields ⊥ — the branch is unreachable.
        """
        rows = self._rows(state)
        if rows is None:
            return state
        row = self._row(terms, constant)
        if row is None:
            return state
        return self._rebuild(state, [*rows, row])

    def assign(self, state: Affine, target: str, terms: Mapping[str, object] | None = None,
               constant: object = 0) -> Affine:
        """``target := Σ terms[v]·v + constant``, exactly.

        Two cases, both Gaussian elimination. When the right-hand side mentions
        *target* the update is invertible, so the old value is substituted out of
        every row and no relation is lost (``a := a + 5`` turns ``a == b`` into
        ``a == b + 5``). Otherwise the old value is projected away first, so a
        relation the write invalidates cannot survive it — a stale equality is a
        false proof.
        """
        rows = self._rows(state)
        j = self._index.get(target)
        if rows is None or j is None:
            return state
        row = self._row(dict(terms or {}), constant)
        if row is None:
            return self.forget(state, target)  # untracked source — havoc, never a stale row
        lead = row[j]
        if lead != 0:
            # Invertible: `x_j = (x_j' - rest) / lead` substituted into every row.
            updated: list[list[Fraction]] = []
            for old in rows:
                coeff = old[j]
                if coeff == 0:
                    updated.append(list(old))
                    continue
                scale = coeff / lead
                new = [old[i] - scale * row[i] for i in range(self.n)]
                new[j] = scale
                new.append(old[self.n] + scale * row[self.n])
                updated.append(new)
            return self._rebuild(state, updated)
        # Destructive: project the old value out, then state the new definition
        # `x_j - Σ terms·v == constant`.
        definition = [-value for value in row[: self.n]]
        definition[j] += Fraction(1)
        definition.append(row[self.n])
        return self._rebuild(state, [*_project(rows, j, self.n), definition])

    def assign_const(self, state: Affine, v: str, value: object) -> Affine:
        """``v := value``."""
        return self.assign(state, v, {}, value)

    def shift(self, state: Affine, v: str, delta: object) -> Affine:
        """``v := v + delta`` — invertible, so every relation over *v* is kept."""
        return self.assign(state, v, {v: 1}, delta)

    def forget(self, state: Affine, v: str) -> Affine:
        """Drop everything known about *v* — an unmodelled write (havoc)."""
        rows = self._rows(state)
        i = self._index.get(v)
        if rows is None or i is None:
            return state
        return self._rebuild(state, _project(rows, i, self.n))

    def assign_expr(self, state: Affine, target: str, expression: str) -> Affine:
        """``target := expression``, with a non-affine right-hand side recorded.

        ``k := reserve0 * reserve1`` is outside the domain. The write still has to
        land — leaving ``k``'s old relations standing would be unsound — so the
        target is havocked and the relation goes into :attr:`Affine.unknown` for
        the fuzz lane, rather than being approximated by something the domain
        could then "prove". (#3098)
        """
        parsed = parse_affine(expression)
        if parsed is None:
            note = f"{target} := {' '.join(str(expression or '').split())}".strip()
            return _with_unknown(self.forget(state, target), note)
        terms, constant = parsed
        return self.assign(state, target, terms, constant)

    # ── Queries ─────────────────────────────────────────────────────────────
    def entails(self, state: Affine, terms: Mapping[str, object],
                constant: object = 0) -> bool:
        """Whether ``Σ terms·v == constant`` is *proven* by *state* — never a guess.

        ⊥ answers False. Every relation holds vacuously of an unreachable state,
        so True is the mathematically true answer — but a consumer asking this is
        asking "may I drop this candidate / this finding?", and a degenerate
        abstraction that collapsed to ⊥ would then discharge everything. Houdini
        reads a ⊥ cell the same way (#3093): empty is not clean.
        """
        rows = self._rows(state)
        if rows is None:
            return False
        row = self._row(terms, constant)
        if row is None:
            return False  # not expressible — the domain's silence is not a proof
        return all(v == 0 for v in _residual(rows, row, self.n))

    def evaluate(self, state: Affine, terms: Mapping[str, object]) -> Fraction | None:
        """The value *state* pins ``Σ terms·v`` to, or None when it does not (#3356).

        :meth:`entails` answers "is this exact equality proven?", which is enough
        to *confirm* a candidate and useless for *refuting* one: a state that pins
        ``a + b`` to 90 says nothing there about the candidate ``a + b == 100``
        beyond "not proven", and Houdini would leave it unknown. Reading the
        pinned value out instead turns that into a refutation with the value that
        contradicts it, which is what a relational lane owes the p6 lead.

        The residual of the query against the echelon form is the query's own
        functional on the subspace, so all-zero coefficients mean the subspace
        fixes the value and the remaining right-hand side *is* it. Anything else
        leaves at least one degree of freedom, i.e. the state does not decide it.
        """
        rows = self._rows(state)
        if rows is None:
            return None
        row = self._row(terms, 0)
        if row is None:
            return None  # not expressible — silence is not a value
        residual = _residual(rows, row, self.n)
        if any(value != 0 for value in residual[: self.n]):
            return None
        return -residual[self.n]

    def conserves(self, state: Affine, total: str, parts: Sequence[str]) -> bool:
        """Whether ``total == Σ parts`` is proven — the conservation law itself.

        This is the query a heuristic consults before it reports: a credit site
        the domain proves conserving is noise, and dropping it is how a sound
        pass shrinks the triage queue instead of adding to it (#2099).
        """
        terms: dict[str, object] = {total: 1}
        for part in parts:
            if part == total or part in terms:
                return False  # a repeated name is not the law it looks like
            terms[part] = -1
        return self.entails(state, terms, 0)

    def value_of(self, state: Affine, v: str) -> Fraction | None:
        """*v*'s value when the state pins it to a constant, else None."""
        rows = self._rows(state)
        i = self._index.get(v)
        if rows is None or i is None:
            return None
        for row in rows:
            if row[i] != 0 and all(row[c] == 0 for c in range(self.n) if c != i):
                return row[self.n] / row[i]
        return None

    # ── Sampling ────────────────────────────────────────────────────────────
    def of_sample(self, sample: dict) -> Affine:
        """One observed state as the point subspace pinning every numeric cell.

        The hull of a *single* state entails every relation through that point,
        which is an artifact of how little was observed rather than a property of
        the protocol — the trap ``invariant_synth`` guards with its distinct-state
        threshold (#3083). Read relations off :meth:`from_samples` over a sample
        set that actually moves.
        """
        rows: list[list[Fraction]] = []
        for name, i in self._index.items():
            value = _fraction(sample.get(name))
            if value is None:
                continue  # absent or non-numeric: unconstrained, not zero
            row = [Fraction(0)] * (self.n + 1)
            row[i] = Fraction(1)
            row[self.n] = value
            rows.append(row)
        reduced = _reduce(rows, self.n)
        return Affine(self.variables, reduced)

    def from_samples(self, samples: Iterable[dict]) -> Affine:
        """The affine hull of every state in *samples* — their join.

        Sound relative to the states sampled, on the same footing as the rest of
        the dynamic miner: an equality read off this hull held on every observed
        state, and nothing is claimed about a state outside the sample set. No
        samples is ⊥, not ⊤ — "empty ≠ clean" holds here too.

        Stops as soon as the hull reaches ⊤. ``join`` is a null-space
        computation per sample, and ⊤ absorbs it (the hull of everything and
        anything is everything), so the remaining samples cannot change the
        answer and only cost time. That is the common case — most sample sets
        entail no equality at all — and it is what keeps #3385's hull reading
        affordable once a fork-history replay supplies tens of thousands of
        states instead of a fuzz lane's few hundred.
        """
        out = self.bottom()
        for sample in samples:
            out = self.join(out, self.of_sample(sample))
            if out.rows == ():
                return out
        return out


def affine_seeds(state: Affine, *, established: bool = False) -> list[dict]:
    """The state's equalities as candidate seeds for the K8 Houdini pool (#3098).

    ``established`` says where the state came from and defaults to False, which
    is the honest reading of the common case: a hull read off observed samples
    (:meth:`KarrDomain.from_samples`) held on the states that were sampled,
    exactly like a mined candidate, and must reach ``filter_candidates`` as one.
    Only a state computed by the engine fixpoint over a transition abstraction is
    proven over all reachable states — those are the candidates that arrive
    already discharged, which is the point of feeding a sound domain into a
    heuristic pool. ⊥ seeds nothing: an unreachable state entails everything, and
    emitting that pool would be the loudest possible false green.
    """
    if state.rows is None:
        return []
    return [
        {
            "invariant": predicate,
            "kind": "affine",
            "source": "karr-affine",
            "verified": established,
            "confidence": "high" if established else "low",
        }
        for predicate in state.constraints()
    ]
