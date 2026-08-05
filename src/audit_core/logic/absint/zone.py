"""Zone domain — relational ordering invariants as a difference-bound matrix (#3099).

The interval domain (#2103) is *non-relational*: it bounds each variable on its
own and cannot represent a relation between two, and the ordering pass in
``invariant_synth`` tested ``a <= b`` over concrete samples only — the
coefficient-free pairwise case. Ordering is how most accounting bugs actually
manifest: the bug is not that a value left its range, it is that two values that
must stay ordered crossed — ``userShares <= totalShares``,
``withdrawn <= deposited``, ``lastUpdate <= block.timestamp``.

A zone is the conjunction of all constraints ``v_i - v_j <= c``; a plain
``v <= c`` / ``v >= c`` is a difference against an implicit constant-zero
variable, so zones subsume intervals. The representation is a **difference-bound
matrix**: ``m[i][j]`` is the tightest known upper bound on ``v_i - v_j``, with
``inf`` for "no bound". The matrix is kept in the closed (all-pairs shortest
path, Floyd–Warshall) normal form in which every entailed bound is written down
explicitly — that is what makes ``join`` and ``leq`` pointwise, and makes a
strictly negative diagonal exactly the empty zone.

Zones have infinite height, so ``widen`` drops any bound that grew. The widened
matrix is deliberately *not* re-closed: closure can re-derive a bound the
widening just dropped, and the iteration would climb forever.

Most orderings in Solidity are *established* by a ``require``, so the guard
transfer (:meth:`ZoneDomain.assume`) is load-bearing — a zone that enters a
function at ⊤ and never filters learns nothing.

The matrix machinery is index-based and knows nothing about what a row *means*,
which is what let octagons (``±v_i ± v_j <= c``) land as
:mod:`~audit_core.logic.absint.octagon` — this domain run over a doubled variable
set, reusing the closure and the widening below verbatim — rather than as a
rewrite of this file. (#3351)
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from math import inf

from audit_core.logic.absint.engine import Lattice

_ZERO = 0  # the implicit constant-0 variable: `v <= c` is the difference `v - 0 <= c`

#: A DBM row. Entries are exact — a Python ``int`` for an integer bound — and
#: ``inf`` is the only float that must appear. Coercing an entry to ``float``
#: silently rounded any magnitude past 2**53, which is *below* one 1e18-scaled
#: token, so a bound read off the matrix could come out strictly tighter than
#: the states it was built from. (#3351)
_Bound = int | float
_Matrix = tuple[tuple[_Bound, ...], ...]


def format_bound(value: float) -> str:
    """A bound as it should read inside a predicate — ``40``, not ``40.0``."""
    if value in (inf, -inf):
        return "∞" if value == inf else "-∞"
    if isinstance(value, int):
        return str(value)  # exact at any magnitude; float() would round it
    return str(int(value)) if float(value).is_integer() else str(value)


def _top_rows(size: int) -> list[list[_Bound]]:
    """⊤: no bound anywhere, every variable no greater than itself."""
    rows = [[inf] * size for _ in range(size)]
    for i in range(size):
        rows[i][i] = 0
    return rows


def _close(size: int, rows: list[list[_Bound]]) -> list[list[_Bound]] | None:
    """Floyd–Warshall shortest paths, in place; ``None`` when the zone is empty.

    The closed form is the tightest DBM denoting the same state set, which is
    what makes the pointwise ``join`` / ``leq`` below exact. A strictly negative
    diagonal means some ``v - v <= c < 0`` was derived — no state satisfies the
    constraint set, i.e. ⊥.
    """
    for k in range(size):
        row_k = rows[k]
        for i in range(size):
            d_ik = rows[i][k]
            if d_ik == inf:
                continue
            row_i = rows[i]
            for j in range(size):
                d_kj = row_k[j]
                if d_kj == inf:
                    continue
                if d_ik + d_kj < row_i[j]:
                    row_i[j] = d_ik + d_kj
    for i in range(size):
        if rows[i][i] < 0:
            return None
        rows[i][i] = 0
    return rows


def _freeze(rows: list[list[_Bound]]) -> _Matrix:
    return tuple(tuple(row) for row in rows)


def _thaw(matrix: _Matrix) -> list[list[_Bound]]:
    return [list(row) for row in matrix]


def _forget_index(rows: list[list[_Bound]], size: int, i: int) -> None:
    """Drop every bound mentioning index *i* (closure-preserving on a closed DBM)."""
    for j in range(size):
        rows[i][j] = inf
        rows[j][i] = inf
    rows[i][i] = 0


@dataclass(frozen=True, slots=True)
class Zone:
    """A DBM over *variables*; ``matrix is None`` means empty (bottom).

    ``closed`` records whether :func:`_close` has been applied since the last
    operation that could invalidate it — only :meth:`ZoneDomain.widen` leaves it
    False, and an un-closed matrix is still a sound over-approximation, just not
    the tightest one.
    """

    variables: tuple[str, ...]
    matrix: _Matrix | None
    closed: bool = True

    @property
    def is_empty(self) -> bool:
        return self.matrix is None

    def constraints(self) -> list[str]:
        """The finite bounds as predicates (``[]`` for ⊤, ``["false"]`` for ⊥)."""
        if self.matrix is None:
            return ["false"]
        names: tuple[str | None, ...] = (None, *self.variables)
        out: list[str] = []
        for i, name in enumerate(names):
            if i == _ZERO:
                continue
            above, below = self.matrix[i][_ZERO], self.matrix[_ZERO][i]
            if above != inf:
                out.append(f"{name} <= {format_bound(above)}")
            if below != inf:
                out.append(f"{name} >= {format_bound(-below)}")
        for i, a in enumerate(names):
            for j, b in enumerate(names):
                if i == j or i == _ZERO or j == _ZERO:
                    continue
                c = self.matrix[i][j]
                if c != inf:
                    out.append(f"{a} - {b} <= {format_bound(c)}")
        return out

    def __str__(self) -> str:
        if self.matrix is None:
            return "⊥"
        return " ∧ ".join(self.constraints()) or "⊤"


class ZoneDomain(Lattice[Zone]):
    """A relational :class:`~audit_core.logic.absint.engine.Lattice` of differences.

    Constructed over a fixed variable set, as :class:`IntervalDomain` is over a
    bit-width. A name the domain does not track carries no information, so an
    operation naming one degrades — a guard over it is dropped, a query over it
    answers "unbounded" — rather than raising: an analysis must not fall over
    because a state sample gained a field.
    """

    def __init__(self, variables: Sequence[str]) -> None:
        # Duplicates would collide in the index map and silently alias two rows.
        self.variables = tuple(dict.fromkeys(variables))
        self.size = len(self.variables) + 1
        self._index = {name: i + 1 for i, name in enumerate(self.variables)}

    def _idx(self, name: str | None) -> int | None:
        return _ZERO if name is None else self._index.get(name)

    def _rows(self, z: Zone) -> _Matrix | None:
        """*z*'s matrix, or None when it is ⊥ or was built over another variable set."""
        if z.matrix is None or len(z.matrix) != self.size:
            return None
        return z.matrix

    # ── Lattice ─────────────────────────────────────────────────────────────
    def bottom(self) -> Zone:
        return Zone(self.variables, None)

    def top(self) -> Zone:
        return Zone(self.variables, _freeze(_top_rows(self.size)))

    def join(self, x: Zone, y: Zone) -> Zone:
        if x.is_empty:
            return y
        if y.is_empty:
            return x
        left, right = self._rows(x), self._rows(y)
        if left is None or right is None:
            return self.top()  # incompatible shapes — ⊤ is the sound answer
        rows = [[max(a, b) for a, b in zip(rx, ry, strict=True)]
                for rx, ry in zip(left, right, strict=True)]
        # The pointwise max of two *closed* DBMs is itself closed, so the union's
        # best over-approximation costs no second Floyd–Warshall pass.
        return Zone(self.variables, _freeze(rows), closed=x.closed and y.closed)

    def leq(self, x: Zone, y: Zone) -> bool:
        if x.is_empty:
            return True
        if y.is_empty:
            return False
        left, right = self._rows(x), self._rows(y)
        if left is None or right is None:
            return False  # cannot compare — claim nothing
        return all(a <= b for rx, ry in zip(left, right, strict=True)
                   for a, b in zip(rx, ry, strict=True))

    def widen(self, old: Zone, new: Zone) -> Zone:
        """Drop any bound that grew — the standard DBM widening.

        The result is left *un-closed*: re-closing can re-derive a bound this
        just sent to ``inf``, and since termination rests on the finite entries
        only ever shrinking, that would let a loop iterate forever.
        """
        if old.is_empty:
            return new
        if new.is_empty:
            return old
        before, after = self._rows(old), self._rows(new)
        if before is None or after is None:
            return self.top()
        rows = [[o if n <= o else inf for o, n in zip(ro, rn, strict=True)]
                for ro, rn in zip(before, after, strict=True)]
        frozen = _freeze(rows)
        # Nothing grew → the widening is the identity and the closure survives.
        return Zone(self.variables, frozen, closed=old.closed and frozen == before)

    # ── Transfer functions ──────────────────────────────────────────────────
    def assume(self, z: Zone, a: str | None, b: str | None, c: float = 0) -> Zone:
        """The guard ``a - b <= c`` (``None`` naming the constant 0), then closed.

        This is what a ``require(a <= b)`` contributes to the abstract state; the
        closure propagates it to everything already related to *a* or *b*, which
        is where transitive orderings come from.
        """
        rows_in = self._rows(z)
        i, j = self._idx(a), self._idx(b)
        if rows_in is None or i is None or j is None:
            return z
        if i == j:
            return self.bottom() if c < 0 else z  # `a - a <= c`: vacuous or empty
        if c >= rows_in[i][j]:
            return z  # already entailed — the guard adds nothing
        rows = _thaw(rows_in)
        rows[i][j] = c
        closed = _close(self.size, rows)
        return self.bottom() if closed is None else Zone(self.variables, _freeze(closed))

    def assume_eq(self, z: Zone, a: str | None, b: str | None, c: float = 0) -> Zone:
        """The guard ``a - b == c``, i.e. both difference bounds at once."""
        return self.assume(self.assume(z, a, b, c), b, a, -c)

    def assign_const(self, z: Zone, v: str, value: float) -> Zone:
        """``v := value``."""
        rows_in = self._rows(z)
        i = self._idx(v)
        if rows_in is None or i is None:
            return z
        rows = _thaw(rows_in)
        _forget_index(rows, self.size, i)
        rows[i][_ZERO] = value
        rows[_ZERO][i] = -value
        closed = _close(self.size, rows)
        return self.bottom() if closed is None else Zone(self.variables, _freeze(closed))

    def assign(self, z: Zone, target: str, source: str, offset: float = 0) -> Zone:
        """``target := source + offset`` — exact, and the relation is kept."""
        rows_in = self._rows(z)
        i, j = self._idx(target), self._idx(source)
        if rows_in is None or i is None:
            return z
        if j is None:
            return self.forget(z, target)  # assigned from something untracked
        if i == j:
            return self.shift(z, target, offset)
        rows = _thaw(rows_in)
        _forget_index(rows, self.size, i)
        rows[i][j] = offset
        rows[j][i] = -offset
        closed = _close(self.size, rows)
        return self.bottom() if closed is None else Zone(self.variables, _freeze(closed))

    def shift(self, z: Zone, v: str, delta: float) -> Zone:
        """``v := v + delta`` — an invertible update, so no bound is lost."""
        rows_in = self._rows(z)
        i = self._idx(v)
        if rows_in is None or i is None or delta == 0:
            return z
        rows = _thaw(rows_in)
        for j in range(self.size):
            if j == i:
                continue
            if rows[i][j] != inf:
                rows[i][j] += delta
            if rows[j][i] != inf:
                rows[j][i] -= delta
        return Zone(self.variables, _freeze(rows), closed=z.closed)

    def forget(self, z: Zone, v: str) -> Zone:
        """Drop everything known about *v* — an unmodelled write (havoc)."""
        rows_in = self._rows(z)
        i = self._idx(v)
        if rows_in is None or i is None:
            return z
        rows = _thaw(rows_in)
        _forget_index(rows, self.size, i)
        return Zone(self.variables, _freeze(rows), closed=z.closed)

    # ── Queries ─────────────────────────────────────────────────────────────
    def bound(self, z: Zone, a: str | None, b: str | None) -> float:
        """The tightest known upper bound on ``a - b`` (``inf`` when unbounded).

        ⊥ has no states, so every bound vacuously holds of it — hence ``-inf``.
        """
        if z.is_empty:
            return -inf
        rows = self._rows(z)
        i, j = self._idx(a), self._idx(b)
        if rows is None or i is None or j is None:
            return inf
        return rows[i][j]

    def upper(self, z: Zone, v: str) -> float:
        return self.bound(z, v, None)

    def lower(self, z: Zone, v: str) -> float:
        below = self.bound(z, None, v)
        return -inf if below == inf else -below

    def entails(self, z: Zone, a: str | None, b: str | None, c: float = 0) -> bool:
        """Whether ``a - b <= c`` is *proven* by *z* — never a guess."""
        return self.bound(z, a, b) <= c

    # ── Sampling ────────────────────────────────────────────────────────────
    def of_sample(self, sample: dict) -> Zone:
        """The single state *sample* as a point zone; absent variables stay unbounded."""
        rows = _top_rows(self.size)
        values: dict[int, _Bound] = {_ZERO: 0}
        for name, i in self._index.items():
            value = sample.get(name)
            if isinstance(value, (int, float)):
                values[i] = value
        for i, vi in values.items():
            for j, vj in values.items():
                if i != j:
                    rows[i][j] = vi - vj
        closed = _close(self.size, rows)
        return self.bottom() if closed is None else Zone(self.variables, _freeze(closed))

    def from_samples(self, samples: Iterable[dict]) -> Zone:
        """The tightest zone containing every state in *samples* — their join.

        Sound relative to the states sampled, on the same footing as the rest of
        the synthesizer: a relation read off this zone holds on every observed
        state, and nothing is claimed about a state outside the sample set.
        """
        out = self.bottom()
        for sample in samples:
            out = self.join(out, self.of_sample(sample))
        return out
