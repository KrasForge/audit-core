"""Self-contained normal-form equilibrium helper for the class-22 engine.

Pure Python, deterministic, no hard new dependency. Given a small normal-form
payoff matrix for the modelled actor (rows = the actor's strategies, one of them
the ``honest`` strategy; columns = the opponent / environment response, which for
a symmetric game is the same strategy set), it decides whether the honest
strategy is a dominant / Nash-stable choice via:

* **iterated elimination of strictly dominated (pure) strategies** (IESDS), and
* a **pure-strategy Nash** check on the all-honest profile.

``solve_game`` returns a :class:`GameAnalysis`: whether honest is (weakly)
dominant, whether it is strictly dominated, the best unilateral deviation when
the field plays honest (``None`` when honest is a best response), and the pure
Nash profiles. The engine surfaces a candidate exactly when honest is *not*
dominant / Nash-stable — i.e. a deviation strictly beats honest.

If :mod:`nashpy` is importable it is used (import-guarded) to enrich the result
with mixed-strategy equilibria via :func:`mixed_equilibria`; the core verdict is
computed by the pure-Python path regardless, so the full suite stays green with
no extra dependency and the output is identical whether or not nashpy is present.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

_EPS = 1e-9

Matrix = Sequence[Sequence[float]]


def _gt(a: float, b: float) -> bool:
    return a > b + _EPS


def _ge(a: float, b: float) -> bool:
    return a >= b - _EPS


@dataclass(frozen=True)
class GameAnalysis:
    """Verdict for the row (modelled) actor of a small normal-form game."""

    honest_dominant: bool          # honest is a best response in *every* column
    honest_nash_stable: bool       # (honest, honest) is a pure-strategy Nash
    honest_strictly_dominated: bool  # some strategy strictly dominates honest
    best_deviation: int | None     # index of a strategy beating honest vs an honest field
    honest_payoff: float           # payoff at the all-honest profile
    best_payoff: float             # best payoff attainable when the field plays honest
    pure_nash: tuple[tuple[int, int], ...] = ()  # pure Nash profiles (row, col)
    #: How the VERDICT was computed. Always "pure-python": `solve_game` computes
    #: dominance / Nash / IESDS before calling `mixed_equilibria` and never uses
    #: its result. Labelling the run "nashpy" whenever nashpy happened to count
    #: mixed equilibria attributed the dominance verdict to a library that only
    #: annotated `mixed_equilibria_count`. (#2334)
    method: str = "pure-python"
    #: Whether nashpy was available and enriched `mixed_equilibria_count`. (#2334)
    nashpy_used: bool = False
    detail: str = ""
    mixed_equilibria_count: int | None = None
    labels: tuple[str, ...] = field(default_factory=tuple)


def _transpose(m: Matrix) -> list[list[float]]:
    return [list(col) for col in zip(*m, strict=True)]


def _strictly_dominates_row(a: Sequence[float], b: Sequence[float]) -> bool:
    """True iff row ``a`` strictly beats row ``b`` in every column."""
    return len(a) == len(b) and all(_gt(x, y) for x, y in zip(a, b, strict=True))


def _iesds(
    row_payoffs: list[list[float]], col_payoffs: list[list[float]],
) -> tuple[list[int], list[int]]:
    """Iterated elimination of strictly (pure-)dominated strategies.

    Deterministic: on each pass eliminate the lowest-index dominated strategy for
    each player, repeat to a fixpoint. Returns the surviving (rows, cols)."""
    rows = list(range(len(row_payoffs)))
    cols = list(range(len(col_payoffs[0]))) if col_payoffs else []
    changed = True
    while changed:
        changed = False
        # Row player: eliminate a row strictly dominated over the surviving cols.
        for i in list(rows):
            for k in rows:
                if k == i:
                    continue
                a = [row_payoffs[k][j] for j in cols]
                b = [row_payoffs[i][j] for j in cols]
                if a and _strictly_dominates_row(a, b):
                    rows.remove(i)
                    changed = True
                    break
            if changed:
                break
        if changed:
            continue
        # Column player: eliminate a col strictly dominated over the surviving rows.
        for j in list(cols):
            for k in cols:
                if k == j:
                    continue
                a = [col_payoffs[i][k] for i in rows]
                b = [col_payoffs[i][j] for i in rows]
                if a and _strictly_dominates_row(a, b):
                    cols.remove(j)
                    changed = True
                    break
            if changed:
                break
    return rows, cols


def _pure_nash(
    row_payoffs: list[list[float]], col_payoffs: list[list[float]],
) -> tuple[tuple[int, int], ...]:
    """All pure-strategy Nash profiles ``(i, j)`` of the 2-player game."""
    n_rows = len(row_payoffs)
    n_cols = len(row_payoffs[0]) if row_payoffs else 0
    out: list[tuple[int, int]] = []
    for i in range(n_rows):
        for j in range(n_cols):
            row_best = max(row_payoffs[k][j] for k in range(n_rows))
            col_best = max(col_payoffs[i][k] for k in range(n_cols))
            if _ge(row_payoffs[i][j], row_best) and _ge(col_payoffs[i][j], col_best):
                out.append((i, j))
    return tuple(out)


def mixed_equilibria(row_payoffs: Matrix, col_payoffs: Matrix) -> int | None:
    """Number of equilibria nashpy finds, or ``None`` when nashpy is unavailable.

    Import-guarded enrichment only: never affects the pure-Python verdict, so the
    engine behaves identically with or without nashpy installed."""
    try:
        import warnings

        import nashpy  # type: ignore[import-untyped, import-not-found]
        import numpy as np  # type: ignore[import-untyped, import-not-found]
    except Exception:
        return None
    try:
        game = nashpy.Game(np.array(row_payoffs), np.array(col_payoffs))
        # Small templated games are frequently degenerate; nashpy emits a
        # RuntimeWarning about that. The count is enrichment only (the
        # pure-Python verdict is authoritative), so silence the noise.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            return sum(1 for _ in game.support_enumeration())
    except Exception:
        return None


def solve_game(
    row_payoffs: Matrix,
    col_payoffs: Matrix | None = None,
    *,
    honest_index: int = 0,
    labels: Sequence[str] | None = None,
    use_nashpy: bool = True,
) -> GameAnalysis:
    """Analyse a small normal-form game from the row (modelled) actor's view.

    ``row_payoffs[i][j]`` is the actor's payoff when it plays strategy ``i`` and
    the field / opponent plays ``j``. ``col_payoffs`` is the opponent's payoff
    matrix; when omitted the game is treated as **symmetric** (the opponent has
    the same strategies and payoffs), i.e. ``col_payoffs = rowᵀ``.

    Honest is the row indexed by ``honest_index``. The all-honest column is the
    same index in the symmetric case. Deterministic and pure-Python; nashpy, if
    present, only annotates ``mixed_equilibria_count``.
    """
    rp = [[float(x) for x in row] for row in row_payoffs]
    if not rp or not rp[0]:
        raise ValueError("row_payoffs must be a non-empty matrix")
    n_rows = len(rp)
    n_cols = len(rp[0])
    if any(len(r) != n_cols for r in rp):
        raise ValueError("row_payoffs must be rectangular")
    if not 0 <= honest_index < n_rows:
        raise ValueError("honest_index out of range")

    if col_payoffs is not None:
        cp = [[float(x) for x in row] for row in col_payoffs]
        if len(cp) != n_rows or any(len(r) != n_cols for r in cp):
            raise ValueError("col_payoffs must match row_payoffs shape")
    else:
        if n_rows != n_cols:
            raise ValueError(
                "symmetric game (col_payoffs omitted) requires a square matrix")
        cp = _transpose(rp)

    honest_col = honest_index if honest_index < n_cols else 0

    # Best unilateral response when the field plays honest.
    col_vals = [rp[i][honest_col] for i in range(n_rows)]
    honest_payoff = col_vals[honest_index]
    best_payoff = max(col_vals)
    # ``best_deviation`` is the *argmax* over deviating rows (consistent with
    # ``best_payoff = max(col_vals)``), not merely the first row that beats
    # honest: when several deviations beat honest, the reported magnitude+label
    # the consumers read must be the strongest one — the earliest on ties keeps
    # it deterministic (#1811).
    best_deviation: int | None = None
    best_dev_payoff = honest_payoff
    for i in range(n_rows):
        if i != honest_index and _gt(col_vals[i], best_dev_payoff):
            best_deviation = i
            best_dev_payoff = col_vals[i]

    # Weak dominance: honest is a best response in every column.
    honest_dominant = all(
        _ge(rp[honest_index][j], max(rp[i][j] for i in range(n_rows)))
        for j in range(n_cols)
    )
    # Strict domination of honest by some other strategy (over all columns).
    honest_strictly_dominated = any(
        _strictly_dominates_row(rp[k], rp[honest_index])
        for k in range(n_rows) if k != honest_index
    )

    nash = _pure_nash(rp, cp)
    honest_nash_stable = any(
        i == honest_index and j == honest_col for (i, j) in nash
    )

    surviving_rows, _ = _iesds(rp, cp)
    honest_survives_iesds = honest_index in surviving_rows

    lbls = tuple(labels) if labels is not None else tuple(
        f"s{i}" for i in range(n_rows))

    mix = mixed_equilibria(rp, cp) if use_nashpy else None

    dev_lbl = lbls[best_deviation] if best_deviation is not None else "none"
    detail = (
        f"honest={lbls[honest_index]!r} dominant={honest_dominant} "
        f"nash_stable={honest_nash_stable} strictly_dominated="
        f"{honest_strictly_dominated} best_deviation={dev_lbl} "
        f"iesds_survives={honest_survives_iesds}"
    )

    return GameAnalysis(
        honest_dominant=honest_dominant,
        honest_nash_stable=honest_nash_stable,
        honest_strictly_dominated=honest_strictly_dominated,
        best_deviation=best_deviation,
        honest_payoff=round(honest_payoff, 6),
        best_payoff=round(best_payoff, 6),
        pure_nash=nash,
        # The verdict above is the pure-Python computation in every case; nashpy
        # only annotates the mixed-equilibrium count. (#2334)
        method="pure-python",
        nashpy_used=mix is not None,
        detail=detail,
        mixed_equilibria_count=mix,
        labels=lbls,
    )
