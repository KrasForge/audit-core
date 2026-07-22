"""Concolic coverage extension — fuzz-then-solve past Foundry coverage walls (p5) (#2112).

The Foundry invariant fuzzer stalls at branches guarded by hard-to-hit conditions
(a specific magic value, a tight ``require``), leaving code unexercised — "green"
that just means "unreached." Concolic execution (concrete + symbolic) negates the
blocking branch condition and *solves for* an input that crosses it, then hands
that seed back to the fuzzer.

This models the fuzz-then-solve loop: detect the coverage plateau, take each
uncovered branch's crossing constraint, and solve it. The decidable
linear-arithmetic fragment is solved **in pure Python** by reusing the interval
reduction from refinement (#2107 / #2103) — a witness is any point in the
constraint's interval — with no toolchain; a constraint outside that fragment
degrades to Halmos / hevm (the same engine J1 uses) under graceful degradation.
The solved value becomes a new corpus seed so the next fuzz round crosses the
wall, making p5 "no violations" reflect real exploration rather than a shallow
wall.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic.refinement import predicate_to_interval
from audit_core.runner import which

_HALMOS = "halmos"


@dataclass(frozen=True, slots=True)
class PathConstraint:
    """An uncovered branch and the crossing condition on one input variable.

    ``guard`` is the condition that must hold on ``var`` to *reach* the branch
    (e.g. ``magic == 305419896`` or ``amount > 1000``) — the fuzzer keeps missing
    it by chance; the solver finds a witness directly.
    """

    branch: str
    var: str
    guard: str


@dataclass(frozen=True, slots=True)
class Seed:
    """A concrete corpus seed solved for a blocking branch."""

    var: str
    value: str
    branch: str
    solved_by: str = "interval"  # interval | halmos | hevm

    def corpus_entry(self) -> dict:
        return {"var": self.var, "value": self.value, "branch": self.branch,
                "solvedBy": self.solved_by}


@dataclass(frozen=True, slots=True)
class ConcolicResult:
    """The seeds solved, the dead branches, and what still needs a symbolic engine."""

    plateaued: bool
    seeds: tuple[Seed, ...] = ()
    unsatisfiable: tuple[str, ...] = ()  # branch guards with an empty interval (dead code)
    needs_symbolic: tuple[str, ...] = ()  # outside the interval fragment; halmos/hevm
    skipped_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "plateaued": self.plateaued,
            "seeds": [s.corpus_entry() for s in self.seeds],
            "unsatisfiable": list(self.unsatisfiable),
            "needsSymbolic": list(self.needs_symbolic),
            "skippedReason": self.skipped_reason,
            "summary": {
                "seeds": len(self.seeds),
                "unsatisfiable": len(self.unsatisfiable),
                "needsSymbolic": len(self.needs_symbolic),
            },
        }


def plateaued(coverage_history: list[int], *, patience: int = 2) -> bool:
    """Whether coverage has stopped growing over the last *patience* rounds.

    A plateau is the trigger to switch from fuzzing to solving: the most recent
    ``patience`` transitions added no new coverage.
    """
    if len(coverage_history) <= patience:
        return False
    tail = coverage_history[-(patience + 1):]
    return all(tail[i + 1] <= tail[i] for i in range(len(tail) - 1))


def solve(constraint: PathConstraint, *, bits: int = 256) -> Seed | None:
    """Solve a single crossing constraint via interval reduction (else ``None``).

    Returns a :class:`Seed` when the guard is interval-expressible and satisfiable
    (the witness is the interval's low bound). ``None`` distinguishes *unsatisfiable*
    from *outside-fragment* only via :func:`fuzz_then_solve`; callers wanting that
    split should use it.
    """
    iv = predicate_to_interval(constraint.guard, constraint.var, bits=bits)
    if iv is None or iv.lo > iv.hi:
        return None
    return Seed(constraint.var, str(iv.lo), constraint.branch, "interval")


def _classify(constraint: PathConstraint, bits: int) -> tuple[str, object]:
    """Return ``("seed"|"unsat"|"symbolic", payload)`` for a constraint."""
    iv = predicate_to_interval(constraint.guard, constraint.var, bits=bits)
    if iv is None:
        return "symbolic", constraint
    if iv.lo > iv.hi:
        return "unsat", constraint
    return "seed", Seed(constraint.var, str(iv.lo), constraint.branch, "interval")


def fuzz_then_solve(
    constraints: list[PathConstraint],
    coverage_history: list[int],
    *,
    bits: int = 256,
    skip_tools: bool = False,
) -> ConcolicResult:
    """Run one fuzz-then-solve step over the uncovered *constraints*.

    Does nothing until coverage has plateaued (``plateaued``). Then each constraint
    is solved by interval reduction; a satisfiable one yields a corpus seed, an
    empty interval is a dead branch, and a non-interval guard needs Halmos / hevm —
    recorded (and left for the symbolic engine) rather than silently dropped.
    """
    if not plateaued(coverage_history):
        return ConcolicResult(plateaued=False, skipped_reason="coverage still growing; keep fuzzing")

    seeds: list[Seed] = []
    unsat: list[str] = []
    symbolic: list[str] = []
    for cst in constraints:
        tag, payload = _classify(cst, bits)
        if tag == "seed":
            assert isinstance(payload, Seed)
            seeds.append(payload)
        elif tag == "unsat":
            unsat.append(cst.branch)
        else:
            symbolic.append(cst.branch)

    reason = ""
    if symbolic and (skip_tools or not which(_HALMOS)):
        reason = f"{len(symbolic)} branch(es) outside the interval fragment need halmos/hevm (absent)"
    return ConcolicResult(
        plateaued=True,
        seeds=tuple(seeds),
        unsatisfiable=tuple(unsat),
        needs_symbolic=tuple(symbolic),
        skipped_reason=reason,
    )
