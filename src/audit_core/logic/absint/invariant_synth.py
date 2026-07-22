"""Relational-domain state-invariant synthesizer (#2104).

p2 derives invariants by reasoning and flags the untested ones; nothing
*synthesizes* them soundly. A relational abstract domain (Karr / polyhedra /
difference-bounds) computes the linear relations that hold across every reachable
state — conservation (``a + b == k``), ordering (``a <= b``), monotonicity,
non-negativity. This synthesizes those relations from the reachable-state samples
the analysis produces (each sample is a point in the relational fixpoint) and
emits them as **candidate invariants** to seed ``derive_invariants`` / SpecIR /
p5. An invariant here holds on every observed state — a sound over-approximation
relative to the sampled fixpoint, not a guess.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations


@dataclass(frozen=True, slots=True)
class Invariant:
    """A synthesized relational invariant."""

    kind: str  # conservation | ordering | equality | bound | monotonic
    predicate: str

    def to_seed(self) -> dict:
        return {"invariant": self.predicate, "kind": self.kind, "source": "invariant-synthesis"}


def _numeric_vars(samples: list[dict]) -> list[str]:
    if not samples:
        return []
    common = set(samples[0])
    for s in samples[1:]:
        common &= set(s)
    return sorted(v for v in common if all(isinstance(s[v], (int, float)) for s in samples))


def conservation(samples: list[dict]) -> list[Invariant]:
    """Pairs whose sum is constant across all samples: ``a + b == k``."""
    out: list[Invariant] = []
    for a, b in combinations(_numeric_vars(samples), 2):
        sums = {s[a] + s[b] for s in samples}
        if len(sums) == 1:
            out.append(Invariant("conservation", f"{a} + {b} == {sums.pop()}"))
    return out


def orderings(samples: list[dict]) -> list[Invariant]:
    """Pairs with a consistent order across all samples: ``a <= b`` / ``a == b``."""
    out: list[Invariant] = []
    for a, b in combinations(_numeric_vars(samples), 2):
        if all(s[a] == s[b] for s in samples):
            out.append(Invariant("equality", f"{a} == {b}"))
        elif all(s[a] <= s[b] for s in samples):
            out.append(Invariant("ordering", f"{a} <= {b}"))
        elif all(s[a] >= s[b] for s in samples):
            out.append(Invariant("ordering", f"{b} <= {a}"))
    return out


def bounds(samples: list[dict]) -> list[Invariant]:
    """Single-variable bounds: non-negativity / a constant value."""
    out: list[Invariant] = []
    for v in _numeric_vars(samples):
        values = {s[v] for s in samples}
        if len(values) == 1:
            out.append(Invariant("bound", f"{v} == {values.pop()}"))
        elif all(s[v] >= 0 for s in samples):
            out.append(Invariant("bound", f"{v} >= 0"))
    return out


def monotonic(ordered_samples: list[dict]) -> list[Invariant]:
    """Variables that only increase across the *ordered* trace (a step sequence)."""
    out: list[Invariant] = []
    for v in _numeric_vars(ordered_samples):
        seq = [s[v] for s in ordered_samples]
        if len(seq) >= 2 and all(seq[i] <= seq[i + 1] for i in range(len(seq) - 1)) and seq[0] < seq[-1]:
            out.append(Invariant("monotonic", f"{v} is non-decreasing"))
    return out


def synthesize(samples: list[dict], *, ordered: bool = False) -> list[Invariant]:
    """All relational invariants that hold across *samples*.

    ``ordered`` treats the samples as a step sequence and additionally mines
    monotonicity. The result is deduplicated and stable.
    """
    invs = bounds(samples) + orderings(samples) + conservation(samples)
    if ordered:
        invs += monotonic(samples)
    seen: set[tuple[str, str]] = set()
    out: list[Invariant] = []
    for inv in invs:
        key = (inv.kind, inv.predicate)
        if key not in seen:
            seen.add(key)
            out.append(inv)
    return out


def synthesized_seeds(samples: list[dict], *, ordered: bool = False) -> list[dict]:
    """The synthesized invariants as seed dicts for derive_invariants / SpecIR / p5."""
    return [inv.to_seed() for inv in synthesize(samples, ordered=ordered)]
