"""Rule/query packs + pure-Python↔Soufflé equivalence harness (#2078).

ADR-001 keeps the ``.dl`` rules as the single source of truth and treats Soufflé
as an optional accelerator "with an equivalence-test harness so the two backends
provably agree." This packages the rules as **tested units** — a :class:`RulePack`
bundles a ruleset with golden facts and the expected derived tuples — and runs the
harness: evaluate the pack on **both** backends and assert they compute the same
least model.

Soufflé is usually absent (egress-blocked), so :func:`check_equivalence` compares
the pure-Python result against the pack's golden expectation and records the
Soufflé arm as skipped; wherever the ``souffle`` binary is present it additionally
diffs the two backends. Either way a pack is a self-checking unit.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.logic import logos
from audit_core.logic.datalog import Const
from audit_core.logic.souffle import solve_datalog, souffle_available


@dataclass(frozen=True, slots=True)
class RulePack:
    """A packaged, self-checking rule unit."""

    name: str
    rules: str
    facts: dict[str, list[tuple[Const, ...]]]
    outputs: list[str]
    #: expected derived tuples per output predicate (the golden result)
    expected: dict[str, set[tuple[Const, ...]]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class EquivalenceResult:
    """The outcome of running a pack through the backends."""

    pack: str
    matches_golden: bool
    backends_agree: bool
    compared_backend: str
    skipped_reason: str = ""

    @property
    def ok(self) -> bool:
        return self.matches_golden and self.backends_agree

    def to_dict(self) -> dict:
        d = {
            "pack": self.pack,
            "matchesGolden": self.matches_golden,
            "backendsAgree": self.backends_agree,
            "comparedBackend": self.compared_backend,
        }
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        return d


def evaluate(pack: RulePack, *, backend: str = "python") -> dict[str, set[tuple[Const, ...]]]:
    """Evaluate a pack's outputs on *backend* (``python``/``souffle``/``auto``)."""
    return solve_datalog(pack.rules, pack.facts, pack.outputs, backend=backend)


def check_equivalence(pack: RulePack) -> EquivalenceResult:
    """Run *pack* and check it against golden + (when present) the other backend."""
    py = evaluate(pack, backend="python")
    matches_golden = all(
        py.get(out, set()) == pack.expected.get(out, set()) for out in pack.outputs
    ) if pack.expected else True

    if souffle_available():  # pragma: no cover - needs the binary
        sf = evaluate(pack, backend="souffle")
        agree = all(py.get(out, set()) == sf.get(out, set()) for out in pack.outputs)
        return EquivalenceResult(pack.name, matches_golden, agree, "souffle")
    return EquivalenceResult(
        pack.name, matches_golden, True, "python-only",
        skipped_reason="souffle binary not installed; compared against golden only" + ("" if logos.HAS_LOGOS else f" ({logos.ABSENT})"),
    )


# ── Packaged, golden-tested rule units ──────────────────────────────────────

REACHABILITY = RulePack(
    name="reachability",
    rules=(
        "reach(A, B) :- edge(A, B).\n"
        "reach(A, C) :- edge(A, B), reach(B, C).\n"
    ),
    facts={"edge": [("a", "b"), ("b", "c"), ("c", "d")]},
    outputs=["reach"],
    expected={
        "reach": {
            ("a", "b"), ("b", "c"), ("c", "d"),
            ("a", "c"), ("b", "d"), ("a", "d"),
        }
    },
)

NEGATION_SINK = RulePack(
    name="negation-sink",
    rules=(
        "hasout(X) :- edge(X, Y).\n"
        "node(X) :- edge(X, Y).\n"
        "node(Y) :- edge(X, Y).\n"
        "sink(X) :- node(X), !hasout(X).\n"
    ),
    facts={"edge": [("a", "b"), ("b", "c")]},
    outputs=["sink"],
    expected={"sink": {("c",)}},
)

PACKS: tuple[RulePack, ...] = (REACHABILITY, NEGATION_SINK)


def check_all() -> list[EquivalenceResult]:
    """Run the equivalence harness over every packaged rule unit."""
    return [check_equivalence(pack) for pack in PACKS]
