"""Rule/query packs + pure-Python↔Soufflé equivalence harness (#2078).

ADR-001 keeps the ``.dl`` rules as the single source of truth and treats Soufflé
as an optional accelerator "with an equivalence-test harness so the two backends
provably agree." This packages the rules as **tested units** — a :class:`RulePack`
bundles a ruleset with golden facts and the expected derived tuples — and runs the
harness: evaluate the pack on **both** backends and assert they compute the same
least model.

The golden comparison is a set equality and always runs. The second opinion comes
from Logos (AUDIT-210): it derives each pack with its own engine and with Soufflé
and compares both with what this engine derived. Without Logos that arm is
recorded as skipped.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from audit_core import logos_client
from audit_core.logic.datalog import Const, solve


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
    """Evaluate a pack's outputs on the in-tree EVM Datalog engine.

    The Soufflé second opinion is run by Logos (:func:`check_packs`), so
    *backend* is retained only for caller compatibility.
    """
    _ = backend
    model = solve(pack.rules, facts=pack.facts)
    return {pred: set(model.query(pred)) for pred in pack.outputs}


def _matches_golden(pack: RulePack, derived: dict[str, set[tuple[Const, ...]]]) -> bool:
    return all(derived.get(out, set()) == pack.expected.get(out, set())
               for out in pack.outputs) if pack.expected else True


def _rows(relations: dict, outputs: list[str]) -> dict[str, list[list[Const]]]:
    return {out: sorted((list(r) for r in relations.get(out, ())), key=repr)
            for out in outputs}


def logos_document(pack: RulePack, derived: dict[str, set[tuple[Const, ...]]]) -> dict:
    """*pack* and what this engine derived from it, as a ``logos.datalog-check-v1``."""
    return {
        "contract": logos_client.DATALOG, "name": pack.name, "rules": pack.rules,
        "facts": {pred: [list(r) for r in rows] for pred, rows in pack.facts.items()},
        "outputs": pack.outputs, "expected": _rows(pack.expected, pack.outputs),
        "observed": {"audit-core": _rows(derived, pack.outputs)},
    }


def _compared(pack: RulePack, golden: bool, receipt: dict) -> EquivalenceResult:
    claims = {c["name"]: c["status"] for c in receipt["claims"]}
    ours, souffle = claims.get("audit-core_agrees"), claims.get("souffle_agrees")
    if ours is None:
        return EquivalenceResult(
            pack.name, golden, True, "python-only",
            skipped_reason=f"Logos did not evaluate the pack: {logos_client.error_text(receipt)}")
    agree = logos_client.REFUTED not in (ours, souffle)
    if souffle not in logos_client.PASSING and souffle != logos_client.REFUTED:
        return EquivalenceResult(
            pack.name, golden, agree, "logos",
            skipped_reason="Logos compared its own engine but had no Soufflé: "
                           + logos_client.error_text(receipt))
    return EquivalenceResult(pack.name, golden, agree, "logos+souffle")


def check_packs(packs: Sequence[RulePack]) -> list[EquivalenceResult]:
    """Check every pack against its golden, and against Logos in one run of it."""
    derived = [evaluate(pack, backend="python") for pack in packs]
    golden = [_matches_golden(p, d) for p, d in zip(packs, derived, strict=True)]
    try:
        receipts = logos_client.ask(
            [logos_document(p, d) for p, d in zip(packs, derived, strict=True)])
    except logos_client.LogosUnavailable as exc:
        return [EquivalenceResult(pack.name, ok, True, "python-only",
                                  skipped_reason=f"compared against golden only: {exc}")
                for pack, ok in zip(packs, golden, strict=True)]
    return [_compared(p, ok, r) for p, ok, r in zip(packs, golden, receipts, strict=True)]


def check_equivalence(pack: RulePack) -> EquivalenceResult:
    """:func:`check_packs` for one pack."""
    return check_packs([pack])[0]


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
    return check_packs(PACKS)
