"""Incremental ≡ from-scratch equivalence gate for re-audit (#2113).

ADR-001 requires results not depend on which engine ran (constraint 3,
reproducibility). Incremental evaluation is exactly where that can silently break
— a missed invalidation or a botched retraction under negation-as-failure yields a
*stale* finding set a full run wouldn't produce. Incremental Datalog with
stratified negation (DRed) is subtle precisely here.

This is the D5 gate: for a corpus of diffs it asserts that the **incremental finding
delta** (from the D4 seam, #2109) applied to the pre-diff result equals a
**from-scratch** re-run of the post-diff tree — set-for-set. It reuses the #2078
equivalence-harness shape (a self-checking unit that reports ``ok`` + a mismatch
witness) and adds the incremental-vs-full axis, making the incremental path
trustworthy enough to default to on PRs rather than an optimization auditors
second-guess.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from audit_core.logic.datalog import Const
from audit_core.logic.incremental import Delta
from audit_core.reaudit_seam import FactSet, reaudit

Findings = dict[str, set[tuple[Const, ...]]]


@dataclass(frozen=True, slots=True)
class DiffCase:
    """A before/after tree pair to check the incremental path against a full re-run."""

    name: str
    pre: list[tuple[str, str]]
    post: list[tuple[str, str]]
    rules_text: str
    outputs: list[str]
    extract_facts: Callable[[str, str], FactSet]


@dataclass(frozen=True, slots=True)
class EquivalenceReport:
    """Whether the incremental result matched the from-scratch result, with a witness."""

    name: str
    ok: bool
    mismatches: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d: dict = {"name": self.name, "ok": self.ok}
        if self.mismatches:
            d["mismatches"] = self.mismatches
        return d


def full_findings(
    sources: list[tuple[str, str]],
    *,
    extract_facts: Callable[[str, str], FactSet],
    rules_text: str,
    outputs: list[str],
) -> Findings:
    """The from-scratch finding set of *sources* (derive over an empty base)."""
    _, res = reaudit(None, sources, extract_facts=extract_facts,
                     rules_text=rules_text, outputs=outputs)
    # base is empty → added is the full derived set, removed is empty.
    return {p: set(res.finding_delta.added.get(p, set())) for p in outputs}


def apply_delta(base: Findings, delta: Delta, outputs: list[str]) -> Findings:
    """Apply an incremental :class:`Delta` to a base finding set (DRed semantics)."""
    out: Findings = {}
    for p in outputs:
        out[p] = (base.get(p, set()) | delta.added.get(p, set())) - delta.removed.get(p, set())
    return out


def _diff(incremental: Findings, scratch: Findings, outputs: list[str]) -> dict:
    """Per-predicate set difference; empty ⇒ the two agree."""
    mismatches: dict = {}
    for p in outputs:
        inc, scr = incremental.get(p, set()), scratch.get(p, set())
        if inc != scr:
            mismatches[p] = {
                "incrementalOnly": sorted(inc - scr),
                "scratchOnly": sorted(scr - inc),
            }
    return mismatches


def check_case(case: DiffCase) -> EquivalenceReport:
    """Assert the incremental path equals the full re-run for one diff.

    Runs the pre tree from scratch (seeding the fact memo), applies the D4
    incremental delta for the post tree to that result, and compares it to a
    from-scratch derivation of the post tree.
    """
    kw = {"extract_facts": case.extract_facts, "rules_text": case.rules_text,
          "outputs": case.outputs}
    pre_state, pre_res = reaudit(None, case.pre, **kw)  # type: ignore[arg-type]
    pre_findings: Findings = {p: set(pre_res.finding_delta.added.get(p, set())) for p in case.outputs}

    _, inc_res = reaudit(pre_state, case.post, **kw)  # type: ignore[arg-type]
    incremental = apply_delta(pre_findings, inc_res.finding_delta, case.outputs)

    scratch = full_findings(case.post, **kw)  # type: ignore[arg-type]
    mismatches = _diff(incremental, scratch, case.outputs)
    return EquivalenceReport(case.name, ok=not mismatches, mismatches=mismatches)


def check_corpus(cases: list[DiffCase]) -> list[EquivalenceReport]:
    """Run the gate over a corpus of diffs."""
    return [check_case(c) for c in cases]


# ---------------------------------------------------------------------------
# A representative default corpus — the CI gate's fixed diffs.
# ---------------------------------------------------------------------------

_RULES = "vuln(F) :- extcall(F), not guarded(F).\n"
_OUTPUTS = ["vuln"]


def _facts(_path: str, text: str) -> FactSet:
    facts: FactSet = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        pred, _, arg = line.partition(" ")
        facts.setdefault(pred, []).append((arg.strip(),))
    return facts


def default_corpus() -> list[DiffCase]:
    """Representative diffs exercising add / remove / guard-flip / delete / no-op."""
    def case(name: str, pre: list[tuple[str, str]], post: list[tuple[str, str]]) -> DiffCase:
        return DiffCase(name, pre, post, _RULES, _OUTPUTS, _facts)

    a = ("a.sol", "extcall foo")
    a_guarded = ("a.sol", "extcall foo\nguarded foo")
    b = ("b.sol", "extcall bar")
    b_guarded = ("b.sol", "extcall bar\nguarded bar")
    return [
        case("noop", [a, b_guarded], [a, b_guarded]),
        case("add-finding", [a], [a, b]),
        case("remove-finding-by-guard", [a], [a_guarded]),
        case("delete-file", [a, b], [a]),
        case("guard-then-unguard", [a_guarded], [a]),
        case("swap-both", [a, b_guarded], [a_guarded, b]),
        case("empty-to-nonempty", [], [a, b]),
        case("nonempty-to-empty", [a, b], []),
    ]
