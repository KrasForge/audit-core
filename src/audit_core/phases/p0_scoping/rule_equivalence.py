"""Phase 0.10 — the pure-Python vs Soufflé rule-equivalence pre-flight.

ADR-001 settled the engine question: the in-tree pure-Python Datalog engine is
mandatory and Soufflé is an optional accelerator, kept honest "with an
equivalence-test harness so the two backends provably agree".
``logic/equivalence.py`` (#2078) is that harness. It was written, unit-tested and
then imported by nothing, so no tool and no subcommand ever asked whether the
engine the declarative detectors run on still computes what the goldens say.
This is the orchestrator that gives it one. (#3367)

It sits in Phase 0 because it is a *tooling* question, not a target question:
the same class of pre-flight as ``tools_report``. p1's negative-space templates,
p2's review lanes, p3's correlation and taint, and the two declarative detector
families wired alongside this one all evaluate packaged ``.dl`` rulesets. If the
engine or a ruleset regressed, every one of them degrades to "derived nothing",
which reads exactly like a clean target. Running the harness first is what makes
that distinguishable.

Functional core / imperative shell: :func:`shipped_packs`, :func:`pack_check`
and :func:`build_report` are pure; :func:`run_rule_equivalence` is the only
function that loads ruleset text, probes PATH for ``souffle``, or writes.

**Graceful degradation.** The pure-Python arm is mandatory and always runs, so a
pack is always checked against its golden. Soufflé is the optional binary: absent,
each unit records ``comparedBackend="python-only"`` plus the reason
``check_equivalence`` supplies, and the run stays ``run`` rather than ``skipped``,
because the goldens really were checked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.logic.datalog import Const
from audit_core.logic.equivalence import (
    PACKS,
    EquivalenceResult,
    RulePack,
    check_packs,
    evaluate,
)
from audit_core.logic.lint import lint_datalog
from audit_core.logic.rules import load as load_ruleset
from audit_core.logic.rules import names as all_ruleset_names
from audit_core.logic.souffle import backend_in_use
from audit_core.models import RuleEquivalence, RulePackCheck
from audit_core.runner import log

PHASE = "0.10"

#: Ruleset stem -> the ruleset a synthetic pack is named after. The two units
#: shipped inside ``logic/equivalence.py`` (``reachability``, ``negation-sink``)
#: exercise the *engine* — recursion and stratified negation — and are named
#: after no ruleset, so they carry an empty ``ruleset``.
_ENGINE_UNITS: frozenset[str] = frozenset({"reachability", "negation-sink"})

# ── golden fact/expectation sets for the rulesets the pipeline actually runs ──
#
# The two units in `logic/equivalence.py` prove the engine's recursion and
# negation work. They say nothing about the rulesets a phase evaluates, which is
# where a regression would actually cost findings: a `.dl` edit that silently
# stops deriving `unguarded_sink` produces an empty artefact, and an empty
# artefact from a negation-as-failure family is indistinguishable from a target
# with no missing checks. These two packs pin the derivations instead.
#
# Facts are hand-written and the expectations hand-derived from the rule text,
# one positive and one suppressed case per rule, so the golden is an independent
# statement of what the rules mean rather than a recording of what they happened
# to compute.

#: ``solql_stdlib.dl``: withdraw breaks CEI unguarded, deposit mutates state with
#: no guard and drops a transfer's return, setFee carries a modifier.
_SOLQL_FACTS: dict[str, list[tuple[Const, ...]]] = {
    "func": [("V.withdraw",), ("V.deposit",), ("V.setFee",)],
    "external": [("V.withdraw",), ("V.deposit",), ("V.setFee",)],
    "calls_external": [("V.withdraw",)],
    "writes_state": [("V.withdraw",), ("V.deposit",), ("V.setFee",)],
    "write_after_call": [("V.withdraw",)],
    "guarded": [("V.setFee",)],
    "unchecked_transfer": [("V.deposit",)],
}
_SOLQL_EXPECTED: dict[str, set[tuple[Const, ...]]] = {
    # external + write_after_call + not guarded
    "reentrancy": {("V.withdraw",)},
    # external + writes_state + not guarded + not write_after_call
    "missing_access_control": {("V.deposit",)},
    # external + unchecked_transfer
    "unchecked_transfer_finding": {("V.deposit",)},
}

#: ``negative_space.dl``: one firing and one suppressed case for each of the
#: seven family rules, so a rule that stops firing AND a rule that starts
#: over-firing both break the pack.
_NEGATIVE_SPACE_FACTS: dict[str, list[tuple[Const, ...]]] = {
    "inflow": [("fees", "credit"), ("pool", "deposit")],
    "outflow": [("pool", "drain")],
    "intentional_sink": [],
    "sets_lock": [("enter", "locked"), ("open", "guard")],
    "clears_lock": [("exit", "guard")],
    "writes": [("credit", "owed")],
    "reads": [("payout", "claimed")],
    "sensitive_sink": [("withdraw",), ("sweep",)],
    "has_guard": [("sweep",)],
    "oracle_read": [("price",), ("twap",)],
    "staleness_check": [("twap",)],
    "mutating_entry": [("poke",), ("halt",)],
    "has_pause_gate": [("halt",)],
}
_NEGATIVE_SPACE_EXPECTED: dict[str, set[tuple[Const, ...]]] = {
    "sink_no_drain": {("fees",)},           # pool has an outflow
    "lock_never_cleared": {("locked",)},    # guard is cleared by exit
    "write_only_mapping": {("owed",)},      # claimed is read, never written
    "read_never_written": {("claimed",)},   # owed is written, never read
    "unguarded_sink": {("withdraw",)},      # sweep is guarded
    "oracle_no_staleness": {("price",)},    # twap is staleness-checked
    "unpausable_mutation": {("poke",)},     # halt is pause-gated
}

#: Ruleset stem -> (facts, expected derivations). The shell loads the text.
_SHIPPED: dict[str, tuple[dict, dict]] = {
    "solql_stdlib": (_SOLQL_FACTS, _SOLQL_EXPECTED),
    "negative_space": (_NEGATIVE_SPACE_FACTS, _NEGATIVE_SPACE_EXPECTED),
}


def shipped_ruleset_names() -> tuple[str, ...]:
    """The packaged rulesets this harness pins. Pure."""
    return tuple(sorted(_SHIPPED))


def shipped_packs(rule_texts: Mapping[str, str]) -> tuple[RulePack, ...]:
    """Build a golden-checked :class:`RulePack` per supplied ruleset. Pure.

    *rule_texts* maps a ruleset stem to its ``.dl`` source. Loading that text is
    file I/O, so it happens in the shell and arrives here as data; a stem with no
    golden set is skipped rather than checked against an empty expectation, which
    would pass unconditionally.
    """
    packs: list[RulePack] = []
    for name in sorted(rule_texts):
        golden = _SHIPPED.get(name)
        if golden is None:
            continue
        facts, expected = golden
        packs.append(RulePack(
            name=name,
            rules=rule_texts[name],
            facts={pred: list(rows) for pred, rows in facts.items()},
            outputs=sorted(expected),
            expected={pred: set(rows) for pred, rows in expected.items()},
        ))
    return tuple(packs)


def _mismatch_rows(
    pack: RulePack, derived: Mapping[str, set[tuple[Const, ...]]],
) -> list[str]:
    """Per-output disagreement detail between *derived* and the pack's golden.

    A bare ``matchesGolden: false`` says a rule broke without saying how, which
    leaves the reader re-deriving the model by hand to find out.
    """
    rows: list[str] = []
    for out in pack.outputs:
        want = pack.expected.get(out, set())
        got = derived.get(out, set())
        if want == got:
            continue
        rows.append(
            f"{out}: {len(got - want)} unexpected, {len(want - got)} missing"
        )
    return rows


def pack_check(
    pack: RulePack,
    result: EquivalenceResult,
    derived: Mapping[str, set[tuple[Const, ...]]],
) -> RulePackCheck:
    """One pack's row of the artefact. Pure."""
    return RulePackCheck(
        pack=pack.name,
        ruleset="" if pack.name in _ENGINE_UNITS else pack.name,
        outputs=list(pack.outputs),
        matchesGolden=result.matches_golden,
        backendsAgree=result.backends_agree,
        comparedBackend=result.compared_backend,
        skippedReason=result.skipped_reason,
        derivedCount=sum(len(derived.get(out, set())) for out in pack.outputs),
        mismatches=_mismatch_rows(pack, derived) if pack.expected else [],
    )


def build_report(
    checks: list[RulePackCheck], *, souffle: bool, backend: str,
    rule_issues: list[str] | None = None,
) -> RuleEquivalence:
    """The whole ``rule-equivalence.json`` payload. Pure."""
    if not checks:
        return RuleEquivalence(
            status="skipped",
            skippedReason=(
                "no rule pack was supplied, so no ruleset was checked. This is a "
                "wiring fault, not a clean result"
            ),
            backend=backend,
            souffleAvailable=souffle,
            notes="no rule pack checked",
        )
    failing = [c for c in checks if not (c.matchesGolden and c.backendsAgree)]
    notes = (
        f"{len(checks) - len(failing)} of {len(checks)} rule pack(s) agree with "
        f"their golden model, evaluated on the {backend} backend"
    )
    if not souffle:
        notes += (
            ". Soufflé was not compared, because Logos runs it and gave no "
            "result; each pack's skippedReason says why"
        )
    if failing:
        notes += (
            f". {len(failing)} pack(s) disagree: a packaged ruleset no longer "
            f"derives what it is pinned to, so every phase that evaluates it is "
            f"suspect"
        )
    if rule_issues:
        notes += (f". {len(rule_issues)} mistake(s) in the shipped rules: a rule with one "
                  f"derives nothing and raises no error")
    return RuleEquivalence(
        status="run",
        backend=backend,
        souffleAvailable=souffle,
        packsChecked=len(checks),
        packsAgreeing=len(checks) - len(failing),
        packsFailing=len(failing),
        packs=checks,
        ruleIssues=list(rule_issues or []),
        notes=notes,
    )


def run_rule_equivalence(
    *,
    rulesets: tuple[str, ...] | None = None,
    output_dir: Path | None = None,
) -> RuleEquivalence:
    """Run the harness and write ``rule-equivalence.json``. The shell."""
    log(PHASE, "checking the packaged rule units against their golden models")
    wanted = rulesets if rulesets is not None else shipped_ruleset_names()
    texts: dict[str, str] = {}
    for name in wanted:
        try:
            texts[name] = load_ruleset(name)
        except (OSError, ModuleNotFoundError):
            # A ruleset that cannot be read is a packaging fault, not a rule
            # disagreement. Dropping it here leaves the pack out of the report
            # rather than reporting a false mismatch against an empty program.
            log(PHASE, f"ruleset {name} could not be loaded, skipping its pack")
    packs = (*PACKS, *shipped_packs(texts))
    checks = [
        pack_check(pack, found, evaluate(pack, backend="python"))
        for pack, found in zip(packs, check_packs(packs), strict=True)
    ]
    result = build_report(
        checks,
        souffle=any(c.comparedBackend == "logos+souffle" for c in checks),
        backend=backend_in_use(),
        rule_issues=[f"{name}: {issue}" for name in all_ruleset_names()
                     for issue in lint_datalog(load_ruleset(name))],
    )
    log(PHASE, result.notes)
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "rule-equivalence.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
