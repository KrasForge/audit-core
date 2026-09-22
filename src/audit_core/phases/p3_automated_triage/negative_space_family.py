"""Phase 3.2.6 — the missing-mechanism family, run over facts extracted from source.

Absence checks are scattered as ad-hoc heuristics across the detector set, yet
absence is exactly what stratified negation expresses cleanly: "no rule fires,
so the mechanism is missing". ``logic/negative_space.py`` (#2071) is the generic
driver over the grown ``negative_space.dl`` family, and it had zero consumers.
The one producer that does reach the same ruleset, p1's
``value_flow_completeness``, feeds facts for three of the seven rules, so
``read_never_written``, ``unguarded_sink``, ``oracle_no_staleness`` and
``unpausable_mutation`` were derived by the rules and surfaced nowhere at all.
This is the fact producer and the orchestrator that make the whole family
reachable. (#3367)

Functional core / imperative shell: :func:`extract_facts` and
:func:`build_report` are pure (sources in, value object out) and
:func:`run_negative_space` is the only function that reads the repo or writes.

**Relationship to p1.** ``value-flow-completeness.json`` stays the authority on
the three value-flow templates: it works over a cross-contract value-flow graph
and consumes the policy-intent signal (#1979), which this does not extract. This
view is the cheap AST-level cross-check plus the four missing-check rules p1
cannot reach. Where p1's artefact is supplied its suppressed nodes are fed back
in as ``intentional_sink``, so a deliberate burn is not re-reported here as a
stuck value.

**Degradation.** No optional binary: the engine is the mandatory pure-Python
Datalog one. What degrades is an empty corpus, which for a
negation-as-failure family derives an empty model that looks exactly like a
target with no missing checks. That case is recorded as ``status="skipped"``
with the reason.

**Not part of the curated ``scan_all`` sweep.** Absence is *advisory* by
construction: an un-paused permissionless withdrawal, a fee accumulator swept by an
off-chain keeper, and an oracle whose staleness is checked in the caller are all
missing-mechanism shapes that are also deliberate designs, and the source level cannot
tell them from a forgotten guard. Every defect therefore ships at ``confidence="low"``,
and the family is an opt-in standalone pass folded in through
``fold_into_static_analysis`` rather than through ``_PASSES``, which keeps ``scan_all``
zero-false-positive -- the same boundary ``pause_coverage_scan``, ``conservation_scan``
and ``effect_scan`` sit on (see the NOTE in ``scan_all.py``).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.frontend import parse_sources
from audit_core.logic.datalog import Const
from audit_core.logic.negative_space import family_kinds, run_family
from audit_core.models import (
    MissingMechanism,
    NegativeSpaceKindSummary,
    NegativeSpaceReport,
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import log

from ._sa_merge import annotate_source_coverage, merge_runs

PHASE = "3.2.6"

TOOL = "negative-space"

#: Defect kind -> (severity, confidence). These are structural absence signals
#: for a reviewer, not confirmed bugs, so confidence stays low across the family;
#: the severities mirror the p1 surfacing table so the two views of the same
#: template cannot disagree about how bad it is.
_META: dict[str, tuple[str, str]] = {
    "stuck-value": ("high", "low"),
    "permanent-lock": ("high", "low"),
    "dead-write": ("medium", "low"),
    "uninitialized-read": ("medium", "low"),
    "unguarded-sink": ("high", "low"),
    "missing-staleness-check": ("medium", "low"),
    "missing-pause-coverage": ("low", "low"),
}

# ── source patterns for the fact vocabulary ────────────────────────────────
#
# One regex per fact family, matched against the function body the frontend AST
# already stripped of comments and strings (#2054). Deliberately shallow: the
# rules do the reasoning, and a fact producer that starts inferring is a second
# detector hiding under a ruleset.

_EXTERNAL_CALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall\b|\.transfer\s*\(|\.send\s*\(|"
    r"safeTransfer(?:From)?\s*\(")
_ACCESS_GUARD_RE = re.compile(
    r"\brequire\s*\(\s*(?:msg\.sender|_msgSender\(\))|"
    r"\bhasRole\s*\(|\b_checkRole\s*\(|\b_checkOwner\s*\(|"
    r"\bif\s*\(\s*msg\.sender\s*!=")
_ORACLE_READ_RE = re.compile(
    r"\blatestRoundData\s*\(|\blatestAnswer\s*\(|\bgetPrice\s*\(|"
    r"\bconsult\s*\(|\bpeek\s*\(|\bgetRoundData\s*\(")
_STALENESS_RE = re.compile(
    r"\bupdatedAt\b|\bansweredInRound\b|\bstale\w*\b|\bheartbeat\b|"
    r"\bmaxAge\b|\bpriceAge\b")
_PAUSE_GATE_RE = re.compile(r"\bpaused\s*\(\s*\)|\b_requireNotPaused\s*\(|\bpaused\b")
_PAUSE_MODIFIER_RE = re.compile(r"whenNotPaused|notPaused|whenNotFrozen", re.I)
_BOOL_TYPE_RE = re.compile(r"^\s*bool\b")


def _index(name: str) -> str:
    """The regex fragment for an optional mapping/array index after *name*."""
    return rf"\b{re.escape(name)}\s*(?:\[[^\]]*\])*\s*"


def _path(name: str) -> str:
    """*name* plus any chain of index and member selections: ``m[k][j].field``.

    An lvalue rooted at a state variable is not always the bare name: a struct
    in a mapping is assigned field by field, and ``_index`` stopped at the last
    ``]``. (#3704)
    """
    return rf"\b{re.escape(name)}\s*(?:\[[^\]]*\]|\.\s*\w+)*\s*"


#: A local binding that aliases storage: ``T storage x = <expr>;``. The captured
#: name is the alias; whether it aliases the variable we are asking about is
#: decided by what follows the ``=``.
_STORAGE_ALIAS_RE = re.compile(r"\bstorage\s+(\w+)\s*=\s*([^;]*);")


def _storage_aliases(body: str, name: str) -> set[str]:
    """Local ``storage`` pointers bound to *name* in *body*.

    ``DailyVolumeTracker storage t = dailyVolumes[token][relayer];`` makes every
    later ``t.field = ...`` a write to ``dailyVolumes``, and this is the idiomatic
    way to update a struct held in a mapping. A write vocabulary that only looks
    for the state variable's own name sees no write at all and the
    ``read_never_written`` rule then reports a mapping updated three lines below
    as never written -- a rule whose entire value is asserting absence, asserting
    it wrongly. (#3704)
    """
    from audit_core.solidity_references import storage_alias_bases

    return set(storage_alias_bases(body, {name}))



def _assigns(body: str, name: str) -> bool:
    """Whether an lvalue rooted at *name* is assigned, incremented or deleted.

    Covers the postfix and the **prefix** increment: ``++mapCounter;`` is the
    only write to the counter in a typical registry, and a vocabulary that reads
    only ``name++`` misses it. (#3704)
    """
    return bool(
        re.search(_path(name) + r"(?:=(?!=)|[-+*/|&^]=|\+\+|--)", body)
        or re.search(r"(?:\+\+|--)\s*" + _path(name), body)
        or re.search(rf"\bdelete\s+{_path(name)}", body)
    )


def _writes(body: str, name: str) -> bool:
    return _assigns(body, name) or any(
        _assigns(body, alias) for alias in _storage_aliases(body, name)
    )


def _reads(body: str, name: str) -> bool:
    """Whether *name* is read, i.e. mentioned somewhere that is not a pure write.

    Only a *plain* assignment and a ``delete`` are blanked before looking for the
    name. A compound assignment is a read-modify-write: ``balance[user] -= amt``
    loads the old value, so counting it as a write alone made every accumulator
    a ``write_only_mapping`` and the dead-write rule fired on the busiest
    mappings in the contract. (#3367)
    """
    residual = re.sub(_index(name) + r"=(?![=])", " ", body)
    residual = re.sub(rf"\bdelete\s+{re.escape(name)}\b", " ", residual)
    return bool(re.search(rf"\b{re.escape(name)}\b", residual))


def _credits(body: str, name: str) -> bool:
    return bool(
        re.search(_index(name) + r"\+=", body)
        or re.search(_index(name) + r"=\s*[^;]*" + rf"\b{re.escape(name)}\b\s*\+", body)
    )


def _drains(body: str, name: str) -> bool:
    return bool(
        re.search(_index(name) + r"-=", body)
        or re.search(rf"\bdelete\s+{re.escape(name)}\b", body)
        or re.search(_index(name) + r"=\s*0\s*;", body)
        or re.search(_index(name) + r"=\s*[^;]*" + rf"\b{re.escape(name)}\b\s*-", body)
    )


def _empty_facts() -> dict[str, list[tuple[Const, ...]]]:
    return {
        "inflow": [], "outflow": [], "intentional_sink": [],
        "sets_lock": [], "clears_lock": [], "writes": [], "reads": [],
        "sensitive_sink": [], "has_guard": [], "oracle_read": [],
        "staleness_check": [], "mutating_entry": [], "has_pause_gate": [],
    }


def extract_facts(
    sources: list[tuple[str, str]],
    intentional_sinks: tuple[str, ...] = (),
) -> tuple[dict[str, list[tuple[Const, ...]]], dict[str, tuple[str, int]]]:
    """The ``negative_space.dl`` fact base for *sources*, plus subject locations. Pure.

    Storage nodes are keyed by their bare name and call sites by
    ``Contract.function``, matching the vocabulary the ruleset declares. Bare
    names make the value-flow rules **cross-contract**, which is deliberate and
    matches p1: a mapping written in one contract and read in another is read.
    """
    facts = _empty_facts()
    where: dict[str, tuple[str, int]] = {}
    for name in intentional_sinks:
        facts["intentional_sink"].append((name,))

    for unit in parse_sources(sources):
        for contract in unit.contracts:
            state_vars = [v for v in contract.state_vars if not v.constant]
            for var in state_vars:
                where.setdefault(var.name, (unit.path, var.line))
            for fn in contract.functions:
                site = f"{contract.name}.{fn.name}"
                where.setdefault(site, (unit.path, fn.line))
                body = fn.body
                if not body:
                    continue
                mutates = False
                for var in state_vars:
                    if _writes(body, var.name):
                        mutates = True
                        facts["writes"].append((site, var.name))
                        if _BOOL_TYPE_RE.match(var.type):
                            if re.search(_index(var.name) + r"=\s*true\b", body):
                                facts["sets_lock"].append((site, var.name))
                            if (re.search(_index(var.name) + r"=\s*false\b", body)
                                    or re.search(
                                        rf"\bdelete\s+{re.escape(var.name)}\b", body)):
                                facts["clears_lock"].append((site, var.name))
                    if _reads(body, var.name):
                        facts["reads"].append((site, var.name))
                    if _credits(body, var.name):
                        facts["inflow"].append((var.name, site))
                    if _drains(body, var.name):
                        facts["outflow"].append((var.name, site))

                guarded = bool(fn.modifiers) or bool(_ACCESS_GUARD_RE.search(body))
                if _EXTERNAL_CALL_RE.search(body):
                    facts["sensitive_sink"].append((site,))
                if guarded:
                    facts["has_guard"].append((site,))
                if _ORACLE_READ_RE.search(body):
                    facts["oracle_read"].append((site,))
                if _STALENESS_RE.search(body):
                    facts["staleness_check"].append((site,))
                if fn.reachable and mutates and fn.mutability not in ("view", "pure"):
                    facts["mutating_entry"].append((site,))
                if (_PAUSE_MODIFIER_RE.search(" ".join(fn.modifiers))
                        or _PAUSE_GATE_RE.search(body)):
                    facts["has_pause_gate"].append((site,))
    return facts, where


def suppressed_nodes(value_flow_completeness: dict | None) -> tuple[str, ...]:
    """Node names p1 already ruled a deliberate sink. Pure.

    p1 consumes ``expected-policies.json`` to decide that a node with no drain is
    an intentional burn or donation rather than a fund lock. Re-deriving that
    here would give two producers two answers to one question, so the decision
    travels as data instead. (#1979)
    """
    payload = value_flow_completeness or {}
    rows = payload.get("suppressed")
    if not isinstance(rows, list):
        return ()
    return tuple(sorted({
        str(row.get("node") or "") for row in rows
        if isinstance(row, dict) and row.get("node")
    }))


def build_report(
    sources: list[tuple[str, str]],
    *,
    intentional_sinks: tuple[str, ...] = (),
) -> NegativeSpaceReport:
    """The whole ``negative-space.json`` payload. Pure."""
    kinds = family_kinds()
    if not sources:
        return NegativeSpaceReport(
            status="skipped",
            skippedReason=(
                "no in-scope Solidity source was enumerated, so the family ran "
                "over an empty fact base. Negation-as-failure derives nothing "
                "from nothing, so this result is UNDECIDED, not clean. Point the "
                "tool at the directory that holds the contracts, or record the gap"
            ),
            kinds=[
                NegativeSpaceKindSummary(kind=kind, predicate=pred)
                for pred, kind in sorted(kinds.items(), key=lambda kv: kv[1])
            ],
            notes="no source analysed",
        )

    facts, where = extract_facts(sources, intentional_sinks)
    defects: list[MissingMechanism] = []
    for defect in run_family(facts):
        severity, confidence = _META.get(defect.kind, ("medium", "low"))
        file, line = where.get(defect.subject, ("", 0))
        defects.append(MissingMechanism(
            kind=defect.kind,
            subject=defect.subject,
            file=file,
            line=line,
            severity=severity,
            confidence=confidence,
            message=defect.message,
            because=list(defect.because),
        ))
    defects.sort(key=lambda d: (d.kind, d.file, d.line, d.subject))
    # `defect` above is the source-side NegativeSpaceDefect; these are the
    # emitted MissingMechanism rows, so the loop gets its own name.
    for i, mechanism in enumerate(defects, start=1):
        mechanism.id = f"NS-{i:03d}"

    summary = [
        NegativeSpaceKindSummary(
            kind=kind,
            predicate=pred,
            defects=sum(1 for d in defects if d.kind == kind),
        )
        for pred, kind in sorted(kinds.items(), key=lambda kv: kv[1])
    ]
    limitation = (
        "" if intentional_sinks else
        "no policy-intent signal was supplied, so a deliberate burn or donation "
        "is reported here as a stuck value. Run value-flow-completeness first "
        "for the intent-suppressed view of the three value-flow templates"
    )
    return NegativeSpaceReport(
        status="run",
        filesAnalyzed=len(sources),
        factCount=sum(len(rows) for rows in facts.values()),
        defectCount=len(defects),
        kinds=summary,
        defects=defects,
        coverageLimitation=limitation,
        notes=(
            f"{len(defects)} absent-mechanism defect(s) from {len(summary)} rule(s) "
            f"over {len(sources)} file(s); each carries the facts its rule fired on"
        ),
    )


def scan_findings(report: NegativeSpaceReport) -> list[StaticAnalysisFinding]:
    """The report's defects in the shared static-analysis row shape. Pure."""
    return [
        StaticAnalysisFinding(
            detector=d.kind,
            severity=d.severity,
            file=d.file,
            line=d.line,
            description=(
                f"[{TOOL}] {d.subject}: {d.message} "
                f"(derived from: {', '.join(d.because) or 'no leaf facts recorded'})"
            ),
            confidence=d.confidence,
        )
        for d in report.defects
    ]


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool=TOOL, command=f"audit-core {TOOL}", pathFilters=[], findings=findings)


def fold_into_static_analysis(
    existing: dict | None,
    report: NegativeSpaceReport,
    repo: Path | None = None,
) -> dict:
    """Merge a negative-space run into a ``static-analysis.json`` payload. Pure."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    row = asdict(build_run(scan_findings(report)))
    data["runs"] = merge_runs(
        data.get("runs"),
        annotate_source_coverage([row], repo, report.filesAnalyzed),
    )
    return data


def run_negative_space(
    repo: Path,
    *,
    scope: dict | None = None,
    value_flow_completeness: dict | None = None,
    output_dir: Path | None = None,
) -> NegativeSpaceReport:
    """Run the family over *repo* and write ``negative-space.json``. The shell."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    log(PHASE, "deriving the missing-mechanism family over the in-scope sources")
    result = build_report(
        gather_sources(Path(repo), scope),
        intentional_sinks=suppressed_nodes(value_flow_completeness),
    )
    if result.status == "skipped":
        log(PHASE, f"skipped: {result.skippedReason}")
    else:
        log(PHASE, result.notes)
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "negative-space.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
