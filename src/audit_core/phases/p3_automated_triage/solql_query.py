"""Phase 3.2.5 — the SolQL-lite declarative detector layer, run over a repo.

``proposal-solql.md`` scopes a CodeQL-for-Solidity layer and recommends
validating it evolutionarily. ``logic/solql.py`` (#2067) is the M2 piece: a
curated predicate std-library (``rules/solql_stdlib.dl``) with three detectors
ported from bespoke regex to declarative queries over the structural fact schema
of the shape AST (#2069), each result carrying why-provenance. It was written,
unit-tested and then imported by nothing, so the declarative detector layer had
no reachable surface at all: not an MCP tool, not a CLI subcommand, not a
``phase_inputs`` edge. This is the orchestrator that gives it one. (#3367)

Functional core / imperative shell: :func:`locate_functions`, :func:`build_report`
and :func:`scan_findings` are pure (sources in, value objects out), and
:func:`run_solql_query` is the only function that reads the repo or writes.

**Degradation.** There is no optional binary here. The engine is the mandatory
pure-Python Datalog one, so the query always runs. What this *does* degrade on is
an empty corpus: a query over zero facts derives zero rows, which is
byte-identical to a clean target, so an empty enumeration is recorded as
``status="skipped"`` with the reason rather than reported as no findings.

**Not part of the curated ``scan_all`` sweep.** ``scan_all`` is a zero-false-positive
aggregate, and two of the three std-library detectors are not: ``missing_access_control``
fires on any unguarded external mutator, a shape a permissionless-by-design entry point
shares, and ``reentrancy`` fires on write-after-call without modelling a reentrancy lock
held elsewhere. They are review leads with provenance, not confirmed vulns, so this is an
opt-in standalone pass folded in through ``fold_into_static_analysis`` rather than through
``_PASSES`` -- the same boundary ``conservation_scan`` and ``effect_scan`` sit on (see the
NOTE in ``scan_all.py``).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.frontend import parse_sources
from audit_core.logic.solql import query as solql_query
from audit_core.models import (
    SolqlDetection,
    SolqlDetectorSummary,
    SolqlReport,
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import log

from ._sa_merge import annotate_source_coverage, merge_runs

PHASE = "3.2.5"

TOOL = "solql"

#: Detector label -> (severity, confidence). Confidence is the std-library's own
#: precision, not a guess about the target: ``reentrancy`` joins three structural
#: facts (external, write-after-call, no declared guard) and is the tightest of
#: the three; ``missing-access-control`` fires on any unguarded external mutator,
#: which is a shape a permissionless-by-design entry point shares.
_META: dict[str, tuple[str, str]] = {
    "solql.reentrancy": ("high", "medium"),
    "solql.missing-access-control": ("medium", "low"),
    "solql.unchecked-transfer": ("medium", "low"),
}

#: Every label the std-library can derive. Kept explicit so a detector that
#: derived nothing still gets a summary row: "this query ran and matched no
#: function" and "this query was never run" are different claims, and a report
#: that only lists non-empty detectors cannot tell them apart.
DETECTORS: tuple[str, ...] = tuple(sorted(_META))


def locate_functions(sources: list[tuple[str, str]]) -> dict[str, tuple[str, int]]:
    """``"Contract.function" -> (file, line)`` for every parsed function. Pure.

    ``logic/solql`` keys its facts by ``Contract.function`` because the shape IR
    is deliberately file-agnostic (it is shared with the non-EVM packs). A
    finding without a file and a line is not actionable, so the location is
    recovered here from the same parse. The first declaration wins when two
    files declare the same contract name; that is rare, and picking one beats
    dropping the location.
    """
    out: dict[str, tuple[str, int]] = {}
    for unit in parse_sources(sources):
        for contract in unit.contracts:
            for fn in contract.functions:
                out.setdefault(f"{contract.name}.{fn.name}", (unit.path, fn.line))
    return out


def _function_count(sources: list[tuple[str, str]]) -> int:
    return sum(
        len(contract.functions)
        for unit in parse_sources(sources)
        for contract in unit.contracts
    )


def build_report(sources: list[tuple[str, str]]) -> SolqlReport:
    """The whole ``solql.json`` payload. Pure."""
    if not sources:
        return SolqlReport(
            status="skipped",
            skippedReason=(
                "no in-scope Solidity source was enumerated, so the queries ran "
                "over an empty fact base. This result is UNDECIDED, not clean. "
                "Point the tool at the directory that holds the contracts, or "
                "record the gap"
            ),
            detectors=[SolqlDetectorSummary(detector=d) for d in DETECTORS],
            notes="no source analysed",
        )

    where = locate_functions(sources)
    findings: list[SolqlDetection] = []
    for hit in solql_query(sources):
        severity, confidence = _META.get(hit.detector, ("medium", "low"))
        file, line = where.get(hit.function, ("", 0))
        findings.append(SolqlDetection(
            detector=hit.detector,
            function=hit.function,
            contract=hit.function.split(".", 1)[0],
            file=file,
            line=line,
            severity=severity,
            confidence=confidence,
            because=list(hit.because),
        ))
    findings.sort(key=lambda f: (f.detector, f.file, f.line, f.function))
    for i, finding in enumerate(findings, start=1):
        finding.id = f"SOLQL-{i:03d}"

    detectors = [
        SolqlDetectorSummary(
            detector=label,
            findings=sum(1 for f in findings if f.detector == label),
            functions=sorted(f.function for f in findings if f.detector == label),
        )
        for label in DETECTORS
    ]
    return SolqlReport(
        status="run",
        filesAnalyzed=len(sources),
        functionsAnalyzed=_function_count(sources),
        findingCount=len(findings),
        detectors=detectors,
        findings=findings,
        notes=(
            f"{len(findings)} declarative finding(s) from {len(DETECTORS)} "
            f"std-library detector(s) over {len(sources)} file(s); each carries "
            f"the facts its rule fired on"
        ),
    )


def scan_findings(report: SolqlReport) -> list[StaticAnalysisFinding]:
    """The report's findings in the shared static-analysis row shape. Pure.

    The declarative rows fold into ``static-analysis.json`` like any other p3
    producer, so they reach triage, severity and the report through the path
    every detector already uses instead of sitting in a terminal artefact.
    """
    return [
        StaticAnalysisFinding(
            detector=f.detector,
            severity=f.severity,
            file=f.file,
            line=f.line,
            description=(
                f"[{TOOL}] {f.function} matches {f.detector} "
                f"(derived from: {', '.join(f.because) or 'no leaf facts recorded'})"
            ),
            confidence=f.confidence,
        )
        for f in report.findings
    ]


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool=TOOL, command=f"audit-core {TOOL}", pathFilters=[], findings=findings)


def fold_into_static_analysis(
    existing: dict | None,
    report: SolqlReport,
    repo: Path | None = None,
) -> dict:
    """Merge a SolQL run into a ``static-analysis.json`` payload. Pure.

    The row carries the corpus size the *report* actually analysed rather than a
    fresh enumeration, so a run over an empty corpus is stamped undecided instead
    of shipping as a clean pass. (#3341)
    """
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    row = asdict(build_run(scan_findings(report)))
    data["runs"] = merge_runs(
        data.get("runs"),
        annotate_source_coverage([row], repo, report.filesAnalyzed),
    )
    return data


def run_solql_query(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
) -> SolqlReport:
    """Run the SolQL std-library over *repo* and write ``solql.json``. The shell."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    log(PHASE, "running the SolQL std-library over the in-scope sources")
    result = build_report(gather_sources(Path(repo), scope))
    if result.status == "skipped":
        log(PHASE, f"skipped: {result.skippedReason}")
    else:
        log(PHASE, result.notes)
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "solql.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
