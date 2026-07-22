"""Detector-as-data — a declarative spec compiles the ``*_scan`` envelope (#2068).

There are 64 ``*_scan.py`` modules and most share one envelope: *find sites
matching a pattern in a function/contract context → classify → emit a
``StaticAnalysisFinding`` with a DASP tag / severity / confidence → fold into
``static-analysis.json``.* That envelope is copied per detector; only the pattern
and the classification differ.

This turns a **syntactic** detector into a data literal: a :class:`DetectorSpec`
(pattern, context scope, DASP/severity/confidence, message template), and a
single generic runner that expands it into the executable pass. The pattern runs
over the kernel/frontend-lexed source (#2056), so comment/string false positives
are excluded for free; matches are anchored to their real line via the
offset-preserving strip. A new syntactic detector becomes a data literal with one
shared implementation to maintain and test.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from audit_core.frontend import parse_sources
from audit_core.kernel import strip_noncode
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun
from audit_core.phases.p3_automated_triage._solparse import line_of


@dataclass(frozen=True, slots=True)
class DetectorSpec:
    """A syntactic detector expressed as data.

    ``pattern`` is a regex over the lexed source. ``scope`` restricts matches:
    ``"source"`` (anywhere), or ``"function"`` (only inside a function body).
    ``message`` is a template formatted with ``{match}`` (the matched text).
    """

    id: str
    pattern: str
    detector: str
    dasp: str
    severity: str = "medium"
    confidence: str = "medium"
    message: str = "{match}"
    scope: str = "source"

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


def _function_bodies(text: str) -> list[str]:
    """The lexed body text of every function in *text* (for scope='function')."""
    bodies: list[str] = []
    for unit in parse_sources([("", text)]):
        for contract in unit.contracts:
            for fn in contract.functions:
                if fn.body:
                    bodies.append(fn.body)
    return bodies


def run_spec(spec: DetectorSpec, sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """Expand *spec* into its executable pass over *sources*."""
    pat = spec.compiled()
    findings: list[StaticAnalysisFinding] = []
    for path, text in sources:
        code = strip_noncode(text)
        if spec.scope == "function":
            # Match only inside function bodies (already comment-stripped by the
            # frontend); line anchoring falls back to the body-relative locus.
            haystacks = _function_bodies(text)
        else:
            haystacks = [code]
        anchor = code if spec.scope != "function" else None
        for hay in haystacks:
            for m in pat.finditer(hay):
                line = line_of(anchor, m.start()) if anchor is not None else 0
                findings.append(StaticAnalysisFinding(
                    detector=spec.detector,
                    severity=spec.severity,
                    file=path,
                    line=line,
                    description=f"[{spec.dasp}] {spec.message.format(match=m.group(0).strip())}",
                    confidence=spec.confidence,
                ))
    return findings


def build_run(spec: DetectorSpec, findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool=spec.id,
        command=f"audit-core detector-spec {spec.id}",
        pathFilters=[],
        findings=findings,
    )


def fold_into_static_analysis(
    existing: dict | None, spec: DetectorSpec, findings: list[StaticAnalysisFinding]
) -> dict:
    """Fold a spec's findings into a ``static-analysis.json`` dict, like any run."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(spec, findings)))
    data["runs"] = runs
    return data


def run_specs(
    specs: list[DetectorSpec], sources: list[tuple[str, str]]
) -> dict[str, list[StaticAnalysisFinding]]:
    """Run several specs; ``{spec.id: findings}``."""
    return {spec.id: run_spec(spec, sources) for spec in specs}


# A starter library of detector specs — each a data literal, no per-detector code.
SPECS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        id="tx-origin-auth",
        pattern=r"\btx\.origin\b",
        detector="tx-origin-authentication",
        dasp="DASP-2 Access Control",
        severity="high",
        message="tx.origin used ({match}); phishable, use msg.sender for authorization",
    ),
    DetectorSpec(
        id="blockhash-randomness",
        pattern=r"\b(?:blockhash|block\.(?:timestamp|number|difficulty|prevrandao))\b",
        detector="weak-randomness-source",
        dasp="DASP-6 Bad Randomness",
        severity="medium",
        message="block property {match} as a randomness/entropy source is miner-influenceable",
    ),
)
