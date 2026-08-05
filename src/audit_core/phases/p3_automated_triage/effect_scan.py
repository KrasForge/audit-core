"""Phase 3 — effect-ordered CEI / reentrancy checker (#2106).

The reentrancy detectors (``reentrancy``, ``read_only_reentrancy``,
``callback_auth_scan``) walk call chains bespoke per case. An **effect system**
composes by inference — a function's effect signature is the join of its
instructions' effects — so the CEI rule *checks → effects → interactions* falls
out of one algebra: **no external-call effect may dominate a later state-write on
the same path** unless the function carries a declared guard. This detector runs
that ordering rule over the typed IR (#2101), folding into ``static-analysis.json``
like any other pass. Solidity's own ``view``/``pure``/``payable`` is a coarse
effect system; this makes it fine-grained and ordering-aware.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.frontend import parse_sources
from audit_core.logic.typed_ir import Effect, lower_function
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun

_DASP = "DASP-1 Reentrancy"


@dataclass(frozen=True, slots=True)
class EffectViolation:
    """A CEI/effect-ordering violation: an external call dominating a later write."""

    contract: str
    function: str
    line: int
    detail: str
    #: Source file the violation is in. It was omitted, so every finding shipped
    #: with ``file: ""`` and the locus survived only inside the description
    #: prose — unroutable, and dropped or misrouted by anything keyed on
    #: ``file`` (the cross-tier dedup, the p8 per-finding renderer). The path was
    #: on ``SourceUnit`` all along. (#3348)
    file: str = ""

    def to_dict(self) -> dict:
        return {"contract": self.contract, "function": self.function,
                "line": self.line, "detail": self.detail, "file": self.file}


def find_effect_violations(sources: list[tuple[str, str]]) -> list[EffectViolation]:
    """Flag functions whose effect signature has an unguarded extcall-before-write."""
    out: list[EffectViolation] = []
    for unit in parse_sources(sources):
        for contract in unit.contracts:
            state_vars = {v.name for v in contract.state_vars}
            for fn in contract.functions:
                if fn.modifiers:  # a declared guard (nonReentrant / onlyX) discharges it
                    continue
                tf = lower_function(fn, state_vars)
                if Effect.EXTCALL not in tf.effects() and Effect.TRANSFER not in tf.effects():
                    continue
                if tf.extcall_before_write():
                    out.append(EffectViolation(
                        contract.name, fn.name, fn.line,
                        "external-call effect dominates a later state-write on the same "
                        "path with no declared guard (CEI violation)",
                        file=unit.path,
                    ))
    return out


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """Effect-ordering violations as StaticAnalysisFindings."""
    out: list[StaticAnalysisFinding] = []
    for v in find_effect_violations(sources):
        out.append(StaticAnalysisFinding(
            detector="effect-ordering-cei",
            severity="high",
            file=v.file,
            line=v.line,
            description=f"[{_DASP}] {v.contract}.{v.function}: {v.detail}",
            confidence="medium",
        ))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    """Gather the repo's Solidity and run :func:`scan_findings` over it.

    The uniform CLI (`_SCAN_SPECS`) and MCP (`_SCAN_TOOL_SPECS`) registration
    tables both call ``scan_repo``. This module only ever exposed
    ``scan_findings(sources)``, so it could not be registered in either — and
    with no entrypoint it was unreachable from a CLI or an agent-driven audit
    even though ``build_run`` already advertised ``command="audit-core
    effect-scan"``. The p3-triage skill's own checklist listed seven opt-in standalone
    passes while ``scan_all`` excludes nine, so the two omitted detectors were
    invisible from both directions. (#3301)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))

def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="effect-scan",
        command="audit-core effect-scan",
        pathFilters=[],
        findings=findings,
    )


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding]
) -> dict:
    """Append an effect-scan run to a static-analysis artefact dict."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
