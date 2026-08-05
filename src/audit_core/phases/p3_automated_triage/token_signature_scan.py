"""Phase 3 - Static-analysis output for the token and signature passes.

Folds the unsafe-token and signature-replay findings into static-analysis.json
with DASP tags and confidence so they flow through the existing triage and
severity pipeline.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)
from audit_core.phases.p3_automated_triage.token_assumptions import find_token_issues

# detector, severity, confidence, DASP tag. "unchecked-transfer" matches the
# triage pipeline's high-signal detector set, so it promotes.
_TOKEN_META = {
    "unchecked-transfer": (
        "unchecked-transfer", "medium", "high", "DASP-4 Unchecked return values"),
    "fee-on-transfer": (
        "fee-on-transfer", "medium", "medium", "DASP-9 Token integration"),
    "unsafe-approve": (
        "unsafe-approve", "medium", "medium", "DASP-9 Token integration"),
    "erc777-reentrancy": (
        "erc777-reentrancy", "medium", "low", "DASP-1 Reentrancy"),
    "hardcoded-decimals": (
        "hardcoded-decimals", "low", "low", "DASP-9 Token integration"),
}
_SIG_TAG = "signature-replay"
# shape -> (tag, severity, confidence). The three replay shapes keep the replay
# tag; the safety-beyond-replay shapes carry their own tag.
_SIG_META = {
    "unchecked-ecrecover": ("signature-safety", "high", "high"),
    "cached-domain-separator": ("signature-safety", "medium", "medium"),
    "malleable-signature-replay-key": ("signature-safety", "high", "medium"),
}


def token_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_token_issues(sources):
        det, sev, conf, dasp = _TOKEN_META.get(
            issue.shape, (issue.shape, "medium", "low", "token"))
        out.append(StaticAnalysisFinding(
            detector=det, severity=sev, file=issue.file, line=issue.line,
            description=f"[{dasp}] {issue.rationale}", confidence=conf))
    return out


def signature_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_signature_issues(sources):
        tag, sev, conf = _SIG_META.get(issue.shape, (_SIG_TAG, "high", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{tag}] {issue.rationale}", confidence=conf))
    return out


def build_run(tool: str, findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool=tool, command=f"audit-core {tool}", pathFilters=[], findings=findings)


def _gather(repo: Path) -> list[tuple[str, str]]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return gather_sources(Path(repo))


def scan_repo_tokens(repo: Path) -> list[StaticAnalysisFinding]:
    return token_findings(_gather(repo))


def scan_repo_signatures(repo: Path) -> list[StaticAnalysisFinding]:
    return signature_findings(_gather(repo))


def fold_into_static_analysis(
    existing: dict | None,
    findings: list[StaticAnalysisFinding],
    tool: str,
    repo: Path | None = None,
) -> dict:
    """Append a named run to a static-analysis artefact dict.

    *repo* is optional for backwards compatibility, but supplying it is what
    lets the row record ``analysedTargets`` — and be marked undecided instead of
    clean when the corpus was empty. (#3341)
    """
    from ._sa_merge import annotate_source_coverage

    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.extend(annotate_source_coverage([asdict(build_run(tool, findings))], repo))
    data["runs"] = runs
    return data
