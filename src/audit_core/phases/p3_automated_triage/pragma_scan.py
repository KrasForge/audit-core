"""Phase 3 - Compiler and pragma pass.

Two build-configuration risks: a floating pragma that lets the contract compile
under an unintended compiler version, and a pre-0.8 pragma that lacks built-in
overflow checks. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_CARET_RE = re.compile(r"\^")
_GT_RE = re.compile(r">")
_LT_RE = re.compile(r"<")
_OUTDATED_RE = re.compile(r"0\s*\.\s*[0-7]\s*\.")


@dataclass(frozen=True)
class PragmaIssue:
    """A compiler / pragma exposure."""

    shape: str      # floating-pragma | outdated-pragma
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _is_floating(constraint: str) -> bool:
    # A caret floats within the minor version; an unbounded >= / > floats above.
    if _CARET_RE.search(constraint):
        return True
    return bool(_GT_RE.search(constraint) and not _LT_RE.search(constraint))


def find_pragma_issues(sources: list[tuple[str, str]]) -> list[PragmaIssue]:
    """Flag floating and outdated solidity pragmas."""
    issues: list[PragmaIssue] = []
    for path, text in sources:
        for m in _PRAGMA_RE.finditer(text):
            constraint = m.group(1).strip()
            line = _line_of(text, m.start())
            if _is_floating(constraint):
                issues.append(PragmaIssue(
                    "floating-pragma", path, line, m.group(0).strip()[:80],
                    "floating pragma; the contract can compile under an unintended "
                    "compiler version, lock it to the version you tested"))
            if _OUTDATED_RE.search(constraint):
                issues.append(PragmaIssue(
                    "outdated-pragma", path, line, m.group(0).strip()[:80],
                    "pre-0.8 compiler allowed; arithmetic has no built-in overflow "
                    "checks, use 0.8.x or SafeMath below it"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "compiler-safety"
_META = {
    "floating-pragma": ("low", "high"),
    "outdated-pragma": ("medium", "high"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_pragma_issues(sources):
        sev, conf = _META.get(issue.shape, ("low", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="pragma-scan", command="audit-core pragma-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
