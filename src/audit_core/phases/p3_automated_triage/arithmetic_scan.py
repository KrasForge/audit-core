"""Phase 3 - Arithmetic and precision-safety pass.

Silent value loss that Slither does not flag. This file adds the unsafe-downcast
detector: a narrowing integer cast (uintN / intN with N < 256) truncates the high
bits without reverting, a frequent source of accounting and packing bugs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# A narrowing cast uintN(<ident...>) / intN(<ident...>) of a non-literal value.
# The operand must start with a letter/underscore so uint8(1) and constants are
# not flagged. The SafeCast form .toUintN( has a capital U and does not match.
_DOWNCAST_RE = re.compile(r"\b(u?int)(\d{1,3})\s*\(\s*([A-Za-z_])")
_LINE_COMMENT_RE = re.compile(r"//.*$")


@dataclass(frozen=True)
class ArithmeticIssue:
    """An arithmetic / precision-safety exposure."""

    shape: str      # unsafe-downcast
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


def find_unsafe_downcast(sources: list[tuple[str, str]]) -> list[ArithmeticIssue]:
    """Flag narrowing integer casts that silently truncate."""
    issues: list[ArithmeticIssue] = []
    for path, text in sources:
        for i, raw in enumerate(text.splitlines(), 1):
            line = _LINE_COMMENT_RE.sub("", raw)
            if line.lstrip().startswith(("import", "pragma")):
                continue
            for m in _DOWNCAST_RE.finditer(line):
                width = int(m.group(2))
                if not 0 < width < 256:
                    continue
                issues.append(ArithmeticIssue(
                    "unsafe-downcast", path, i, line.strip()[:120],
                    f"narrowing cast to {m.group(1)}{width} truncates the high "
                    "bits without reverting; use SafeCast",
                ))
    return issues


def find_arithmetic_issues(sources: list[tuple[str, str]]) -> list[ArithmeticIssue]:
    return find_unsafe_downcast(sources)


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "DASP-3 Arithmetic"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_arithmetic_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_DASP}] {issue.rationale}",
            confidence="medium"))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="arithmetic-scan", command="audit-core arithmetic-scan",
        pathFilters=[], findings=findings)


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
