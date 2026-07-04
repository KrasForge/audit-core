"""Phase 3 - Denial-of-service and griefing pass.

Two high-frequency availability bugs: a loop bound by a state array that any
user can grow (iteration cost climbs until the flow is gas-bricked) and an
external transfer or call inside a loop (push-payment DoS: one reverting or
gas-heavy recipient bricks the batch for everyone). Source-level pass, folds
into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_LOOP_RE = re.compile(r"\b(for|while)\b\s*\(")
# `Type[] name;` at statement end: state-array declarations. A local with a
# `memory` / `calldata` / `storage` location keyword sits between `]` and the
# name and so is excluded, as are `calldata` parameters.
_STATE_ARRAY_RE = re.compile(
    r"\b(?:address|uint\d*|int\d*|bool|bytes\d*|string|[A-Z]\w*)"
    r"\s*\[\s*\]\s*(?:public|private|internal)?\s*(\w+)\s*;")
_LENGTH_REF_RE = re.compile(r"(\w+)\s*\.\s*length\b")
# External value movement / low-level call inside a loop body.
_CALL_RE = re.compile(
    r"\.\s*(?:transfer|transferFrom|send|call|safeTransfer|safeTransferFrom)\s*"
    r"(?:\{[^}]*\})?\s*\(")


@dataclass(frozen=True)
class DosIssue:
    """A denial-of-service / griefing exposure."""

    shape: str      # unbounded-loop | call-in-loop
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


def _match_block(text: str, open_pos: int, opener: str, closer: str) -> int:
    """Return the index of the balanced closer for the opener at open_pos."""
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _loops(text: str) -> list[tuple[str, str, int, int, int]]:
    """Return (keyword, header, body_start, body_end, line) for each loop."""
    out: list[tuple[str, str, int, int, int]] = []
    for m in _LOOP_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match_block(text, paren, "(", ")")
        header = text[paren:close + 1]
        k = close + 1
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        if k < len(text) and text[k] == "{":
            end = _match_block(text, k, "{", "}")
        else:
            semi = text.find(";", k)
            end = semi if semi != -1 else len(text) - 1
        out.append((m.group(1), header, k, end, _line_of(text, m.start())))
    return out


def find_dos_issues(sources: list[tuple[str, str]]) -> list[DosIssue]:
    """Flag unbounded state-array loops and external calls inside loops."""
    issues: list[DosIssue] = []
    for path, text in sources:
        state_arrays = set(_STATE_ARRAY_RE.findall(text))
        loops = _loops(text)

        for _kw, header, _bs, _be, line in loops:
            for name in _LENGTH_REF_RE.findall(header):
                if name in state_arrays:
                    issues.append(DosIssue(
                        "unbounded-loop", path, line, f"{name}.length",
                        f"loop bound by state array {name}.length; any caller that "
                        "grows the array raises iteration cost until the flow runs "
                        "out of gas"))
                    break

        # A call is reported once per call-site even when several loops nest
        # around it: check each call position against every loop body span.
        for cm in _CALL_RE.finditer(text):
            for _kw, _header, bs, be, _line in loops:
                if bs <= cm.start() <= be:
                    issues.append(DosIssue(
                        "call-in-loop", path, _line_of(text, cm.start()),
                        cm.group(0).strip(), "external transfer or call inside a "
                        "loop; one reverting or gas-heavy recipient bricks the whole "
                        "batch (push-payment DoS), use the pull-payment pattern"))
                    break
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "DASP-6 Denial of Service"
_META = {
    "unbounded-loop": ("high", "medium"),
    "call-in-loop": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_dos_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_DASP}] {issue.rationale}", confidence=conf))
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
        tool="dos-scan", command="audit-core dos-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
