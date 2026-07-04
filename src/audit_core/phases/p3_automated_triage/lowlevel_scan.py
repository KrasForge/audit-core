"""Phase 3 - Low-level call safety pass.

Raw address calls carry two high-frequency bugs: a `.call` / `.delegatecall` /
`.staticcall` / `.send` whose boolean success is discarded (a failed call is
silently ignored), and a `.call` / `.staticcall` to a caller-controlled target
(the contract can be made to call any address as itself). Source-level pass,
folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_LOWLEVEL_RE = re.compile(r"\.(?:call|delegatecall|staticcall|send)\s*[({]")
_TARGET_CALL_RE = re.compile(r"\.(?:call|staticcall)\s*[({]")
# The success return is captured or checked on this line.
_CONSUMED_RE = re.compile(
    r"\brequire\s*\(|\bassert\s*\(|\bif\b|\bbool\b|\breturn\b|=(?![=])")
_LINE_COMMENT_RE = re.compile(r"//.*$")
_IDENT_TAIL_RE = re.compile(r"(\w+)\s*$")


@dataclass(frozen=True)
class LowLevelIssue:
    """A low-level call-safety exposure."""

    shape: str      # unchecked-call | arbitrary-call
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


@dataclass(frozen=True)
class _Func:
    params: frozenset[str]
    body: str
    start: int      # char offset of the function keyword


def _strip_comment(line: str) -> str:
    return _LINE_COMMENT_RE.sub("", line)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _match(text: str, open_pos: int, opener: str, closer: str) -> int:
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


def _param_names(params: str) -> frozenset[str]:
    names: set[str] = set()
    for part in params.split(","):
        m = _IDENT_TAIL_RE.search(part.strip())
        if m:
            names.add(m.group(1))
    return frozenset(names)


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match(text, paren, "(", ")")
        brace = text.find("{", close)
        semi = text.find(";", close)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = _match(text, brace, "{", "}")
        funcs.append(_Func(
            _param_names(text[paren + 1:close]), text[brace:end + 1], m.start()))
    return funcs


def _receiver(body: str, dot_pos: int) -> str:
    """Resolve the receiver identifier of a `<recv>.call(...)`."""
    j = dot_pos - 1
    while j >= 0 and body[j] in " \t\r\n":
        j -= 1
    if j >= 0 and body[j] == ")":
        depth, k = 0, j
        while k >= 0:
            if body[k] == ")":
                depth += 1
            elif body[k] == "(":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        inner = body[k + 1:j].strip()          # e.g. `to` in address(to)
        m = _IDENT_TAIL_RE.search(inner)
        return m.group(1) if m else ""
    m = _IDENT_TAIL_RE.search(body[:j + 1])
    return m.group(1) if m else ""


def find_lowlevel_issues(sources: list[tuple[str, str]]) -> list[LowLevelIssue]:
    """Flag unchecked low-level calls and calls to caller-controlled targets."""
    issues: list[LowLevelIssue] = []
    for path, text in sources:
        # 1. Unchecked return (per line).
        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)
            if _LOWLEVEL_RE.search(line) and not _CONSUMED_RE.search(line):
                issues.append(LowLevelIssue(
                    "unchecked-call", path, i, line.strip()[:120],
                    "low-level call success value is discarded; a failed call is "
                    "silently ignored, capture and check the returned bool"))

        # 2. Call to a caller-controlled target (per function).
        for f in _functions(text):
            if not f.params:
                continue
            for m in _TARGET_CALL_RE.finditer(f.body):
                recv = _receiver(f.body, m.start())
                if recv and recv in f.params:
                    issues.append(LowLevelIssue(
                        "arbitrary-call", path,
                        _line_of(text, f.start) + f.body.count("\n", 0, m.start()),
                        m.group(0).strip(),
                        f"low-level call to a caller-controlled target ({recv}); the "
                        "contract can be made to call any address as itself, "
                        "allow-list the target or use a typed interface"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_META = {
    "unchecked-call": ("medium", "high", "DASP-4 Unchecked return values"),
    "arbitrary-call": ("high", "medium", "low-level-call"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_lowlevel_issues(sources):
        sev, conf, tag = _META.get(issue.shape, ("medium", "medium", "low-level-call"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{tag}] {issue.rationale}", confidence=conf))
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
        tool="lowlevel-scan", command="audit-core lowlevel-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
