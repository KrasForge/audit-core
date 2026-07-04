"""Phase 3 - Gas and griefing-depth pass.

Two gas-shaped bugs: an ETH send through the fixed 2300-gas stipend
(`address.transfer` / `address.send`), which stopped working for many
smart-contract recipients after the gas-cost repricings, and a low-level call
whose returned bytes are copied into memory, which a callee can inflate to grief
the caller. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_STIPEND_RE = re.compile(r"\.\s*(transfer|send)\s*\(")
# A low-level call whose returndata is captured into a bytes memory variable.
_RETURNDATA_RE = re.compile(r"bytes\s+memory\s+\w+\s*\)?\s*=[^;]*\.\s*call")
_LINE_COMMENT_RE = re.compile(r"//.*$")


@dataclass(frozen=True)
class GasIssue:
    """A gas / griefing exposure."""

    shape: str      # fixed-gas-stipend | unbounded-returndata-copy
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


def _strip_comment(line: str) -> str:
    return _LINE_COMMENT_RE.sub("", line)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _match_paren(text: str, open_pos: int) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _arg_count(args: str) -> int:
    """Number of top-level arguments in a call argument string."""
    if not args.strip():
        return 0
    depth, n = 0, 1
    for c in args:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            n += 1
    return n


def find_gas_issues(sources: list[tuple[str, str]]) -> list[GasIssue]:
    """Flag fixed-gas-stipend sends and unbounded returndata copies."""
    issues: list[GasIssue] = []
    for path, text in sources:
        # 1. Fixed 2300-gas stipend ETH send: single-argument transfer/send.
        for m in _STIPEND_RE.finditer(text):
            paren = text.find("(", m.end() - 1)
            close = _match_paren(text, paren)
            if _arg_count(text[paren + 1:close]) != 1:
                continue  # two-arg ERC20 transfer, not an ETH stipend send
            issues.append(GasIssue(
                "fixed-gas-stipend", path, _line_of(text, m.start()),
                m.group(0).strip(), f"ETH sent with .{m.group(1)} forwards a fixed "
                "2300 gas; a smart-contract recipient can no longer receive after "
                "the gas repricings, use a checked call{value} with the pull pattern"))

        # 2. Unbounded returndata copy from a low-level call (per line).
        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)
            if _RETURNDATA_RE.search(line):
                issues.append(GasIssue(
                    "unbounded-returndata-copy", path, i, line.strip()[:120],
                    "returndata from a low-level call is copied into memory; a "
                    "callee can return huge data to inflate the copy and grief the "
                    "caller, bound the returndata or use excessivelySafeCall"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "gas-griefing"
_META = {
    "fixed-gas-stipend": ("medium", "medium"),
    "unbounded-returndata-copy": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_gas_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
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
        tool="gas-scan", command="audit-core gas-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
