"""Phase 3 - Balance-assumption and forced-ether pass.

A contract cannot stop ether arriving: ``selfdestruct`` forces a transfer with no
code run, a block-reward or a pre-computed address can seed a balance before
deployment, and any token holder can ``transfer`` a donation. Code that trusts
``address(this).balance`` (or a ``balanceOf`` reading) as an accounting figure is
therefore manipulable. Two shapes:

- an accounting comparison or arithmetic on ``address(this).balance``, and
- a strict ``==`` / ``!=`` equality against a live balance,

both broken by a forced send or a donation. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

# ``address(this).balance`` and a ``.balanceOf(...)`` reading.
_SELF_BAL = r"address\s*\(\s*this\s*\)\s*\.\s*balance"
# ``.balanceOf(...)`` tolerating one level of nested parens, so the common
# ``balanceOf(address(this))`` reading is captured whole.
_BALANCE_OF = r"\.\s*balanceOf\s*\((?:[^()]|\([^()]*\))*\)"

# A strict equality against a live balance on either side (``==`` / ``!=``). The
# ``[=!]=`` class matches only ``==`` and ``!=``; a lone ``=`` (assignment) and
# the inequalities ``<=`` / ``>=`` do not match here.
_STRICT_RE = re.compile(
    rf"(?:{_SELF_BAL}|{_BALANCE_OF})\s*[=!]="
    rf"|[=!]=\s*(?:{_SELF_BAL}|{_BALANCE_OF})")

# ``address(this).balance`` adjacent to an inequality (``<`` ``>`` ``<=`` ``>=``)
# or an arithmetic operator, i.e. used as an accounting quantity rather than
# merely swept or returned.
_ACCT_RE = re.compile(
    rf"{_SELF_BAL}\s*(?:[<>]=?|[-+*/])"
    rf"|(?:[<>]=?|[-+*/])\s*{_SELF_BAL}")


@dataclass(frozen=True)
class BalanceIssue:
    """A trusted-balance assumption."""

    shape: str      # self-balance-accounting | strict-balance-equality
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


def find_balance_issues(sources: list[tuple[str, str]]) -> list[BalanceIssue]:
    """Flag balances trusted in equality checks or accounting arithmetic."""
    issues: list[BalanceIssue] = []
    for path, text in sources:
        for lineno, line in enumerate(strip_noncode(text).splitlines(), start=1):
            if _STRICT_RE.search(line):
                issues.append(BalanceIssue(
                    "strict-balance-equality", path, lineno, line.strip(),
                    "strict equality against a live balance; a single forced send "
                    "or token donation changes the balance and breaks the exact "
                    "match, use a >= / <= bound over internally tracked amounts"))
            elif _ACCT_RE.search(line):
                issues.append(BalanceIssue(
                    "self-balance-accounting", path, lineno, line.strip(),
                    "address(this).balance trusted as an accounting figure; ether "
                    "can be force-sent (selfdestruct, block reward, pre-funded "
                    "address), so track credited amounts in state instead"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "balance-safety"
_META = {
    "self-balance-accounting": ("medium", "medium"),
    "strict-balance-equality": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_balance_issues(sources):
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
        tool="balance-scan", command="audit-core balance-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
