"""Phase 3 - Gas-parameter and gas-dependence pass.

Two ways gas leaks into a contract's correctness:

- a low-level call that forwards a hardcoded gas literal (``call{gas: 100000}``
  or the legacy ``.gas(100000)``). A baked-in gas amount breaks the callee after
  an opcode gas-cost repricing, exactly like the fixed 2300 stipend on
  ``transfer`` / ``send`` but for an explicit call.
- a ``gasleft()`` reading used in a comparison that gates control flow. The
  caller sets the supplied gas precisely, so the branch is attacker-controlled,
  and it interacts with the 63/64 gas-forwarding rule.

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# A hardcoded gas amount forwarded to a low-level call: modern brace form on
# call / staticcall / delegatecall, and the legacy `.gas(N)` modifier. Only a
# numeric literal is matched; `gas: gasleft()` or `gas: minGas` is not.
_BRACE_GAS_RE = re.compile(
    r"\.\s*(?:call|delegatecall|staticcall)\s*\{[^}]*\bgas\s*:\s*(\d[\d_]*)")
_LEGACY_GAS_RE = re.compile(r"\.\s*gas\s*\(\s*(\d[\d_]*)\s*\)")

# `gasleft()` next to a comparison operator (`< <= > >= == !=`), on either side.
# A lone `=` (assignment, a plain gas measurement) is excluded.
_CMP = r"(?:<=?|>=?|==|!=)"
_GASLEFT_CMP_RE = re.compile(
    rf"gasleft\s*\(\s*\)\s*{_CMP}"
    rf"|{_CMP}\s*gasleft\s*\(\s*\)")


@dataclass(frozen=True)
class GasParamIssue:
    """A hardcoded gas amount or a gas-dependent branch."""

    shape: str      # hardcoded-call-gas | gasleft-branch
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


def find_gasparam_issues(sources: list[tuple[str, str]]) -> list[GasParamIssue]:
    """Flag hardcoded call-gas literals and gas-dependent branches."""
    issues: list[GasParamIssue] = []
    for path, text in sources:
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _BRACE_GAS_RE.search(line) or _LEGACY_GAS_RE.search(line):
                issues.append(GasParamIssue(
                    "hardcoded-call-gas", path, lineno, line.strip(),
                    "a hardcoded gas amount forwarded to a low-level call breaks "
                    "the callee after an opcode gas-cost repricing; forward all "
                    "remaining gas or make the limit configurable"))
            if _GASLEFT_CMP_RE.search(line):
                issues.append(GasParamIssue(
                    "gasleft-branch", path, lineno, line.strip(),
                    "gasleft() gates control flow; the caller sets the supplied "
                    "gas precisely, so the branch is attacker-controlled and "
                    "interacts with the 63/64 forwarding rule"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "gas-parameter"
_META = {
    "hardcoded-call-gas": ("medium", "medium"),
    "gasleft-branch": ("low", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_gasparam_issues(sources):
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
        tool="gasparam-scan", command="audit-core gasparam-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
