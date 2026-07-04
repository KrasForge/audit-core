"""Phase 3 - Oracle and price-manipulation pass.

Two high-frequency, high-severity bug classes Slither does not flag: a Chainlink
answer consumed without staleness and validity checks, and a price derived from
live AMM reserves or a pool balance (flash-loan manipulable). This source-level
pass flags both.

This file adds the stale-Chainlink detector.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_LATEST_ROUND_RE = re.compile(r"\blatestRoundData\s*\(")
# The fields / checks that make a Chainlink read safe.
_STALE_GUARD_RE = re.compile(
    r"updatedAt|answeredInRound|heartbeat|staleness|sequencerUptime", re.IGNORECASE)
_POSITIVE_ANSWER_RE = re.compile(
    r"require\s*\([^;]*\b(?:answer|price|latestAnswer|roundData)\w*\s*>\s*0|"
    r"require\s*\([^;]*\b\w*(?:answer|price)\w*\s*>=?\s*1")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class OracleIssue:
    """An oracle-safety exposure."""

    shape: str      # stale-oracle | spot-price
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1], text.count("\n", 0, m.start()) + 1))
    return out


def find_stale_oracle(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag a Chainlink latestRoundData read with no staleness / validity checks."""
    issues: list[OracleIssue] = []
    for path, text in sources:
        for name, body, line in _func_bodies(text):
            if not _LATEST_ROUND_RE.search(body):
                continue
            guarded = bool(_STALE_GUARD_RE.search(body)) and bool(
                _POSITIVE_ANSWER_RE.search(body))
            if guarded:
                continue
            issues.append(OracleIssue(
                "stale-oracle", path, line, f"function {name}",
                "Chainlink latestRoundData consumed without staleness (updatedAt / "
                "answeredInRound) and positive-answer checks; a stale or negative "
                "price is used",
            ))
    return issues


# -- spot-price manipulation -------------------------------------------------

_SPOT_RE = re.compile(r"\.getReserves\s*\(")
_TWAP_GUARD_RE = re.compile(
    r"consult|twap|cumulativelast|price0cumulative|price1cumulative|observe|"
    r"latestRoundData", re.IGNORECASE)
_PRICE_NAME_RE = re.compile(r"price|rate|quote|value|worth", re.IGNORECASE)


def find_spot_price(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag a price derived from live AMM reserves or pool balances, no TWAP."""
    issues: list[OracleIssue] = []
    for path, text in sources:
        for name, body, line in _func_bodies(text):
            if _TWAP_GUARD_RE.search(body):
                continue
            if _SPOT_RE.search(body):
                issues.append(OracleIssue(
                    "spot-price", path, line, f"function {name}",
                    "price derived from live getReserves without a TWAP or external "
                    "oracle; flash-loan manipulable",
                ))
            elif (_PRICE_NAME_RE.search(name) and body.count("balanceOf(") >= 2
                  and "/" in body):
                issues.append(OracleIssue(
                    "spot-price", path, line, f"function {name}",
                    "price derived from live pool balances without a TWAP or "
                    "external oracle; flash-loan manipulable",
                ))
    return issues


def find_oracle_issues(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Both oracle detectors combined."""
    return find_stale_oracle(sources) + find_spot_price(sources)


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "oracle-manipulation"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_oracle_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="high", file=issue.file, line=issue.line,
            description=f"[{_DASP}] {issue.rationale}", confidence="medium"))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="oracle-scan", command="audit-core oracle-scan",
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
