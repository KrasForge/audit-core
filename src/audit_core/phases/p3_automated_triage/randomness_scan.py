"""Phase 3 - Randomness and time-dependence pass.

On-chain entropy is public and proposer-influenced, so anything derived from
block data is predictable or biasable: a `block.prevrandao` / `blockhash` seed,
a `keccak256` of block data, or a modulo of it picks a "random" value an attacker
can win. Block number is not a clock either: block time is not fixed, so
`block.number` arithmetic that assumes a fixed interval drifts. Source-level
pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Sources of on-chain "entropy".
_BLOCK_SRC = (
    r"block\.timestamp|block\.number|blockhash\s*\(|block\.prevrandao|"
    r"block\.difficulty|block\.coinbase")
# prevrandao / difficulty are almost always an RNG seed on their own.
_ENTROPY_RE = re.compile(r"block\.prevrandao|block\.difficulty")
_KECCAK_ENTROPY_RE = re.compile(rf"keccak256\s*\([^;]*(?:{_BLOCK_SRC})")
_MODULO_ENTROPY_RE = re.compile(
    rf"(?:{_BLOCK_SRC})[^;]*%|%[^;{{}}]*(?:{_BLOCK_SRC})")
# A numeric multiply or divide on the same line as block.number: a per-block
# time assumption (e.g. `(block.number - start) * 12`).
_NUM_MULDIV_RE = re.compile(r"[*/]\s*\d|\d\s*[*/]")
_TIME_UNIT_RE = re.compile(r"\b\d+\s*(?:seconds|minutes|hours|days|weeks)\b")
_LINE_COMMENT_RE = re.compile(r"//.*$")


@dataclass(frozen=True)
class RandomnessIssue:
    """A randomness / time-dependence exposure."""

    shape: str      # weak-randomness | block-number-as-clock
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


def find_randomness_issues(sources: list[tuple[str, str]]) -> list[RandomnessIssue]:
    """Flag block-derived randomness and block.number used as a clock."""
    issues: list[RandomnessIssue] = []
    for path, text in sources:
        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)

            if (_ENTROPY_RE.search(line) or _KECCAK_ENTROPY_RE.search(line)
                    or _MODULO_ENTROPY_RE.search(line)):
                issues.append(RandomnessIssue(
                    "weak-randomness", path, i, line.strip()[:120],
                    "randomness derived from block data (timestamp / number / hash "
                    "/ prevrandao); it is public and proposer-influenced, so the "
                    "outcome can be predicted or biased, use a commit-reveal or VRF"))

            if "block.number" in line and (
                    _NUM_MULDIV_RE.search(line) or _TIME_UNIT_RE.search(line)):
                issues.append(RandomnessIssue(
                    "block-number-as-clock", path, i, line.strip()[:120],
                    "block.number used as a wall-clock; block time is not fixed "
                    "(it changed at the Merge and differs per chain and on L2s), so "
                    "the interval drifts, use block.timestamp for time"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "randomness-time"
_META = {
    "weak-randomness": ("high", "medium"),
    "block-number-as-clock": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_randomness_issues(sources):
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
        tool="randomness-scan", command="audit-core randomness-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
