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

from ._solparse import line_of, strip_noncode

# Sources of on-chain "entropy".
_BLOCK_SRC = (
    r"block\.timestamp|block\.number|blockhash\s*\(|block\.prevrandao|"
    r"block\.difficulty|block\.coinbase")
# prevrandao / difficulty are almost always an RNG seed on their own.
_ENTROPY_RE = re.compile(r"block\.prevrandao|block\.difficulty")
# Casting blockhash straight to an integer is an RNG seed on its own — the
# modulo / keccak that consumes it often sits on a *later* line (the textbook
# `uint256 rand = uint256(blockhash(block.number - 1));` then `x[rand % n]`),
# so the same-line modulo / keccak checks below never see it.
_BLOCKHASH_SEED_RE = re.compile(r"\buint\d*\s*\(\s*blockhash\s*\(")
_KECCAK_ENTROPY_RE = re.compile(rf"keccak256\s*\([^;]*(?:{_BLOCK_SRC})")
# keccak256( ... block. ... ) where the block source is not on the keccak256
# opener line — matched over the whole file (DOTALL) rather than line by line.
_KECCAK_BLOCK_ML_RE = re.compile(r"keccak256\s*\([^)]*block\.", re.DOTALL)
_MODULO_ENTROPY_RE = re.compile(
    rf"(?:{_BLOCK_SRC})[^;]*%|%[^;{{}}]*(?:{_BLOCK_SRC})")
# block.number actually taking part in a numeric multiply / divide — a per-block
# time assumption (e.g. `(block.number - start) * 12`). Requiring block.number
# to be an operand (directly, or as a parenthesised sub-expression) avoids the
# co-occurrence false positive `if (block.number > 0) return x / 4;`, where the
# `/ 4` is unrelated to block.number.
_CLOCK_MULDIV_RE = re.compile(
    r"block\.number\s*[*/]\s*\d"                    # block.number * 12
    r"|\d\s*[*/]\s*block\.number"                    # 12 / block.number
    r"|\(\s*block\.number\b[^()]*\)\s*[*/]\s*\d"     # (block.number - start) * 12
    r"|\d\s*[*/]\s*\(\s*block\.number")              # 12 * (block.number - start)
_TIME_UNIT_RE = re.compile(r"\b\d+\s*(?:seconds|minutes|hours|days|weeks)\b")

_WEAK_RATIONALE = (
    "randomness derived from block data (timestamp / number / hash / prevrandao); "
    "it is public and proposer-influenced, so the outcome can be predicted or "
    "biased, use a commit-reveal or VRF")
_CLOCK_RATIONALE = (
    "block.number used as a wall-clock; block time is not fixed (it changed at "
    "the Merge and differs per chain and on L2s), so the interval drifts, use "
    "block.timestamp for time")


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


def find_randomness_issues(sources: list[tuple[str, str]]) -> list[RandomnessIssue]:
    """Flag block-derived randomness and block.number used as a clock."""
    issues: list[RandomnessIssue] = []
    for path, text in sources:
        code = strip_noncode(text)
        lines = code.splitlines()
        weak_lines: set[int] = set()
        for i, line in enumerate(lines, 1):
            if (_ENTROPY_RE.search(line) or _BLOCKHASH_SEED_RE.search(line)
                    or _KECCAK_ENTROPY_RE.search(line)
                    or _MODULO_ENTROPY_RE.search(line)):
                issues.append(RandomnessIssue(
                    "weak-randomness", path, i, line.strip()[:120],
                    _WEAK_RATIONALE))
                weak_lines.add(i)

            if "block.number" in line and (
                    _CLOCK_MULDIV_RE.search(line) or _TIME_UNIT_RE.search(line)):
                issues.append(RandomnessIssue(
                    "block-number-as-clock", path, i, line.strip()[:120],
                    _CLOCK_RATIONALE))

        # keccak256( ... block. ... ) spanning several lines: the block source
        # is not on the keccak256 opener line, so the per-line pass above missed
        # it. Anchor the finding to the opener line, skipping lines already
        # reported as weak-randomness above.
        for m in _KECCAK_BLOCK_ML_RE.finditer(code):
            ln = line_of(code, m.start())
            if ln in weak_lines:
                continue
            issues.append(RandomnessIssue(
                "weak-randomness", path, ln, lines[ln - 1].strip()[:120],
                _WEAK_RATIONALE))
            weak_lines.add(ln)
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
