"""Phase 3 - Oracle answer-validation pass.

The oracle pass already flags a stale feed and a raw spot-price read. This pass
covers the two validations it does not:

- a Chainlink answer consumed without a min / max bound check. When a feed's
  price moves past the aggregator's ``minAnswer`` / ``maxAnswer`` circuit-breaker
  bound, the feed keeps returning the bound value, which is wrong but not stale,
  so a staleness-only check still trusts it.
- a Chainlink read with no sequencer-uptime feed. On an L2, a price consumed
  while the sequencer is down (or inside its grace period) is unreliable.

Both are file-scoped heuristics: a read site is flagged when the corresponding
guard token appears nowhere in the same file. Source-level pass, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# A Chainlink price read.
_CHAINLINK_READ = re.compile(
    r"\b(?:latestRoundData|latestAnswer|getRoundData|latestRound)\s*\(")
# Tokens that indicate a min / max bound comparison is present in the file.
_BOUND_TOKENS = re.compile(r"\b(?:minAnswer|maxAnswer|min_answer|max_answer)\b")
# Tokens that indicate a sequencer-uptime feed is consulted in the file.
_SEQUENCER_TOKENS = re.compile(
    r"sequencer|uptimeFeed|gracePeriod|grace_period", re.IGNORECASE)


@dataclass(frozen=True)
class OracleGuardIssue:
    """A missing Chainlink answer validation."""

    shape: str      # unchecked-chainlink-bounds | missing-sequencer-uptime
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


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:120]


def find_oracle_guard_issues(
    sources: list[tuple[str, str]],
) -> list[OracleGuardIssue]:
    """Flag Chainlink reads missing a bound check or a sequencer-uptime feed."""
    issues: list[OracleGuardIssue] = []
    for path, text in sources:
        # Strip comments and string literals before matching (every sibling
        # scanner does this via _solparse). Without it a guard token in a comment
        # ("// TODO: add a minAnswer/sequencer check") suppresses a real finding,
        # and a latestRoundData() mentioned in a string literal mints a phantom
        # one. strip_noncode blanks noncode while preserving offsets, so the
        # line/snippet lookups below stay correct.
        text = strip_noncode(text)
        reads = list(_CHAINLINK_READ.finditer(text))
        if not reads:
            continue
        has_bounds = bool(_BOUND_TOKENS.search(text))
        has_sequencer = bool(_SEQUENCER_TOKENS.search(text))
        for m in reads:
            line = _line_of(text, m.start())
            snip = _snippet(text, m.start())
            if not has_bounds:
                issues.append(OracleGuardIssue(
                    "unchecked-chainlink-bounds", path, line, snip,
                    "Chainlink answer used with no minAnswer / maxAnswer bound "
                    "check; a feed pinned to its circuit-breaker bound returns a "
                    "wrong-but-not-stale price, compare the answer against the "
                    "aggregator bounds"))
            if not has_sequencer:
                issues.append(OracleGuardIssue(
                    "missing-sequencer-uptime", path, line, snip,
                    "Chainlink read with no sequencer-uptime feed; on an L2 a "
                    "price read during sequencer downtime or its grace period is "
                    "unreliable, check the L2 sequencer feed before using the "
                    "answer"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "oracle-validation"
_META = {
    "unchecked-chainlink-bounds": ("medium", "medium"),
    "missing-sequencer-uptime": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_oracle_guard_issues(sources):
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
        tool="oracle-guard-scan", command="audit-core oracle-guard-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
