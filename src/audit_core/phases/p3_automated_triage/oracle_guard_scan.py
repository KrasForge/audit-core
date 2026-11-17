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
guard token appears nowhere in the same file, and each shape is reported at most
once per file (the guard status is a file-level property, so N reads of the same
unguarded feed collapse to a single finding). Source-level pass, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# A Chainlink price read.
_CHAINLINK_READ = re.compile(
    r"\b(?:latestRoundData|latestAnswer|getRoundData|latestRound)\s*\(")
# The read regex also matches the interface *declaration* of the same name;
# this recognises the `function` keyword immediately before it.
_DECL_PREFIX = re.compile(r"\bfunction\s+$")
# Tokens that indicate a min / max bound comparison is present in the file.
# Matched case-insensitively with a \w* prefix/suffix (the same shape as
# oracle_scan._STALE_GUARD_RE), because the old \b-anchored case-sensitive
# alternation only recognised the four literal spellings: a contract that DID
# implement the circuit-breaker check as MIN_ANSWER / _minAnswer / maxAnswer_
# was still reported as unchecked-chainlink-bounds. Erring towards recognising a
# guard withholds a finding rather than minting a false alarm. (#2634)
_BOUND_TOKENS = re.compile(r"\w*(?:min|max)_?answer\w*", re.IGNORECASE)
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


# Shape 1 (negation-as-failure): a Chainlink read present with the required guard
# absent. File-scoped — the same negation pattern as the shared negative-space
# rules (#1990), specialised to oracle-guard predicates. (#1998)
_RULES = """
missing_bounds(F)    :- oracle_read(F), not has_bounds_guard(F).
missing_sequencer(F) :- oracle_read(F), not has_sequencer_guard(F).
"""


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
        # A `function latestRoundData()` *declaration* is not a read. Counting it
        # made a vendored interface-only file (`interfaces/AggregatorV3Interface.sol`)
        # report both shapes with no consumer anywhere, and in a file that declares
        # the interface beside its consumer it anchored the finding at the
        # interface line rather than at the read an auditor has to look at.
        reads = [m for m in _CHAINLINK_READ.finditer(text)
                 if not _DECL_PREFIX.search(text, max(0, m.start() - 64), m.start())]
        if not reads:
            continue
        # The guard checks below are file-scoped, so every read shares the same
        # verdict. Report each shape once for the file, anchored at the first
        # read site, instead of emitting an identical finding per read. The
        # read-present-but-guard-absent decision is evaluated by the rules above.
        has_bounds = bool(_BOUND_TOKENS.search(text))
        has_sequencer = bool(_SEQUENCER_TOKENS.search(text))
        first = reads[0]
        line = _line_of(text, first.start())
        snip = _snippet(text, first.start())
        engine = Datalog().add_rules(_RULES)
        engine.add_fact("oracle_read", (path,))
        if has_bounds:
            engine.add_fact("has_bounds_guard", (path,))
        if has_sequencer:
            engine.add_fact("has_sequencer_guard", (path,))
        model = engine.run()
        if model.contains("missing_bounds", (path,)):
            issues.append(OracleGuardIssue(
                "unchecked-chainlink-bounds", path, line, snip,
                "Chainlink answer used with no minAnswer / maxAnswer bound "
                "check; a feed pinned to its circuit-breaker bound returns a "
                "wrong-but-not-stale price, compare the answer against the "
                "aggregator bounds"))
        if model.contains("missing_sequencer", (path,)):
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
