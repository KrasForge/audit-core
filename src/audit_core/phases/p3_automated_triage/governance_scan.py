"""Phase 3 - Governance and flash-loan pass.

On-chain governance has two cheap, high-impact bugs: voting weight read from a
live `balanceOf` instead of a past snapshot (an attacker flash-loans the token,
votes, and repays in one transaction), and an `execute` path that runs a
proposal's actions without marking it executed (the same proposal runs twice).
Scoped to governance-like files, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_GOV_RE = re.compile(r"\bproposal\b|\bProposal\b|castVote|Governor|governor")
_BALANCE_RE = re.compile(r"\bbalanceOf\s*\(")
_SNAPSHOT_RE = re.compile(
    r"getPastVotes|getPriorVotes|getPastTotalSupply|getPastBalance|"
    r"\bcheckpoints?\b|getVotesAt|snapshot\s*\(|balanceOfAt")
_VOTE_NAME_RE = re.compile(
    r"(?:cast)?[Vv]ote|getVotes|votingPower|_?countVote|_getVotes|weight",
    re.IGNORECASE)
_VOTE_BODY_RE = re.compile(r"proposalId|\bsupport\b|\bweight\b|\bvotes\b", re.IGNORECASE)
_EXEC_NAME_RE = re.compile(r"^_?execute", re.IGNORECASE)
_LOWLEVEL_CALL_RE = re.compile(r"\.\s*(?:call|delegatecall)\s*[({]")
# An actual *write* to an `executed` flag (`executed = true`, `p.executed = true`,
# `proposals[id].executed = true`) — the only thing that guards against re-running a
# proposal. A negative lookahead excludes the `==` comparison (a read/guard), and the
# `\bexecuted\b` boundary means the near-universal OZ `ProposalExecuted` event name
# (or a doc-comment mentioning "executed") is not mistaken for the guard.
_EXECUTED_WRITE_RE = re.compile(r"\bexecuted\b\s*=(?!=)", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class GovernanceIssue:
    """A governance / flash-loan exposure."""

    shape: str      # live-balance-voting | proposal-double-execution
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


def find_governance_issues(sources: list[tuple[str, str]]) -> list[GovernanceIssue]:
    """Flag live-balance voting and unguarded proposal execution."""
    issues: list[GovernanceIssue] = []
    for path, raw in sources:
        # Blank comments / string literals (byte offsets and line numbers preserved)
        # so a `proposal` / `balanceOf` mention in a comment or string can't trip the
        # scope / detector regexes, and an "already executed" doc-comment can't
        # masquerade as an executed-flag write.
        text = strip_noncode(raw)
        if not _GOV_RE.search(text):
            continue

        for name, body, line in _func_bodies(text):
            # 1. live-balance voting power. The past-snapshot check is scoped to *this
            # function's* body: a snapshot read elsewhere in the file must not clear a
            # sibling function that reads a live balanceOf for voting weight.
            if (not _SNAPSHOT_RE.search(body) and _BALANCE_RE.search(body)
                    and (_VOTE_NAME_RE.search(name) or _VOTE_BODY_RE.search(body))):
                issues.append(GovernanceIssue(
                    "live-balance-voting", path, line, f"function {name}",
                    "voting weight read from a live balanceOf with no past-snapshot; "
                    "an attacker can flash-loan the token, vote, and repay in one "
                    "transaction, use getPastVotes at the proposal snapshot"))

            # 2. proposal execution with no executed-flag write. Require an actual
            # write to the executed flag in this function's body; the OZ
            # `ProposalExecuted` event name (or any comment) is not a guard, so it no
            # longer suppresses a genuinely double-executable path.
            if (_EXEC_NAME_RE.match(name) and _LOWLEVEL_CALL_RE.search(body)
                    and not _EXECUTED_WRITE_RE.search(body)):
                issues.append(GovernanceIssue(
                    "proposal-double-execution", path, line, f"function {name}",
                    "runs proposal actions with a low-level call but never marks the "
                    "proposal executed; the same proposal can be executed again, mark "
                    "it executed before running its actions"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "governance"
_META = {
    "live-balance-voting": ("high", "medium"),
    "proposal-double-execution": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_governance_issues(sources):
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
        tool="governance-scan", command="audit-core governance-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
