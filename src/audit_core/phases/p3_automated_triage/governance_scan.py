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
# internal/private visibility marks a helper rather than a reachable entry point.
_INTERNAL_VIS_RE = re.compile(r"\b(?:internal|private)\b")
# `balanceOf(address(this))` reads the contract's *own* balance — a treasury /
# quorum / accounting read, never the per-voter weight this shape is about, so it
# is not evidence of flash-loanable voting power (#2804).
_SELF_ARG_RE = re.compile(r"\A\s*(?:address\s*\(\s*this\s*\)|this)\s*\Z")
# What makes a balance read *voting weight*: it is assigned into a weight / vote
# tally, or handed to a vote-counting call on the same statement (#2804).
_WEIGHT_SINK_RE = re.compile(r"weight|votes?\b|votingPower|\bpower\b", re.IGNORECASE)
_VOTE_SINK_CALL_RE = re.compile(r"\b_?(?:cast|count|record|add|tally)\w*[Vv]ote\w*\s*\(")
# An assignment operator (`=`, `+=`, `|=`, `<<=`, …) — the `(?<![=!<>])` /
# `(?![=>])` guards exclude the `==` / `!=` / `<=` / `>=` comparisons and the `=>`
# of a mapping type, none of which move a value into a sink.
_ASSIGN_RE = re.compile(r"(?<![=!<>])(?:[-+*/%|&^]|<<|>>)?=(?![=>])")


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


def _skip_balanced(text: str, open_idx: int) -> int:
    """Index just past the ``)`` matching the ``(`` at *open_idx* (-1 if none)."""
    depth = 0
    for j in range(open_idx, len(text)):
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


def _is_internal(header: str) -> bool:
    """True when the function header declares ``internal``/``private`` visibility.

    Defaults to False (treat as a reachable entry point) for a header with no
    visibility keyword, so behaviour is unchanged for anything unclassifiable.
    """
    return bool(_INTERNAL_VIS_RE.search(header))


def _statement(body: str, pos: int) -> tuple[str, int]:
    """The statement containing offset *pos*, and *pos* relative to its start.

    Delimited by the nearest preceding ``;``/``{``/``}`` and the next ``;`` — good
    enough to tell what a single expression's value flows into.
    """
    start = max(body.rfind(c, 0, pos) for c in ";{}") + 1
    end = body.find(";", pos)
    return body[start:end if end != -1 else len(body)], pos - start


def _reads_live_weight(body: str, *, require_flow: bool) -> bool:
    """True when a ``balanceOf(...)`` in *body* reads a voter's live voting weight.

    ``balanceOf(address(this))`` never qualifies: the contract's own balance is
    not an attacker-controllable per-voter weight. When *require_flow* is set —
    the function's own name says nothing about voting, so the only governance
    signal was a ``proposalId``/``weight`` token somewhere in the body — the read
    must additionally flow into a weight/vote sink on its own statement. A
    treasury payout that happens to read a balance in a function taking a
    `proposalId` is not voting weight, and reporting it costs an auditor as much
    as missing a bug (#2804).
    """
    for m in _BALANCE_RE.finditer(body):
        end = _skip_balanced(body, m.end() - 1)
        if end == -1:  # unbalanced parens (truncated source): can't judge, skip
            continue
        if _SELF_ARG_RE.match(body[m.end():end - 1]):
            continue
        if not require_flow:
            return True
        stmt, off = _statement(body, m.start())
        assigns = list(_ASSIGN_RE.finditer(stmt[:off]))
        if assigns and _WEIGHT_SINK_RE.search(stmt[:assigns[-1].start()]):
            return True
        if _VOTE_SINK_CALL_RE.search(stmt):
            return True
    return False


def _func_bodies(text: str) -> list[tuple[str, str, int, str]]:
    """``(name, body, 1-based line, header)`` for each function definition.

    ``header`` is the text between the parameter-list ``(`` and the body ``{`` —
    it carries the visibility clause, so a caller can tell a reachable entry point
    from an internal helper whose guard lives in its caller.
    """
    out: list[tuple[str, str, int, str]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        header = text[m.end():brace]
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append(
            (m.group(1), text[brace:j + 1], text.count("\n", 0, m.start()) + 1, header))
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

        # Whether *anything* in the file marks a proposal executed — the guard for
        # an internal helper lives in the caller, not in the helper (#2562).
        file_marks_executed = bool(_EXECUTED_WRITE_RE.search(text))

        for name, body, line, header in _func_bodies(text):
            # 1. live-balance voting power. The past-snapshot check is scoped to *this
            # function's* body: a snapshot read elsewhere in the file must not clear a
            # sibling function that reads a live balanceOf for voting weight.
            # A vote-named function (castVote / getVotes / …) reads weight by
            # definition; anything else has to show the balance actually flowing into
            # a weight/vote sink before this fires (#2804).
            votes_by_name = bool(_VOTE_NAME_RE.search(name))
            if (not _SNAPSHOT_RE.search(body)
                    and (votes_by_name or _VOTE_BODY_RE.search(body))
                    and _reads_live_weight(body, require_flow=not votes_by_name)):
                issues.append(GovernanceIssue(
                    "live-balance-voting", path, line, f"function {name}",
                    "voting weight read from a live balanceOf with no past-snapshot; "
                    "an attacker can flash-loan the token, vote, and repay in one "
                    "transaction, use getPastVotes at the proposal snapshot"))

            # 2. proposal execution with no executed-flag write. Require an actual
            # write to the executed flag; the OZ `ProposalExecuted` event name (or any
            # comment) is not a guard, so it no longer suppresses a genuinely
            # double-executable path. *Where* that write has to be depends on
            # reachability: an internal/private helper is unreachable except through
            # its caller, and that is where the flag is set — OZ Governor v5 writes
            # `_proposals[id].executed = true` in the public `execute` and then calls
            # `_executeOperations`, which owns the low-level call loop. Scoping the
            # guard to such a helper's own body flagged every standard v5 governor, so
            # for a helper the write is looked for file-wide and only a file that never
            # marks a proposal executed is reported (#2562).
            if _EXEC_NAME_RE.match(name) and _LOWLEVEL_CALL_RE.search(body):
                guarded = (file_marks_executed if _is_internal(header)
                           else bool(_EXECUTED_WRITE_RE.search(body)))
                if guarded:
                    continue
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
