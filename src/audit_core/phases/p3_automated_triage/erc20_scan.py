"""Phase 3 - ERC20 return-value safety pass.

The single most common real-world token-integration bug: a bare
``token.transfer(...)`` / ``token.transferFrom(...)`` / ``token.approve(...)``
statement whose boolean return value is discarded. A non-standard token that
returns ``false`` on failure (rather than reverting) silently fails while the
caller assumes success. The safe forms wrap the call in ``require(...)``, assign
the result, or route through ``SafeERC20`` (a different method name).

ETH sends (``payable(x).transfer(amount)``) are structurally excluded: only a
two-argument ``transfer`` and a three-argument ``transferFrom`` are ERC20 calls.
Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import match_forward as _match_forward
from ._solparse import strip_noncode
from ._solparse import top_level_args as _top_level_args
from .account_compat_scan import is_erc721_approve_line, is_erc721_transfer_line

# The bracket walk and the named-argument-aware arity counter live in
# `_solparse` because gas_scan needs the same arity rule to tell an ETH
# stipend send from an ERC20 transfer, and its private copy of the counter
# did not get the named-argument fix (#3702) -- so the one call form this
# pass had learned to see, that one reported as a 2300-gas ETH send (#3703).

# The call itself. Anchored on the member access rather than on the whole
# statement: the receiver is recovered by walking *backwards* from the dot
# (``_receiver_start``), because a receiver can be a cast or call expression --
# ``IERC20(address(uint160(uint256(t))))`` -- whose nesting no regex can span.
# ``safeTransfer`` / ``safeTransferFrom`` do not match: the name straight after
# the dot is not one of these three. (#3702)
_CALL_RE = re.compile(r"\.\s*(?P<method>transferFrom|transfer|approve)\s*\(")

# How many top-level arguments identify each call as ERC20 (transfer(to, amount)
# is two; a one-argument transfer is an ETH send). With the receiver no longer
# restricted to an identifier chain, this arity check is the *only* thing that
# keeps ``payable(x).transfer(v)`` out -- it was always the primary guard, the
# un-spannable paren group was belt-and-braces.
_ERC20_ARITY = {"transfer": 2, "transferFrom": 3, "approve": 2}

_OPENERS = {")": "(", "]": "[", "}": "{"}


def _match_back(text: str, close_pos: int) -> int:
    """Index of the bracket opening the one at *close_pos*, or -1 if unbalanced."""
    depth = 0
    for i in range(close_pos, -1, -1):
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            depth -= 1
            if depth == 0:
                return i if text[i] == _OPENERS[text[close_pos]] else -1
    return -1


def _receiver_start(text: str, dot: int) -> int:
    """Walk back from the member-access dot at *dot* over the receiver expression
    and return its start index, or -1 if there is no well-formed receiver.

    A receiver is a postfix expression: an identifier chain (``a.b.c``), index
    expressions (``a[i]``), and call / cast groups (``IERC20(x)``, ``payable(x)``,
    ``(a + b)``), nested to any depth. The previous identifier-chain regex could
    not span a paren group, so every cast receiver -- the idiomatic way to call a
    token held as an ``address`` or ``bytes32`` -- was invisible to this pass.
    """
    j = dot
    while True:
        while j > 0 and text[j - 1].isspace():
            j -= 1
        if j == 0:
            return -1
        ch = text[j - 1]
        if ch in ")]":
            k = _match_back(text, j - 1)
            if k < 0:
                return -1
            j = k                       # step over the balanced group, keep walking
            continue
        if ch.isalnum() or ch == "_":
            k = j
            while k > 0 and (text[k - 1].isalnum() or text[k - 1] == "_"):
                k -= 1
            j = k
            if j > 0 and text[j - 1] == ".":
                j -= 1                  # member access: the chain continues
                continue
            return j
        # Anything else terminates the expression. A group we already stepped
        # over is itself a valid receiver (``(a + b).transfer(...)``); nothing
        # consumed at all is not.
        return j if j < dot else -1


def _at_statement_boundary(text: str, start: int) -> bool:
    """True when *start* begins a statement, so the call's return value is
    discarded rather than consumed. A ``require(...)`` wrapper, an assignment
    (``bool ok = ``), a ``return`` or an ``if (!...)`` guard all put a non-boundary
    character in front of the receiver."""
    j = start
    while j > 0 and text[j - 1] in " \t":
        j -= 1
    if j == 0 or text[j - 1] == "\n":
        return True                     # start of file / first token on its line
    k = start
    while k > 0 and text[k - 1].isspace():
        k -= 1
    return k > 0 and text[k - 1] in ";{}"


@dataclass(frozen=True)
class ERC20Issue:
    """An unchecked ERC20 return value."""

    shape: str      # unchecked-erc20-transfer | unchecked-erc20-approve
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


def find_erc20_issues(sources: list[tuple[str, str]]) -> list[ERC20Issue]:
    """Flag bare ERC20 calls whose boolean return value is discarded."""
    issues: list[ERC20Issue] = []
    for path, text in sources:
        # Blank comments/strings before matching so a bare call sitting inside a
        # /* ... */ block (whose newline start satisfies the (?:^|[;{}]) boundary)
        # or a string literal is not flagged. strip_noncode replaces each span with
        # same-length spaces and keeps newlines, so every offset -- and hence every
        # _line_of result -- is unchanged; a drop-in for the raw text.
        text = strip_noncode(text)
        for m in _CALL_RE.finditer(text):
            method = m.group("method")
            open_paren = m.end() - 1
            close_paren = _match_forward(text, open_paren)
            if close_paren < 0:
                continue
            # The call must be a whole statement, so nothing consumes its result.
            after = close_paren + 1
            while after < len(text) and text[after].isspace():
                after += 1
            if after >= len(text) or text[after] != ";":
                continue
            if _top_level_args(text[open_paren + 1:close_paren]) != _ERC20_ARITY[method]:
                continue  # wrong arity: an ETH send, not this ERC20 call
            recv_pos = _receiver_start(text, m.start())
            if recv_pos < 0 or not _at_statement_boundary(text, recv_pos):
                continue
            stmt = text[recv_pos:after + 1]
            # ERC721 shares transferFrom(from,to,tokenId) and approve(to,tokenId);
            # both return void, so they carry no unchecked-return concern.
            if is_erc721_transfer_line(stmt) or is_erc721_approve_line(stmt):
                continue
            snippet = " ".join(stmt.split())
            if method == "approve":
                issues.append(ERC20Issue(
                    "unchecked-erc20-approve", path, _line_of(text, recv_pos),
                    snippet, "return value of approve is discarded; a token that "
                    "returns false on failure leaves the allowance unset, check "
                    "the boolean or use SafeERC20.forceApprove"))
            else:
                issues.append(ERC20Issue(
                    "unchecked-erc20-transfer", path, _line_of(text, recv_pos),
                    snippet, f"return value of {method} is discarded; a token that "
                    "returns false on failure silently does not move funds, check "
                    "the boolean or use SafeERC20"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc20-safety"
_META = {
    "unchecked-erc20-transfer": ("medium", "medium"),
    "unchecked-erc20-approve": ("low", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_erc20_issues(sources):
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
        tool="erc20-scan", command="audit-core erc20-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
