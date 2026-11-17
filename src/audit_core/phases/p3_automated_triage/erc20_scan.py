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
from ._solparse import strip_noncode
from .account_compat_scan import is_erc721_approve_line, is_erc721_transfer_line

# A bare statement whose first token is the call itself: preceded by a statement
# boundary (start of line, ``;``, ``{`` or ``}``), so a ``require(...)`` wrapper,
# an assignment (``bool ok = ``), a ``return`` or an ``if (!...)`` guard - all of
# which consume the boolean - do not match. The receiver is an identifier chain
# with optional member accesses and index expressions, optionally headed by one
# interface cast. The receiver used to be an identifier chain only, so the
# textbook ``IERC20(token).transfer(to, amount);`` -- the cast form most
# integrations write -- was never matched. ETH sends stay out twice over: a
# ``payable(x)`` head is refused outright, and the arity check below rejects a
# one-argument ``transfer`` whatever its receiver. A cast's argument may not
# itself contain parentheses, which also keeps ``require(...)`` / ``if (...)``
# wrappers from being read as a cast.
_BARE_CALL_RE = re.compile(
    r"(?:^|[;{}])\s*"
    r"(?P<recv>(?:(?!payable\b)[A-Za-z_]\w*\s*\([^()\n;]*\)|[A-Za-z_]\w*)"
    r"(?:\.\w+|\[[^\]\n]*\])*)"
    r"\.(?P<method>transferFrom|transfer|approve)\s*\((?P<args>[^;]*?)\)\s*;",
    re.MULTILINE,
)

# How many top-level arguments identify each call as ERC20 (transfer(to, amount)
# is two; a one-argument transfer is an ETH send).
_ERC20_ARITY = {"transfer": 2, "transferFrom": 3, "approve": 2}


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


def _top_level_args(args: str) -> int:
    """Count top-level (non-nested) arguments in a call's argument list."""
    args = args.strip()
    if not args:
        return 0
    depth = 0
    count = 1
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            count += 1
    return count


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
        for m in _BARE_CALL_RE.finditer(text):
            method = m.group("method")
            if _top_level_args(m.group("args")) != _ERC20_ARITY[method]:
                continue  # wrong arity: an ETH send, not this ERC20 call
            # ERC721 shares transferFrom(from,to,tokenId) and approve(to,tokenId);
            # both return void, so they carry no unchecked-return concern.
            if is_erc721_transfer_line(m.group(0)) or is_erc721_approve_line(m.group(0)):
                continue
            # The match may begin at the boundary char; anchor the line at the
            # receiver so the reported line is the statement itself.
            recv_pos = m.start("recv")
            snippet = " ".join(m.group(0).split()).lstrip("{;} ").strip()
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
