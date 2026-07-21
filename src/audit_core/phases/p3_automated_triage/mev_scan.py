"""Phase 3 - MEV and ordering pass.

Two high-frequency ordering bugs: a swap that accepts any output (no slippage
bound, so it is trivially sandwiched) and a deadline set to `block.timestamp`
(no protection, since the proposer chooses `block.timestamp` and can hold the
transaction for a later, worse price). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Router / AMM calls that carry a minimum-out and a deadline.
_SWAP_RE = re.compile(
    r"\b(swap\w*|exactInput\w*|exactOutput\w*|addLiquidity\w*|removeLiquidity\w*)"
    r"\s*(?:\{[^}]*\})?\s*\(")
# Named minimum-out fields (Uniswap V3 struct, 1inch, custom routers).
_MIN_OUT_FIELD_RE = re.compile(
    r"\b(?:amountOutMinimum|amountOutMin|minAmountOut|minReturn|"
    r"minReturnAmount|minOut|minTokensOut)\s*:\s*0\b")
_DEADLINE_FIELD_RE = re.compile(r"\bdeadline\s*:\s*block\.timestamp\b")
# Known router / AMM signatures mapped to the positional index(es) of their
# slippage / minimum-out bound. A bare literal 0 in another position — e.g.
# Uniswap V3-core `pool.swap(recipient, zeroForOne, amt, 0, data)` where the 0 is
# `sqrtPriceLimitX96` — is NOT a missing bound, so only these indices are checked
# positionally; struct-style routers are covered by the named-field scan. (#1067)
_MIN_OUT_ARG_INDEX: dict[str, tuple[int, ...]] = {
    "swapExactTokensForTokens": (1,),
    "swapExactTokensForETH": (1,),
    "swapExactETHForTokens": (0,),
    "swapExactTokensForTokensSupportingFeeOnTransferTokens": (1,),
    "swapExactTokensForETHSupportingFeeOnTransferTokens": (1,),
    "swapExactETHForTokensSupportingFeeOnTransferTokens": (0,),
    "swapTokensForExactTokens": (1,),
    "swapTokensForExactETH": (1,),
    "addLiquidity": (4, 5),
    "addLiquidityETH": (2, 3),
    "removeLiquidity": (3, 4),
    "removeLiquidityETH": (2, 3),
    "removeLiquidityETHSupportingFeeOnTransferTokens": (2, 3),
}


@dataclass(frozen=True)
class MevIssue:
    """An MEV / ordering exposure."""

    shape: str      # missing-slippage | unprotected-deadline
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


def _preceding_word(text: str, pos: int) -> str:
    """Identifier / keyword immediately before *pos*, skipping any whitespace.

    Used to recognise a swap-like function *definition* (``function  swapFoo(``)
    regardless of how much whitespace — spaces, tabs, newlines, or a stripped-out
    comment — separates the ``function`` keyword from the name. A fixed-width
    pre-window is defeated by a wide gap; walking back past whitespace is not.
    """
    j = pos - 1
    while j >= 0 and text[j].isspace():
        j -= 1
    end = j + 1
    while j >= 0 and (text[j].isalnum() or text[j] == "_"):
        j -= 1
    return text[j + 1:end]


def _match_paren(text: str, open_pos: int) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _split_top_level(args: str) -> list[str]:
    """Split a call argument list on top-level commas."""
    out: list[str] = []
    depth, start = 0, 0
    for i, c in enumerate(args):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(args[start:i].strip())
            start = i + 1
    tail = args[start:].strip()
    if tail:
        out.append(tail)
    return out


def find_mev_issues(sources: list[tuple[str, str]]) -> list[MevIssue]:
    """Flag zero minimum-out swaps and block.timestamp deadlines."""
    issues: list[MevIssue] = []
    for path, raw in sources:
        # Blank comments and string literals (offsets preserved) so a swap call,
        # a `minOut: 0`, or a `deadline: block.timestamp` written inside a comment
        # or a string literal is not mistaken for live code. (#1866)
        text = strip_noncode(raw)
        for m in _SWAP_RE.finditer(text):
            # skip the function *definition* of a swap-like name; look back past
            # arbitrary whitespace to the preceding token rather than a fixed
            # pre-window that a wide gap between `function` and the name defeats.
            if _preceding_word(text, m.start()) == "function":
                continue
            paren = text.find("(", m.end() - 1)
            close = _match_paren(text, paren)
            arglist = _split_top_level(text[paren + 1:close])
            line = _line_of(text, m.start())
            name = m.group(1)
            min_out_idxs = _MIN_OUT_ARG_INDEX.get(name, ())
            if any(i < len(arglist) and arglist[i] == "0" for i in min_out_idxs):
                issues.append(MevIssue(
                    "missing-slippage", path, line, f"{name}(...)",
                    f"{name} passes 0 as its slippage / minimum-out bound; the "
                    "trade accepts any output and is trivially sandwiched"))
            if any(a == "block.timestamp" for a in arglist):
                issues.append(MevIssue(
                    "unprotected-deadline", path, line, f"{name}(...)",
                    f"{name} uses block.timestamp as the deadline; the proposer "
                    "sets block.timestamp, so a held transaction still passes and "
                    "can execute later at a worse price"))

        for m in _MIN_OUT_FIELD_RE.finditer(text):
            issues.append(MevIssue(
                "missing-slippage", path, _line_of(text, m.start()),
                m.group(0).strip(), "minimum-out set to 0; the trade accepts any "
                "output and is trivially sandwiched"))
        for m in _DEADLINE_FIELD_RE.finditer(text):
            issues.append(MevIssue(
                "unprotected-deadline", path, _line_of(text, m.start()),
                m.group(0).strip(), "deadline set to block.timestamp; the proposer "
                "sets block.timestamp, so it provides no protection"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "mev-ordering"
_META = {
    "missing-slippage": ("high", "medium"),
    "unprotected-deadline": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_mev_issues(sources):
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
        tool="mev-scan", command="audit-core mev-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
