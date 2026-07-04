"""Phase 3 - Rounding and precision-direction analyzer.

A large share of DeFi highs are rounding-direction bugs: a division that rounds
in the caller's favour lets an attacker skim dust repeatedly, or precision loss
lets shares mint for free. Slither does not report these. This module is a
static pass (regex plus light structural parsing, no compiler) that locates every
rounding site, infers its direction, and - in later stages - decides who the
rounding benefits and flags the caller-favourable cases.

This file is the detector core: it finds the rounding sites and infers each
site's direction (floor, ceil, or unknown).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# A division operator: a "/" that is not part of "//", "/*", "*/", or "/=".
_DIV_RE = re.compile(r"(?<![/*])/(?![/*=])")
_DIV_EXPR_RE = re.compile(r"([\w.\[\]()]+)\s*/\s*([\w.\[\]()]+)")

# Named rounding helpers (OpenZeppelin, Solmate, Uniswap FullMath, ...).
_CEIL_CALLS = re.compile(r"\b(?:mulDivUp|ceilDiv|divUp|rayDivUp|wadDivUp)\s*\(")
_FLOOR_CALLS = re.compile(r"\b(?:mulDivDown|divDown|rayDivDown|wadDivDown)\s*\(")
_MULDIV_CALL = re.compile(r"\bmulDiv\s*\(")

# Share/asset conversions whose rounding direction decides who profits.
_CONVERT_CALL = re.compile(
    r"\b(?:convertToShares|convertToAssets|previewDeposit|previewMint|"
    r"previewWithdraw|previewRedeem|toShares|toAssets)\s*\(")

# Explicit rounding-direction hints.
_CEIL_HINT = re.compile(
    r"Rounding\.(?:Up|Ceil)|roundUp|round_up|ROUND_UP|ceilDiv|mulDivUp|divUp")
_FLOOR_HINT = re.compile(
    r"Rounding\.(?:Down|Floor|Zero|Trunc)|roundDown|round_down|"
    r"mulDivDown|divDown")
# The "+ denominator - 1" ceil idiom, e.g. (a + b - 1) / b.
_CEIL_IDIOM = re.compile(r"\+\s*[\w.]+\s*-\s*1\b")


@dataclass(frozen=True)
class RoundingSite:
    """A location that rounds, with the direction it rounds in."""

    file: str
    line: int
    op: str          # div | round-call | convert
    direction: str   # floor | ceil | unknown
    expression: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "op": self.op,
            "direction": self.direction,
            "expression": self.expression,
        }


def _strip_comment(line: str) -> str:
    """Drop a trailing line comment; ignore block-comment bodies conservatively."""
    return re.sub(r"//.*$", "", line)


def _infer_direction(line: str, op: str) -> str:
    """Infer the rounding direction of a site from its line context."""
    if _CEIL_HINT.search(line) or _CEIL_IDIOM.search(line):
        return "ceil"
    if _FLOOR_HINT.search(line):
        return "floor"
    if op == "div":
        return "floor"          # Solidity integer division truncates
    if op == "round-call":
        return "floor"          # mulDiv-style helpers default to rounding down
    return "unknown"


def _sites_in_line(line: str) -> list[tuple[str, str]]:
    """Yield (op, expression) for each rounding construct in a line."""
    out: list[tuple[str, str]] = []
    for m in _CEIL_CALLS.finditer(line):
        out.append(("round-call", line[m.start():m.end() + 24].strip()))
    for m in _FLOOR_CALLS.finditer(line):
        out.append(("round-call", line[m.start():m.end() + 24].strip()))
    for m in _MULDIV_CALL.finditer(line):
        out.append(("round-call", line[m.start():m.end() + 24].strip()))
    for m in _CONVERT_CALL.finditer(line):
        out.append(("convert", line[m.start():m.end() + 24].strip()))
    for m in _DIV_EXPR_RE.finditer(line):
        if _DIV_RE.search(m.group(0)):
            out.append(("div", m.group(0).strip()))
    return out


def find_rounding_sites(source_text: str, file: str = "") -> list[RoundingSite]:
    """Locate every rounding site in a Solidity source and infer its direction."""
    sites: list[RoundingSite] = []
    for i, raw in enumerate(source_text.splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip() or line.lstrip().startswith(("import", "pragma")):
            continue
        for op, expr in _sites_in_line(line):
            sites.append(RoundingSite(
                file=file, line=i, op=op,
                direction=_infer_direction(line, op),
                expression=expr[:120],
            ))
    return sites


# -- who benefits ------------------------------------------------------------

# Rounding should favour the protocol, never the caller. A value the caller
# *receives* must round down; a value the caller *owes* must round up. When the
# enclosing function credits the caller (it pays out) but rounds up, or charges
# the caller (protocol income) but rounds down, the caller gains and it is a bug.
#
# Protocol keywords are checked first, so "mintFee" or "withdrawFee" classify as
# protocol income rather than as a caller payout.
_PROTOCOL_CREDIT = (
    "fee", "debt", "collateral", "borrow", "owed", "cost", "penalty",
    "interest", "premium", "previewmint", "converttoshares",
)
_CALLER_CREDIT = (
    "mint", "withdraw", "redeem", "claim", "payout", "reward", "quote",
    "amountout", "getamountout", "previewredeem", "converttoassets",
)

_FUNC_DECL_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class RoundingIssue:
    """A caller-favourable rounding site, with the beneficiary and rationale."""

    site: RoundingSite
    function: str
    credits: str      # caller | protocol
    rationale: str

    def to_dict(self) -> dict:
        d = self.site.to_dict()
        d["function"] = self.function
        d["credits"] = self.credits
        d["rationale"] = self.rationale
        return d


def _function_spans(text: str) -> list[tuple[int, int, str]]:
    """(start_line, end_line, name) for every function body via brace matching."""
    spans: list[tuple[int, int, str]] = []
    for m in _FUNC_DECL_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration, no body
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        spans.append((
            text.count("\n", 0, brace) + 1, text.count("\n", 0, j) + 1, m.group(1),
        ))
    return spans


def _enclosing_function(spans: list[tuple[int, int, str]], line: int) -> str:
    """Name of the innermost function span containing *line*, or ""."""
    best: tuple[int, int, str] | None = None
    for span in spans:
        if span[0] <= line <= span[1] and (best is None or span[0] > best[0]):
            best = span
    return best[2] if best else ""


def classify_function(name: str) -> str:
    """Who a function's computed value credits: caller, protocol, or unknown."""
    low = name.lower()
    if any(k in low for k in _PROTOCOL_CREDIT):
        return "protocol"
    if any(k in low for k in _CALLER_CREDIT):
        return "caller"
    return "unknown"


def _flag(credits: str, direction: str) -> str:
    """Rationale if this (beneficiary, direction) pair favours the caller, else ""."""
    if credits == "caller" and direction == "ceil":
        return "rounds up a value credited to the caller, so the caller gains dust"
    if credits == "protocol" and direction == "floor":
        return "rounds down a value owed to the protocol, so the caller underpays"
    return ""


def classify_rounding(source_text: str, file: str = "") -> list[RoundingIssue]:
    """Return the caller-favourable rounding sites in a source.

    Each site is attributed to its enclosing function; the function's name
    decides whether its value credits the caller or the protocol, and that plus
    the rounding direction decides whether the caller unfairly gains.
    """
    spans = _function_spans(source_text)
    issues: list[RoundingIssue] = []
    for site in find_rounding_sites(source_text, file):
        fn = _enclosing_function(spans, site.line)
        credits = classify_function(fn)
        rationale = _flag(credits, site.direction)
        if rationale:
            issues.append(RoundingIssue(site, fn, credits, rationale))
    return issues
