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
