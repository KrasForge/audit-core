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
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._sa_merge import merge_runs
from ._solparse import line_of as _line_of
from ._solparse import strip_noncode


class Op(StrEnum):
    """The kind of rounding construct at a site (#2044).

    A real ADT for the field previously typed ``op: str  # div | round-call |
    convert``. ``StrEnum`` members compare equal to and serialise as their
    string value, so JSON artifacts stay byte-identical.
    """

    DIV = "div"
    ROUND_CALL = "round-call"
    CONVERT = "convert"


class Direction(StrEnum):
    """The direction a site rounds in (was ``direction: str  # floor | ceil | unknown``)."""

    FLOOR = "floor"
    CEIL = "ceil"
    UNKNOWN = "unknown"


class Credits(StrEnum):
    """Who a function's computed value credits (was ``credits: str  # caller | protocol``)."""

    CALLER = "caller"
    PROTOCOL = "protocol"
    UNKNOWN = "unknown"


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


@dataclass(frozen=True, slots=True)
class RoundingSite:
    """A location that rounds, with the direction it rounds in."""

    file: str
    line: int
    op: Op
    direction: Direction
    expression: str

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "op": self.op,
            "direction": self.direction,
            "expression": self.expression,
        }


def _infer_direction(line: str, op: Op) -> Direction:
    """Infer the rounding direction of a site from its line context."""
    if _CEIL_HINT.search(line) or _CEIL_IDIOM.search(line):
        return Direction.CEIL
    if _FLOOR_HINT.search(line):
        return Direction.FLOOR
    if op == Op.DIV:
        return Direction.FLOOR          # Solidity integer division truncates
    if op == Op.ROUND_CALL:
        return Direction.FLOOR          # mulDiv-style helpers default to rounding down
    return Direction.UNKNOWN


def _sites_in_line(line: str) -> list[tuple[Op, str]]:
    """Yield (op, expression) for each rounding construct in a line."""
    out: list[tuple[Op, str]] = []
    for m in _CEIL_CALLS.finditer(line):
        out.append((Op.ROUND_CALL, line[m.start():m.end() + 24].strip()))
    for m in _FLOOR_CALLS.finditer(line):
        out.append((Op.ROUND_CALL, line[m.start():m.end() + 24].strip()))
    for m in _MULDIV_CALL.finditer(line):
        out.append((Op.ROUND_CALL, line[m.start():m.end() + 24].strip()))
    for m in _CONVERT_CALL.finditer(line):
        out.append((Op.CONVERT, line[m.start():m.end() + 24].strip()))
    for m in _DIV_EXPR_RE.finditer(line):
        if _DIV_RE.search(m.group(0)):
            out.append((Op.DIV, m.group(0).strip()))
    return out


def find_rounding_sites(source_text: str, file: str = "") -> list[RoundingSite]:
    """Locate every rounding site in a Solidity source and infer its direction."""
    sites: list[RoundingSite] = []
    for i, line in enumerate(strip_noncode(source_text).splitlines(), 1):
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


@dataclass(frozen=True, slots=True)
class RoundingIssue:
    """A caller-favourable rounding site, with the beneficiary and rationale."""

    site: RoundingSite
    function: str
    credits: Credits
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


def classify_function(name: str) -> Credits:
    """Who a function's computed value credits: caller, protocol, or unknown."""
    low = name.lower()
    if any(k in low for k in _PROTOCOL_CREDIT):
        return Credits.PROTOCOL
    if any(k in low for k in _CALLER_CREDIT):
        return Credits.CALLER
    return Credits.UNKNOWN


def _flag(credits: Credits, direction: Direction) -> str:
    """Rationale if this (beneficiary, direction) pair favours the caller, else ""."""
    if credits == Credits.CALLER and direction == Direction.CEIL:
        return "rounds up a value credited to the caller, so the caller gains dust"
    if credits == Credits.PROTOCOL and direction == Direction.FLOOR:
        return "rounds down a value owed to the protocol, so the caller underpays"
    return ""


def caller_favourable(credits: Credits, direction: Direction) -> str:
    """Public form of :func:`_flag`, for callers outside the source scan (#3371).

    The reference-implementation differential learns a rounding direction by
    COMPARING against an exact reference rather than by reading the source, and
    it has to report who that direction favours in the same words this scan does.
    Re-deriving the caller-favourable rule there would give two answers to one
    question the first time either side is edited.
    """
    return _flag(credits, direction)


def classify_rounding(source_text: str, file: str = "") -> list[RoundingIssue]:
    """Return the caller-favourable rounding sites in a source.

    Each site is attributed to its enclosing function; the function's name
    decides whether its value credits the caller or the protocol, and that plus
    the rounding direction decides whether the caller unfairly gains.
    """
    source_text = strip_noncode(source_text)
    spans = _function_spans(source_text)
    issues: list[RoundingIssue] = []
    for site in find_rounding_sites(source_text, file):
        fn = _enclosing_function(spans, site.line)
        credits = classify_function(fn)
        rationale = _flag(credits, site.direction)
        if rationale:
            issues.append(RoundingIssue(site, fn, credits, rationale))
    return issues


# -- known-bad precision shapes ----------------------------------------------

# Division before multiplication: `a / b * c` loses precision the mul cannot
# recover. The `/` operand must start with a word char so `a / (b * c)` (a single
# division) is not mistaken for it. The trailing `(?!\*)` excludes the `**`
# exponent operator (which binds tighter than `/`), so the ubiquitous
# `x / 10 ** 18` / `amt / 10 ** decimals` scale idiom - a single division by a
# constant, no precision loss - is not misread as divide-before-multiply. (#1867)
# An optional `** exponent` inside the divisor is tolerated so `amount / 10 ** 18
# * price` (a real divide-before-multiply once the scaling denominator is applied)
# is still caught, while the bare `amount / 10 ** 18` idiom stays quiet.
# (re-review of #1867)
# Closing parens between the divisor and the `*` are also skipped, so the
# parenthesised form `(a / b) * c` - the way the shape is most often written -
# is caught rather than silently missed; the character class already admitted
# `]` (`arr[i / n] * m`), so `)` only makes the two brackets symmetric. The
# `(?!\*)` exponent guard still runs after the parens, so `(a / 10 ** 18)` on
# its own stays quiet. (#2800)
_DIVMUL_RE = re.compile(
    r"/\s*[A-Za-z0-9_.\[\]]+(?:\s*\*\*\s*[A-Za-z0-9_.\[\]]+)?"
    r"(?:\s*\))*\s*\*(?!\*)")
_UNCHECKED_RE = re.compile(r"\bunchecked\s*\{")
_SUB_RE = re.compile(r"[\w)\]]\s*-\s*[\w(]")
# A first-deposit branch (share price is undefined when supply is zero).
_ZERO_SUPPLY_RE = re.compile(
    r"\b(?:totalSupply|_totalSupply|totalShares|supply)\s*(?:\(\s*\))?\s*==\s*0")
# Mitigations that neutralise first-depositor inflation.
_INFLATION_GUARD_RE = re.compile(
    r"MINIMUM_LIQUIDITY|_?decimalsOffset|virtualShares|virtual_shares|"
    r"deadShares|DEAD_SHARES|_decimalsOffset")
# Share-issuance context: the zero-supply branch only prices a first deposit
# when the contract actually issues shares. Without this, Synthetix
# StakingRewards' `if (totalSupply == 0) return rewardPerTokenStored;` -- a
# divide-by-zero guard in a contract that mints nothing -- was a high
# first-depositor-inflation.
_SHARE_ISSUE_RE = re.compile(
    r"\w*[Ss]hares?\b\s*(?:\[[^\]]*\])?\s*\+?=(?!=)"
    r"|\b_?mint\s*\(|\bconvertToShares\b|\bpreviewDeposit\b|\bpreviewMint\b")
# Contract / library boundary, so the first-depositor check scopes per contract:
# a sibling vault's mitigation must not mask an unguarded one. (#1064)
_CONTRACT_RE = re.compile(r"\b(?:contract|library|interface)\s+\w+")


@dataclass(frozen=True)
class PrecisionIssue:
    """A known-bad precision or rounding shape."""

    shape: str      # div-before-mul | unchecked-sub-after-div
                    # | first-depositor-inflation | round-trip-conversion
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


def _match_brace(text: str, open_brace: int) -> int:
    depth, j = 0, open_brace
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text)


def _contract_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) char offsets of each contract/library body via brace matching.

    Falls back to the whole text when no contract wrapper is present, so a bare
    snippet is still analysed as a single unit.
    """
    spans: list[tuple[int, int]] = []
    for m in _CONTRACT_RE.finditer(text):
        brace = text.find("{", m.end())
        if brace == -1:
            continue
        spans.append((brace, _match_brace(text, brace) + 1))
    return spans or [(0, len(text))]


def find_precision_shapes(source_text: str, file: str = "") -> list[PrecisionIssue]:
    """Detect the well-known precision-loss shapes Slither does not report."""
    source_text = strip_noncode(source_text)
    issues: list[PrecisionIssue] = []

    # 1. Division before multiplication (per line, comments stripped).
    for i, line in enumerate(source_text.splitlines(), 1):
        if line.lstrip().startswith(("import", "pragma")):
            continue
        m = _DIVMUL_RE.search(line)
        if m:
            issues.append(PrecisionIssue(
                "div-before-mul", file, i, line.strip()[:120],
                "division before multiplication loses precision; multiply first",
            ))

    # 2. Unchecked subtraction mixed with division (underflow / precision).
    for m in _UNCHECKED_RE.finditer(source_text):
        end = _match_brace(source_text, m.end() - 1)
        block = source_text[m.end():end]
        # Require a single statement to mix division and subtraction; an
        # unrelated division and subtraction sitting in different statements of
        # the same unchecked block is not the "sub after div" shape. (#1867)
        stmts = block.split(";")
        # Flag the same-statement mix, OR a cross-statement data-flow link: a
        # variable assigned from a division that later feeds a subtraction
        # (`uint q = a/b; z = q-1;`). Requiring the data-flow link keeps the
        # #1867 fix (an UNRELATED div and sub in different statements stays
        # quiet) while recovering the genuine cross-statement shape. (re-review)
        linked = False
        for si, stmt in enumerate(stmts):
            dm = re.search(r"\b(\w+)\s*=(?!=)[^;]*/(?!/)", stmt)
            if not dm:
                continue
            v = re.escape(dm.group(1))
            if any(re.search(rf"\b{v}\b\s*-|-\s*\b{v}\b", nxt)
                   for nxt in stmts[si + 1:]):
                linked = True
                break
        if linked or any(_DIV_RE.search(stmt) and _SUB_RE.search(stmt)
                         for stmt in stmts):
            issues.append(PrecisionIssue(
                "unchecked-sub-after-div", file, _line_of(source_text, m.start()),
                source_text[m.start():m.start() + 80].replace("\n", " ").strip(),
                "unchecked block mixes division and subtraction; a rounded-down "
                "quotient can underflow or skew the subtraction",
            ))

    # 3. First-depositor inflation: a zero-supply branch with no mitigation,
    #    scoped per contract so a sibling vault's mitigation cannot mask an
    #    unguarded vault in the same file. (#1064)
    for c_start, c_end in _contract_spans(source_text):
        scope = source_text[c_start:c_end]
        if _INFLATION_GUARD_RE.search(scope) or not _SHARE_ISSUE_RE.search(scope):
            continue
        zm = _ZERO_SUPPLY_RE.search(scope)
        if zm:
            pos = c_start + zm.start()
            issues.append(PrecisionIssue(
                "first-depositor-inflation", file, _line_of(source_text, pos),
                source_text[pos:pos + 80].replace("\n", " ").strip(),
                "zero-supply first-deposit branch without a minimum-shares or "
                "offset mitigation invites share-price inflation",
            ))

    # 4. Round-trip conversion within one function can gain on rounding.
    lines = source_text.splitlines()
    for start, end_line, name in _function_spans(source_text):
        body = "\n".join(lines[start - 1:end_line])
        if "convertToShares(" in body and "convertToAssets(" in body:
            issues.append(PrecisionIssue(
                "round-trip-conversion", file, start,
                f"function {name}",
                "assets to shares to assets round trip in one function can gain "
                "on rounding; compare against the input bound",
            ))

    return issues


# -- static-analysis output --------------------------------------------------

# Rounding and precision bugs are DASP-3 (Arithmetic). Severity and confidence
# are tuned so the high-signal shapes promote and the noisier ones are demoted
# rather than dropped, per the roadmap.
_DASP = "DASP-3 Arithmetic"
_SHAPE_META = {
    "div-before-mul": ("divide-before-multiply", "medium", "high"),
    "unchecked-sub-after-div": ("unchecked-sub-after-div", "medium", "low"),
    "first-depositor-inflation": ("first-depositor-inflation", "high", "medium"),
    "round-trip-conversion": ("round-trip-conversion", "medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """Rounding and precision findings for a set of ``(path, text)`` sources."""
    out: list[StaticAnalysisFinding] = []
    for path, text in sources:
        for issue in classify_rounding(text, path):
            out.append(StaticAnalysisFinding(
                detector="rounding-direction",
                severity="medium",
                file=issue.site.file,
                line=issue.site.line,
                description=(
                    f"[{_DASP}] {issue.rationale} "
                    f"(function {issue.function}, credits {issue.credits})"
                ),
                confidence="medium",
            ))
        for shape in find_precision_shapes(text, path):
            detector, severity, confidence = _SHAPE_META.get(
                shape.shape, (shape.shape, "medium", "low"))
            out.append(StaticAnalysisFinding(
                detector=detector,
                severity=severity,
                file=shape.file,
                line=shape.line,
                description=f"[{_DASP}] {shape.rationale}",
                confidence=confidence,
            ))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    """Wrap rounding findings in a static-analysis run."""
    return StaticAnalysisRun(
        tool="rounding-scan",
        command="audit-core rounding-scan",
        pathFilters=[],
        findings=findings,
    )


# ── Imperative shell ───────────────────────────────────────────────────────
# Everything above is the functional core: pure transforms over source *text*
# (no file / subprocess / network / clock), returning value objects. The shell
# below is the only part that performs I/O — it reads the repo's sources and
# hands them to the pure core. This is the reference core/shell split (#2050);
# see AGENTS.md "Functional core / imperative shell".


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    """Scan a repo's in-scope Solidity for rounding and precision findings.

    The imperative shell: reads the repo's sources (the only I/O here) and hands
    them to the pure ``scan_findings`` core.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    """Append a rounding-scan run to a static-analysis artefact dict.

    The findings carry a DASP tag, severity, and confidence, so they flow through
    the existing triage and severity pipeline like any other static-analysis run.
    """
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    # Replace this tool's row rather than appending a duplicate on a re-run. (#3290)
    data["runs"] = merge_runs(data.get("runs"), [asdict(build_run(findings))])
    return data
