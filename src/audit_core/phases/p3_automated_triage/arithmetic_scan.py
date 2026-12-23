"""Phase 3 - Arithmetic and precision-safety pass.

Silent value loss that Slither does not flag. This file adds the unsafe-downcast
detector: a narrowing integer cast (uintN / intN with N < 256) truncates the high
bits without reverting, a frequent source of accounting and packing bugs.

This is a medium-confidence heuristic: the detector cannot fully infer operand
types, so it resolves the operand width best-effort from local/state declarations
and inline casts to suppress the common *widening* false positives (e.g.
``uint128(uint64Var)`` or a re-widening ``uint128(uint64(x))`` cannot truncate).
Width resolution covers the fixed-width *non-integer* types too — an ``address``
is exactly 160 bits and a Solidity ``enum`` is uint8-backed — so the canonical
``uint256(uint160(who))`` / ``uint8(status)`` idioms are not reported as silent
truncation. A cast whose operand says that it fits is not reported either: a block
number, a byte, a shift or modulo to that width, a value checked against the maximum
(:func:`_fits`). When the operand width cannot be resolved, the cast is still reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._grouping import one_per_contract
from ._solparse import strip_noncode

# A narrowing cast uintN(<ident...>) / intN(<ident...>) of a non-literal value.
# The operand must start with a letter/underscore so uint8(1) and constants are
# not flagged. The SafeCast form .toUintN( has a capital U and does not match.
# The operand identifier is captured whole (group 3) so a provably non-narrowing
# cast can be filtered out by _operand_width below. Crucially it is captured in a
# *lookahead* rather than consumed: for a nested cast such as uint128(uint64(big))
# the outer match must not eat the inner ``uint64`` token, or finditer would
# resume past it and never scan the inner cast -- silently dropping a genuine
# uint64(big) downcast. With the lookahead the outer cast is still filtered as
# re-widening while finditer next visits ``uint64(big)`` at its own position.
_DOWNCAST_RE = re.compile(r"\b(u?int)(\d{1,3})\s*\(\s*(?=([A-Za-z_]\w*))")

# Integer variable / parameter / state-field declarations, used to resolve an
# operand's declared width. A bare `uint`/`int` (no digit suffix) is 256 bits.
_INT_DECL_RE = re.compile(
    r"\b(u?int)(\d{1,3})?\b"
    r"(?:\s+(?:public|private|internal|external|constant|immutable))*"
    r"\s+([A-Za-z_]\w*)\b"
)

# A bare integer type name, i.e. an operand that is itself a cast target.
_INT_TYPE_RE = re.compile(r"^u?int(\d{1,3})?$")

# Fixed-width *non-integer* Solidity types. Resolving only integer declarations
# left the two canonical lossless conversions reading as truncation (#2671): an
# ``address`` is exactly 160 bits, so ``uint256(uint160(who))`` — the standard
# address->uint idiom — cannot lose a bit, and an ``enum`` is uint8-backed (at
# most 256 members), so ``uint8(status)`` cannot either.
_ADDRESS_BITS = 160
_ENUM_BITS = 8

# ``address`` / ``address payable`` declarations, resolving the declared
# identifier to 160 bits. ``indexed`` is accepted so an event's
# ``address indexed from`` binds *from* rather than *indexed*. A declaration
# needs whitespace then an identifier, so neither the ``address(...)`` cast nor
# ``mapping(address => ...)`` matches here.
_ADDR_DECL_RE = re.compile(
    r"\baddress\b(?:\s+payable)?"
    r"(?:\s+(?:public|private|internal|external|constant|immutable|indexed))*"
    r"\s+([A-Za-z_]\w*)\b"
)

# ``enum Name { ... }`` definitions; the captured type names then drive both the
# per-type declaration scan below and the ``Name.Member`` operand form.
_ENUM_DEF_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)")

# Type names whose call form yields an address: ``address(this)``,
# ``address(token)``, ``payable(recipient)``.
_ADDR_CAST_NAMES = frozenset({"address", "payable"})

# Globals that are always address-typed. Matched against the operand identifier
# plus its trailing line text, since the capture stops at ``msg`` / ``tx``.
_ADDR_GLOBAL_RE = re.compile(r"^(?:msg\s*\.\s*sender|tx\s*\.\s*origin)\b")


# ``bytesN`` converts only to an integer of the same size, so its width is known.
_BYTES_DECL_RE = re.compile(
    r"\bbytes(\d{1,2})\b"
    r"(?:\s+(?:public|private|internal|external|constant|immutable))*"
    r"\s+([A-Za-z_]\w*)\b"
)
_BYTES_TYPE_RE = re.compile(r"^bytes(\d{1,2})$")
# A dynamic ``bytes`` variable: indexing it gives one byte.
_BYTE_ARRAY_RE = re.compile(r"\bbytes\s+(?:memory|calldata|storage)\s+([A-Za-z_]\w*)\b")
_ARRAY_DECL_RE = re.compile(
    r"\]\s*(?:(?:memory|calldata|storage|public|private|internal)\s+)*([A-Za-z_]\w*)\b")

#: Bits that hold these for longer than any contract will live.
_BLOCK_BITS = {"timestamp": 40, "number": 40, "chainid": 64}
_BLOCK_RE = re.compile(r"block\s*\.\s*(timestamp|number|chainid)")
_CONSTANT_RE = re.compile(r"(?:\w+\s*\.\s*)?_?[A-Z][A-Z0-9_]+")
_MODULO_RE = re.compile(r"(.+?)\s*%\s*\(?\s*2\s*\*\*\s*(\d+)\s*\)?")
_SHIFT_RE = re.compile(r"(.+?)\s*>>\s*(\d+)")
_CAPPED_RE = re.compile(r"(?:\w+\s*\.\s*)?min\s*(\(.*\btype\s*\(\s*uint(\d+)\s*\)\s*\.\s*max\b.*\))")
_PATH_RE = re.compile(r"[A-Za-z_][\w.]*(?:\[[^\[\]]*\])?")


def _closing(text: str, at: int = 0) -> int:
    """Index of the bracket that closes the one at *at*, or -1."""
    depth = 0
    for i in range(at, len(text)):
        depth += (text[i] in "([") - (text[i] in ")]")
        if depth == 0:
            return i
    return -1


def _is_one_term(expr: str) -> bool:
    """Whether an operator after *expr* applies to all of it."""
    return bool(_PATH_RE.fullmatch(expr)) or (
        expr.startswith("(") and _closing(expr) == len(expr) - 1)


def _fits(operand: str, width: int, before: str, byte_arrays: frozenset[str]) -> bool:
    """Whether the code itself shows that *operand* has no bits above *width*.

    *before* is the enclosing function up to the cast.
    """
    if m := _BLOCK_RE.fullmatch(operand):
        return width >= _BLOCK_BITS[m.group(1)]
    if _CONSTANT_RE.fullmatch(operand):
        # The value is fixed and in the source: wrong once is wrong in every test.
        return True
    if (m := _MODULO_RE.fullmatch(operand)) and _is_one_term(m.group(1)):
        return int(m.group(2)) <= width
    if (m := _SHIFT_RE.fullmatch(operand)) and _is_one_term(m.group(1)):
        return 256 - int(m.group(2)) <= width
    if (m := _CAPPED_RE.fullmatch(operand)) and _closing(m.group(1)) == len(m.group(1)) - 1:
        return int(m.group(2)) <= width
    if not _PATH_RE.fullmatch(operand):
        return False
    if operand.endswith("]") and operand.split("[")[0] in byte_arrays:
        return width >= 8
    limit = rf"type\s*\(\s*u?int{width}\s*\)\s*\.\s*max\b"
    value = rf"(?<![\w.]){re.escape(operand)}"
    return bool(re.search(
        rf"\b(?:require|assert)\s*\(\s*{value}\s*<=?\s*{limit}"
        rf"|\bif\s*\(\s*{value}\s*>\s*{limit}\s*\)\s*\{{?\s*revert\b", before))


def _enum_decl_re(type_name: str) -> re.Pattern[str]:
    """Declaration regex for a variable of the user-defined enum *type_name*."""
    return re.compile(
        rf"\b{re.escape(type_name)}\b"
        r"(?:\s+(?:public|private|internal|external|constant|immutable"
        r"|memory|storage|calldata))*"
        r"\s+([A-Za-z_]\w*)\b"
    )


def _declared_widths(text: str) -> tuple[dict[str, int], frozenset[str]]:
    """Resolve declared identifiers to a bit width, plus the enum type names.

    Taking the maximum width across (re)declarations keeps the widening filter
    conservative: an operand is only skipped when every declaration of it is
    narrow enough that the cast cannot truncate, so a genuine downcast is never
    silently dropped. That rule spans the type kinds too — a name declared both
    ``address`` and ``uint256`` resolves to 256, so its downcast still flags.
    """
    widths: dict[str, int] = {}

    def _note(name: str, w: int) -> None:
        if w > widths.get(name, 0):
            widths[name] = w

    for m in _INT_DECL_RE.finditer(text):
        _note(m.group(3), int(m.group(2)) if m.group(2) else 256)
    for m in _ADDR_DECL_RE.finditer(text):
        _note(m.group(1), _ADDRESS_BITS)
    for m in _BYTES_DECL_RE.finditer(text):
        _note(m.group(2), int(m.group(1)) * 8)
    enum_types = frozenset(m.group(1) for m in _ENUM_DEF_RE.finditer(text))
    for type_name in enum_types:
        for m in _enum_decl_re(type_name).finditer(text):
            _note(m.group(1), _ENUM_BITS)
    return widths, enum_types


def _operand_width(
    name: str, tail: str, decl_widths: dict[str, int],
    enum_types: frozenset[str] = frozenset(),
) -> int | None:
    """Best-effort bit width of a cast operand, or None when unresolved.

    *tail* is the line text immediately following *name*; a leading ``(`` there
    means the operand is itself a cast (``uint128(uint64(x))``,
    ``uint160(address(this))``) whose width is read directly from the type name.
    A leading ``.`` on an enum type name is a member access (``Status.Active``)
    and carries that enum's width.
    """
    rest = tail.lstrip()
    type_m = _INT_TYPE_RE.match(name)
    if rest.startswith("("):
        if type_m:
            return int(type_m.group(1)) if type_m.group(1) else 256
        if name in _ADDR_CAST_NAMES:
            return _ADDRESS_BITS
        if bytes_m := _BYTES_TYPE_RE.match(name):
            return int(bytes_m.group(1)) * 8
    if _ADDR_GLOBAL_RE.match(name + tail):
        return _ADDRESS_BITS
    if name in enum_types and rest.startswith("."):
        return _ENUM_BITS
    return decl_widths.get(name)


@dataclass(frozen=True)
class ArithmeticIssue:
    """An arithmetic / precision-safety exposure."""

    shape: str      # unsafe-downcast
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


def find_unsafe_downcast(sources: list[tuple[str, str]]) -> list[ArithmeticIssue]:
    """Flag narrowing integer casts that silently truncate."""
    issues: list[ArithmeticIssue] = []
    for path, text in sources:
        stripped = strip_noncode(text)
        decl_widths, enum_types = _declared_widths(stripped)
        byte_arrays = (frozenset(_BYTE_ARRAY_RE.findall(stripped))
                       - frozenset(_ARRAY_DECL_RE.findall(stripped)))
        offset = 0
        for i, full in enumerate(stripped.splitlines(keepends=True), 1):
            line, start = full.rstrip("\r\n"), offset
            offset += len(full)
            if line.lstrip().startswith(("import", "pragma")):
                continue
            for m in _DOWNCAST_RE.finditer(line):
                width = int(m.group(2))
                if not 0 < width < 256:
                    continue
                operand_w = _operand_width(
                    m.group(3), line[m.end(3):], decl_widths, enum_types)
                if operand_w is not None and operand_w <= width:
                    # Widening or same-width cast: no high bits can be lost.
                    continue
                opening = stripped.index("(", start + m.end(2))
                operand = stripped[opening + 1:_closing(stripped, opening)].strip()
                function = stripped.rfind("function ", 0, start + m.start())
                if _fits(operand, width, stripped[max(function, 0):start + m.start()],
                         byte_arrays):
                    continue
                issues.append(ArithmeticIssue(
                    "unsafe-downcast", path, i, line.strip()[:120],
                    f"narrowing cast to {m.group(1)}{width} truncates the high "
                    "bits without reverting; use SafeCast",
                ))
    return issues


def find_arithmetic_issues(sources: list[tuple[str, str]]) -> list[ArithmeticIssue]:
    return find_unsafe_downcast(sources)


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "DASP-3 Arithmetic"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_arithmetic_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_DASP}] {issue.rationale}",
            confidence="medium"))
    return one_per_contract(out, sources, frozenset({"unsafe-downcast"}))


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="arithmetic-scan", command="audit-core arithmetic-scan",
        pathFilters=[], findings=findings)


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
