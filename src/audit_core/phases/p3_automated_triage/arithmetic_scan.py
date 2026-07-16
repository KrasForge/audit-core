"""Phase 3 - Arithmetic and precision-safety pass.

Silent value loss that Slither does not flag. This file adds the unsafe-downcast
detector: a narrowing integer cast (uintN / intN with N < 256) truncates the high
bits without reverting, a frequent source of accounting and packing bugs.

This is a medium-confidence heuristic: the detector cannot fully infer operand
types, so it resolves the operand width best-effort from local/state declarations
and inline casts to suppress the common *widening* false positives (e.g.
``uint128(uint64Var)`` or a re-widening ``uint128(uint64(x))`` cannot truncate).
When the operand width cannot be resolved, the cast is still reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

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


def _declared_int_widths(text: str) -> dict[str, int]:
    """Map each declared integer identifier to its widest observed bit width.

    Taking the maximum width across (re)declarations keeps the widening filter
    conservative: an operand is only skipped when every declaration of it is
    narrow enough that the cast cannot truncate, so a genuine downcast is never
    silently dropped.
    """
    widths: dict[str, int] = {}
    for m in _INT_DECL_RE.finditer(text):
        name = m.group(3)
        w = int(m.group(2)) if m.group(2) else 256
        if w > widths.get(name, 0):
            widths[name] = w
    return widths


def _operand_width(name: str, tail: str, decl_widths: dict[str, int]) -> int | None:
    """Best-effort bit width of a cast operand, or None when unresolved.

    *tail* is the line text immediately following *name*; a leading ``(`` there
    means the operand is itself an integer cast (``uint128(uint64(x))``) whose
    width is read directly from the type name.
    """
    type_m = _INT_TYPE_RE.match(name)
    if type_m and tail.lstrip().startswith("("):
        return int(type_m.group(1)) if type_m.group(1) else 256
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
        decl_widths = _declared_int_widths(stripped)
        for i, line in enumerate(stripped.splitlines(), 1):
            if line.lstrip().startswith(("import", "pragma")):
                continue
            for m in _DOWNCAST_RE.finditer(line):
                width = int(m.group(2))
                if not 0 < width < 256:
                    continue
                operand_w = _operand_width(m.group(3), line[m.end(3):], decl_widths)
                if operand_w is not None and operand_w <= width:
                    # Widening or same-width cast: no high bits can be lost.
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
    return out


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
