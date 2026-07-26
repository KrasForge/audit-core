"""Phase 3 - Compiler and pragma pass.

Two build-configuration risks: a floating pragma that lets the contract compile
under an unintended compiler version, and a pre-0.8 pragma that lacks built-in
overflow checks. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
# ``^`` floats within the minor version, ``~`` within the patch version. Both
# are range operators, and ``_resolve_range`` below already resolves them to the
# SAME interval (``~0.8.0`` and ``^0.8.0`` are both ``[0.8.0, 0.9.0)``), so the
# two halves of this module used to disagree: a tilde range read as pinned and
# was never reported. The Vyper sibling counts ``~`` as floating too (#2676).
_RANGE_OP_RE = re.compile(r"[\^~]")
_GT_RE = re.compile(r">")
_LT_RE = re.compile(r"<")
_OUTDATED_RE = re.compile(r"0\s*\.\s*[0-7]\s*\.")


@dataclass(frozen=True)
class PragmaIssue:
    """A compiler / pragma exposure."""

    shape: str      # floating-pragma | outdated-pragma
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


def _is_floating(constraint: str) -> bool:
    # A caret/tilde floats within the minor/patch version; an unbounded >= / >
    # floats above. An explicitly bounded range (>=x <y) stays pinned enough.
    if _RANGE_OP_RE.search(constraint):
        return True
    return bool(_GT_RE.search(constraint) and not _LT_RE.search(constraint))


def find_pragma_issues(sources: list[tuple[str, str]]) -> list[PragmaIssue]:
    """Flag floating and outdated solidity pragmas.

    Scans the comment/string-stripped source (via the kernel/frontend lexer,
    native-accelerated when built), not the raw text, so a ``pragma`` written
    inside a comment or a string literal is not a false positive. ``strip_noncode``
    preserves byte offsets, so line numbers are unchanged (#2056).
    """
    from audit_core.kernel import strip_noncode as _lex

    issues: list[PragmaIssue] = []
    for path, text in sources:
        code = _lex(text)
        for m in _PRAGMA_RE.finditer(code):
            constraint = m.group(1).strip()
            line = _line_of(text, m.start())
            if _is_floating(constraint):
                issues.append(PragmaIssue(
                    "floating-pragma", path, line, m.group(0).strip()[:80],
                    "floating pragma; the contract can compile under an unintended "
                    "compiler version, lock it to the version you tested"))
            if _OUTDATED_RE.search(constraint):
                issues.append(PragmaIssue(
                    "outdated-pragma", path, line, m.group(0).strip()[:80],
                    "pre-0.8 compiler allowed; arithmetic has no built-in overflow "
                    "checks, use 0.8.x or SafeMath below it"))
    return issues


# -- compiler-miscompilation advisory matrix (SOL-IDs, taxonomy class 35) -----
#
# Version-specific ``solc`` codegen bugs (bug-class ``compiler-miscompilation``,
# keyed by SOL-ID). Source that is correct at the language level but is
# miscompiled under a named compiler-version range. We emit a finding ONLY when
# BOTH predicates hold: the triggering source pattern is present AND the
# pinned / resolved compiler version intersects the advisory's forbidden range.
# Requiring both keeps false-positives near zero. New advisories are DATA: add a
# row to ``_ADVISORIES`` -- no code change. Version matrix lives in
# ``docs/bug classes/35-compiler-miscompilation-advisories.md``.

_Ver = tuple[int, int, int]
_MIN: _Ver = (0, 0, 0)
_MAX: _Ver = (10**6, 0, 0)

# Comparator + semver token, e.g. ``>=0.8.0``, ``^0.8.19``, ``0.7.6``.
_TOKEN_RE = re.compile(r"(<=|>=|[<>~^=]?)\s*(\d+)\.(\d+)(?:\.(\d+))?")


def _ver(major: str, minor: str, patch: str | None) -> _Ver:
    return (int(major), int(minor), int(patch or 0))


def _next_patch(v: _Ver) -> _Ver:
    return (v[0], v[1], v[2] + 1)


def _caret_upper(v: _Ver) -> _Ver:
    # ``^0.8.19`` -> ``<0.9.0``; ``^1.2.3`` -> ``<2.0.0``.
    if v[0] > 0:
        return (v[0] + 1, 0, 0)
    if v[1] > 0:
        return (0, v[1] + 1, 0)
    return (0, 0, v[2] + 1)


def _resolve_range(constraint: str) -> tuple[_Ver, _Ver] | None:
    """Resolve a pragma constraint to the half-open version set ``[lo, hi)``.

    Intersects every comparator token (``>=`` / ``<`` / ``^`` / ``~`` / exact)
    into the versions ``solc`` may actually pick. Returns ``None`` when nothing
    parses or when an ``||`` union makes a single interval unsafe to reason
    about (skipped to avoid false positives).
    """
    if "||" in constraint:
        return None
    lo, hi, found = _MIN, _MAX, False
    for m in _TOKEN_RE.finditer(constraint):
        op = m.group(1)
        v = _ver(m.group(2), m.group(3), m.group(4))
        found = True
        if op in ("", "="):
            lo, hi = max(lo, v), min(hi, _next_patch(v))
        elif op == "^":
            lo, hi = max(lo, v), min(hi, _caret_upper(v))
        elif op == "~":
            lo, hi = max(lo, v), min(hi, (v[0], v[1] + 1, 0))
        elif op == ">=":
            lo = max(lo, v)
        elif op == ">":
            lo = max(lo, _next_patch(v))
        elif op == "<=":
            hi = min(hi, _next_patch(v))
        elif op == "<":
            hi = min(hi, v)
    if not found or lo >= hi:
        return None
    return (lo, hi)


def _intersects(allowed: tuple[_Ver, _Ver], flo: _Ver, fhi: _Ver) -> bool:
    """Does the resolved ``[lo, hi)`` overlap the forbidden ``[flo, fhi)``?"""
    lo, hi = allowed
    return lo < fhi and flo < hi


@dataclass(frozen=True)
class Advisory:
    """One SOL-ID codegen advisory as pure data."""

    sol_id: str
    lo: _Ver              # forbidden range, inclusive lower bound
    hi: _Ver              # forbidden range, exclusive upper bound
    patterns: tuple[str, ...]  # source patterns; ALL must be present to trigger
    summary: str
    severity: str = "medium"


@dataclass(frozen=True)
class MiscompIssue:
    """A concrete compiler-miscompilation exposure (pattern AND version)."""

    sol_id: str
    file: str
    line: int
    snippet: str
    rationale: str
    severity: str


# SOL-2023-1 trigger (solc ``MissingSideEffectsOnSelectorAccess``). The bug
# drops the side effects of the expression the ``.selector`` is READ FROM --
# ``h().f.selector`` never runs ``h()`` -- so the trigger has to look at that
# base expression, not at whatever follows the read. The old pattern
# ``\.selector\b[^;\n{}]*\b\w+\s*\(`` matched ANY call-shaped token later in the
# same statement, so canonical OpenZeppelin SafeERC20 --
# ``abi.encodeWithSelector(IERC20.transferFrom.selector, from, address(this), v)``
# -- raised a medium/high-confidence finding off the ``address(`` conversion
# (#2673). We now require a call in the base member chain whose callee is a
# whole, lowercase-initial identifier and not an elementary-type conversion: by
# the Solidity naming convention a PascalCase ``IERC20(token).transfer.selector``
# is a cast, which has no side effects to lose, and casts are what dominate real
# code. The argument span excludes parentheses so an ENCLOSING call cannot lend
# its ``(`` to a cast base (``g(IERC20(t).transfer.selector)``); a nested-call
# base is withheld with it. A base we cannot show is side-effecting is withheld,
# not guessed.
_SELECTOR_SIDE_EFFECT = (
    r"(?<![\w$.])"                                    # a whole identifier ...
    r"(?!(?:address|payable|bool|string|u?int\d*|bytes\d*|type)\s*\()"
    r"[a-z_$][\w$]*\s*\([^;{}()]*\)"                  # ... that is called ...
    r"(?:\s*\.\s*[A-Za-z_$][\w$]*)*"                  # ... member chain ...
    r"\s*\.\s*selector\b"                             # ... then .selector
)

# The advisory matrix. Rows mirror taxonomy class 35 (35.1 - 35.10). Forbidden
# ranges are half-open ``[lo, hi)``; an empty ``patterns`` tuple is a blanket
# (version-only) advisory such as the compiler floors.
_ADVISORIES: tuple[Advisory, ...] = (
    # 35.1 -- SOL-2023-3: Yul ``verbatim`` + block deduplicator miscompilation.
    Advisory(
        "SOL-2023-3", (0, 8, 5), (0, 8, 23), (r"\bverbatim_\d+i",),
        "Yul verbatim blocks may be wrongly deduplicated; storage/memory side "
        "effects of an assembly verbatim block can be dropped"),
    # 35.2 -- SOL-2023-1: ``.selector`` read from a side-effecting expression.
    Advisory(
        "SOL-2023-1", (0, 6, 2), (0, 8, 21),
        (_SELECTOR_SIDE_EFFECT,),
        "a .selector read from a call result drops that call's side effects "
        "without via-IR; pin an advisory-clean solc or use viaIR"),
    # 35.3 -- SOL-2022-7: storage writes lost before inline-asm return/stop.
    Advisory(
        "SOL-2022-7", (0, 8, 13), (0, 8, 17),
        (r"assembly\s*\{[^}]*\b(?:return|stop)\s*\(",),
        "storage writes preceding an inline-assembly return()/stop() may be "
        "optimized away and never committed"),
    # 35.4 -- SOL-2022-6: ABIEncoderV2 calldata tuple-tail corruption.
    Advisory(
        "SOL-2022-6", (0, 5, 8), (0, 8, 16),
        (r"(?:experimental\s+ABIEncoderV2|abicoder\s+v2)", r"\bcalldata\b"),
        "ABIEncoderV2 re-encoding of a calldata tuple can corrupt the tail; "
        "pin a fixed solc (>= 0.8.16)"),
    # 35.5 -- SOL-2022-5: non-32-byte-multiple bytes copy via .push()/asm read.
    Advisory(
        "SOL-2022-5", (0, 0, 0), (0, 8, 15), (r"\bbytes\b", r"\.push\s*\("),
        "copying a bytes array whose length is not a 32-byte multiple via "
        ".push() (or an assembly read) can corrupt trailing bytes"),
    # 35.6 -- SOL-2022-4: Yul optimizer discarding memory writes across asm.
    Advisory(
        "SOL-2022-4", (0, 8, 13), (0, 8, 15),
        (r"assembly\s*\{.*\bmstore\b.*assembly\s*\{",),
        "the Yul optimizer may discard memory writes that cross inline-assembly "
        "blocks; pin solc >= 0.8.15"),
    # 35.7 -- SOL-2022-3 / -2 / -1: pointer-inheritance, nested-array, encodeCall.
    Advisory(
        "SOL-2022-3", (0, 5, 8), (0, 8, 13), (r"\bstorage\b", r"for\s*\("),
        "a storage pointer whose data location is inherited inside a loop "
        "condition can be mis-lowered (SOL-2022-1 family)"),
    Advisory(
        "SOL-2022-2", (0, 5, 8), (0, 8, 16), (r"\[\]\[\]",),
        "nested dynamic-array calldata re-encoding skips a size check and can "
        "read out of bounds"),
    Advisory(
        "SOL-2022-1", (0, 8, 11), (0, 8, 14), (r"abi\.encodeCall\s*\(",),
        "abi.encodeCall() with a literal argument can be encoded with the wrong "
        "type; pin solc >= 0.8.14"),
    # 35.8 -- SOL-2021-1 .. -4.
    Advisory(
        "SOL-2021-1", (0, 6, 0), (0, 8, 3), (r"keccak256\s*\(", r"\bassembly\b"),
        "the keccak256 optimizer may cache a hash whose pre-image was mutated "
        "via assembly, returning a stale digest"),
    Advisory(
        "SOL-2021-2", (0, 4, 16), (0, 8, 4), (r"abi\.decode\s*\(", r"\[\]\[\]"),
        "abi.decode of a two-dimensional dynamic array into memory can overflow "
        "the allocated region"),
    Advisory(
        "SOL-2021-3", (0, 6, 5), (0, 8, 9), (r"\bimmutable\b", r"\bassembly\b"),
        "a signed-integer immutable read from inline assembly is not "
        "sign-extended and yields a wrong value"),
    Advisory(
        "SOL-2021-4", (0, 8, 8), (0, 8, 9),
        (r"\btype\s+\w+\s+is\s+(?:u?int(?:8|16|24|32|40|48|56)|bytes[1-9])\b",),
        "a user-defined value type narrower than 256 bits may be stored without "
        "cleanup; pin solc >= 0.8.9"),
    # 35.9 -- SOL-2016 .. SOL-2020 historical tail.
    Advisory(
        "SOL-2020-1", (0, 0, 0), (0, 7, 4), (r"new\s+bytes\s*\(",),
        "empty dynamic byte-array copy to storage can leave the length slot "
        "dirty (historical encoder bug); use solc >= 0.7.4",
        "low"),
    Advisory(
        "SOL-2016-1", (0, 0, 0), (0, 4, 14), (r"\becrecover\s*\(",),
        "ecrecover on a legacy compiler lacks input validation; correctness "
        "depends on an EthTrust legacy overriding requirement",
        "low"),
    # 35.10 -- compiler floors (blanket / version-only).
    Advisory(
        "FLOOR-0.8.0", (0, 0, 0), (0, 8, 0), (),
        "compiler floor: no solc < 0.8.0 without meeting the legacy overriding "
        "requirements (no built-in overflow checks, older codegen)",
        "low"),
    Advisory(
        "FLOOR-0.3.0", (0, 0, 0), (0, 3, 0), (),
        "compiler floor: solc < 0.3 is never acceptable",
        "medium"),
)

# Precompiled patterns paired with their advisory. ``re.DOTALL`` lets ``.`` span
# newlines so multi-line assembly patterns match.
_COMPILED: tuple[tuple[Advisory, tuple[re.Pattern[str], ...]], ...] = tuple(
    (adv, tuple(re.compile(p, re.DOTALL) for p in adv.patterns))
    for adv in _ADVISORIES
)


def find_miscompilation_issues(
    sources: list[tuple[str, str]],
) -> list[MiscompIssue]:
    """Flag SOL-ID compiler miscompilations (source pattern AND forbidden version)."""
    issues: list[MiscompIssue] = []
    for path, raw in sources:
        # Blank comments/strings before matching: an advisory trigger pattern
        # (``ecrecover(``, ``assembly``, ``.push(`` ...) — or even a ``pragma``
        # line — that appears only inside a comment or string literal must not
        # combine with a real pragma to raise a high-confidence miscompilation
        # finding. strip_noncode replaces each span with same-length spaces, so
        # every offset (and hence every _line_of result) is unchanged.
        text = strip_noncode(raw)
        pragmas = [
            (m, rng)
            for m in _PRAGMA_RE.finditer(text)
            if (rng := _resolve_range(m.group(1).strip())) is not None
        ]
        if not pragmas:
            continue
        for adv, patterns in _COMPILED:
            if not all(rx.search(text) for rx in patterns):
                continue
            for m, allowed in pragmas:
                if _intersects(allowed, adv.lo, adv.hi):
                    issues.append(MiscompIssue(
                        adv.sol_id, path, _line_of(text, m.start()),
                        m.group(0).strip()[:80], adv.summary, adv.severity))
                    break
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "compiler-safety"
_META = {
    "floating-pragma": ("low", "high"),
    "outdated-pragma": ("medium", "high"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_pragma_issues(sources):
        sev, conf = _META.get(issue.shape, ("low", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    for mi in find_miscompilation_issues(sources):
        # Both a source pattern and a forbidden version matched -> high confidence.
        out.append(StaticAnalysisFinding(
            detector=f"compiler-miscompilation:{mi.sol_id}", severity=mi.severity,
            file=mi.file, line=mi.line,
            description=f"[compiler-miscompilation] {mi.sol_id}: {mi.rationale}",
            confidence="high"))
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
        tool="pragma-scan", command="audit-core pragma-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
