"""Phase 3 - Denial-of-service and griefing pass.

Two high-frequency availability bugs: a loop bound by a state array that any
user can grow (iteration cost climbs until the flow is gas-bricked) and an
external transfer or call inside a loop (push-payment DoS: one reverting or
gas-heavy recipient bricks the batch for everyone). Source-level pass, folds
into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.solidity_references import storage_references

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_LOOP_RE = re.compile(r"\b(for|while)\b\s*\(")
# `Type[] name;` at statement end: state-array declarations. A local with a
# `memory` / `calldata` / `storage` location keyword sits between `]` and the
# name and so is excluded, as are `calldata` parameters.
_STATE_ARRAY_RE = re.compile(
    r"\b(?:address|uint\d*|int\d*|bool|bytes\d*|string|[A-Z]\w*)"
    r"\s*\[\s*\]\s*(?:public|private|internal)?\s*(\w+)\s*;")
_LENGTH_REF_RE = re.compile(r"(\w+)\s*\.\s*length\b")
# A local caching a state array's length: `len = arr.length`. The common
# `uint len = arr.length; for(; i < len;)` style hides the array from the loop
# header, so track these locals and treat a loop bounded by one as unbounded.
# (#1065)
_LEN_CACHE_RE = re.compile(r"\b(\w+)\s*=\s*(\w+)\s*\.\s*length\b")
_FUNC_RE = re.compile(r"\bfunction\s+\w+\s*\(")
_WORD_RE = re.compile(r"\b\w+\b")
# External value movement / low-level call inside a loop body.
_CALL_RE = re.compile(
    r"\.\s*(?:transfer|transferFrom|send|call|safeTransfer|safeTransferFrom)\s*"
    r"(?:\{[^}]*\})?\s*\(")


@dataclass(frozen=True)
class DosIssue:
    """A denial-of-service / griefing exposure."""

    shape: str      # unbounded-loop | call-in-loop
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


def _match_block(text: str, open_pos: int, opener: str, closer: str) -> int:
    """Return the index of the balanced closer for the opener at open_pos."""
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _loops(text: str) -> list[tuple[str, str, int, int, int]]:
    """Return (keyword, header, body_start, body_end, line) for each loop."""
    out: list[tuple[str, str, int, int, int]] = []
    for m in _LOOP_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match_block(text, paren, "(", ")")
        header = text[paren:close + 1]
        k = close + 1
        while k < len(text) and text[k] in " \t\r\n":
            k += 1
        if k < len(text) and text[k] == "{":
            end = _match_block(text, k, "{", "}")
        else:
            semi = text.find(";", k)
            end = semi if semi != -1 else len(text) - 1
        out.append((m.group(1), header, k, end, _line_of(text, m.start())))
    return out


def _func_bodies(text: str) -> list[tuple[int, int]]:
    """(brace_start, brace_end) char offsets of every function body."""
    spans: list[tuple[int, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        spans.append((brace, _match_block(text, brace, "{", "}")))
    return spans


def _enclosing(spans: list[tuple[int, int]], pos: int) -> tuple[int, int] | None:
    """The innermost function span containing *pos*, or None."""
    best: tuple[int, int] | None = None
    for a, b in spans:
        if a <= pos <= b and (best is None or a > best[0]):
            best = (a, b)
    return best


def find_dos_issues(sources: list[tuple[str, str]]) -> list[DosIssue]:
    """Flag unbounded state-array loops and external calls inside loops."""
    issues: list[DosIssue] = []
    for path, raw in sources:
        # Match on comment/string-stripped source so a `for` / `while` / a
        # `.transfer(` / a `Type[] name;` decl that lives only inside a comment
        # or a string literal can neither fabricate a finding (a commented
        # `recipient.transfer(1)` inside a loop body wrongly emitting
        # `call-in-loop`, a commented-out state-array decl skewing
        # `unbounded-loop`) nor let a string brace desync the loop-body brace
        # matcher. strip_noncode blanks each span to same-length spaces, so
        # every offset and `_line_of` result is unchanged.
        text = strip_noncode(raw)
        state_arrays = set(_STATE_ARRAY_RE.findall(text))
        loops = _loops(text)
        fspans = _func_bodies(text)
        # locals that cache a *state* array's length: (position, local, array).
        len_caches = [(m.start(), m.group(1), m.group(2))
                      for m in _LEN_CACHE_RE.finditer(text)
                      if m.group(2) in state_arrays]

        for _kw, header, bs, _be, line in loops:
            snippet, arr = "", ""
            span = _enclosing(fspans, bs)
            prefix = text[span[0]:bs] if span else ""
            aliases = storage_references(prefix, len(prefix))
            # The explicit dynamic-array storage type proves this is a state
            # reference even when the backing array is a struct member.
            array_aliases = set(re.findall(
                r"\[\s*\]\s+storage\s+(\w+)\s*=", prefix)) & aliases.keys()
            array_names = state_arrays | array_aliases
            for name in _LENGTH_REF_RE.findall(header):
                if name in array_names:
                    snippet, arr = f"{name}.length", aliases.get(name, name)
                    break
            if not arr:
                # The loop is bounded by a local that cached a state array's
                # length earlier in the same function. (#1065)
                span = _enclosing(fspans, bs)
                words = {w.group(0) for w in _WORD_RE.finditer(header)}
                scoped_caches = len_caches + [
                    (span[0] + m.start(), m.group(1), m.group(2))
                    for m in _LEN_CACHE_RE.finditer(prefix)
                    if span and m.group(2) in array_aliases
                ]
                for pos, local, array in scoped_caches:
                    if local in words and span and span[0] <= pos < bs:
                        snippet, arr = f"{local} (cached {array}.length)", aliases.get(array, array)
                        break
            if arr:
                issues.append(DosIssue(
                    "unbounded-loop", path, line, snippet,
                    f"loop bound by state array {arr}.length; any caller that "
                    "grows the array raises iteration cost until the flow runs "
                    "out of gas"))

        # A call is reported once per call-site even when several loops nest
        # around it: check each call position against every loop body span.
        for cm in _CALL_RE.finditer(text):
            for _kw, _header, bs, be, _line in loops:
                if bs <= cm.start() <= be:
                    issues.append(DosIssue(
                        "call-in-loop", path, _line_of(text, cm.start()),
                        cm.group(0).strip(), "external transfer or call inside a "
                        "loop; one reverting or gas-heavy recipient bricks the whole "
                        "batch (push-payment DoS), use the pull-payment pattern"))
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

_DASP = "DASP-6 Denial of Service"
_META = {
    "unbounded-loop": ("high", "medium"),
    "call-in-loop": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_dos_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_DASP}] {issue.rationale}", confidence=conf))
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
        tool="dos-scan", command="audit-core dos-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
