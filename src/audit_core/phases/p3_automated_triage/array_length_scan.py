"""Phase 3 - parallel-array length-mismatch pass.

A function that iterates two or more **co-indexed** dynamic-array arguments
(``a[i]`` and ``b[i]`` under one loop index) without first requiring that their
lengths are equal. When a caller passes arrays of different lengths the loop
either reverts partway (a griefing / batch-DoS vector) or, in ``unchecked`` /
assembly-indexed variants, reads past the end of the shorter array and pairs the
wrong elements — e.g. the wrong recipient with the wrong amount, or the wrong
governance target with the wrong call value. Ubiquitous in airdrop /
batch-transfer / multicall / batch-governance entry points.

This generalises the ERC-1155-specific ``erc1155-length-mismatch`` shape in
:mod:`audit_core.phases.p3_automated_triage.nft_scan` (which fires only on a
``*batch*`` function that uses ``ids`` + ``amounts``) to any co-indexed
dynamic-array pair. The ERC-1155 ``*batch*`` ids/amounts case is deliberately
left to ``nft_scan`` so the two passes never double-report the same function.

Precision is kept high by three gates: the function must declare **at least two**
dynamic-array parameters, it must actually **iterate** (a ``for`` / ``while``
loop is present) and **co-index** two of those arrays by the same variable, and
it must carry **no** length-equality assertion (``a.length == b.length`` or the
``a.length != b.length`` revert form). Any of those missing and the function is
left silent. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# A dynamic-array parameter: ``TYPE[] [calldata|memory|storage] NAME``. Only
# empty brackets — a fixed-size array (``uint[3]``) has a compile-time length and
# cannot mismatch. The type may itself be an array (``uint[][]``) or a qualified
# name (``IERC20[]``); the trailing ``[]`` before the location/name is what
# matters.
_ARRAY_PARAM_RE = re.compile(
    r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\[\s*\])*\s*\[\s*\]"
    r"\s*(?:calldata|memory|storage)?\s+([A-Za-z_]\w*)")
# ``NAME[idx]`` with an identifier index (a loop variable), never a literal or an
# expression — a constant index (``a[0]``) is not co-indexing.
_INDEX_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]")
# A length-equality assertion tying two arrays together, in either the
# ``a.length == b.length`` (require) or ``a.length != b.length`` (revert) form.
_LENGTH_CHECK_RE = re.compile(
    r"\.length\s*(?:==|!=)|(?:==|!=)\s*[A-Za-z_]\w*\.length")
_LOOP_RE = re.compile(r"\bfor\s*\(|\bwhile\s*\(")
# nft_scan already owns the ERC-1155 ``*batch*`` ids/amounts case.
_BATCH_RE = re.compile(r"batch", re.IGNORECASE)
_IDS_RE = re.compile(r"\bids\b")
_AMOUNTS_RE = re.compile(r"\bamounts\b|\bvalues\b")


@dataclass(frozen=True)
class ArrayLengthIssue:
    """A co-indexed dynamic-array pair with no length-equality check."""

    shape: str      # mismatched-array-length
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


@dataclass(frozen=True)
class _Func:
    name: str
    params: str
    body: str
    line: int


def _functions(text: str) -> list[_Func]:
    """Every ``function NAME(params) [mods] { body }`` with its param list and
    body span. Interface / abstract declarations (``;`` before ``{``) are
    skipped."""
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        params = text[paren + 1:j]
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract function with no body
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(m.group(1), params, text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1))
    return funcs


def find_array_length_issues(
    sources: list[tuple[str, str]],
) -> list[ArrayLengthIssue]:
    """Flag functions that co-index dynamic-array params with no length check."""
    issues: list[ArrayLengthIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        for f in _functions(text):
            arrays = set(_ARRAY_PARAM_RE.findall(f.params))
            if len(arrays) < 2:
                continue  # need at least two arrays to mismatch
            if not _LOOP_RE.search(f.body):
                continue  # the bug bites during iteration
            if _LENGTH_CHECK_RE.search(f.body):
                continue  # lengths are tied together — safe
            # Defer the ERC-1155 *batch* ids/amounts case to nft_scan so the two
            # passes never double-report the same function.
            if (_BATCH_RE.search(f.name) and _IDS_RE.search(f.body)
                    and _AMOUNTS_RE.search(f.body)):
                continue
            by_index: dict[str, set[str]] = {}
            for name, idx in _INDEX_RE.findall(f.body):
                if name in arrays:
                    by_index.setdefault(idx, set()).add(name)
            paired = sorted({
                n for names in by_index.values() if len(names) >= 2
                for n in names})
            if len(paired) < 2:
                continue  # no two arrays share a loop index
            issues.append(ArrayLengthIssue(
                "mismatched-array-length", path, f.line, f"function {f.name}",
                f"function {f.name}(...) iterates co-indexed dynamic arrays "
                f"({', '.join(paired)}) with no length-equality check; a caller "
                f"passing arrays of different lengths reverts the batch partway "
                f"(griefing / batch DoS) or, under unchecked/assembly indexing, "
                f"pairs mismatched elements — require "
                f"{paired[0]}.length == {paired[1]}.length before the loop"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "array-length"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_array_length_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_TAG}] {issue.rationale}",
            confidence="medium"))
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
        tool="array-length-scan", command="audit-core array-length-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
