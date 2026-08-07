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
the co-indexed arrays must carry **no** length-equality assertion tying *them*
together (``a.length == b.length``, the ``a.length != b.length`` revert form, or
both compared against one shared bound). Any of those missing and the function is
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
# An equality comparison with a ``.length`` on at least one side, capturing both
# operands so the guard can be resolved pair-by-pair. Only an *identifier* is
# accepted opposite the ``.length`` — a numeric bound never ties two arrays
# together. The previous pattern matched any ``.length ==`` at all and was applied
# as a whole-function veto, so a bare non-empty guard such as
# ``if (to.length == 0) revert EmptyArray();`` — which says nothing about the
# second array — silenced the detector completely (#2678).
_LENGTH_CMP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\.length\s*(?:==|!=)\s*([A-Za-z_]\w*(?:\.length)?)"
    r"|\b([A-Za-z_]\w*)\s*(?:==|!=)\s*([A-Za-z_]\w*)\.length")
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


def _length_ties(body: str, arrays: set[str]) -> dict[str, str]:
    """Map each array param to the id of the length-group its guards put it in.

    Two arrays share a group when an assertion ties their lengths — directly
    (``a.length == b.length``) or transitively through a common operand, be it a
    third array (``a.length == x.length`` plus ``b.length == x.length``) or a
    shared bound (``a.length == n`` plus ``b.length == n``). An array named by no
    such comparison keeps a group of its own, so it never reads as guarded
    against another array (#2678).
    """
    parent: dict[str, str] = {}

    def find(key: str) -> str:
        parent.setdefault(key, key)
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for m in _LENGTH_CMP_RE.finditer(body):
        if m.group(1) is not None:
            rhs = m.group(2)
            other = (f"len:{rhs[:-len('.length')]}" if rhs.endswith(".length")
                     else f"bound:{rhs}")
            union(f"len:{m.group(1)}", other)
        else:
            union(f"len:{m.group(4)}", f"bound:{m.group(3)}")
    return {name: find(f"len:{name}") for name in arrays}


#: `address[] memory path = new address[](2);` — a memory array whose length is
#: an integer literal, so every literal index into it is decidable by folding.
_LITERAL_ALLOC_RE = re.compile(
    r"\b[\w.]+(?:\s*\[\s*\])*\s+memory\s+(\w+)\s*=\s*"
    r"new\s+[\w.]+\s*\[\s*\]\s*\(\s*(\d+)\s*\)")

#: `path[2] =` — a write at a literal index.
_LITERAL_INDEX_WRITE_RE = re.compile(r"\b(\w+)\s*\[\s*(\d+)\s*\]\s*=(?!=)")

#: `path = something` — a reassignment that invalidates the folded length.
_REASSIGN_RE = re.compile(r"\b(\w+)\s*=(?!=)")


def constant_index_out_of_bounds(
    body: str,
) -> list[tuple[str, int, int, int]]:
    """``(array, length, index, offset)`` for decidable OOB writes. Pure. (#3582)

    Two literals compared — no dataflow, no loop analysis, no cross-function
    reasoning — and it is a class no detector owned. `array_length_scan`'s
    charter is co-indexed dynamic-array PARAMETERS iterated in a loop, and all
    three of its gates fail on this shape: no array parameters, no loop, and
    `_INDEX_RE` accepts only an identifier index because a constant index is not
    co-indexing. So this is a new shape here, not a relaxation of those gates.

    On the Mochi target `ReferralFeePoolV0.claimRewardAsMochi` allocates
    `new address[](2)` and writes `path[2]`, which reverts `Panic(0x32)`
    unconditionally. It is the only function that pays referral rewards out of
    that pool, so every fee ever accrued is permanently unrecoverable while
    `addReward` keeps crediting. Solidity does not constant-fold memory-array
    bounds at compile time, and the function is untested.
    """
    out: list[tuple[str, int, int, int]] = []
    lengths: dict[str, tuple[int, int]] = {}
    for m in _LITERAL_ALLOC_RE.finditer(body or ""):
        lengths[m.group(1)] = (int(m.group(2)), m.end())
    if not lengths:
        return out
    for m in _LITERAL_INDEX_WRITE_RE.finditer(body):
        name, idx = m.group(1), int(m.group(2))
        entry = lengths.get(name)
        if entry is None:
            continue
        length, alloc_end = entry
        if m.start() < alloc_end or idx < length:
            continue
        # A reassignment between the allocation and the index makes the folded
        # length unsound, so say nothing rather than guess.
        between = body[alloc_end:m.start()]
        if any(r.group(1) == name for r in _REASSIGN_RE.finditer(between)):
            continue
        out.append((name, length, idx, m.start()))
    return out


def find_array_length_issues(
    sources: list[tuple[str, str]],
) -> list[ArrayLengthIssue]:
    """Flag functions that co-index dynamic-array params with no length check."""
    issues: list[ArrayLengthIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        for f in _functions(text):
            for name, length, idx, at in constant_index_out_of_bounds(f.body):
                issues.append(ArrayLengthIssue(
                    "constant-index-out-of-bounds", path,
                    f.line + f.body.count("\n", 0, at),
                    f"{name}[{idx}]",
                    f"'{name}' is allocated with length {length} in "
                    f"{f.name}(...) and then written at index {idx}, so every "
                    f"call reverts with Panic(0x32). Both the length and the "
                    f"index are literals in the same body, so this is decidable "
                    f"without analysis: whatever this function was meant to do "
                    f"it can never do. A guaranteed revert on a value-moving "
                    f"path is a permanent lock, not a style issue"))
            arrays = set(_ARRAY_PARAM_RE.findall(f.params))
            if len(arrays) < 2:
                continue  # need at least two arrays to mismatch
            if not _LOOP_RE.search(f.body):
                continue  # the bug bites during iteration
            # Defer the ERC-1155 *batch* ids/amounts case to nft_scan so the two
            # passes never double-report the same function.
            if (_BATCH_RE.search(f.name) and _IDS_RE.search(f.body)
                    and _AMOUNTS_RE.search(f.body)):
                continue
            by_index: dict[str, set[str]] = {}
            for name, idx in _INDEX_RE.findall(f.body):
                if name in arrays:
                    by_index.setdefault(idx, set()).add(name)
            # A set of arrays sharing one loop index is safe only when the guards
            # put *all* of them in one length-group. Resolving that per group
            # rather than vetoing the whole function on any ``.length ==`` keeps
            # a function that ties (a, b) but co-indexes an unchecked c in
            # scope (#2678).
            groups = _length_ties(f.body, arrays)
            unguarded = [
                sorted(names) for names in by_index.values()
                if len(names) >= 2 and len({groups[n] for n in names}) > 1]
            if not unguarded:
                continue  # no two arrays share an unguarded loop index
            paired = sorted({n for names in unguarded for n in names})
            # Name two arrays the guards actually leave untied, not just the
            # first two of the group — in ``a.length == b.length`` with a third
            # co-indexed c, the missing check is against c (#2678).
            group = unguarded[0]
            pair = next(
                (a, b) for i, a in enumerate(group) for b in group[i + 1:]
                if groups[a] != groups[b])
            issues.append(ArrayLengthIssue(
                "mismatched-array-length", path, f.line, f"function {f.name}",
                f"function {f.name}(...) iterates co-indexed dynamic arrays "
                f"({', '.join(paired)}) with no length-equality check; a caller "
                f"passing arrays of different lengths reverts the batch partway "
                f"(griefing / batch DoS) or, under unchecked/assembly indexing, "
                f"pairs mismatched elements. Require "
                f"{pair[0]}.length == {pair[1]}.length before the loop"))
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
            detector=issue.shape,
            # A guaranteed revert on a value-moving path is a permanent fund
            # lock, not a batch-griefing risk. (#3582)
            severity=("high" if issue.shape == "constant-index-out-of-bounds"
                      else "medium"),
            file=issue.file,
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
