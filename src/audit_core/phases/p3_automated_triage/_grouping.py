"""One finding per contract, for detectors whose answer is the same at every site.

A contract with twelve unguarded setters needs one decision and not twelve. The
other places stay in the finding, so nothing is hidden from who reads it.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import replace

from audit_core.models import StaticAnalysisFinding

from ._solparse import strip_noncode

_CONTRACT_RE = re.compile(r"^\s*(?:abstract\s+)?(?:contract|library|interface)\s+\w+", re.MULTILINE)


def one_per_contract(
    findings: Iterable[StaticAnalysisFinding],
    sources: Iterable[tuple[str, str]],
    detectors: frozenset[str],
    label: Callable[[StaticAnalysisFinding], str] = lambda f: "",
) -> list[StaticAnalysisFinding]:
    """*findings* with those of *detectors* folded into the first in each contract.

    *label* names what one of them is about, for detectors that report several
    things on one line.
    """
    texts = dict(sources)
    starts: dict[str, list[int]] = {}
    groups: dict[tuple, list[StaticAnalysisFinding]] = {}
    for n, f in enumerate(findings):
        if f.detector not in detectors:
            groups[(n,)] = [f]
            continue
        if f.file not in starts:
            code = strip_noncode(texts.get(f.file, ""))
            # From the end of the match: the leading blank lines belong to it too.
            starts[f.file] = [code.count("\n", 0, m.end()) + 1 for m in _CONTRACT_RE.finditer(code)]
        key = (f.detector, f.file, bisect_right(starts[f.file], f.line))
        groups.setdefault(key, []).append(f)
    return [_fold(group, label) for group in groups.values()]


def _fold(group: list[StaticAnalysisFinding],
          label: Callable[[StaticAnalysisFinding], str]) -> StaticAnalysisFinding:
    first = min(group, key=lambda f: f.line)
    places: dict[int, list[str]] = {}
    for f in sorted(group, key=lambda f: f.line):
        if f is first or (f.line == first.line and label(f) == label(first)):
            continue
        names = places.setdefault(f.line, [])
        if (name := label(f)) and name not in names:
            names.append(name)
    if not places:
        return first
    where = ", ".join(f"line {n}" + (f" ({', '.join(names)})" if names else "")
                      for n, names in places.items())
    return replace(first, otherLines=[n for n in places if n != first.line],
                   description=f"{first.description}. Same in this contract: {where}")
