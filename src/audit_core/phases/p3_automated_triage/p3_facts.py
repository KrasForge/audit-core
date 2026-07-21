"""Shared Phase-3 fact extraction (#2015).

The migrated p3 detectors each re-parse the same surface — function bodies, call
edges, guards — from the source. This module is the **single p3 fact base**: the
common extractors built once from the ``_solparse`` substrate and consumed by the
detectors, so a parsing fix lands in one place and the facts stay uniform across
detectors. It is also the natural seam where a future Slither-IR fact source (a
soundness upgrade) would drop in behind the same interface.

Extractors here are lifted verbatim from the copies that were duplicated across
detectors, so adopting them is an output-identical refactor (the detectors'
golden good/bad fixtures stay green).
"""

from __future__ import annotations

import re

# ``function <name>(`` header — the anchor every function-body walker keys off.
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


def func_bodies(text: str) -> list[tuple[str, str, int]]:
    """Every function's ``(name, full-text-including-signature, 1-based line)``.

    Brace-matches each ``function <name>(...) { … }`` body, skipping declarations
    (``function f() external;``) where a ``;`` precedes the opening brace. The
    canonical extractor shared across the p3 detectors (#2015).
    """
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        sig = text[m.start():brace]
        out.append((m.group(1), sig + text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out
