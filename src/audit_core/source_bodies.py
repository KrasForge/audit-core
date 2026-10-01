"""One brace-matched function-body extractor, shared. (#3859)

Function bodies are not in the artifacts: from p2 onward a producer has a name
and a ``file:line``, not the code. Three p4 modules each grew a private
extractor to get the code back (``surface_sweep._func_bodies``,
``lane_briefing._brace_block``, ``business_logic_review._function_body``), each
re-implementing the same depth count, and the typed-decision state helper
(:mod:`audit_core.jev_state`) needs a fourth. This is the one implementation
all four call. Pure: text in, offsets and text out.
"""

from __future__ import annotations

import re


def match_brace(text: str, open_idx: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_idx*, or ``len(text)``.

    ``len(text)`` means the block is unterminated; every caller then takes the
    rest of the text as the body, which is what each of the three p4 copies
    did on its own.
    """
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def function_body_span(source: str, name: str) -> tuple[int, int, int] | None:
    """``(declaration start, open brace, close brace)`` of function *name*.

    Matches Solidity ``function name`` and Rust ``fn name``, and accepts only a
    declaration that HAS a body: an interface's bodyless declaration is
    skipped, because brace matching from it would start at the next ``{`` and
    return an unrelated enclosing body. (#2362)
    """
    if not name:
        return None
    for m in re.finditer(rf"\b(?:function|fn)\s+{re.escape(name)}\b", source):
        brace = source.find("{", m.end())
        semi = source.find(";", m.end())
        if brace == -1:
            continue
        if semi != -1 and semi < brace:
            continue  # bodyless declaration — keep looking for the real one
        return m.start(), brace, match_brace(source, brace)
    return None


def function_body(source: str, name: str) -> str | None:
    """The text between the braces of function *name*, or ``None``."""
    span = function_body_span(source, name)
    if span is None:
        return None
    _, brace, close = span
    return source[brace + 1:close]


_DECL_RE = re.compile(r"\b(?:function|fn|modifier|constructor|fallback|receive)\b")


def function_at_line(source: str, line: int) -> tuple[str, int, int, int] | None:
    """The innermost function whose declaration-to-close span holds *line*.

    Returns ``(name, declaration start, open brace, close brace)``. ``name``
    is ``constructor`` / ``fallback`` / ``receive`` for those members, which
    carry no name of their own.
    """
    if line < 1:
        return None
    lines = source.split("\n")
    if line > len(lines):
        return None
    offset = sum(len(x) + 1 for x in lines[:line - 1])
    best: tuple[str, int, int, int] | None = None
    for m in _DECL_RE.finditer(source):
        if m.start() > offset + len(lines[line - 1]):
            break
        head = source[m.end():m.end() + 200]
        kw = m.group(0)
        if kw in ("function", "fn", "modifier"):
            nm = re.match(r"\s+(\w+)", head)
            if not nm:
                continue
            name = nm.group(1)
        else:
            name = kw
        brace = source.find("{", m.end())
        semi = source.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        close = match_brace(source, brace)
        if m.start() <= offset + len(lines[line - 1]) and offset <= close:
            if best is None or m.start() >= best[1]:
                best = (name, m.start(), brace, close)
    return best
