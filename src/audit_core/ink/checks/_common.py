"""Shared helpers for ink! detectors.

ink! entry points (``#[ink(message)]`` functions) are the units detectors work
over. This parses them once per context and provides a brace-matched body
extractor the flow detectors reuse.
"""

from __future__ import annotations

import re

from audit_core.ink import source
from audit_core.ink.detectors import DetectorContext

# A #[ink(message)] function header, for body extraction.
MESSAGE_FN = re.compile(
    r"#\[ink\(message(?P<flags>[^\]]*)\)\]\s*(?:pub\s+)?fn\s+(?P<name>\w+)\s*"
    r"\((?P<params>[^)]*)\)[^{]*\{"
)


def entry_points(ctx: DetectorContext) -> list[source.InkFn]:
    cache = ctx._parse_cache
    if "entry_points" not in cache:
        cache["entry_points"] = source.parse_entry_points(ctx.sources)
    return cache["entry_points"]


_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow cast / hardcoded-decimal must not treat
    the prose inside a string literal or a trailing comment as code: a panic
    message ("insufficient balance") or an oracle pair id ("ETH/USD") is not
    arithmetic. Real code never lives inside a string, so blanking the contents
    is safe; callers still report the original line/context.
    """
    line = _STRING_LITERAL.sub('""', line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


def body_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)
