"""Shared helpers for CosmWasm detectors.

Parses the entry points and execute() match arms once per context and provides a
brace-matched function-body extractor the migrate/reply detectors reuse.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm import source
from audit_core.cosmwasm.detectors import DetectorContext

# Authorization markers common to CosmWasm access checks.
AUTH = re.compile(
    r"info\.sender|ensure!|ensure_eq!|assert_admin|assert_owner|only_owner|"
    r"is_admin|ADMIN\b|OWNER\b|require_admin|assert_sender"
)


def execute_arms(ctx: DetectorContext) -> list[source.ExecuteArm]:
    cache = ctx._parse_cache
    if "execute_arms" not in cache:
        cache["execute_arms"] = source.execute_arms(ctx.sources)
    return cache["execute_arms"]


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


_FN_RE = re.compile(r"pub\s+fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)[^{]*\{")


def _brace_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def iter_functions(text: str):
    """Yield ``(name, body, start_line)`` for each ``pub fn`` in *text*."""
    for m in _FN_RE.finditer(text):
        brace = m.end() - 1
        body = text[brace + 1:_brace_end(text, brace)]
        yield m.group("name"), body, text.count("\n", 0, m.start()) + 1


def fn_body(text: str, name: str) -> tuple[str, int] | None:
    """Return the (body, start-line) of ``pub fn <name>(...) { ... }``."""
    m = re.search(rf"pub\s+fn\s+{re.escape(name)}\s*(?:<[^>]*>)?\s*\([^)]*\)[^{{]*\{{", text)
    if not m:
        return None
    brace = m.end() - 1
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace + 1:i], text.count("\n", 0, m.start()) + 1
    return text[brace + 1:], text.count("\n", 0, m.start()) + 1
