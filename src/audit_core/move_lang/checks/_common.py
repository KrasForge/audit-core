"""Shared helpers for Move detectors.

Parses the Move source once per context and caches the functions and structs so
the detectors do not each re-scan.
"""

from __future__ import annotations

import re

from audit_core.move_lang import source
from audit_core.move_lang.detectors import DetectorContext

# A capability type: a struct whose name reads like a capability handle.
CAP_NAME = re.compile(r"\b\w*(Cap|Capability|AdminCap|OwnerCap|MintCap|TreasuryCap)\b")

_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow cast / hardcoded decimal must not treat
    the prose inside a string literal or a trailing comment as code (a Move
    ``abort`` message or an oracle pair id like "ETH/USD" is not arithmetic).
    Real code never lives inside a string, so blanking is safe; callers still
    report the original line.
    """
    line = _STRING_LITERAL.sub('""', line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def functions(ctx: DetectorContext) -> list[source.MoveFunction]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = source.parse_functions(ctx.sources)
    return cache["functions"]


def structs(ctx: DetectorContext) -> list[source.MoveStruct]:
    cache = ctx._parse_cache
    if "structs" not in cache:
        cache["structs"] = source.parse_structs(ctx.sources)
    return cache["structs"]


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()


# A function header plus its opening brace. Used by the body-scanning detectors
# that need the raw text of a function body (auth checks, call ordering, loops).
_FUN_START = re.compile(
    r"(?P<mods>(?:(?:public(?:\s*\([^)]*\))?|entry|native|inline)\s+)*)"
    r"fun\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)(?P<header>[^{;]*)\{"
)


def _body_end(text: str, brace_pos: int) -> int:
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
    """Yield ``(match, body)`` for every function definition in *text*.

    ``match`` exposes the ``mods`` / ``name`` / ``params`` / ``header`` groups;
    ``body`` is the brace-matched function body (excluding the outer braces).
    """
    for m in _FUN_START.finditer(text):
        brace = m.end() - 1
        yield m, text[brace + 1:_body_end(text, brace)]


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1
