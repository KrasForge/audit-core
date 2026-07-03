"""Shared helpers for CosmWasm detectors.

Parses the entry points and execute() match arms once per context and provides a
brace-matched function-body extractor the migrate/reply detectors reuse.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm import source
from audit_core.cosmwasm.detectors import DetectorContext

_ARMS_CACHE: dict[int, list[source.ExecuteArm]] = {}

# Authorization markers common to CosmWasm access checks.
AUTH = re.compile(
    r"info\.sender|ensure!|ensure_eq!|assert_admin|assert_owner|only_owner|"
    r"is_admin|ADMIN\b|OWNER\b|require_admin|assert_sender"
)


def execute_arms(ctx: DetectorContext) -> list[source.ExecuteArm]:
    key = id(ctx)
    if key not in _ARMS_CACHE:
        _ARMS_CACHE[key] = source.execute_arms(ctx.sources)
    return _ARMS_CACHE[key]


def clear_cache(ctx: DetectorContext) -> None:
    _ARMS_CACHE.pop(id(ctx), None)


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
