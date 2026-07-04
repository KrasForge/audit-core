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
