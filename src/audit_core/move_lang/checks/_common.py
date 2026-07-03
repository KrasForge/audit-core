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

_FUNC_CACHE: dict[int, list[source.MoveFunction]] = {}
_STRUCT_CACHE: dict[int, list[source.MoveStruct]] = {}


def functions(ctx: DetectorContext) -> list[source.MoveFunction]:
    key = id(ctx)
    if key not in _FUNC_CACHE:
        _FUNC_CACHE[key] = source.parse_functions(ctx.sources)
    return _FUNC_CACHE[key]


def structs(ctx: DetectorContext) -> list[source.MoveStruct]:
    key = id(ctx)
    if key not in _STRUCT_CACHE:
        _STRUCT_CACHE[key] = source.parse_structs(ctx.sources)
    return _STRUCT_CACHE[key]


def clear_cache(ctx: DetectorContext) -> None:
    _FUNC_CACHE.pop(id(ctx), None)
    _STRUCT_CACHE.pop(id(ctx), None)
