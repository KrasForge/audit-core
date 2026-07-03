"""Shared helpers for Cairo detectors (parse cache)."""

from __future__ import annotations

from audit_core.cairo import source
from audit_core.cairo.detectors import DetectorContext

_FUNC_CACHE: dict[int, list[source.CairoFunction]] = {}
_CONTRACT_CACHE: dict[int, list[source.CairoContract]] = {}


def functions(ctx: DetectorContext) -> list[source.CairoFunction]:
    key = id(ctx)
    if key not in _FUNC_CACHE:
        _FUNC_CACHE[key] = source.parse_functions(ctx.sources)
    return _FUNC_CACHE[key]


def contracts(ctx: DetectorContext) -> list[source.CairoContract]:
    key = id(ctx)
    if key not in _CONTRACT_CACHE:
        _CONTRACT_CACHE[key] = source.parse_contracts(ctx.sources)
    return _CONTRACT_CACHE[key]


def clear_cache(ctx: DetectorContext) -> None:
    _FUNC_CACHE.pop(id(ctx), None)
    _CONTRACT_CACHE.pop(id(ctx), None)
