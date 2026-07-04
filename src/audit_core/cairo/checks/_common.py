"""Shared helpers for Cairo detectors (parse cache)."""

from __future__ import annotations

from audit_core.cairo import source
from audit_core.cairo.detectors import DetectorContext


def functions(ctx: DetectorContext) -> list[source.CairoFunction]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = source.parse_functions(ctx.sources)
    return cache["functions"]


def contracts(ctx: DetectorContext) -> list[source.CairoContract]:
    cache = ctx._parse_cache
    if "contracts" not in cache:
        cache["contracts"] = source.parse_contracts(ctx.sources)
    return cache["contracts"]


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
