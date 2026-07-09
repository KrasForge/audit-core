"""Shared helpers for Soroban detectors.

Detectors read the parsed Rust model (``#[contractimpl]`` blocks and their
functions) from the :class:`~audit_core.soroban.detectors.DetectorContext`.
Parsing is done once per context and cached here so multiple detectors do not
each re-scan the source.
"""

from __future__ import annotations

from audit_core.soroban import source
from audit_core.soroban.detectors import DetectorContext

# Storage-key / function names that typically gate privileged actions.
ADMIN_NAMES = frozenset({
    "admin", "owner", "authority", "governance", "manager", "operator",
})


def impls(ctx: DetectorContext) -> list[source.ContractImpl]:
    cache = ctx._parse_cache
    if "impls" not in cache:
        cache["impls"] = source.parse_contract_impls(ctx.sources)
    return cache["impls"]


def functions(ctx: DetectorContext) -> list[source.ContractFn]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = [fn for impl in impls(ctx) for fn in impl.fns]
    return cache["functions"]


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
