"""Shared helpers for Soroban detectors.

Detectors read the parsed Rust model (``#[contractimpl]`` blocks and their
functions) from the :class:`~audit_core.soroban.detectors.DetectorContext`.
Parsing is done once per context and cached here so multiple detectors do not
each re-scan the source.
"""

from __future__ import annotations

import re

from audit_core.pack_check_common import strip_literals as strip_literals
from audit_core.soroban import source
from audit_core.soroban.detectors import DetectorContext

# Storage-key / function names that typically gate privileged actions.
ADMIN_NAMES = frozenset({
    "admin", "owner", "authority", "governance", "manager", "operator",
})

# One `name: [&][mut] Type` binding in a Rust parameter list. Type capture stops
# at the first generic / path segment, which is all the detectors need.
_PARAM_RE = re.compile(r"(?P<name>\w+)\s*:\s*(?:&\s*)?(?:mut\s+)?(?P<ty>[\w:]+)")


def params(fn: source.ContractFn) -> list[tuple[str, str]]:
    """Return ``(name, type)`` pairs parsed from *fn*'s parameter list."""
    return [(m.group("name"), m.group("ty")) for m in _PARAM_RE.finditer(fn.params)]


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
