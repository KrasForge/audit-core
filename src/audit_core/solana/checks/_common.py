"""Shared helpers for Solana detectors.

Detectors read the parsed Rust model (Accounts structs, instruction handlers)
from the :class:`~audit_core.solana.detectors.DetectorContext`. Parsing is done
once per context and cached here so the ten detectors do not each re-scan the
source.
"""

from __future__ import annotations

from audit_core.solana import source
from audit_core.solana.detectors import DetectorContext

# Account field names that authorize actions and are expected to sign.
AUTHORITY_NAMES = frozenset({
    "authority", "owner", "admin", "signer", "user", "creator", "payer",
    "manager", "governance", "delegate",
})

# Canonical sysvar account names.
SYSVAR_NAMES = frozenset({
    "clock", "rent", "instructions", "slot_hashes", "slothashes",
    "epoch_schedule", "stake_history", "recent_blockhashes", "fees",
})

_STRUCT_CACHE: dict[int, list[source.AccountsStruct]] = {}
_IX_CACHE: dict[int, list[source.InstructionFn]] = {}


def structs(ctx: DetectorContext) -> list[source.AccountsStruct]:
    key = id(ctx)
    if key not in _STRUCT_CACHE:
        _STRUCT_CACHE[key] = source.parse_accounts_structs(ctx.sources)
    return _STRUCT_CACHE[key]


def instructions(ctx: DetectorContext) -> list[source.InstructionFn]:
    key = id(ctx)
    if key not in _IX_CACHE:
        _IX_CACHE[key] = source.parse_instructions(ctx.sources)
    return _IX_CACHE[key]


def clear_cache(ctx: DetectorContext) -> None:
    _STRUCT_CACHE.pop(id(ctx), None)
    _IX_CACHE.pop(id(ctx), None)
