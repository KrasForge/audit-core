"""Shared helpers for Solana detectors.

Detectors read the parsed Rust model (Accounts structs, instruction handlers)
from the :class:`~audit_core.solana.detectors.DetectorContext`. Parsing is done
once per context and cached here so the ten detectors do not each re-scan the
source.
"""

from __future__ import annotations

import re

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

_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow cast / hardcoded decimal must not treat
    the prose inside a string literal or a trailing comment as code (a
    ``msg!``/``require!`` message or an oracle pair id like "ETH/USD" is not
    arithmetic). Real code never lives inside a string, so blanking is safe;
    callers still report the original line.
    """
    line = _STRING_LITERAL.sub('""', line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def structs(ctx: DetectorContext) -> list[source.AccountsStruct]:
    cache = ctx._parse_cache
    if "structs" not in cache:
        cache["structs"] = source.parse_accounts_structs(ctx.sources)
    return cache["structs"]


def instructions(ctx: DetectorContext) -> list[source.InstructionFn]:
    cache = ctx._parse_cache
    if "instructions" not in cache:
        cache["instructions"] = source.parse_instructions(ctx.sources)
    return cache["instructions"]


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
