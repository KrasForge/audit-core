"""Shared helpers for the per-ecosystem detector packs.

Line-scanning detectors across most ecosystem packs (Solana, Move, Sway,
Stylus, Soroban, ink!, CosmWasm, rust_wasm, Cardano) share one need: blank out
the contents of string literals and drop trailing ``//`` comments so prose
inside a log/require message or an oracle pair id like ``"ETH/USD"`` is never
mistaken for code. This module is the single source of truth for that helper;
each of those packs' ``checks/_common.py`` re-exports it as ``strip_literals``.

Packs whose literal/comment syntax differs — Cairo (single-quoted short
strings) and TON (``;;`` comments) — keep their own specialised copy and do
NOT use this one.
"""

from __future__ import annotations

import re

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
