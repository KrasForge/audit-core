"""Shared helpers for rust_wasm detectors.

Detectors read the recovered function model from the
:class:`~audit_core.rust_wasm.detectors.DetectorContext`. Parsing is done once
per context and cached here so the detectors do not each re-scan the source.
A handful of shared regex signals (auth guards, amount hints) live here too so
the individual check modules stay small and consistent.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm import source
from audit_core.rust_wasm.detectors import DetectorContext

# An authorization check: a guarding construct paired with a caller/owner term.
_GUARD_KW = r"(?:require|assert|assert_eq|ensure|only_owner|_?check_owner|" \
            r"ensure_owner|is_authorized|authoriz)"
_PRINCIPAL = r"(?:owner|admin|caller|sender|msg\.sender|authority|governance|" \
             r"guardian|signer|self\.env\(\)\.caller)"
_AUTH_GUARD = re.compile(_GUARD_KW + r"[^;\n]*" + _PRINCIPAL, re.IGNORECASE)

# A state mutation: assignment to a field / storage write / compound assign.
_STATE_MUTATION = re.compile(
    r"self\.\w+\s*=(?!=)|\.save\(|\.set\(|\.insert\(|\.push\(|\.store\(|"
    r"[+\-*/]=|self\.\w+\.set\(",
)

# Value-carrying operand names worth scrutinising.
AMOUNT_HINT = re.compile(
    r"\b(amount|balance|lamports|supply|total|reserve|debt|shares|assets|"
    r"price|fee|deposit|withdraw|stake|reward|liquidity|collateral|value)\w*",
    re.IGNORECASE,
)


def functions(ctx: DetectorContext) -> list[source.RustFn]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = source.parse_functions(ctx.sources)
    return cache["functions"]


def has_auth_guard(text: str) -> bool:
    """True if *text* contains an authorization check (guard + principal)."""
    return bool(_AUTH_GUARD.search(text))


def mutates_state(text: str) -> bool:
    """True if *text* looks like it writes contract state."""
    return bool(_STATE_MUTATION.search(text))


_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow cast / hardcoded-decimal must not treat
    the prose inside a string literal or a trailing comment as code: a panic
    message ("insufficient balance") or an oracle pair id ("ETH/USD") is not
    arithmetic. Real code never lives inside a string, so blanking the contents
    is safe; callers still report the original line/context.
    """
    line = _STRING_LITERAL.sub('""', line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
