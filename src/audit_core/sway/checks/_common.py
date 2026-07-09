"""Shared helpers for Sway detectors.

Detectors read the recovered ABI-method / predicate-script model from the
:class:`~audit_core.sway.detectors.DetectorContext`. Parsing is done once per
context and cached here so multiple detectors do not each re-scan the source. A
handful of shared regex signals (auth guards, state mutation, amount hints)
live here too so the individual check modules stay small and consistent.
"""

from __future__ import annotations

import re

from audit_core.sway import source
from audit_core.sway.detectors import DetectorContext

# An authorization check: a guarding construct paired with a caller/owner term,
# or a direct comparison against msg_sender().
_GUARD_KW = (
    r"(?:require|assert|assert_eq|assert_ne|revert|only_owner|_?check_owner|"
    r"ensure_owner|is_authorized|authoriz)"
)
_PRINCIPAL = (
    r"(?:owner|admin|caller|sender|msg_sender\(\)|authority|governance|"
    r"guardian|signer)"
)
_AUTH_GUARD = re.compile(
    _GUARD_KW + r"[^;\n]*" + _PRINCIPAL +
    r"|msg_sender\(\)\s*(?:==|!=)\s*[\w:.()]+",
    re.IGNORECASE,
)

# A state mutation: a storage-field write via the Sway storage API.
_STATE_MUTATION = re.compile(
    r"storage\s*\.\s*\w+(?:\s*\.\s*\w+)*\s*\.\s*(?:write|insert|push|remove|clear)\s*\("
)

# Value-carrying operand names worth scrutinising.
AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|"
    r"price|fee|deposit|withdraw|stake|reward|liquidity|collateral|value)\w*",
    re.IGNORECASE,
)

# One `name: [ref][mut] Type` binding in a Sway parameter list. Type capture
# stops at the first generic / path segment, which is all the detectors need.
_PARAM_RE = re.compile(
    r"(?P<name>\w+)\s*:\s*(?:ref\s+mut\s+|ref\s+|mut\s+)?(?P<ty>[\w:]+)"
)


def params(fn: source.SwayFn) -> list[tuple[str, str]]:
    """Return ``(name, type)`` pairs parsed from *fn*'s parameter list."""
    return [(m.group("name"), m.group("ty")) for m in _PARAM_RE.finditer(fn.params)]


def impls(ctx: DetectorContext) -> list[source.SwayImpl]:
    cache = ctx._parse_cache
    if "impls" not in cache:
        cache["impls"] = source.parse_impls(ctx.sources)
    return cache["impls"]


def functions(ctx: DetectorContext) -> list[source.SwayFn]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = [
            fn for impl in impls(ctx) for fn in impl.fns
        ] + source.main_functions(ctx.sources)
    return cache["functions"]


def has_auth_guard(text: str) -> bool:
    """True if *text* contains an authorization check (guard + principal)."""
    return bool(_AUTH_GUARD.search(text))


def mutates_state(text: str) -> bool:
    """True if *text* looks like it writes contract storage."""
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
