"""Shared helpers for TON detectors.

Detectors read the recovered FunC-function / Tact-contract-member model from
the :class:`~audit_core.ton.detectors.DetectorContext`. Parsing is done once
per context and cached here so multiple detectors do not each re-scan the
source. A handful of shared regex signals (auth guards, state mutation,
outbound sends, amount hints) live here too so the individual check modules
stay small and consistent.
"""

from __future__ import annotations

import re

from audit_core.ton import source
from audit_core.ton.detectors import DetectorContext

# FunC's slice-equality builtin, under every name a stdlib.fc has shipped it as:
# the original ``equal_slices`` and the ``equal_slices_bits`` /
# ``equal_slice_bits`` spellings of the newer stdlib. Matching only
# ``equal_slices(`` reported every contract built on the current stdlib as
# having no sender check at all, at high severity.
EQUAL_SLICES = r"(?:equal_slices(?:_bits)?|equal_slice_bits)\s*\("

# An authorization check: a guarding construct paired with a privileged-role
# term, or Tact's `sender() == self.owner` idiom. Deliberately narrower than
# "any sender check" (see `ton.unchecked-sender`, which flags the absence of
# *any* sender_address/equal_slices verification): this is about a stored
# owner/admin/governance identity specifically.
_GUARD_KW = (
    r"(?:throw_unless|throw_if|require|assert|only_owner|_?check_owner|"
    r"ensure_owner|is_authorized|authoriz)"
)
_PRINCIPAL = r"(?:owner|admin|authority|governance|guardian|signer)"
_AUTH_GUARD = re.compile(
    _GUARD_KW + r"[^;\n]*" + _PRINCIPAL +
    r"|\bsender\s*\(\s*\)\s*(?:==|!=)\s*(?:self\s*\.\s*)?\w+"
    r"|" + EQUAL_SLICES + r"[^)]*owner",
    re.IGNORECASE,
)

# A state mutation: FunC's `set_data()`/`save_data()`/builder `~store_x()` or
# `.store_x()` methods, or Tact's implicit field-persistence `self.x = ...`
# (including compound `+=`/`-=`/`*=`/`/=` assignment).
_STATE_MUTATION = re.compile(
    r"\bset_data\s*\(|\bsave_data\s*\(|~\s*store_\w+\s*\(|\.\s*store_\w+\s*\(|"
    r"self\s*\.\s*\w+\s*[+\-*/]?=(?!=)"
)

# An outbound message send: FunC's `send_raw_message()`, Tact's
# `self.send(...)`/`self.reply(...)`/`self.forward(...)`, or the bare `send(`
# global Tact provides.
_SEND_CALL = re.compile(
    r"\bsend_raw_message\s*\(|self\s*\.\s*(?:send|reply|forward)\s*\(|\bsend\s*\("
)

# Value-carrying operand names worth scrutinising.
AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|"
    r"price|fee|deposit|withdraw|stake|reward|liquidity|collateral|value|"
    r"ton_amount|jetton_amount)\w*",
    re.IGNORECASE,
)

_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//``/``;;`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow width / hardcoded decimal must not treat
    the prose inside a string literal or a trailing comment as code: a panic
    message ("must be non-negative") or an oracle pair id ("ETH/USD") is not
    arithmetic. Real code never lives inside a string, so blanking the contents
    is safe; callers still report the original line/context.
    """
    line = _STRING_LITERAL.sub('""', line)
    cuts = [idx for idx in (line.find("//"), line.find(";;")) if idx != -1]
    if cuts:
        line = line[: min(cuts)]
    return line


def functions(ctx: DetectorContext) -> list[source.TonFn]:
    cache = ctx._parse_cache
    if "functions" not in cache:
        cache["functions"] = source.exported_functions(ctx.sources)
    return cache["functions"]


def entry_points(ctx: DetectorContext) -> list[source.TonFn]:
    """On-chain, message-triggered entrypoints (excludes get-methods)."""
    return [fn for fn in functions(ctx) if fn.kind in source.ENTRY_KINDS]


def get_methods(ctx: DetectorContext) -> list[source.TonFn]:
    """Off-chain, read-only get-methods."""
    return [fn for fn in functions(ctx) if fn.kind in source.GET_KINDS]


def params(fn: source.TonFn) -> list[tuple[str, str]]:
    """Return ``(name, type)`` pairs parsed from *fn*'s parameter list.

    FunC params are ``Type name`` ordered (``int amount, slice addr``); Tact
    params are ``name: Type`` ordered (``amount: Int, to: Address``).
    """
    raw = fn.params.strip()
    if not raw:
        return []
    out: list[tuple[str, str]] = []
    if fn.language == "tact":
        for part in raw.split(","):
            part = part.strip()
            if not part or ":" not in part:
                continue
            name, ty = part.split(":", 1)
            out.append((name.strip(), ty.strip()))
    else:
        for part in raw.split(","):
            part = part.strip()
            if not part:
                continue
            tokens = part.split()
            if len(tokens) >= 2:
                out.append((tokens[-1], " ".join(tokens[:-1])))
            elif tokens:
                out.append((tokens[0], ""))
    return out


def has_auth_guard(text: str) -> bool:
    """True if *text* contains an owner/admin-style authorization check."""
    return bool(_AUTH_GUARD.search(text))


def mutates_state(text: str) -> bool:
    """True if *text* looks like it commits persistent contract storage."""
    return bool(_STATE_MUTATION.search(text))


def sends_message(text: str) -> bool:
    """True if *text* sends an outbound TON message."""
    return bool(_SEND_CALL.search(text))


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
