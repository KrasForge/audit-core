"""Shared helpers for Cardano/Aiken detectors.

Detectors read the recovered validator/handler model from the
:class:`~audit_core.cardano.detectors.DetectorContext`. Parsing is done once
per context and cached here so multiple detectors do not each re-scan the
source. A handful of shared regex signals (signer checks, amount hints,
eUTXO-specific tx-field references) live here too so the individual check
modules stay small and consistent.
"""

from __future__ import annotations

import re

from audit_core.cardano import source
from audit_core.cardano.detectors import DetectorContext

# A signer / authorization check: extra_signatories membership, either via a
# project-level `must_be_signed_by` helper or the stdlib `list.has` pattern
# directly on `self.extra_signatories` / `transaction.extra_signatories`.
SIGNER_CHECK_RE = re.compile(
    r"must_be_signed_by\s*\("
    r"|list\.has\s*\([^)]*extra_signatories"
    r"|extra_signatories\s*(?:\.|\))[^\n]*(?:\.has\(|contains|==)",
    re.IGNORECASE,
)

# A privileged-principal hint: this handler looks like it should be gated by
# *someone* (an owner/admin/beneficiary), independent of whether it actually
# is -- paired with SIGNER_CHECK_RE by detectors that want to reduce noise on
# handlers with no privileged principal at all.
PRINCIPAL_HINT_RE = re.compile(
    r"\b(owner|admin|authority|beneficiary|issuer|operator|governance|"
    r"guardian|creator|seller|lender|controller)\w*",
    re.IGNORECASE,
)

# Value-carrying operand names worth scrutinising (mirrors the sibling packs'
# AMOUNT_HINT, tuned to Cardano's lovelace/ada/quantity vocabulary).
AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|"
    r"price|fee|deposit|withdraw|stake|reward|liquidity|collateral|value|"
    r"lovelace|quantity|qty|payout|principal)\w*",
    re.IGNORECASE,
)

# References to the transaction's own inputs/outputs/mint/validity range --
# the eUTXO-native "host environment" a handler must reason over by hand.
OUTPUTS_REF_RE = re.compile(r"\bself\s*\.\s*outputs\b|\boutputs\s*:")
INPUTS_REF_RE = re.compile(r"\bself\s*\.\s*inputs\b|\breference_inputs\b")
MINT_REF_RE = re.compile(r"\bself\s*\.\s*mint\b|assets\.tokens\s*\(\s*self\.mint")
VALIDITY_RANGE_RE = re.compile(r"\bvalidity_range\b")
OUTPUT_DATUM_RE = re.compile(r"\.\s*datum\b")

# A time/deadline-shaped datum or redeemer field.
DEADLINE_HINT = re.compile(
    r"\b(deadline|expiry|expires?_at|valid_until|lock_until|unlock_time|maturity)\b",
    re.IGNORECASE,
)

# One `name: Type` binding in an Aiken parameter list. Type capture stops at
# the first generic/path segment, which is all the detectors need.
_PARAM_RE = re.compile(r"(?P<name>\w+)\s*:\s*(?P<ty>[\w.]+(?:<[^>]*>)?)")

_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_literals(line: str) -> str:
    """Blank string-literal contents and drop any trailing ``//`` comment.

    A line-scanning detector that looks for an amount-like word plus an
    arithmetic operator / ``/`` / narrow width must not treat the prose inside a
    string literal or a trailing comment as code: a trace message or an oracle
    pair id like "ETH/USD" is not arithmetic. Real code never lives inside a
    string, so blanking the contents is safe; callers still report the original
    line/context.
    """
    line = _STRING_LITERAL.sub('""', line)
    idx = line.find("//")
    if idx != -1:
        line = line[:idx]
    return line


def params(fn: source.AikenFn) -> list[tuple[str, str]]:
    """Return ``(name, type)`` pairs parsed from *fn*'s parameter list."""
    return [(m.group("name"), m.group("ty")) for m in _PARAM_RE.finditer(fn.params)]


def validators(ctx: DetectorContext) -> list[source.AikenValidator]:
    cache = ctx._parse_cache
    if "validators" not in cache:
        cache["validators"] = source.parse_validators(ctx.sources)
    return cache["validators"]


def handler_functions(ctx: DetectorContext) -> list[source.AikenFn]:
    cache = ctx._parse_cache
    if "handlers" not in cache:
        cache["handlers"] = [fn for v in validators(ctx) for fn in v.handlers]
    return cache["handlers"]


def library_functions(ctx: DetectorContext) -> list[source.AikenFn]:
    cache = ctx._parse_cache
    if "lib_fns" not in cache:
        cache["lib_fns"] = source.library_functions(ctx.sources)
    return cache["lib_fns"]


def functions(ctx: DetectorContext) -> list[source.AikenFn]:
    """Every validator handler plus every library function."""
    return handler_functions(ctx) + library_functions(ctx)


def context_label(fn: source.AikenFn) -> str:
    """Human label for *fn*: ``validator.purpose`` for a handler, else the fn name."""
    return f"{fn.validator}.{fn.name}" if fn.validator else fn.name


def has_signer_check(text: str) -> bool:
    """True if *text* contains a signer/extra_signatories authorization check."""
    return bool(SIGNER_CHECK_RE.search(text))


def has_principal_hint(text: str) -> bool:
    """True if *text* references a privileged-principal term (owner/admin/...)."""
    return bool(PRINCIPAL_HINT_RE.search(text))


def references_outputs(text: str) -> bool:
    """True if *text* reads the transaction's own outputs."""
    return bool(OUTPUTS_REF_RE.search(text))


def clear_cache(ctx: DetectorContext) -> None:
    ctx._parse_cache.clear()
