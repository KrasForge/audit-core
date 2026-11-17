"""USD figures in p7 inputs: one parser for 7B (Immunefi band) and 7C (Sherlock floor).

The two modules used to carry byte-identical copies of a parser whose
magnitude suffix was ``\\s*([kmb])?``: optional whitespace, then ANY k/m/b,
with no word boundary. So the first letter of the next word was read as a
multiplier -- "$250,000 by front-running" parsed as $2.5e14, "$5 because"
as $5B, "$5 more" as $5M. On Sherlock that kept a $5 loss above the
strict-Medium floor (High instead of invalid); on Immunefi it quoted a
funds-at-risk of "$250000B". A suffix now counts only when it is a whole
word (``M``, ``bn``, ``million``), and it is one shared helper so the two
copies cannot drift apart again.
"""

from __future__ import annotations

import re

__all__ = ["LOSS_USD_RE", "dollar_figures", "parse_usd"]

#: A magnitude word after the number. Longest first so ``million`` is not
#: matched as ``m`` + leftover text. The trailing ``(?![a-z])`` is the whole
#: fix: ``$5 more`` / ``$5 by`` have a letter right after the k/m/b.
_SUFFIX_WORDS = r"thousand|million|billion|mn|bn|k|m|b"
_SUFFIX = r"(?:\s?(" + _SUFFIX_WORDS + r")(?![a-z]))?"

#: The multiplier for each accepted suffix.
_MULTIPLIER: dict[str, float] = {
    "k": 1_000.0, "thousand": 1_000.0,
    "m": 1_000_000.0, "mn": 1_000_000.0, "million": 1_000_000.0,
    "b": 1_000_000_000.0, "bn": 1_000_000_000.0, "billion": 1_000_000_000.0,
}

#: A bare value field ("$1.2M", "500000", "5 M"): the ``$`` is optional.
_VALUE_RE = re.compile(r"\$?\s*([\d,]+(?:\.\d+)?)" + _SUFFIX, re.IGNORECASE)

#: A dollar amount embedded in prose ("$5M", "up to $250,000"): the ``$`` is
#: required, because a bare number in prose is a count, not a loss. No capture
#: groups, so ``findall`` keeps returning the whole amount as callers expect.
LOSS_USD_RE = re.compile(
    r"\$\s*[\d,]+(?:\.\d+)?(?:\s?(?:" + _SUFFIX_WORDS + r")(?![a-z]))?",
    re.IGNORECASE)


def parse_usd(value: str | float | int) -> float:
    """Convert a human-readable USD string ('$1.2M', '500000', '5 M') to float.

    Returns 0.0 for anything unparseable -- callers treat 0.0 as "unknown".
    """
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if not value:
        return 0.0
    m = _VALUE_RE.search(str(value))
    if not m:
        return 0.0
    try:
        num = float(m.group(1).replace(",", ""))
    except ValueError:
        return 0.0
    return num * _MULTIPLIER.get((m.group(2) or "").lower(), 1.0)


def dollar_figures(text: str) -> list[float]:
    """Every ``$`` amount in *text*, parsed. Pure."""
    return [parse_usd(m.group(0)) for m in LOSS_USD_RE.finditer(text or "")]
