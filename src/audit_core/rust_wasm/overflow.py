"""Integer-overflow / ``checked_*`` analysis for Rust source.

Release builds disable overflow checks by default, so raw ``+``/``-``/``*`` on
balances or token amounts can wrap silently. This module provides two shared
signals for the Rust-family packs:

* :func:`release_overflow_checks` reads whether a manifest re-enables
  ``overflow-checks`` for the release profile.
* :func:`scan_unchecked_arithmetic` flags arithmetic that is not guarded by
  ``checked_*`` / ``saturating_*`` / ``wrapping_*`` on amount-like operands.

Both are heuristic and conservative; callers treat hits as leads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.pack_check_common import strip_literals

# Operand names that suggest value-carrying integers worth guarding.
_AMOUNT_HINT = re.compile(
    r"\b(amount|balance|lamports|supply|total|reserve|debt|shares|price|fee|"
    r"deposit|withdraw|stake|reward|liquidity|collateral)\w*",
    re.IGNORECASE,
)
_GUARDED = re.compile(r"\.(checked_|saturating_|wrapping_|overflowing_)\w+")
_ARITH = re.compile(r"[A-Za-z0-9_.\)\]]\s*([+\-*])\s*[A-Za-z0-9_.\(]")
_ASSIGN_ARITH = re.compile(r"([+\-*])=")

# A unary ``*`` (deref) or ``-`` (negation) right after a keyword: ``if
# *balance < amount``, ``match *amount {``, ``return *self.total_supply``.
# ``_ARITH`` only sees "word, operator, word", so the keyword's last letter read
# as a left operand and every deref of an amount-like value was reported as an
# unchecked multiply. The operator is dropped before the scan so only a real
# binary operator can match.
_UNARY_AFTER_KEYWORD = re.compile(
    r"\b(if|match|return|while|in|else|break|let|mut)(\s+)[*\-]"
)


def _strip_literals(line: str) -> str:
    """Blank out string-literal contents and any trailing ``//`` comment so the
    arithmetic/amount-hint scan sees only code.

    String literals and trailing line comments contain prose (a panic message
    "must be non-negative", an oracle pair "ETH/USD") whose punctuation and
    amount-like words otherwise cause phantom arithmetic hits. This used to cut
    the ``//`` comment *before* blanking strings, so a ``//`` inside a string (a
    URL in a ``msg!``) truncated the line mid-literal, the now-unterminated
    string was never blanked, and its prose was scanned as code. The shared
    :func:`audit_core.pack_check_common.strip_literals` blanks strings first,
    which is the order every other pack already used.
    """
    line = strip_literals(line)
    return _UNARY_AFTER_KEYWORD.sub(r"\1\2", line)


@dataclass(frozen=True)
class OverflowFinding:
    file: str
    line: int
    snippet: str
    operator: str


def release_overflow_checks(cargo_toml_text: str) -> bool | None:
    """Return True/False if ``[profile.release] overflow-checks`` is set, else None."""
    in_release = False
    for line in cargo_toml_text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_release = s.replace(" ", "") == "[profile.release]"
            continue
        if in_release and s.replace(" ", "").startswith("overflow-checks"):
            return "true" in s.lower()
    return None


def _is_noise(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith("//") or s.startswith("*") or s.startswith("#"):
        return True
    return False


def scan_unchecked_arithmetic(path: str, text: str) -> list[OverflowFinding]:
    """Flag amount-like arithmetic not using a checked/saturating/wrapping method."""
    out: list[OverflowFinding] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        if _is_noise(raw):
            continue
        code = _strip_literals(raw)
        if _GUARDED.search(code):
            continue
        if not _AMOUNT_HINT.search(code):
            continue
        m = _ARITH.search(code) or _ASSIGN_ARITH.search(code)
        if m:
            out.append(OverflowFinding(path, i, raw.strip()[:200], m.group(1)))
    return out


def scan_sources(sources: list[tuple[str, str]]) -> list[OverflowFinding]:
    """Run :func:`scan_unchecked_arithmetic` over ``(path, text)`` pairs."""
    findings: list[OverflowFinding] = []
    for path, text in sources:
        findings.extend(scan_unchecked_arithmetic(path, text))
    return findings
