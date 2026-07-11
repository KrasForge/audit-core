"""Sensitive-data / secrets redaction guard for outward-facing output.

Pipeline artifacts and the rendered report can carry sensitive material:
private RPC URLs (with embedded API keys), private keys, seed mnemonics,
bearer / API tokens, and ``.env``-style credentials. Nothing should stop
these leaking into a report or disclosure package before it is shared with a
client or published to a public contest.

This module provides a conservative, fail-closed redaction pass:

* :func:`redact` scrubs a single string.
* :func:`redact_obj` recurses through ``dict`` / ``list`` / ``tuple``
  structures, scrubbing every string leaf.

The masking is deliberately *conservative*: it targets the distinctive shapes
of real secrets and leaves ordinary audit content intact. In particular a
40-hex EVM address, a 4-byte (8-hex) function selector, and short hex literals
are **not** treated as secrets, whereas a 64-hex private key, a 12/24-word
mnemonic, an API key inside an RPC URL, and a bearer token **are**.
"""

from __future__ import annotations

import re
from collections.abc import Callable

__all__ = ["redact", "redact_obj", "contains_secret"]

# Placeholder written in place of a detected secret. Kept stable and greppable
# so downstream consumers (and tests) can assert on it.
_MASK = "[REDACTED]"

# Word counts that a BIP-39 style seed phrase may legitimately have.
_MNEMONIC_WORD_COUNTS = frozenset({12, 15, 18, 21, 24})


def _mask_mnemonic(match: re.Match[str]) -> str:
    """Mask a run of lowercase words only if it is a plausible seed phrase.

    The pattern greedily captures the *maximal* run of 12+ lowercase words, so
    an ordinary long sentence (13, 30, ... words) is captured whole and — being
    an implausible mnemonic length — left untouched. Only runs of exactly
    12/15/18/21/24 words (BIP-39 lengths) are redacted.
    """
    phrase = match.group(0)
    if len(phrase.split()) in _MNEMONIC_WORD_COUNTS:
        return _MASK
    return phrase


def _mask_group(template: str, group: int) -> Callable[[re.Match[str]], str]:
    """Return a replacer that masks only *group* of the match, keeping context."""

    def _repl(match: re.Match[str]) -> str:
        whole = match.group(0)
        secret = match.group(group)
        if not secret:
            return whole
        start = match.start(group) - match.start(0)
        end = match.end(group) - match.start(0)
        return whole[:start] + _MASK + whole[end:]

    return _repl


# Ordered list of (compiled pattern, replacement). Order matters: structured
# secrets (URLs, assignments, bearer headers) are handled before the standalone
# high-entropy shapes so their key material is masked without clobbering the
# surrounding context.
_RULES: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    # PEM-encoded private keys (RSA/EC/OpenSSH/generic).
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        _MASK,
    ),
    # API key embedded in an RPC provider URL path, e.g.
    # https://mainnet.infura.io/v3/<KEY> or .../v2/<KEY>.
    (
        re.compile(r"(https?://\S*?/v\d+/)([A-Za-z0-9_-]{16,})"),
        _mask_group("", 2),
    ),
    # Sensitive query-string parameter or key=value / key: value assignment.
    # The value must be reasonably long to avoid masking ordinary short tokens
    # such as ``token=DAI``.
    (
        re.compile(
            r"(?i)(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
            r"secret[_-]?key|client[_-]?secret|private[_-]?key|"
            r"mnemonic|seed[_-]?phrase|password|passwd|pwd|token|secret)"
            r"(\s*[=:]\s*)"
            r"(['\"]?)([^\s&'\"]{8,})",
        ),
        _mask_group("", 4),
    ),
    # HTTP bearer / authorization tokens.
    (
        re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)"),
        _mask_group("", 2),
    ),
    # AWS access key ids (AKIA..., ASIA..., etc.).
    (
        re.compile(
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)"
            r"[A-Z0-9]{16}\b"
        ),
        _MASK,
    ),
    # GitHub-style personal access tokens.
    (
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        _MASK,
    ),
    # Standalone private key: exactly 64 hex chars (optionally 0x-prefixed).
    # A 40-hex address or 8-hex selector cannot match the {64} length.
    (
        re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b"),
        _MASK,
    ),
    # Seed mnemonic: a maximal run of 12+ short lowercase words (validated in
    # the replacer to a plausible BIP-39 length).
    (
        re.compile(r"(?<![\w'-])[a-z]{3,8}(?:\s+[a-z]{3,8}){11,}(?![\w'-])"),
        _mask_mnemonic,
    ),
]


def redact(text: str) -> str:
    """Return *text* with common secret shapes masked as ``[REDACTED]``.

    Conservative by design: ordinary audit content (EVM addresses, selectors,
    short hex literals, normal prose) is left unchanged.
    """
    if not text or not isinstance(text, str):
        return text
    result = text
    for pattern, replacement in _RULES:
        result = pattern.sub(replacement, result)
    return result


def redact_obj(obj: object) -> object:
    """Recursively redact every string leaf of *obj*.

    ``dict`` / ``list`` / ``tuple`` containers are rebuilt; other scalar types
    are returned unchanged. Dictionary keys are preserved verbatim (only values
    are scrubbed).
    """
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {key: redact_obj(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(value) for value in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(value) for value in obj)
    return obj


def contains_secret(text: str) -> bool:
    """Return ``True`` if *text* still contains a detectable secret.

    Useful for a fail-closed gate before publishing an artifact.
    """
    return isinstance(text, str) and redact(text) != text
