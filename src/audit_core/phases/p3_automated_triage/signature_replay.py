"""Phase 3 - Signature-safety pass.

EIP-712 and ecrecover authorisation has several cheap, high-frequency contest
bugs. Three are replay gaps: a signed digest that omits the chain id (replayable
across forks and chains), a signature verified without consuming a nonce
(replayable), and a signature with no deadline (unbounded validity). Two go
beyond replay: an ecrecover result used without checking it against an expected
signer or address(0) (a malformed signature recovers address(0) and can bypass
authorisation), and a DOMAIN_SEPARATOR cached as immutable with no rebuild when
block.chainid changes (stale after a fork). A sixth is signature malleability
(SWC-117): ecrecover accepts a second valid ``(s, v)`` for the same message, so
when the signature itself (or its keccak hash) is the anti-replay key and no
low-``s`` bound is enforced, a reshaped-but-valid signature has a different key
and replays. This source-level pass flags each.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of

_ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
_CHAINID_RE = re.compile(
    r"block\.chainid|chainid\s*\(\s*\)|CHAIN_?ID|getChainId|_chainId", re.IGNORECASE)
_NONCE_RE = re.compile(r"\bnonce", re.IGNORECASE)
_DEADLINE_RE = re.compile(r"\bdeadline\b|\bexpir\w*\b|\bvalidUntil\b", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# A direct comparison of the recovered signer to an expected value, and any
# address(0) guard: either makes the ecrecover result validated.
_ECRECOVER_CMP_RE = re.compile(
    r"ecrecover\s*\([^;()]*\)\s*(?:==|!=)|(?:==|!=)\s*ecrecover")
_ZERO_ADDR_RE = re.compile(r"address\(0\)|address\(0x0\)")
# DOMAIN_SEPARATOR cached as immutable/constant, and the OZ-style rebuild guard.
_CACHED_DS_RE = re.compile(
    r"\b(?:immutable|constant)\b[^;=\n]{0,60}\b_?DOMAIN_SEPARATOR\b")
_DS_REBUILD_RE = re.compile(r"_domainSeparatorV4|block\.chainid\s*(?:==|!=)")

# -- signature malleability (SWC-117) ----------------------------------------
# A low-s / canonical-signature guard: the secp256k1 n/2 (or n) constant that
# OpenZeppelin's ECDSA bounds s against, a named half-order constant, an explicit
# s-range compare, or use of OZ ECDSA (whose recover/tryRecover enforce the bound
# internally). Any of these means malleability is already handled.
_LOW_S_GUARD_RE = re.compile(
    r"(?i)"
    r"5d576e7357a4501ddfe92f46681b20a0"       # secp256k1 n/2 low 128 bits
    r"|baaedce6af48a03bbfd25e8cd0364141"       # secp256k1 n low 128 bits
    r"|secp256k1n|half[_]?curve[_]?order|\bMAX_S\b"
    r"|ECDSA\w*\s*\.\s*(?:recover|tryRecover)|using\s+ECDSA\w*"
    r"|uint256\s*\(\s*s\s*\)\s*(?:>|>=|<|<=)"
    r"|\bs\s*(?:>|>=)\s*0x")
# A signature token used as (part of) a mapping key: the signature bytes, or its
# keccak hash. Excludes ``signer`` (a recovered *address* key is deterministic,
# not malleable) via whole-word ``sig``/``sigs`` and the explicit ``signature`` /
# ``sigHash`` forms.
_SIG_KEY_TOKEN = r"(?:signature|sig[Hh]ashe?s?|(?<![a-z0-9])sigs?(?![a-z0-9]))"
# The signature (or its hash) is used as an anti-replay / uniqueness key: a
# replay-tracking mapping indexed by a signature-derived value, or any mapping
# indexed by ``keccak256(...signature...)``. A message-hash- or nonce-keyed guard
# (no signature token in the key) is not malleable and is left silent.
_SIG_AS_KEY_RE = re.compile(
    r"(?i)"
    r"\b\w*(?:used|seen|executed|processed|consumed|invalidated|"
    r"cancell?ed|revoked|spent|replay)\w*\s*\[[^\]]*" + _SIG_KEY_TOKEN + r"[^\]]*\]"
    r"|\b\w+\s*\[\s*keccak256\s*\([^\]]*" + _SIG_KEY_TOKEN + r"[^\]]*\]")


@dataclass(frozen=True)
class SignatureIssue:
    """A signature-replay exposure."""

    shape: str      # missing-chainid | missing-nonce | missing-deadline
    #                 | unchecked-ecrecover | cached-domain-separator
    #                 | malleable-signature-replay-key
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


_ECRECOVER_ASSIGN_RE = re.compile(r"(\w+)\s*=\s*ecrecover\s*\(")


def _ecrecover_validated(body: str) -> bool:
    """True when the recovered signer is compared or zero-checked."""
    if _ECRECOVER_CMP_RE.search(body) or _ZERO_ADDR_RE.search(body):
        return True
    # `address rec = ecrecover(...); require(rec == owner);`
    for m in _ECRECOVER_ASSIGN_RE.finditer(body):
        var = re.escape(m.group(1))
        if re.search(rf"\b{var}\b\s*(?:==|!=)|(?:==|!=)\s*\b{var}\b", body):
            return True
    return False


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1], text.count("\n", 0, m.start()) + 1))
    return out


def find_signature_issues(sources: list[tuple[str, str]]) -> list[SignatureIssue]:
    """Flag signature-verifying functions missing chainId, nonce, or deadline."""
    issues: list[SignatureIssue] = []
    for path, text in sources:
        # chainId is usually in a DOMAIN_SEPARATOR built elsewhere, so check
        # file-wide; nonce and deadline are consumed in the verifying function.
        has_chainid = bool(_CHAINID_RE.search(text))
        for name, body, line in _func_bodies(text):
            if not _ECRECOVER_RE.search(body):
                continue
            if not has_chainid:
                issues.append(SignatureIssue(
                    "missing-chainid", path, line, f"function {name}",
                    "signed digest omits the chain id; the signature is replayable "
                    "across forks and chains",
                ))
            if not _NONCE_RE.search(body):
                issues.append(SignatureIssue(
                    "missing-nonce", path, line, f"function {name}",
                    "signature verified without consuming a nonce; it is replayable",
                ))
            if not _DEADLINE_RE.search(body):
                issues.append(SignatureIssue(
                    "missing-deadline", path, line, f"function {name}",
                    "signature verified without a deadline; validity is unbounded",
                ))
            if not _ecrecover_validated(body):
                issues.append(SignatureIssue(
                    "unchecked-ecrecover", path, line, f"function {name}",
                    "ecrecover result is used without comparing it to an expected "
                    "signer or checking address(0); a malformed signature recovers "
                    "address(0) and can bypass authorisation",
                ))

        # File-level: a cached domain separator that is never rebuilt on a fork.
        ds = _CACHED_DS_RE.search(text)
        if ds and not _DS_REBUILD_RE.search(text):
            issues.append(SignatureIssue(
                "cached-domain-separator", path, _line_of(text, ds.start()),
                ds.group(0).strip()[:80],
                "DOMAIN_SEPARATOR cached as immutable/constant with no rebuild when "
                "block.chainid changes; after a fork the cached separator is stale, "
                "so signatures break or replay, recompute it like OZ EIP712",
            ))

        # File-level: signature malleability (SWC-117). ecrecover accepts a
        # second valid (s, v) for the same message, so when the signature (or its
        # keccak hash) is the anti-replay key and no low-s bound is enforced, a
        # reshaped signature keys differently and replays. Gated on all three so a
        # nonce- or message-hash-keyed guard, or one with an explicit s-bound / OZ
        # ECDSA, stays silent.
        if _ECRECOVER_RE.search(text) and not _LOW_S_GUARD_RE.search(text):
            key = _SIG_AS_KEY_RE.search(text)
            if key:
                issues.append(SignatureIssue(
                    "malleable-signature-replay-key", path,
                    _line_of(text, key.start()), key.group(0).strip()[:80],
                    "a signature (or its keccak hash) is used as the anti-replay "
                    "key with no low-s malleability bound; ecrecover accepts a "
                    "second valid (s, v) for the same message, so a reshaped "
                    "signature has a different key and replays — bound s to the "
                    "lower half-order or verify via OpenZeppelin ECDSA",
                ))
    return issues
