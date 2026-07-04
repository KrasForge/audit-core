"""Phase 3 - Signature-safety pass.

EIP-712 and ecrecover authorisation has several cheap, high-frequency contest
bugs. Three are replay gaps: a signed digest that omits the chain id (replayable
across forks and chains), a signature verified without consuming a nonce
(replayable), and a signature with no deadline (unbounded validity). Two go
beyond replay: an ecrecover result used without checking it against an expected
signer or address(0) (a malformed signature recovers address(0) and can bypass
authorisation), and a DOMAIN_SEPARATOR cached as immutable with no rebuild when
block.chainid changes (stale after a fork). This source-level pass flags each.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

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


@dataclass(frozen=True)
class SignatureIssue:
    """A signature-replay exposure."""

    shape: str      # missing-chainid | missing-nonce | missing-deadline
    #                 | unchecked-ecrecover | cached-domain-separator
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


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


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
    return issues
