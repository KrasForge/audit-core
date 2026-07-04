"""Phase 3 - Signature-replay pass.

EIP-712 and ecrecover authorisation has three cheap, high-frequency contest
bugs: a signed digest that omits the chain id (replayable across forks and
chains), a signature verified without consuming a nonce (replayable), and a
signature with no deadline (unbounded validity). This source-level pass flags a
signature-verifying function that is missing any of the three.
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


@dataclass(frozen=True)
class SignatureIssue:
    """A signature-replay exposure."""

    shape: str      # missing-chainid | missing-nonce | missing-deadline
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
    return issues
