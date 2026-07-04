"""Phase 3 - Upgradeability and proxy-safety pass.

Upgradeable contracts have their own bug class: an implementation left
initializable (anyone initializes it), a `delegatecall` to a caller-controlled
target (arbitrary code / storage takeover), and a missing storage gap (a later
version collides storage). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_UPGRADEABLE_RE = re.compile(r"\bInitializable\b|\binitializer\b|\breinitializer\b")
_DISABLE_RE = re.compile(r"_disableInitializers\s*\(")
_GAP_RE = re.compile(r"\b__gap\b")
_IMMUTABLE_ADDR_RE = re.compile(
    r"\baddress\b[^;=]*\b(?:immutable|constant)\b[^;=]*\b(\w+)")
_DELEGATECALL_RE = re.compile(r"(\w+)\s*\.\s*delegatecall\s*\(")
# A contract that declares at least one state variable (rough).
_STATE_VAR_RE = re.compile(
    r"^\s*(?:mapping\s*\(|address\b|uint\d*\b|int\d*\b|bool\b|bytes\d*\b|string\b)"
    r"[^;{}()]*\b\w+\s*(?:=|;)", re.MULTILINE)


@dataclass(frozen=True)
class ProxyIssue:
    """An upgradeability / proxy-safety exposure."""

    shape: str      # missing-disable-initializers | arbitrary-delegatecall | missing-storage-gap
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


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def find_proxy_issues(sources: list[tuple[str, str]]) -> list[ProxyIssue]:
    """Flag disable-initializers, arbitrary delegatecall, and missing storage gaps."""
    issues: list[ProxyIssue] = []
    for path, text in sources:
        upgradeable = _UPGRADEABLE_RE.search(text)

        if upgradeable and not _DISABLE_RE.search(text):
            issues.append(ProxyIssue(
                "missing-disable-initializers", path, _line_of(text, upgradeable.start()),
                "upgradeable contract", "upgradeable implementation never calls "
                "_disableInitializers; the implementation can be initialized by anyone"))

        if (upgradeable and not _GAP_RE.search(text)
                and _STATE_VAR_RE.search(text) and "contract" in text):
            issues.append(ProxyIssue(
                "missing-storage-gap", path, _line_of(text, upgradeable.start()),
                "upgradeable contract", "upgradeable contract with state and no "
                "__gap; a later version can collide storage"))

        immutable_targets = set(_IMMUTABLE_ADDR_RE.findall(text))
        for m in _DELEGATECALL_RE.finditer(text):
            recv = m.group(1)
            if recv == "this" or recv in immutable_targets:
                continue
            issues.append(ProxyIssue(
                "arbitrary-delegatecall", path, _line_of(text, m.start()),
                m.group(0).strip(), f"delegatecall to a non-immutable target ({recv}); "
                "if caller-controlled it executes arbitrary code in this contract's "
                "storage"))
    return issues
