"""Phase 3 - Upgradeability and proxy-safety pass.

Upgradeable contracts have their own bug class: an implementation left
initializable (anyone initializes it), a `delegatecall` to a caller-controlled
target (arbitrary code / storage takeover), and a missing storage gap (a later
version collides storage). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_UPGRADEABLE_RE = re.compile(r"\bInitializable\b|\binitializer\b|\breinitializer\b")
_DISABLE_RE = re.compile(r"_disableInitializers\s*\(")
_GAP_RE = re.compile(r"\b__gap\b")
_IMMUTABLE_ADDR_RE = re.compile(
    r"\baddress\b[^;=]*\b(?:immutable|constant)\b[^;=]*\b(\w+)")
# delegatecall as a member call, including an `address(impl)` cast receiver.
_DELEGATECALL_MEMBER_RE = re.compile(
    r"(?:address\s*\(\s*(\w+)\s*\)|(\w+))\s*\.\s*delegatecall\s*\(")
# delegatecall as a raw assembly opcode — `delegatecall(gas(), impl, …)`, the
# norm for real proxies. The target is the second argument; the match is anchored
# so it is not preceded by `.` (that is the member form). (#1068)
_DELEGATECALL_ASM_RE = re.compile(
    r"(?<![.\w])delegatecall\s*\(\s*[^,()]*(?:\([^()]*\))?[^,()]*,\s*(\w+)")
# A contract that declares at least one state variable (rough). A `constant` or
# `immutable` declaration occupies no proxy storage, so it is not a storage slot
# a later version can collide with — the negative lookahead skips those. (#1871)
_STATE_VAR_RE = re.compile(
    r"^\s*(?:mapping\s*\(|address\b|uint\d*\b|int\d*\b|bool\b|bytes\d*\b|string\b)"
    r"(?![^;{}()]*\b(?:constant|immutable)\b)"
    r"[^;{}()]*\b\w+\s*(?:=|;)", re.MULTILINE)
# A concrete _authorizeUpgrade override (UUPS): captures the modifier / return
# section between the parameter list and the opening brace. An abstract
# declaration ending in `;` has no `{` and does not match.
_AUTHORIZE_UPGRADE_RE = re.compile(
    r"function\s+_authorizeUpgrade\s*\([^)]*\)([^{;]*)\{")
# A real access guard, in the modifier section or the body. Deliberately does
# *not* accept a bare `require(` or a *lone* `msg.sender` / `_msgSender()`: a body
# such as `require(n != address(0), "zero")` or `emit E(msg.sender, n)` proves no
# authorization, so those would wave a wide-open upgrade through. We accept an
# `only*` modifier, an OZ `_check*`/`hasRole` call, the `owner()` getter, or a
# `msg.sender`/`_msgSender()` *comparison* (`msg.sender == admin`) — the sender
# used as a bare argument is not a check. (#1871)
_UPGRADE_GUARD_RE = re.compile(
    r"onlyOwner|only\w*Owner|onlyRole|onlyGovernance|onlyGovernor|onlyAdmin"
    r"|onlyAuthorized|onlyProxy|onlyGuardian|_checkOwner|_checkRole"
    r"|hasRole|owner\s*\(\s*\)"
    r"|(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))\s*(?:==|!=)"
    r"|(?:==|!=)\s*(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))")


@dataclass(frozen=True)
class ProxyIssue:
    """An upgradeability / proxy-safety exposure."""

    shape: str      # missing-disable-initializers | arbitrary-delegatecall | missing-storage-gap | unprotected-upgrade-authorization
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


def _delegatecall_sites(text: str) -> list[tuple[int, str, str]]:
    """(position, snippet, target) for every delegatecall — member call, an
    `address(...)` cast receiver, or a raw assembly opcode."""
    sites: list[tuple[int, str, str]] = []
    for m in _DELEGATECALL_MEMBER_RE.finditer(text):
        sites.append((m.start(), m.group(0).strip(), m.group(1) or m.group(2) or ""))
    for m in _DELEGATECALL_ASM_RE.finditer(text):
        sites.append((m.start(), "delegatecall(...)", m.group(1)))
    return sorted(sites, key=lambda s: s[0])


def _brace_body(text: str, open_brace: int) -> str:
    """Text between the brace at ``open_brace`` and its matching close brace."""
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1:i]
    return text[open_brace + 1:]


def find_proxy_issues(sources: list[tuple[str, str]]) -> list[ProxyIssue]:
    """Flag disable-initializers, arbitrary delegatecall, and missing storage gaps."""
    issues: list[ProxyIssue] = []
    for path, raw in sources:
        # Strip comments and string literals so a `delegatecall`, `Initializable`,
        # `immutable`, or state-var token mentioned only in a comment/string is not
        # matched as live code. line_of offsets are preserved. (#1871)
        text = strip_noncode(raw)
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

        for m in _AUTHORIZE_UPGRADE_RE.finditer(text):
            modifiers = m.group(1)
            body = _brace_body(text, m.end() - 1)
            if (not _UPGRADE_GUARD_RE.search(modifiers)
                    and not _UPGRADE_GUARD_RE.search(body)):
                issues.append(ProxyIssue(
                    "unprotected-upgrade-authorization", path,
                    _line_of(text, m.start()), "function _authorizeUpgrade(...)",
                    "_authorizeUpgrade has no access control (empty or unguarded "
                    "body); in a UUPS proxy anyone can upgrade to arbitrary code "
                    "and seize the contract, guard it with onlyOwner or an "
                    "equivalent check"))

        immutable_targets = set(_IMMUTABLE_ADDR_RE.findall(text))
        for pos, snippet, target in _delegatecall_sites(text):
            if target == "this" or target in immutable_targets:
                continue
            issues.append(ProxyIssue(
                "arbitrary-delegatecall", path, _line_of(text, pos),
                snippet, f"delegatecall to a non-immutable target ({target}); "
                "if caller-controlled it executes arbitrary code in this contract's "
                "storage"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "proxy-safety"
_META = {
    "missing-disable-initializers": ("high", "medium"),
    "arbitrary-delegatecall": ("high", "medium"),
    "missing-storage-gap": ("medium", "low"),
    "unprotected-upgrade-authorization": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_proxy_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="proxy-scan", command="audit-core proxy-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
