"""Phase 3 - Access control and privilege pass.

Three high-frequency privilege bugs: an initializer with no protection (anyone
can call it and seize the contract), `tx.origin` used for authorization
(phishing-vulnerable), and an externally-reachable function that writes
privileged state with no caller check. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_INIT_NAME_RE = re.compile(r"^(?:initialize|initialise|__?init)", re.IGNORECASE)
_INITIALIZER_GUARD_RE = re.compile(
    r"\binitializer\b|\breinitializer\b|onlyInitializing|"
    r"require\s*\([^;]*!?\s*initialized|_disableInitializers")
_TXORIGIN_RE = re.compile(r"tx\.origin")
_TXORIGIN_AUTH_RE = re.compile(
    r"(?:require|if)\s*\([^;{]*tx\.origin|tx\.origin\s*==|==\s*tx\.origin")

# State a caller should not be able to change without authorisation.
_PRIVILEGED = (
    "owner", "admin", "governance", "governor", "treasury", "feerecipient",
    "fee", "paused", "controller", "minter", "pauser", "oracle", "pricefeed",
    "whitelist", "blacklist", "operator", "guardian",
)
_AUTH_GUARD_RE = re.compile(
    r"onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGovernor|onlyOperator|"
    r"onlyGuardian|_checkOwner|hasRole|_checkRole|require\s*\([^;]*msg\.sender|"
    r"_authorizeUpgrade|authorized|onlyAuthorized|initializer",
    re.IGNORECASE)


@dataclass(frozen=True)
class AccessIssue:
    """An access-control / privilege exposure."""

    shape: str      # unprotected-initializer | tx-origin-auth | unprotected-setter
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


@dataclass(frozen=True)
class _Func:
    name: str
    mods: str
    body: str
    line: int


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        mods = text[j + 1:brace]
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(m.group(1), mods, text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1))
    return funcs


def _reachable(f: _Func) -> bool:
    return "external" in f.mods or "public" in f.mods


def _writes_privileged(body: str) -> str:
    for var in _PRIVILEGED:
        if re.search(rf"\b\w*{var}\w*\s*(?:\[[^\]]*\])?\s*(?:=(?!=)|[-+]=)", body,
                     re.IGNORECASE):
            return var
    return ""


def find_access_issues(sources: list[tuple[str, str]]) -> list[AccessIssue]:
    """Flag unprotected initializers, tx.origin auth, and unguarded setters."""
    issues: list[AccessIssue] = []
    for path, text in sources:
        for f in _functions(text):
            # 1. unprotected initializer
            if (_INIT_NAME_RE.match(f.name) and _reachable(f)
                    and not _INITIALIZER_GUARD_RE.search(f.mods + f.body)
                    and not _AUTH_GUARD_RE.search(f.mods)):
                issues.append(AccessIssue(
                    "unprotected-initializer", path, f.line, f"function {f.name}",
                    "initializer has no initializer modifier or already-initialized "
                    "guard; anyone can call it and seize the contract"))

            # 2. tx.origin authorization
            if _TXORIGIN_RE.search(f.body) and _TXORIGIN_AUTH_RE.search(f.body):
                issues.append(AccessIssue(
                    "tx-origin-auth", path, f.line, f"function {f.name}",
                    "tx.origin used for authorization; a phished user's call passes "
                    "the check, use msg.sender"))

            # 3. unguarded privileged setter
            if (_reachable(f) and "view" not in f.mods and "pure" not in f.mods
                    and not _INIT_NAME_RE.match(f.name)
                    and not _AUTH_GUARD_RE.search(f.mods + f.body)):
                var = _writes_privileged(f.body)
                if var:
                    issues.append(AccessIssue(
                        "unprotected-setter", path, f.line, f"function {f.name}",
                        f"writes privileged state ({var}) with no caller check"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "DASP-2 Access Control"
_META = {
    "unprotected-initializer": ("high", "medium"),
    "tx-origin-auth": ("medium", "high"),
    "unprotected-setter": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_access_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_DASP}] {issue.rationale}", confidence=conf))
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
        tool="access-scan", command="audit-core access-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
