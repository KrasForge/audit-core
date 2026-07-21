"""Phase 3 - Emergency-stop and pausability pass.

Two pause-mechanism bugs: a contract that can be paused but never unpaused (funds
freeze forever) and a pause entry point with no authorization (anyone can halt
the protocol, a griefing DoS). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_PAUSE_CALL_RE = re.compile(r"\b_pause\s*\(")
_UNPAUSE_RE = re.compile(r"\bunpause\b|\b_unpause\b", re.IGNORECASE)
# Common pause entry points, not just the bare verbs: `setPaused`, `stop`,
# `emergencyShutdown` and `pauseContract` are pause surfaces too. Each branch is
# anchored so a substring like `stopLoss` or `emergencyWithdraw` is not swept in;
# the finding is still gated on the body actually applying a pause effect.
_PAUSE_NAME_RE = re.compile(
    r"^(?:"
    r"pause\w*"                                          # pause, pauseContract
    r"|set_?paused\w*"                                   # setPaused, set_paused
    r"|emergency(?:stop|pause|shutdown|halt|freeze)\w*"  # emergencyStop / -Shutdown
    r"|freeze\w*|halt\w*|shutdown\w*"                    # freeze, halt, shutdown
    r"|stop"                                             # exact stop
    r")$",
    re.IGNORECASE)
_PAUSE_EFFECT_RE = re.compile(r"\b_pause\s*\(|\bpaused\s*=\s*true\b|\b_paused\s*=\s*true\b")
# A real caller check: an `onlyX` auth modifier / role-check helper, an equality
# against msg.sender *enforced inside a require()* (require the caller to BE a
# principal), or a `!=` against a *privileged* principal (the if-revert shape).
# A bare msg.sender read in a require -- a balance check
# (`balances[msg.sender] >= x`) -- is NOT authorization, and neither is a
# non-enforcing `bool isOwner = msg.sender == owner` whose result is never acted
# on, nor the mere word `authorized`. (#1023, #1502)
_PRIV_PRINCIPAL = (
    r"owner|admin|governance|governor|guardian|pauser|operator|controller"
    r"|manager|authoriz|role")
_AUTH_GUARD_RE = re.compile(
    r"onlyOwner|onlyRole|onlyAdmin|onlyGovernance|onlyGuardian|onlyPauser|"
    r"onlyAuthorized|hasRole|_checkRole|_checkOwner|"
    r"require\s*\([^;{]*(?:msg\.sender\s*==|==\s*msg\.sender)|"
    rf"msg\.sender\s*!=\s*[\w.]*(?:{_PRIV_PRINCIPAL})|"
    rf"(?:{_PRIV_PRINCIPAL})[\w.]*\s*!=\s*msg\.sender",
    re.IGNORECASE)


@dataclass(frozen=True)
class EmergencyIssue:
    """An emergency-stop / pausability exposure."""

    shape: str      # pause-without-unpause | unprotected-pause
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


def find_emergency_issues(sources: list[tuple[str, str]]) -> list[EmergencyIssue]:
    """Flag one-way pauses and unauthorised pause entry points."""
    issues: list[EmergencyIssue] = []
    for path, text in sources:
        # Blank comments/strings before matching so a `_pause()` call, an
        # `unpause` mention, or an `authorized` guard word that lives only in a
        # comment (or a string literal) is not mistaken for live code: otherwise
        # a commented `_pause()` false-positives `pause-without-unpause`, and a
        # commented `unpause`/`authorized` false-negatives a real one-way or
        # unprotected pause. strip_noncode replaces each span with same-length
        # spaces and keeps newlines, so every offset -- and hence the line
        # numbers reported -- is unchanged.
        text = strip_noncode(text)
        pause = _PAUSE_CALL_RE.search(text)
        if pause and not _UNPAUSE_RE.search(text):
            issues.append(EmergencyIssue(
                "pause-without-unpause", path, _line_of(text, pause.start()),
                "_pause()", "the contract calls _pause() but exposes no unpause; "
                "once paused the flow freezes forever, pair every pause with an "
                "authorised unpause"))

        for f in _functions(text):
            if (_PAUSE_NAME_RE.match(f.name) and _reachable(f)
                    and _PAUSE_EFFECT_RE.search(f.body)
                    and not _AUTH_GUARD_RE.search(f.mods + f.body)):
                issues.append(EmergencyIssue(
                    "unprotected-pause", path, f.line, f"function {f.name}",
                    "pause entry point has no authorization; anyone can halt the "
                    "protocol (a griefing denial of service), guard it with a role"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "emergency-stop"
_META = {
    "pause-without-unpause": ("medium", "medium"),
    "unprotected-pause": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_emergency_issues(sources):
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
        tool="emergency-scan", command="audit-core emergency-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
