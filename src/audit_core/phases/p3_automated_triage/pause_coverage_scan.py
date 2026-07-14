"""Phase 3 - pause-coverage pass ("the pause misses a drain path").

A contract that ships an emergency pause is only as safe as the set of functions
that actually consult it. This pass flags a **permissionless, value-moving**
external/public function that omits the pause guard **in a contract that
pause-gates at least one other function** — i.e. the author's own convention is
"value paths are pausable" and this path was missed. When the emergency stop is
pulled during an incident, the un-gated ``withdraw`` / ``redeem`` / ``borrow``
stays live and the exploited path keeps draining.

Precision gates (any one missing → silent):

* the contract must show pause-gating intent — at least one function carries
  ``whenNotPaused`` or an inline ``require(!paused())`` — so a contract with no
  pause mechanism is never touched;
* the flagged function must be ``external`` / ``public`` and **not** ``view`` /
  ``pure``, and must move value (``transfer`` / ``safeTransfer(From)`` /
  ``call{value:}`` / ``mint`` / ``burn`` / ``sendValue``);
* it must be **permissionless** — an ``only*`` / role / owner-checked function is
  an admin path that is *meant* to run while paused (rescue, sweep), so
  access-controlled functions are excluded, as are the ``unpause`` / ``rescue`` /
  ``recover`` / ``emergency`` / initializer names;
* and it must itself lack ``whenNotPaused`` / an inline pause check.

Complements ``emergency_scan`` (which reasons about the pause *mechanism* —
missing unpause, unprotected pause) with per-function *coverage*. Source-level
pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# Evidence of pause-gating: the modifier applied to a function, or an inline
# not-paused assertion.
_PAUSE_MOD_RE = re.compile(r"\bwhenNotPaused\b")
_PAUSE_BODY_RE = re.compile(
    r"require\s*\(\s*!\s*_?paused|!\s*paused\s*\(\)|paused\s*\(\)\s*==\s*false|"
    r"_requireNotPaused\s*\(")
# A value-moving statement.
_VALUE_MOVE_RE = re.compile(
    r"\.(?:safeTransferFrom|safeTransfer|transferFrom|transfer|sendValue)\s*\(|"
    r"\.call\s*\{[^}]*value\s*:|"
    r"\b(?:_mint|_burn|mint|burn)\s*\(")
# Privileged: an access-control modifier or an inline owner/role check. Such a
# function is an admin path meant to be usable while paused.
_AUTH_MOD_RE = re.compile(r"\bonly[A-Z]\w*|\brestricted\b|\brequiresAuth\b")
_AUTH_BODY_RE = re.compile(
    r"msg\.sender\s*==\s*(?:owner|admin|governance|_owner)|"
    r"_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|require\s*\(\s*hasRole")
# Names that are intentionally usable while paused (or are not value paths).
_EXEMPT_NAME_RE = re.compile(
    r"unpause|rescue|recover|sweep|emergency|skim|salvage|initialize|"
    r"__\w+_init", re.IGNORECASE)
_EXTERNAL_RE = re.compile(r"\b(?:external|public)\b")
_VIEW_RE = re.compile(r"\b(?:view|pure)\b")


@dataclass(frozen=True)
class PauseCoverageIssue:
    """A permissionless value path a pausable contract does not pause."""

    shape: str      # unpausable-value-path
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


def _is_paused_guarded(f: _Func) -> bool:
    return bool(_PAUSE_MOD_RE.search(f.mods) or _PAUSE_BODY_RE.search(f.body))


def find_pause_coverage_issues(
    sources: list[tuple[str, str]],
) -> list[PauseCoverageIssue]:
    """Flag permissionless value paths that a pausable contract fails to pause."""
    issues: list[PauseCoverageIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        funcs = _functions(text)
        # Gate: the contract must pause-gate at least one function, so we only
        # flag an *inconsistency* with the author's own convention.
        if not any(_is_paused_guarded(f) for f in funcs):
            continue
        for f in funcs:
            if not _EXTERNAL_RE.search(f.mods) or _VIEW_RE.search(f.mods):
                continue
            if not _VALUE_MOVE_RE.search(f.body):
                continue
            if _is_paused_guarded(f):
                continue
            if _AUTH_MOD_RE.search(f.mods) or _AUTH_BODY_RE.search(f.body):
                continue  # admin path — meant to run while paused
            if _EXEMPT_NAME_RE.search(f.name):
                continue
            issues.append(PauseCoverageIssue(
                "unpausable-value-path", path, f.line, f"function {f.name}",
                f"function {f.name}(...) moves value and is permissionless, but "
                f"is not gated by the pause this contract uses elsewhere "
                f"(no whenNotPaused / require(!paused())); triggering the "
                f"emergency stop does not halt this path, so it keeps draining "
                f"during an incident — add whenNotPaused (or exempt it "
                f"deliberately if it must stay live)"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "pause-coverage"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_pause_coverage_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_TAG}] {issue.rationale}",
            confidence="low"))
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
        tool="pause-coverage-scan", command="audit-core pause-coverage-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
