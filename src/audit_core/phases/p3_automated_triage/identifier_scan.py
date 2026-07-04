"""Phase 3 - Identifier and name-safety pass.

Two ways a name deceives the reader:

- a function or constructor parameter that shadows a state variable. The
  parameter wins name resolution inside the body, so ``owner = owner`` assigns
  the parameter to itself and the storage slot never changes. Solidity warns on
  this, so it is a low-confidence prompt for code where the warning was ignored.
- a token that mixes Latin with Cyrillic or Greek letters. Since Solidity
  identifiers are ASCII, the surface is mostly string literals and comments,
  where a homoglyph (a Cyrillic ``a`` that looks Latin) can forge a role string
  or mislead review.

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# A state variable: an identifier that immediately follows a visibility keyword
# (with optional constant / immutable) and ends the declaration. Function
# declarations do not match because a name is followed by ``(`` or ``{``, not
# ``=`` / ``;``.
_STATE_VAR_RE = re.compile(
    r"\b(?:public|private|internal)\s+"
    r"(?:constant\s+|immutable\s+)?(\w+)\s*[;=]")
# A function or constructor header and its parameter list.
_FUNC_RE = re.compile(r"\b(?:function\s+\w+|constructor)\s*\(([^)]*)\)")
# Letters from Latin, Greek (U+0370-03FF) and Cyrillic (U+0400-04FF) blocks.
_WORD_RE = re.compile(r"[A-Za-z\u0370-\u03ff\u0400-\u04ff]{2,}")
_LATIN_RE = re.compile(r"[A-Za-z]")
_CYR_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")


@dataclass(frozen=True)
class IdentifierIssue:
    """A shadowed or confusable name."""

    shape: str      # state-variable-shadowing | confusable-homoglyph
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


def _param_name(param: str) -> str | None:
    """The declared name of a single parameter, or None if it has none."""
    names = re.findall(r"[A-Za-z_]\w*", param)
    return names[-1] if names else None


def find_identifier_issues(
    sources: list[tuple[str, str]],
) -> list[IdentifierIssue]:
    """Flag parameters shadowing state variables and mixed-script tokens."""
    issues: list[IdentifierIssue] = []
    for path, text in sources:
        state_vars = set(_STATE_VAR_RE.findall(text))

        for m in _FUNC_RE.finditer(text):
            line = _line_of(text, m.start())
            for param in m.group(1).split(","):
                name = _param_name(param)
                if name and name in state_vars:
                    issues.append(IdentifierIssue(
                        "state-variable-shadowing", path, line,
                        m.group(0).strip()[:120],
                        f"parameter '{name}' shadows a state variable; an "
                        "assignment inside the body updates the parameter, not "
                        "storage, rename the parameter"))

        for m in _WORD_RE.finditer(text):
            word = m.group(0)
            if _LATIN_RE.search(word) and _CYR_GREEK_RE.search(word):
                issues.append(IdentifierIssue(
                    "confusable-homoglyph", path, _line_of(text, m.start()),
                    word,
                    "token mixes Latin with Cyrillic / Greek letters; a homoglyph "
                    "can forge a role string or mislead review, use ASCII"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "identifier-safety"
_META = {
    "state-variable-shadowing": ("medium", "low"),
    "confusable-homoglyph": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_identifier_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "low"))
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
        tool="identifier-scan", command="audit-core identifier-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
