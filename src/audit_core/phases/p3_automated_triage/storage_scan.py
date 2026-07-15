"""Phase 3 - Storage and memory-safety pass.

Two storage footguns: deleting a whole mapping (a silent no-op that leaves every
entry in place) and an uninitialized storage pointer (a struct- or array-typed
storage local with no initializer, which aliases slot zero and corrupts state).
Source-level pass, folds into triage.

Note: the uninitialized-storage-pointer shape is a **compile error since Solidity
0.5.0**, so on modern (>=0.5.0) code it essentially never appears and the detector
is effectively inert; it stays for legacy (pre-0.5.0) targets. The pointer regex
covers both struct-typed (`Foo storage x;`) and array-typed (`uint256[] storage
x;`) locals.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# mapping state variables (name captured); nested mappings are tolerated.
_MAPPING_DECL_RE = re.compile(
    r"\bmapping\s*\([^;{}]*\)\s*(?:public|private|internal)?\s*(\w+)\s*;")
# delete on a whole variable (no index): `delete foo;`, not `delete foo[k];`.
_DELETE_RE = re.compile(r"\bdelete\s+(\w+)\s*;")
# a struct- or array-typed storage local with no initializer: `Foo storage x;`
# or `uint256[] storage x;`. Legacy-only: an uninitialized storage pointer has
# been a compile error since Solidity 0.5.0, so this fires only on pre-0.5.0 code.
# The base type may carry array brackets (`[]`, `[N]`, and nested forms).
_UNINIT_PTR_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:\s*\[[^\]]*\])*)\s+storage\s+(\w+)\s*;")


@dataclass(frozen=True)
class StorageIssue:
    """A storage / memory-safety exposure."""

    shape: str      # delete-mapping-noop | uninitialized-storage-pointer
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


def find_storage_issues(sources: list[tuple[str, str]]) -> list[StorageIssue]:
    """Flag whole-mapping deletes and uninitialized storage pointers."""
    issues: list[StorageIssue] = []
    for path, text in sources:
        text = strip_noncode(text)
        mappings = set(_MAPPING_DECL_RE.findall(text))

        for m in _DELETE_RE.finditer(text):
            if m.group(1) in mappings:
                issues.append(StorageIssue(
                    "delete-mapping-noop", path, _line_of(text, m.start()),
                    m.group(0).strip(), f"delete on the whole mapping {m.group(1)} "
                    "is a no-op; the entries stay in place, delete per key or track "
                    "and clear the keys"))

        for m in _UNINIT_PTR_RE.finditer(text):
            issues.append(StorageIssue(
                "uninitialized-storage-pointer", path, _line_of(text, m.start()),
                m.group(0).strip(), f"uninitialized storage pointer ({m.group(2)}); "
                "it aliases storage slot zero and writes corrupt existing state, "
                "initialize it or use a memory copy"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "storage-safety"
_META = {
    "delete-mapping-noop": ("medium", "medium"),
    "uninitialized-storage-pointer": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_storage_issues(sources):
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
        tool="storage-scan", command="audit-core storage-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
