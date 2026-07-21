"""Phase 3 - Latent context-hazard pass.

Two constructs that are correct in isolation but wrong in a specific runtime
context:

- an ``immutable`` declared in a contract that is used behind a proxy. An
  immutable is baked into the implementation's bytecode by its constructor, but a
  proxy delegatecalls into that implementation and never runs the constructor in
  the proxy's own context, so every proxy reads the implementation's value
  (usually zero) instead of its own.
- ``tx.gasprice`` driving logic. The sender chooses the gas price and EIP-1559
  decouples the effective value, so any branch or refund keyed on it is gameable.

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# An immutable state variable declaration; the name after the keyword is captured.
_IMMUTABLE_RE = re.compile(r"\bimmutable\s+(\w+)")
# Signals that the contract is meant to be used behind a proxy.
_UPGRADEABLE_RE = re.compile(
    r"\bInitializable\b|\bUUPSUpgradeable\b|\b\w*Upgradeable\b"
    r"|\binitializer\b|\breinitializer\b|\b__\w+_init\b")
# tx.gasprice adjacent to a comparison or arithmetic operator (a lone ``=``
# assignment is not a match, so a plain read into a variable is left alone).
_GASPRICE_USE_RE = re.compile(
    r"tx\s*\.\s*gasprice\s*(?:<=?|>=?|==|!=|[-+*/])"
    r"|(?:<=?|>=?|==|!=|[-+*/])\s*tx\s*\.\s*gasprice")


@dataclass(frozen=True)
class ContextHazardIssue:
    """A construct that is unsafe in a specific runtime context."""

    shape: str      # immutable-in-upgradeable | tx-gasprice-dependence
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


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:120]


def find_context_hazard_issues(
    sources: list[tuple[str, str]],
) -> list[ContextHazardIssue]:
    """Flag immutables in upgradeable contracts and gas-price-dependent logic."""
    issues: list[ContextHazardIssue] = []
    for path, raw in sources:
        # Strip comments and string literals so an `immutable`, `tx.gasprice`, or
        # upgradeable-marker token mentioned only in a comment/string is not matched
        # as live code (e.g. `// do not gate on tx.gasprice` or `// immutable owner`).
        # strip_noncode blanks each span to same-length spaces, so line_of / _snippet
        # offsets are preserved. (#1875)
        text = strip_noncode(raw)
        if _UPGRADEABLE_RE.search(text):
            for m in _IMMUTABLE_RE.finditer(text):
                issues.append(ContextHazardIssue(
                    "immutable-in-upgradeable", path, _line_of(text, m.start()),
                    _snippet(text, m.start()),
                    "immutable in a contract used behind a proxy; the constructor "
                    "that sets it never runs in the proxy context, so every proxy "
                    "reads the implementation's value, set it in the initializer "
                    "into a normal storage variable instead"))

        for m in _GASPRICE_USE_RE.finditer(text):
            issues.append(ContextHazardIssue(
                "tx-gasprice-dependence", path, _line_of(text, m.start()),
                _snippet(text, m.start()),
                "logic depends on tx.gasprice; the sender sets it and EIP-1559 "
                "decouples the effective value, so a branch or refund keyed on it "
                "is gameable"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "deployment-context"
_META = {
    "immutable-in-upgradeable": ("medium", "low"),
    "tx-gasprice-dependence": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_context_hazard_issues(sources):
        sev, conf = _META.get(issue.shape, ("low", "low"))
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
        tool="context-hazard-scan", command="audit-core context-hazard-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
