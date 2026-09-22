"""Phase 3 - Gas and griefing-depth pass.

Two gas-shaped bugs: an ETH send through the fixed 2300-gas stipend
(`address.transfer` / `address.send`), which stopped working for many
smart-contract recipients after the gas-cost repricings, and a low-level call
whose returned bytes are copied into memory, which a callee can inflate to grief
the caller. Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import match_forward, strip_noncode, top_level_args

_STIPEND_RE = re.compile(r"\.\s*(transfer|send)\s*\(")
# A low-level call whose returndata is captured into a bytes memory variable.
_RETURNDATA_RE = re.compile(r"bytes\s+memory\s+\w+\s*\)?\s*=[^;]*\.\s*call")


@dataclass(frozen=True)
class GasIssue:
    """A gas / griefing exposure."""

    shape: str      # fixed-gas-stipend | unbounded-returndata-copy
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


def _match_paren(text: str, open_pos: int) -> int:
    end = match_forward(text, open_pos)
    return end if end >= 0 else len(text) - 1


def find_gas_issues(sources: list[tuple[str, str]]) -> list[GasIssue]:
    """Flag fixed-gas-stipend sends and unbounded returndata copies."""
    issues: list[GasIssue] = []
    for path, text in sources:
        text = strip_noncode(text)
        # 1. Fixed 2300-gas stipend ETH send: single-argument transfer/send.
        for m in _STIPEND_RE.finditer(text):
            paren = text.find("(", m.end() - 1)
            close = _match_paren(text, paren)
            # Arity is the whole discriminator: an ETH stipend send takes one
            # argument, an ERC20 transfer takes two. `top_level_args` counts
            # the *named* form (`transfer({to: to, amount: amount})`) by its
            # entries; the local counter used to see one brace group, read a
            # two-argument ERC20 token transfer as a one-argument ETH send,
            # and report a 2300-gas griefing story about a call that moves no
            # ether at all. (#3703)
            if top_level_args(text[paren + 1:close]) != 1:
                continue  # two-arg ERC20 transfer, not an ETH stipend send
            issues.append(GasIssue(
                "fixed-gas-stipend", path, _line_of(text, m.start()),
                m.group(0).strip(), f"ETH sent with .{m.group(1)} forwards a fixed "
                "2300 gas; a smart-contract recipient can no longer receive after "
                "the gas repricings, use a checked call{value} with the pull pattern"))

        # 2. Unbounded returndata copy from a low-level call. Match over the
        #    whole body (not one splitlines() line at a time) so a capture split
        #    across lines — `(bool ok, bytes memory ret) =\n    addr.call("");` —
        #    is still caught; the regex's \s+ / [^;]* already span newlines.
        for m in _RETURNDATA_RE.finditer(text):
            snippet = re.sub(r"\s+", " ", m.group(0)).strip()[:120]
            issues.append(GasIssue(
                "unbounded-returndata-copy", path, _line_of(text, m.start()),
                snippet,
                "returndata from a low-level call is copied into memory; a "
                "callee can return huge data to inflate the copy and grief the "
                "caller, bound the returndata or use excessivelySafeCall"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "gas-griefing"
_META = {
    "fixed-gas-stipend": ("medium", "medium"),
    "unbounded-returndata-copy": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_gas_issues(sources):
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
        tool="gas-scan", command="audit-core gas-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
