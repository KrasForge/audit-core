"""Phase 3 - Cross-chain, bridge, and LayerZero OFT pass.

Cross-chain receivers have two cheap, high-impact bugs: a receive handler that
does not verify the message came from a trusted remote / peer (any chain can
deliver a forged message), and a blocking receive with no failure isolation (one
reverting message bricks the channel and strands later messages and funds).
Scoped to cross-chain files, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_XCHAIN_RE = re.compile(
    r"lzReceive|LayerZero|\bOApp\b|\bOFT\b|sgReceive|ccipReceive|srcEid|"
    r"srcChainId|trustedRemote")
_RECEIVE_NAME_RE = re.compile(
    r"^(?:_lzReceive|lzReceive|_nonblockingLzReceive|_blockingLzReceive|"
    r"sgReceive|ccipReceive|_ccipReceive|onOFTReceived|_credit)$")
_BLOCKING_NAME_RE = re.compile(r"^(?:_lzReceive|lzReceive|_blockingLzReceive)$")
_REMOTE_CHECK_RE = re.compile(
    r"trustedRemote|_getPeerOrRevert|onlyPeer|peers\s*\[|peer\s*==|==\s*peer|"
    r"require\s*\([^;{]*(?:srcAddress|srcEid|srcChainId|origin)",
    re.IGNORECASE)
_ISOLATION_RE = re.compile(
    r"\btry\b|\bcatch\b|excessivelySafeCall|nonblocking|storedPayload|"
    r"failedMessages", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class BridgeIssue:
    """A cross-chain / bridge exposure."""

    shape: str      # untrusted-remote | blocking-receive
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


def find_bridge_issues(sources: list[tuple[str, str]]) -> list[BridgeIssue]:
    """Flag unverified remotes and blocking receives in cross-chain code."""
    issues: list[BridgeIssue] = []
    for path, text in sources:
        if not _XCHAIN_RE.search(text):
            continue
        isolated = bool(_ISOLATION_RE.search(text))

        for f in _functions(text):
            if not _RECEIVE_NAME_RE.match(f.name):
                continue

            if not _REMOTE_CHECK_RE.search(f.mods + f.body):
                issues.append(BridgeIssue(
                    "untrusted-remote", path, f.line, f"function {f.name}",
                    "cross-chain receive with no trusted-remote / peer check; any "
                    "chain can deliver a forged message, verify the source peer "
                    "(trustedRemote / _getPeerOrRevert) before acting on it"))

            if _BLOCKING_NAME_RE.match(f.name) and not isolated:
                issues.append(BridgeIssue(
                    "blocking-receive", path, f.line, f"function {f.name}",
                    "blocking receive with no failure isolation; one reverting "
                    "message blocks the channel and strands later messages, use a "
                    "nonblocking queue or excessivelySafeCall"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "cross-chain"
_META = {
    "untrusted-remote": ("high", "medium"),
    "blocking-receive": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_bridge_issues(sources):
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
        tool="bridge-scan", command="audit-core bridge-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
