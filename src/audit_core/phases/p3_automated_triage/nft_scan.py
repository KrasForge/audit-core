"""Phase 3 - NFT-safety pass.

Two NFT-specific bugs: an ERC721 safe mint or transfer whose receiver hook runs
before the state is settled (reentrancy through onERC721Received), and an ERC1155
batch function that trusts unchecked parallel arrays (a length mismatch desyncs
accounting). Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_SAFE_HOOK_RE = re.compile(
    r"\b(?:_safeMint|safeMint|_safeTransfer|safeTransferFrom)\s*\(")
# A state mutation: mapping/array index write, a compound assignment, or an
# increment/decrement / counter bump (`id++`, `--x`, `counter.increment()`).
_STATE_WRITE_RE = re.compile(
    r"[-+]=|\+\+|--|\.increment\s*\(|\w+\s*\[[^\]]*\]\s*=(?!=)")
_NONREENTRANT_RE = re.compile(r"nonReentrant", re.IGNORECASE)
# A length-equality guard in either the `==` assertion or the `!=` revert form.
_LENGTH_EQ_RE = re.compile(r"\.length\s*[!=]=|[!=]=\s*\w+\.length")
_IDS_RE = re.compile(r"\bids\b")
_AMOUNTS_RE = re.compile(r"\bamounts\b|\bvalues\b")


@dataclass(frozen=True)
class NftIssue:
    """An NFT-safety exposure."""

    shape: str      # erc721-safemint-reentrancy | erc1155-length-mismatch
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


def find_nft_issues(sources: list[tuple[str, str]]) -> list[NftIssue]:
    """Flag safe-mint reentrancy and unchecked ERC1155 batch arrays."""
    issues: list[NftIssue] = []
    for path, text in sources:
        # Blank comments/strings before parsing so a `.length ==` guard token, a
        # state write, or a `function NAME(` header that lives only in a comment
        # (or a string literal) is not mistaken for live code. strip_noncode
        # replaces each span with same-length spaces and keeps newlines, so every
        # offset -- and hence the line numbers _functions reports -- is unchanged.
        text = strip_noncode(text)
        for f in _functions(text):
            # 1. safe mint / transfer with a state write after the hook call
            hook = _SAFE_HOOK_RE.search(f.body)
            if (hook and not _NONREENTRANT_RE.search(f.mods)
                    and _STATE_WRITE_RE.search(f.body, hook.end())):
                issues.append(NftIssue(
                    "erc721-safemint-reentrancy", path, f.line, f"function {f.name}",
                    "state is written after a safe mint / transfer; the "
                    "onERC721Received hook runs during the call and can reenter "
                    "before the state settles, follow checks-effects-interactions "
                    "or add a reentrancy guard"))

            # 2. ERC1155 batch with parallel arrays and no length check
            if ("batch" in f.name.lower() and _IDS_RE.search(f.body)
                    and _AMOUNTS_RE.search(f.body)
                    and not _LENGTH_EQ_RE.search(f.body)):
                issues.append(NftIssue(
                    "erc1155-length-mismatch", path, f.line, f"function {f.name}",
                    "ERC1155 batch uses ids and amounts without a length-equality "
                    "check; mismatched arrays desync accounting, require "
                    "ids.length == amounts.length"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "nft-safety"
_META = {
    "erc721-safemint-reentrancy": ("high", "medium"),
    "erc1155-length-mismatch": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_nft_issues(sources):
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
        tool="nft-scan", command="audit-core nft-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
