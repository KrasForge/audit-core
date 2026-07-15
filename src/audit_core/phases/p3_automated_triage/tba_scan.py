"""Phase 3 - ERC-6551 token-bound-account (TBA) safety pass.

ERC-6551 gives every ERC-721 token its own smart-contract account: a registry
deploys a deterministic account whose *owner is whoever currently holds the NFT*.
Control therefore follows the token — selling or transferring the NFT hands over the
account and everything it holds. That inversion creates a small family of bugs that
are cheap to flag from source:

* an ``execute`` / ``executeCall`` that makes an arbitrary call or moves value
  without gating on the current token owner / a valid signer — anyone drains the
  account;
* an ``owner()`` derived from a *cached* address instead of the live
  ``IERC721(tokenContract).ownerOf(tokenId)`` — after the NFT is sold the previous
  holder still controls the account;
* an ``isValidSigner`` / ``isValidSignature`` (ERC-1271) that returns its magic
  value without checking the signer is the current owner — a former owner keeps
  signing for the account.

Scoped to files that reference the ERC-6551 surface. Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

# ERC-6551 scope markers (the registry / account interfaces and the canonical
# `token()` accessor that returns (chainId, tokenContract, tokenId)).
_TBA_RE = re.compile(
    r"ERC-?6551|IERC6551Account|IERC6551Registry|ERC6551Account|TokenBound"
    r"|tokenbound", re.IGNORECASE)

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Execution entry points on a token-bound account.
_EXEC_FN = ("execute", "executeCall", "executeBatch", "executeNested",
            "executeFromExecutor")

# An arbitrary outbound call or value movement inside the account.
_CALL_OUT_RE = re.compile(
    r"\.call\s*\{|\.call\s*\(|delegatecall\s*\(|\.transfer\s*\("
    r"|safeTransfer\s*\(|sendValue\s*\(")

# The live-owner check: control must be derived from / compared against the
# current NFT holder (`ownerOf`) or routed through a signer validator.
_OWNER_CHECK_RE = re.compile(
    r"ownerOf\s*\(|_isValidSigner|isValidSigner|onlyOwner|_onlyOwner"
    r"|require\s*\([^;]*owner|owner\s*\(\s*\)\s*==|==\s*owner\s*\(\s*\)")

# A cached/stored owner: a plain state read with no live NFT lookup.
_OWNER_FN = ("owner", "_owner", "_ownerOf", "currentOwner")

# ERC-1271 / 6551 signer-validation entry points and their magic returns.
_SIG_FN = ("isValidSigner", "isValidSignature")
_MAGIC_RE = re.compile(r"0x1626ba7e|0x523e3260|isValidSigner\.selector"
                       r"|isValidSignature\.selector|MAGICVALUE|_ERC1271_MAGIC")


@dataclass(frozen=True)
class TbaIssue:
    """An ERC-6551 token-bound-account exposure."""

    shape: str  # tba-execute-unauthorized | tba-cached-owner
    #             | tba-signer-no-owner-check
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        sig = text[m.start():brace]
        out.append((m.group(1), sig + text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_tba_issues(sources: list[tuple[str, str]]) -> list[TbaIssue]:
    """Flag ERC-6551 token-bound-account hazards in TBA files."""
    issues: list[TbaIssue] = []
    for path, raw in sources:
        # Strip comments / string literals before matching so a scope marker,
        # owner/signer-check token, or outbound-call token parked in a comment or
        # string cannot flip a substring/regex test — either hiding a real finding
        # (a `// ownerOf(tokenId)` note satisfying `"ownerOf" not in body` and
        # suppressing tba-cached-owner / tba-signer-no-owner-check, or a commented
        # `onlyOwner` / `require(msg.sender == owner)` satisfying _OWNER_CHECK_RE
        # and suppressing tba-execute-unauthorized) or inventing one (a `.call{`
        # in a comment tripping _CALL_OUT_RE). It also keeps a brace inside a
        # comment/string from desyncing the _func_bodies brace matcher.
        # strip_noncode blanks each span to same-length spaces, so every offset —
        # and hence the line math below — stays correct.
        text = strip_noncode(raw)
        if not _TBA_RE.search(text):
            continue

        for name, body, line in _func_bodies(text):
            # 1. execute makes an arbitrary call / moves value with no owner gate.
            if name in _EXEC_FN and _CALL_OUT_RE.search(body) \
                    and not _OWNER_CHECK_RE.search(body):
                issues.append(TbaIssue(
                    "tba-execute-unauthorized", path, line, f"function {name}",
                    f"{name} makes an arbitrary call / moves value from a "
                    "token-bound account without checking the caller is the "
                    "current NFT owner or a valid signer; anyone can drain the "
                    "account — gate on ownerOf(tokenId) / _isValidSigner"))

            # 2. owner() returns a cached value instead of the live NFT holder.
            if name in _OWNER_FN and "return" in body \
                    and "ownerOf" not in body and "token()" not in body \
                    and "_token" not in body:
                issues.append(TbaIssue(
                    "tba-cached-owner", path, line, f"function {name}",
                    f"{name} derives the account owner from stored state, not the "
                    "live IERC721(tokenContract).ownerOf(tokenId); control then "
                    "does not follow the NFT on transfer — a former holder keeps "
                    "control. Read the owner from the token contract on every call"))

            # 3. signer validation returns the magic value with no owner check.
            if name in _SIG_FN and _MAGIC_RE.search(body) \
                    and "ownerOf" not in body and "_isValidSigner" not in body \
                    and "owner()" not in body:
                mm = _MAGIC_RE.search(body)
                assert mm is not None  # guarded by the search() in the if above
                issues.append(TbaIssue(
                    "tba-signer-no-owner-check", path,
                    line + body.count("\n", 0, mm.start()), name,
                    f"{name} returns its magic value without verifying the signer "
                    "is the current token owner; a former owner keeps signing for "
                    "the account — bind validation to the live ownerOf(tokenId)"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc6551-tba"
_META = {
    "tba-execute-unauthorized": ("high", "medium"),
    "tba-cached-owner": ("high", "low"),
    "tba-signer-no-owner-check": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_tba_issues(sources):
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
        tool="tba-scan", command="audit-core tba-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
