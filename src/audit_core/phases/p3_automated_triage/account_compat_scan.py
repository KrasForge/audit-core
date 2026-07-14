"""Phase 3 - Smart-contract-account assumption pass.

One root bug in two shapes: code that assumes the counterparty is an externally
owned account and breaks when it is a contract.

- an NFT moved with ``transferFrom`` instead of ``safeTransferFrom``. The unsafe
  variant does not call the ``onERC721Received`` receiver hook, so an NFT sent to
  a contract that cannot handle it is locked forever.
- signature authorization validated only through ``ecrecover``. That recovers an
  EOA, so a smart-contract wallet (a Safe, an account-abstraction account) cannot
  authorize unless the code also honours an EIP-1271 ``isValidSignature`` path.

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of

# A plain (unsafe) transferFrom call. ``safeTransferFrom`` does not match because
# the method name after the dot is not ``transferFrom``.
_TRANSFERFROM = re.compile(r"\.\s*transferFrom\s*\(")
# An IERC721 / ERC721 type reference or cast on the same line marks the call as
# an NFT move rather than an ERC20 transfer.
_ERC721_HINT = re.compile(r"\bI?ERC721[A-Za-z0-9]*\s*\(")
# A call whose final argument is named like a token id (an NFT signal, when the
# receiver is not an explicit cast).
_TOKENID_ARG = re.compile(
    r",\s*(?:tokenId|_tokenId|tokenID|nftId|_nftId|id|_id)\s*\)")
# A raw ERC721 ``approve(to, tokenId)`` -- same 2-arg shape as ERC20 approve, but
# it returns void, so it is not an unchecked-return / allowance-race concern.
_APPROVE_CALL = re.compile(r"\.\s*approve\s*\(")


def _has_erc721_signal(line: str) -> bool:
    """An ERC721 interface cast or an id-named final argument on this line."""
    return bool(_ERC721_HINT.search(line) or _TOKENID_ARG.search(line))


def is_erc721_transfer_line(line: str) -> bool:
    """True if this line is an NFT move via ``transferFrom`` (ERC721), not an
    ERC20 transfer. ERC721's ``transferFrom`` returns nothing, so callers that
    reuse this must not treat the line as an unchecked-return ERC20 call. Shared
    with the ERC20 unchecked-transfer pass to keep the two classifications of the
    same line mutually exclusive."""
    return bool(_TRANSFERFROM.search(line) and _has_erc721_signal(line))


def is_erc721_approve_line(line: str) -> bool:
    """True if this ``approve`` line is an NFT approval (ERC721 ``approve(to,
    tokenId)``), not an ERC20 allowance approval. ERC721 approve returns void and
    grants one token, so the ERC20 unsafe-approve concerns (missing return,
    non-zero-to-non-zero revert, allowance front-running) do not apply."""
    return bool(_APPROVE_CALL.search(line) and _has_erc721_signal(line))

# Signature recovery, and the tokens that show an EIP-1271 path is present.
_ECRECOVER = re.compile(r"\becrecover\s*\(")
_ERC1271 = re.compile(
    r"isValidSignature|SignatureChecker|\bEIP-?1271\b|\b1271\b", re.IGNORECASE)


@dataclass(frozen=True)
class AccountCompatIssue:
    """A broken externally-owned-account assumption."""

    shape: str      # unsafe-erc721-transfer | missing-erc1271-support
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


def find_account_compat_issues(
    sources: list[tuple[str, str]],
) -> list[AccountCompatIssue]:
    """Flag unsafe NFT transfers and ecrecover-only signature auth."""
    issues: list[AccountCompatIssue] = []
    for path, text in sources:
        for lineno, line in enumerate(text.splitlines(), start=1):
            if is_erc721_transfer_line(line):
                issues.append(AccountCompatIssue(
                    "unsafe-erc721-transfer", path, lineno, line.strip()[:120],
                    "NFT moved with transferFrom, not safeTransferFrom; it skips "
                    "the onERC721Received hook, so a token sent to a contract that "
                    "cannot receive it is locked, use safeTransferFrom"))

        if _ECRECOVER.search(text) and not _ERC1271.search(text):
            lines = text.splitlines()
            for m in _ECRECOVER.finditer(text):
                lineno = _line_of(text, m.start())
                snip = lines[lineno - 1].strip()[:120] if lineno <= len(lines) else ""
                issues.append(AccountCompatIssue(
                    "missing-erc1271-support", path, lineno, snip,
                    "signature verified only with ecrecover and no EIP-1271 path; "
                    "ecrecover recovers an EOA, so a smart-contract wallet cannot "
                    "authorize, add an isValidSignature (EIP-1271) fallback"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "account-compatibility"
_META = {
    "unsafe-erc721-transfer": ("medium", "medium"),
    "missing-erc1271-support": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_account_compat_issues(sources):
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
        tool="account-compat-scan", command="audit-core account-compat-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
