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
from ._solparse import strip_noncode

# A plain (unsafe) transferFrom call. ``safeTransferFrom`` does not match because
# the method name after the dot is not ``transferFrom``.
_TRANSFERFROM = re.compile(r"\.\s*transferFrom\s*\(")
# An IERC721 / ERC721 type reference or cast on the same line marks the call as
# an NFT move rather than an ERC20 transfer.
_ERC721_HINT = re.compile(r"\bI?ERC721[A-Za-z0-9]*\s*\(")
# A call carrying an argument named like a token id (an NFT signal, when the
# receiver is not an explicit cast). Two argument forms: positional, where the id
# is the final argument (``transferFrom(a, b, tokenId)``), and Solidity's named
# form, where it is an entry in the brace group and may sit anywhere in it
# (``transferFrom({from: a, to: b, tokenId: id})``). Recognising only the
# positional tail left a named-argument ERC721 move looking like an ERC20
# transfer to the callers that share this classification. (#3702)
_TOKENID_ARG = re.compile(
    r"[,{]\s*(?:tokenId|_tokenId|tokenID|nftId|_nftId|id|_id)\s*[):]")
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

# Signature recovery, and the real code references that prove an EIP-1271
# ``isValidSignature`` path is present. A bare "1271" / "EIP-1271" token is
# deliberately not enough: a stray textual mention must not suppress the finding
# -- it has to be an actual ``isValidSignature`` / ``SignatureChecker`` reference
# in live code.
_ECRECOVER = re.compile(r"\becrecover\s*\(")
_ERC1271 = re.compile(r"isValidSignature|SignatureChecker", re.IGNORECASE)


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
    for path, raw in sources:
        # Strip comments + string literals before matching so a token parked in a
        # comment/string neither fabricates an ``ecrecover`` / ``transferFrom``
        # signal nor fakes an EIP-1271 path. ``strip_noncode`` preserves offsets
        # character-for-character, so every reported line index still lines up with
        # the raw source used for the human-readable snippet.
        text = strip_noncode(raw)
        # Split on ``\n`` only, never ``str.splitlines()``: splitlines also breaks
        # on ``\f`` / ``\v`` / ``\x1c``-``\x1e`` / ``\x85`` and the Unicode
        # line separators, while ``_line_of`` numbers with ``count("\n")``. A source
        # carrying any of those bytes used to report the NFT-transfer line one (or
        # more) lines below the scheme the ecrecover shape anchors on -- two
        # disagreeing line numbers for the same position, pointing the auditor at
        # the wrong line. The same list also backs the raw snippets, so both shapes
        # now index it consistently. (#2770)
        raw_lines = raw.split("\n")
        for lineno, line in enumerate(text.split("\n"), start=1):
            if is_erc721_transfer_line(line):
                snip = raw_lines[lineno - 1].strip()[:120] \
                    if lineno <= len(raw_lines) else ""
                issues.append(AccountCompatIssue(
                    "unsafe-erc721-transfer", path, lineno, snip,
                    "NFT moved with transferFrom, not safeTransferFrom; it skips "
                    "the onERC721Received hook, so a token sent to a contract that "
                    "cannot receive it is locked, use safeTransferFrom"))

        # ecrecover-only signature auth: at most one finding per file. The fix --
        # add an EIP-1271 ``isValidSignature`` path -- resolves every ecrecover
        # call at once, so N identical per-call findings would be pure noise.
        # Anchor to the first ecrecover occurrence.
        # Detect ecrecover against the fully-stripped ``text`` (strings blanked)
        # so a string-parked ``ecrecover(`` cannot fabricate the finding. But run
        # the EIP-1271 suppression check against a strings-*preserved* variant:
        # a real low-level fallback names the method only inside a selector string
        # (``abi.encodeWithSignature("isValidSignature(bytes32,bytes)", h, sig)``),
        # which the fully-stripped text would erase, causing a false positive.
        # Comments are still stripped here, so a comment-only mention (or a bare
        # ``EIP-1271`` token) still cannot suppress.
        m = _ECRECOVER.search(text)
        if m and not _ERC1271.search(strip_noncode(raw, strings=False)):
            lineno = _line_of(text, m.start())
            snip = raw_lines[lineno - 1].strip()[:120] \
                if lineno <= len(raw_lines) else ""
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
