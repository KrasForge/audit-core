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
    r"\b(_safeMint|safeMint|_safeTransfer|safeTransferFrom)\s*\(")
# Only `_safeMint` / `safeMint` name an ERC721 mint and nothing else.
# `safeTransferFrom` / `_safeTransfer` are NOT NFT-only names: SafeERC20's
# `token.safeTransferFrom(from, to, amount)` (and the Uniswap-style
# `_safeTransfer(token, to, value)` helper) have the identical call shape and
# fire no receiver hook at all, so matching on the name alone raised a HIGH
# erc721-safemint-reentrancy on the canonical pull-then-credit ERC20 deposit --
# a file with no NFT code in it, where the shape is structurally impossible.
# Those two names now need a positive NFT signal on the call itself. (#2566)
_NFT_ONLY_HOOKS = ("_safeMint", "safeMint")
# An ERC721/ERC1155 interface cast qualifying the call (`IERC721(nft).safe...`).
_NFT_CAST_RE = re.compile(r"\bI?ERC(?:721|1155)[A-Za-z0-9]*\s*\(")
# An argument named like an NFT token id. ERC721's `safeTransferFrom(from, to,
# tokenId[, data])` carries one; SafeERC20's `(from, to, amount)` does not.
_TOKENID_ARG_RE = re.compile(
    r"\b\w*(?:tokenid|nftid)s?\b|\b_?ids?\b", re.IGNORECASE)
# A state mutation: mapping/array index write, a compound assignment, or an
# increment/decrement / counter bump (`id++`, `--x`, `counter.increment()`).
_STATE_WRITE_RE = re.compile(
    r"[-+]=|\+\+|--|\.increment\s*\(|\w+\s*\[[^\]]*\]\s*=(?!=)")


def _call_args_end(body: str, open_paren: int) -> int:
    """Index just past the ``)`` closing the call whose ``(`` is at *open_paren*
    (or ``len(body)`` when unbalanced) — used to skip a call's own arguments."""
    depth = 0
    for i in range(open_paren, len(body)):
        c = body[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(body)


def _is_nft_hook_call(body: str, m: re.Match) -> bool:
    """True when the safe-transfer call matched at *m* really moves an NFT.

    `_safeMint` / `safeMint` qualify on the name alone. For the ERC20-ambiguous
    `safeTransferFrom` / `_safeTransfer` names an NFT signal has to be shown:
    an ERC721/ERC1155 cast qualifying the call, or an argument named like a
    token id. Without one the callee cannot be established as an NFT, and a
    guessed HIGH finding costs the auditor as much as a missed bug -- so the
    signal is withheld rather than invented. (#2566)
    """
    if m.group(1) in _NFT_ONLY_HOOKS:
        return True
    args = body[m.end() - 1:_call_args_end(body, m.end() - 1)]
    line_start = body.rfind("\n", 0, m.start()) + 1
    return bool(_TOKENID_ARG_RE.search(args)
                or _NFT_CAST_RE.search(body[line_start:m.start()]))


_NONREENTRANT_RE = re.compile(r"nonReentrant", re.IGNORECASE)
# A length-equality guard in either the `==` assertion or the `!=` revert form.
# For the `!=` form the other operand must NOT be a numeric literal: a paired
# length compare (`ids.length != amounts.length`, or `n != amounts.length` where
# `n` holds a length) is a genuine guard, but `ids.length != 0` is an emptiness
# check and must not count as one and hide a missing length check. (re #1892)
_LENGTH_EQ_RE = re.compile(
    r"\.length\s*==|==\s*\w+\.length"
    r"|\.length\s*!=\s*[A-Za-z_]|!=\s*\w+\.length")
_IDS_RE = re.compile(r"\bids\b")
_AMOUNTS_RE = re.compile(r"\bamounts\b|\bvalues\b")
# The parallel arrays have to be *indexed* in this frame for a mismatch to
# desync anything. A batch entry point that only forwards `ids`/`values` on to
# another function is not the hazard: OpenZeppelin v5 ERC1155 centralises the
# length check in `_update`, so demanding the guard in the forwarding frame
# flagged all four of its batch entry points. Where the check is genuinely
# missing the callee that does the indexing is still flagged in its own frame,
# which is also where the fix belongs. (#2657)
_IDS_INDEX_RE = re.compile(r"\bids\s*\[")
_AMOUNTS_INDEX_RE = re.compile(r"\b(?:amounts|values)\s*\[")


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
            # 1. safe mint / transfer with a state write after the hook call.
            # Take the first call that is an NFT move, not the first call whose
            # name merely looks like one -- a function may pull ERC20 with
            # SafeERC20 and move an NFT further down. (#2566)
            hook = next((m for m in _SAFE_HOOK_RE.finditer(f.body)
                         if _is_nft_hook_call(f.body, m)), None)
            # Search for the post-hook write from AFTER the call's own argument
            # list — hook.end() lands just inside `_safeMint(`, so an increment
            # in the args (`_safeMint(to, nextId++)`) is evaluated BEFORE the
            # call and is not a write-after-hook; counting it was a false
            # positive on the canonical inline-counter mint. (re-review of #1892)
            if (hook and not _NONREENTRANT_RE.search(f.mods)
                    and _STATE_WRITE_RE.search(
                        f.body, _call_args_end(f.body, hook.end() - 1))):
                issues.append(NftIssue(
                    "erc721-safemint-reentrancy", path, f.line, f"function {f.name}",
                    "state is written after a safe mint / transfer; the "
                    "onERC721Received hook runs during the call and can reenter "
                    "before the state settles, follow checks-effects-interactions "
                    "or add a reentrancy guard"))

            # 2. ERC1155 batch with parallel arrays and no length check
            if ("batch" in f.name.lower() and _IDS_RE.search(f.body)
                    and _AMOUNTS_RE.search(f.body)
                    and (_IDS_INDEX_RE.search(f.body)
                         or _AMOUNTS_INDEX_RE.search(f.body))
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
