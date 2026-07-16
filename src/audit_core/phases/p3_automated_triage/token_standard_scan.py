"""Phase 3 - Emerging token-standard safety pass (ERC-6909 / ERC-2981 / ERC-4907).

Three newer token standards each add a small, pattern-shaped bug surface that the
per-standard token detectors (``async-vault-scan`` for ERC-7540, ``erc3009-scan``
for ERC-3009) are the in-tree template for:

* **ERC-6909** (the minimal multi-token standard, used by Uniswap v4 for claim
  tokens): its authorization model splits an all-ids ``operator`` approval from a
  per-``id`` ``allowance``. A ``transferFrom`` that authorizes *solely* on the
  over-broad ``setOperator``/``isOperator`` grant lets an operator move any id; one
  that reads a per-id ``allowance`` but never spends it confuses the allowance with
  operator approval and lets it be reused without limit — either way an
  unauthorized transfer of another holder's balance.
* **ERC-2981**: ``royaltyInfo`` is advisory metadata, *not* an on-chain transfer
  hook. A ``royaltyInfo`` implementation whose amount is not derived from — and so
  not bounded by — ``salePrice`` can over-charge; a caller that reads
  ``royaltyInfo`` and pays out the returned amount with no ``royaltyAmount <=
  salePrice`` bound treats advisory metadata as an enforced value transfer.
* **ERC-4907** (rental NFTs): a ``userOf`` that returns the stored user without
  checking ``expires`` against ``block.timestamp`` lets an expired renter keep
  access, and a ``setUser`` with no owner/approved gate leaks rental rights.

Scoped to files that reference the relevant standard surface. Heuristic, folds
into triage. Does not touch ``nft-scan`` or the ERC-20 token passes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Per-standard scoping surfaces.
_ERC6909_RE = re.compile(r"ERC-?6909|IERC6909|setOperator|isOperator")
_ERC2981_RE = re.compile(r"ERC-?2981|IERC2981|royaltyInfo")
_ERC4907_RE = re.compile(r"ERC-?4907|IERC4907|setUser|\buserOf\b")

# ERC-6909 authorization surfaces.
_OPERATOR_RE = re.compile(r"isOperator|operator\s*\[|_operator|_isOperator")
_ALLOWANCE_RE = re.compile(r"allowance")
# A per-id allowance actually being spent: an assignment to (or ``-=`` of) an
# indexed ``allowance`` lvalue. The ``=(?!=)`` and leading operator guard keep a
# read-only comparison (``allowance[..][..][id] >= amount``) from counting as a spend.
_ALLOWANCE_SPEND_RE = re.compile(
    r"allowance\w*(?:\s*\[[^\]]*\])+\s*(?:-=|=(?!=))|_spendAllowance")

# ERC-2981: reference to the salePrice operand, a value payout, and a bound.
_ROYALTY_CALL_RE = re.compile(r"\.\s*royaltyInfo\s*\(")
_PAYOUT_RE = re.compile(
    r"\.transfer\s*\(|\.safeTransfer\s*\(|\.safeTransferFrom\s*\("
    r"|\.call\s*\{\s*value|_transfer\s*\(")
# A cap that actually bounds the royalty payout: a ``<=`` comparison whose
# operand names the price / royalty / amount, or a ``min()`` clamp. A bare
# ``<=`` elsewhere in the function (a deadline guard, a loop bound) must not be
# read as bounding the payout, or the unbounded-payout hazard is silently
# suppressed by an unrelated comparison.
_BOUND_RE = re.compile(
    r"(?:royalt|price|amount)\w*\s*<="
    r"|<=\s*\w*(?:price|royalt|amount)"
    r"|\bmin\s*\(|Math\.min",
    re.IGNORECASE)

# ERC-4907 expiry / authorization surfaces.
_EXPIRES_RE = re.compile(r"expires")
_TIMESTAMP_RE = re.compile(r"block\.timestamp|\bnow\b")
_OWNER_GATE_RE = re.compile(
    r"_isApprovedOrOwner|isApprovedForAll|getApproved|ownerOf|_requireOwned"
    r"|onlyOwner|require\s*\(\s*msg\.sender\s*==\s*(?:owner|_owner)"
    r"|msg\.sender\s*==\s*ownerOf")


@dataclass(frozen=True)
class TokenStandardIssue:
    """An emerging-token-standard safety exposure."""

    shape: str  # erc6909-operator-only-auth | erc6909-allowance-not-spent
    #             | erc2981-royalty-unbounded | erc2981-royalty-payout-unbounded
    #             | erc4907-userof-ignores-expiry | erc4907-setuser-no-owner-gate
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


def _sig_and_body(body: str) -> tuple[str, str]:
    """Split a ``_func_bodies`` entry into (signature, inner body)."""
    brace = body.find("{")
    if brace == -1:
        return body, ""
    return body[:brace], body[brace:]


def _param_names(sig: str) -> list[str]:
    """The declared parameter names of a Solidity function signature.

    Only the first parenthesis group (the parameter list) is read — the ``returns``
    clause that follows has its own parentheses and must not be included.
    """
    lp = sig.find("(")
    if lp == -1:
        return []
    depth, rp = 0, -1
    for i in range(lp, len(sig)):
        if sig[i] == "(":
            depth += 1
        elif sig[i] == ")":
            depth -= 1
            if depth == 0:
                rp = i
                break
    if rp <= lp:
        return []
    names: list[str] = []
    for part in sig[lp + 1:rp].split(","):
        toks = part.split()
        if toks:
            names.append(toks[-1])
    return names


# Solidity function-header keywords that are *not* access-control modifiers.
_NON_MODIFIER_KW = frozenset({
    "public", "private", "external", "internal",
    "view", "pure", "payable", "virtual", "override",
})
# Modifiers that exist but do NOT gate the caller's authorization — a
# reentrancy/pause/one-time-init guard is orthogonal to access control, so a
# function carrying only one of these is still effectively ungated and must not
# be treated as protected. (re-review of #1895)
_NON_GATE_MODIFIERS = frozenset({
    "nonReentrant", "nonreentrant", "whenNotPaused", "whenPaused",
    "initializer", "reinitializer",
})


def _has_modifier_gate(sig: str) -> bool:
    """True when the function header carries a modifier that could gate the
    caller — a known owner/approval modifier *or* any custom (user-defined)
    modifier such as ``onlyManager`` / ``onlyTokenOwner(tokenId)``.

    Visibility / state-mutability / ``virtual`` / ``override`` keywords and the
    ``returns`` clause are not modifiers, so a plain
    ``function setUser(...) public`` is still treated as ungated.
    """
    lp = sig.find("(")
    if lp == -1:
        return False
    depth, rp = 0, -1
    for i in range(lp, len(sig)):
        if sig[i] == "(":
            depth += 1
        elif sig[i] == ")":
            depth -= 1
            if depth == 0:
                rp = i
                break
    if rp == -1:
        return False
    tail = sig[rp + 1:]
    rm = re.search(r"\breturns\b", tail)
    if rm is not None:
        tail = tail[:rm.start()]
    # Strip modifier / ``override(...)`` argument lists so their operands are not
    # read as modifier names; any remaining non-keyword identifier is a modifier.
    tail = re.sub(r"\([^()]*\)", " ", tail)
    return any(
        ident not in _NON_MODIFIER_KW and ident not in _NON_GATE_MODIFIERS
        for ident in re.findall(r"[A-Za-z_]\w*", tail))


def find_token_standard_issues(
    sources: list[tuple[str, str]],
) -> list[TokenStandardIssue]:
    """Flag ERC-6909 / ERC-2981 / ERC-4907 hazards."""
    issues: list[TokenStandardIssue] = []
    for path, text in sources:
        text = strip_noncode(text)  # blank comments/strings; offsets preserved
        has_6909 = bool(_ERC6909_RE.search(text))
        has_2981 = bool(_ERC2981_RE.search(text))
        has_4907 = bool(_ERC4907_RE.search(text))
        if not (has_6909 or has_2981 or has_4907):
            continue

        for name, body, line in _func_bodies(text):
            sig, inner = _sig_and_body(body)

            # -- 6.17 ERC-6909 operator / allowance model -----------------
            if has_6909 and name == "transferFrom" \
                    and re.search(r"\bid\b", sig):
                has_operator = bool(_OPERATOR_RE.search(inner))
                has_allowance = bool(_ALLOWANCE_RE.search(inner))
                if has_operator and not has_allowance:
                    issues.append(TokenStandardIssue(
                        "erc6909-operator-only-auth", path, line,
                        "function transferFrom",
                        "transferFrom authorizes solely on the ERC-6909 operator "
                        "grant (isOperator / setOperator) and never consults the "
                        "per-id allowance; an operator approved via "
                        "setOperator(true) can move any token id, so the grant is "
                        "over-broad — check allowance[owner][spender][id] when the "
                        "caller is not an approved operator"))
                elif has_allowance and not _ALLOWANCE_SPEND_RE.search(inner):
                    issues.append(TokenStandardIssue(
                        "erc6909-allowance-not-spent", path, line,
                        "function transferFrom",
                        "transferFrom reads a per-id allowance but never "
                        "decrements or spends it; the allowance is confused with "
                        "an operator flag and can be reused without limit — "
                        "subtract the transferred amount from "
                        "allowance[owner][spender][id] (unless it is the max "
                        "sentinel)"))

            # -- 6.18 ERC-2981 royalty assumed enforced -------------------
            if has_2981 and name == "royaltyInfo":
                params = _param_names(sig)
                sale = params[1] if len(params) >= 2 else "salePrice"
                if not re.search(rf"\b{re.escape(sale)}\b", inner):
                    issues.append(TokenStandardIssue(
                        "erc2981-royalty-unbounded", path, line,
                        "function royaltyInfo",
                        "royaltyInfo returns a royalty amount that is not derived "
                        f"from the salePrice operand ({sale}); a flat or "
                        "unbounded amount is not capped at the sale price and can "
                        "exceed it — compute salePrice * bps / denominator and "
                        "ensure royaltyAmount <= salePrice"))

            if has_2981 and name != "royaltyInfo" \
                    and _ROYALTY_CALL_RE.search(inner) \
                    and _PAYOUT_RE.search(inner) \
                    and not _BOUND_RE.search(inner):
                mc = _ROYALTY_CALL_RE.search(body)
                assert mc is not None  # guarded by the search() in the if above
                issues.append(TokenStandardIssue(
                    "erc2981-royalty-payout-unbounded", path,
                    line + body.count("\n", 0, mc.start()),
                    "royaltyInfo(...)",
                    f"{name} reads royaltyInfo and pays out the returned "
                    "royaltyAmount without bounding it (no royaltyAmount <= "
                    "salePrice / min check); royaltyInfo is advisory metadata, not "
                    "an enforced transfer — an implementation may return an amount "
                    "above the sale price, over-charging or reverting the sale"))

            # -- 6.19 ERC-4907 rental expiry ------------------------------
            if has_4907 and name == "userOf" \
                    and not (_EXPIRES_RE.search(inner)
                             and _TIMESTAMP_RE.search(inner)):
                issues.append(TokenStandardIssue(
                    "erc4907-userof-ignores-expiry", path, line,
                    "function userOf",
                    "userOf returns the stored user without checking the rental "
                    "expiry against block.timestamp; an expired renter keeps "
                    "access to any userOf-gated function — return address(0) once "
                    "expires < block.timestamp"))

            if has_4907 and name == "setUser" \
                    and not _OWNER_GATE_RE.search(inner) \
                    and not _has_modifier_gate(sig):
                issues.append(TokenStandardIssue(
                    "erc4907-setuser-no-owner-gate", path, line,
                    "function setUser",
                    "setUser assigns the rental user with no owner/approved gate "
                    "(no _isApprovedOrOwner / ownerOf / approval check); anyone "
                    "can set the user of another holder's token, leaking rental "
                    "rights — require the caller owns or is approved for tokenId"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "token-standard"
_META = {
    "erc6909-operator-only-auth": ("high", "medium"),
    "erc6909-allowance-not-spent": ("high", "medium"),
    "erc2981-royalty-unbounded": ("medium", "low"),
    "erc2981-royalty-payout-unbounded": ("medium", "medium"),
    "erc4907-userof-ignores-expiry": ("high", "medium"),
    "erc4907-setuser-no-owner-gate": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_token_standard_issues(sources):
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
        tool="token-standard-scan", command="audit-core token-standard-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
