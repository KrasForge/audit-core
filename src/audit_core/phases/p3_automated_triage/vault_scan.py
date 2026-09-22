"""Phase 3 - ERC4626 vault-safety pass.

Tokenised vaults have their own bug class. Two are cheap to flag from source: a
custom share price (`totalSupply` over `totalAssets`) with no donation mitigation
(the first depositor inflates the price by donating directly and steals later
deposits), and a `previewMint` / `previewWithdraw` that rounds down when ERC4626
requires rounding up (a caller mints or withdraws slightly cheaply, draining the
vault over many calls). Scoped to ERC4626-like files, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Scoping token. Deliberately *unanchored*, like every sibling scan's gate
# (`ERC-?7540`, `ERC777`, `ERC-?6909`): the old `\bI?ERC4626\b` required a word
# boundary on both sides, and `ERC4626Upgradeable` is `ERC4626` followed by a
# word char, so the whole `@openzeppelin/contracts-upgradeable` 4626 family --
# which is what most proxy-deployed vaults inherit -- failed the gate and every
# detector below was skipped for the file. The leading `\b` was equally wrong:
# it rejected `__ERC4626_init` (the initializer every upgradeable vault calls)
# and `xERC4626` (solmate's rewards-streaming vault). Nothing needs the
# boundaries, because `strip_noncode` has already blanked comments and string
# literals, so a bare spec reference such as "see ERC-4626" cannot reach here;
# what remains is code, and any identifier spelling ERC4626 is vault code. A
# gate is only a scope filter -- a spurious pass costs one wasted regex sweep,
# a spurious *reject* costs a whole-class miss. (#3700)
_VAULT_RE = re.compile(r"ERC-?4626")
_CONVERT_RE = re.compile(r"convertTo(?:Shares|Assets)\s*\(")
_TOTAL_ASSETS_RE = re.compile(r"totalAssets\s*\(")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# A share price is built by dividing a "total shares outstanding" quantity by a
# "total assets under management" quantity (or via ``mulDiv``). Either side may
# be read live through the ERC20/4626 getters (``totalSupply()`` /
# ``totalAssets()``) or from a *cached state variable* (``totalShares``,
# ``_totalSupply``, ``_totalAssets``, ``totalManagedAssets``, …) — a hand-rolled
# vault frequently caches the totals, so the bare-identifier form is matched as
# well as the ``()`` call form (the trailing ``()`` is therefore optional).
_SHARES_TOTAL = r"\b_?total(?:Supply|Shares)\b"
_ASSETS_TOTAL = r"\b(?:_?total(?:Assets|Managed(?:Assets)?)|storedTotalAssets)\b"
_CALL_OPT = r"\s*(?:\(\s*\))?"            # optional () — live getter or cached var
_EXPR_GAP = r"[^;{}]*"                    # stay within one statement
_SHARE_MATH_RE = re.compile(
    _SHARES_TOTAL + _CALL_OPT + _EXPR_GAP + r"/" + _EXPR_GAP + _ASSETS_TOTAL + _CALL_OPT
    + r"|" + _ASSETS_TOTAL + _CALL_OPT + _EXPR_GAP + r"/" + _EXPR_GAP + _SHARES_TOTAL + _CALL_OPT
    + r"|mulDiv\s*\(" + _EXPR_GAP + _SHARES_TOTAL + _EXPR_GAP + _ASSETS_TOTAL
    + r"|mulDiv\s*\(" + _EXPR_GAP + _ASSETS_TOTAL + _EXPR_GAP + _SHARES_TOTAL)
# Donation-mitigation markers. Beyond the canonical OZ ``_decimalsOffset()``,
# accept the singular / CONSTANT_CASE spellings of a decimals-offset exponent
# (``decimalOffset``, ``DECIMALS_OFFSET``, ``decimals_offset``) so a safe vault
# that seeds virtual shares through such a name is not mis-flagged.
_MITIGATION_RE = re.compile(
    r"_?decimals?_?[oO]ffset"
    r"|DECIMALS?_OFFSET"
    r"|virtualShares|virtualAssets|deadShares|"
    r"MINIMUM_LIQUIDITY|_mint\s*\(\s*address\s*\(\s*0|10\s*\*\*\s*_?[dD]ecimals")
# Rounding up, which previewMint / previewWithdraw must do.
_ROUND_UP_RE = re.compile(
    r"mulDivUp|ceilDiv|Rounding\.Up|Rounding\.Ceil|\+\s*\w+\s*-\s*1|roundUp")
# A preview body only needs the round-up check when it actually divides — but
# vault code writes division three ways: a literal ``/``, a ``mulDiv*`` helper
# (solmate ``mulDivDown``, OZ ``Math.mulDiv(..., Math.Rounding.Floor)``), or a
# SafeMath-style ``.div(...)``. Gating on the literal ``/`` alone (the old
# behaviour) let both idiomatic *round-down* forms past without ever reaching
# ``_ROUND_UP_RE`` — i.e. it missed exactly the bug this shape promises to
# detect. ``mulDivUp`` still matches here but is then suppressed by the
# round-up check, so widening the gate adds no false positives (#2643).
_DIVIDES_RE = re.compile(r"/|mulDiv|\bdiv\b")


@dataclass(frozen=True)
class VaultIssue:
    """An ERC4626 vault-safety exposure."""

    shape: str      # inflation-attack | preview-rounding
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


def _is_vault(text: str) -> bool:
    return bool(_VAULT_RE.search(text)
                or (_TOTAL_ASSETS_RE.search(text) and _CONVERT_RE.search(text)))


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
        out.append((m.group(1), text[brace:j + 1], text.count("\n", 0, m.start()) + 1))
    return out


def find_vault_issues(sources: list[tuple[str, str]]) -> list[VaultIssue]:
    """Flag inflation-attack share math and wrong preview rounding in vaults."""
    issues: list[VaultIssue] = []
    for path, raw in sources:
        # Blank comments and string literals before matching (offsets preserved).
        # Now that the *bare* cached-total identifiers are matched, a comment such
        # as "shares = totalSupply / totalAssets" — or a stray ``/`` inside a
        # preview body's comment — would otherwise false-match, so strip first.
        text = strip_noncode(raw)
        if not _is_vault(text):
            continue

        share = _SHARE_MATH_RE.search(text)
        if share and not _MITIGATION_RE.search(text):
            issues.append(VaultIssue(
                "inflation-attack", path, _line_of(text, share.start()),
                share.group(0).strip()[:80], "share price computed from "
                "totalSupply/totalAssets with no donation mitigation (virtual "
                "shares, decimals offset, or a seeded dead deposit); the first "
                "depositor can inflate the price and steal later deposits"))

        for name, body, line in _func_bodies(text):
            if name in ("previewMint", "previewWithdraw") \
                    and _DIVIDES_RE.search(body) \
                    and not _ROUND_UP_RE.search(body):
                issues.append(VaultIssue(
                    "preview-rounding", path, line, f"function {name}",
                    f"{name} divides without rounding up; ERC4626 requires "
                    "mint/withdraw previews to round in the vault's favour, "
                    "rounding down lets a caller mint or withdraw slightly cheaply"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc4626-vault"
_META = {
    "inflation-attack": ("high", "medium"),
    "preview-rounding": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_vault_issues(sources):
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
        tool="vault-scan", command="audit-core vault-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
