"""Phase 3 - ERC-7540 async-vault safety pass.

ERC-7540 extends ERC-4626 with a request/fulfil/claim lifecycle: a user calls
``requestDeposit`` / ``requestRedeem``, an operator later fulfils it, and the
user finally claims via ``deposit`` / ``redeem``. That asynchronous split adds a
bug class ERC-4626 vaults do not have, and several instances are cheap to flag:

* a claim path that pays out from ``claimableDepositRequest`` /
  ``claimableRedeemRequest`` without zeroing it — the same request is claimed
  twice (double-claim);
* ``requestRedeem`` / ``requestDeposit`` / claim functions that take a
  ``controller`` / ``owner`` operand but never check the caller is that owner or
  an approved operator (``isOperator``);
* a fulfil/claim path that moves value from *pending* to *claimable* without
  decrementing the pending amount, corrupting the accounting;
* a claim that prices shares/assets with the *live* rate (``convertToShares`` /
  ``totalAssets``) instead of a rate fixed at request time, opening a
  manipulation window between request and claim.

Scoped to ERC-7540-like files. Heuristic, folds into triage. This is separate
from and does not touch the ERC-4626 ``vault_scan`` pass.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_ASYNC_RE = re.compile(
    r"ERC-?7540|IERC7540|requestDeposit|requestRedeem|claimableDepositRequest"
    r"|claimableRedeemRequest|pendingDepositRequest|pendingRedeemRequest")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

_CLAIMABLE_RE = re.compile(r"\bclaimable\w*\b|claimableDepositRequest"
                           r"|claimableRedeemRequest")
_PENDING_RE = re.compile(r"\bpending\w*\b|pendingDepositRequest"
                         r"|pendingRedeemRequest")
_PAYOUT_RE = re.compile(
    r"\b_mint\s*\(|\.transfer\s*\(|\.safeTransfer\s*\(|_withdraw\s*\(|_burn\s*\(")
# Zeroing / decrement of a claimable balance.
_RESET_CLAIMABLE_RE = re.compile(
    r"claimable\w*\s*\[[^\]]*\]\s*(?:=\s*0|-=|=\s*claimable\w*\[[^\]]*\]\s*-)"
    r"|delete\s+\w*claimable|claimable\w*\s*=\s*0|\bclaimable\w*\s*-=")
_RESET_PENDING_RE = re.compile(
    r"pending\w*\s*\[[^\]]*\]\s*(?:=\s*0|-=)|delete\s+\w*pending"
    r"|pending\w*\s*=\s*0|\bpending\w*\s*-=")
# Operator / owner authorization.
_AUTH_RE = re.compile(
    r"isOperator|msg\.sender\s*==\s*(?:owner|controller|_owner|_controller)"
    r"|require\s*\(\s*(?:controller|owner|msg\.sender)"
    r"|_spendAllowance|onlyOwner|_checkOperator|authorized")
# A ``receiver`` is a payout recipient, not an owner operand — depositing to any
# receiver needs no authorization — so it is deliberately excluded here; keying
# on ``controller`` / ``owner`` only avoids false positives on compliant ERC-4626
# / ERC-7540 vaults whose 2-arg ``deposit(assets, receiver)`` is mandatory.
_OWNER_PARAM_RE = re.compile(r"\b(?:address\s+(?:controller|owner)"
                             r"|controller|owner)\b")
# Live pricing during a claim.
_LIVE_PRICE_RE = re.compile(
    r"convertToShares\s*\(|convertToAssets\s*\(|totalAssets\s*\(\s*\)"
    r"|totalSupply\s*\(\s*\)")
# A live *global* read (vault-wide assets/supply). Unlike ``convertToShares`` /
# ``convertToAssets``, these cannot be overridden to return a request-time rate,
# so they remain a live-pricing signal even when the vault customises conversion.
_LIVE_GLOBAL_RE = re.compile(r"totalAssets\s*\(\s*\)|totalSupply\s*\(\s*\)")
# The file defines its own conversion override — a compliant ERC-7540 vault may
# override ``convertToShares`` / ``convertToAssets`` to read the rate fixed at
# request time, so a call to it is not by itself live pricing.
_CONVERT_OVERRIDE_RE = re.compile(
    r"\bfunction\s+convertTo(?:Shares|Assets)\s*\(")


@dataclass(frozen=True)
class AsyncVaultIssue:
    """An ERC-7540 async-vault safety exposure."""

    shape: str  # double-claim | unauthorized-controller
    #             | pending-claimable-accounting | price-at-claim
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


_CLAIM_FNS = ("deposit", "mint", "redeem", "withdraw", "claimDeposit",
              "claimRedeem", "claim")
_REQUEST_FNS = ("requestDeposit", "requestRedeem")


def find_async_vault_issues(
    sources: list[tuple[str, str]],
) -> list[AsyncVaultIssue]:
    """Flag ERC-7540 async-vault hazards."""
    issues: list[AsyncVaultIssue] = []
    for path, raw in sources:
        # Blank comments and string literals before matching (offsets preserved)
        # so an ``isOperator`` / ``owner`` token inside a comment cannot masquerade
        # as an authorization check, and a keyword in a string cannot false-match.
        text = strip_noncode(raw)
        if not _ASYNC_RE.search(text):
            continue

        # Decide whether a *call* to convertToShares/convertToAssets counts as
        # live pricing in this file. A local override may fix the rate at
        # request time (reading a stored per-request rate), so a call to it is
        # not by itself live pricing → downgrade to _LIVE_GLOBAL_RE. But an
        # override whose own body reads a live global (totalAssets()/
        # totalSupply()) *is* live pricing, so a claim that delegates to it must
        # still fire. Only downgrade when an override with a body exists AND no
        # override body reads a live global; otherwise keep _LIVE_PRICE_RE.
        # (A file-wide "any override present" flag over-suppressed: a
        # live-reading override silently hid every price-at-claim finding.)
        bodies = _func_bodies(text)
        suppress_convert_calls = False
        if _CONVERT_OVERRIDE_RE.search(text):
            _override_bodies = [
                b for n, b, _ in bodies
                if n in ("convertToShares", "convertToAssets")]
            suppress_convert_calls = bool(_override_bodies) and not any(
                _LIVE_GLOBAL_RE.search(b) for b in _override_bodies)

        for name, body, line in bodies:
            # 1. Claim pays out from claimable without zeroing it.
            if name in _CLAIM_FNS and _CLAIMABLE_RE.search(body) \
                    and _PAYOUT_RE.search(body) \
                    and not _RESET_CLAIMABLE_RE.search(body):
                issues.append(AsyncVaultIssue(
                    "double-claim", path, line, f"function {name}",
                    f"{name} pays out from a claimable request balance but "
                    "never zeroes or decrements it; the same fulfilled request "
                    "can be claimed repeatedly to drain the vault"))

            # 2. Request / claim on behalf of an owner with no authorization.
            if (name in _REQUEST_FNS or name in _CLAIM_FNS) \
                    and _OWNER_PARAM_RE.search(body) \
                    and not _AUTH_RE.search(body):
                issues.append(AsyncVaultIssue(
                    "unauthorized-controller", path, line,
                    f"function {name}",
                    f"{name} acts on a controller/owner operand without checking "
                    "the caller is that owner or an approved operator "
                    "(isOperator); anyone can request or claim on another "
                    "account's behalf"))

            # 3. Pending not decremented when moved to claimable.
            if _CLAIMABLE_RE.search(body) and _PENDING_RE.search(body) \
                    and re.search(r"claimable\w*[^;\n]*\+=|claimable\w*\s*\[[^\]]*\]"
                                  r"\s*=", body) \
                    and not _RESET_PENDING_RE.search(body):
                mp = _PENDING_RE.search(body)
                assert mp is not None  # guarded by the search() in the if above
                issues.append(AsyncVaultIssue(
                    "pending-claimable-accounting", path,
                    line + body.count("\n", 0, mp.start()),
                    f"function {name}",
                    f"{name} moves value into claimable but does not decrement "
                    "the pending balance; pending and claimable double-count the "
                    "same request, inflating what can be withdrawn"))

            # 4. Claim priced with the live rate, not the request-time rate.
            # Advisory-grade: a vault that overrides convertToShares/Assets can
            # fix the rate at request time inside the override, so a call to it
            # is not by itself live pricing. When the file defines such a
            # *request-time* override, only a live *global* read
            # (totalAssets/totalSupply) — which cannot be made request-time —
            # still counts. But if the override itself reads a live global,
            # `suppress_convert_calls` is false and a call to it still fires.
            if name in ("deposit", "mint", "redeem", "withdraw") \
                    and _CLAIMABLE_RE.search(body):
                price_re = (_LIVE_GLOBAL_RE if suppress_convert_calls
                            else _LIVE_PRICE_RE)
                ml = price_re.search(body)
                if ml is not None:
                    issues.append(AsyncVaultIssue(
                        "price-at-claim", path,
                        line + body.count("\n", 0, ml.start()),
                        ml.group(0).strip(),
                        f"{name} converts a claimable request at the live rate "
                        f"({ml.group(0).strip()}) instead of the rate fixed when "
                        "the request was made; the price can be manipulated in "
                        "the window between request and claim"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc7540-async-vault"
_META = {
    "double-claim": ("high", "medium"),
    "unauthorized-controller": ("high", "medium"),
    "pending-claimable-accounting": ("medium", "low"),
    # Advisory-grade: a legitimately-overridden convertToShares can read the
    # request-time rate, so this shape is low-confidence (see _CONVERT_OVERRIDE_RE).
    "price-at-claim": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_async_vault_issues(sources):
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
        tool="async-vault-scan", command="audit-core async-vault-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
