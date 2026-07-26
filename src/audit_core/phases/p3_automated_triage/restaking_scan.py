"""Phase 3 - Restaking / LST-LRT safety pass.

Restaking protocols (EigenLayer-style strategy/delegation managers and the
liquid-restaking tokens built on them) concentrate staked value behind a share
accounting layer, a withdrawal queue, a slashing mechanism and an
exchange-rate. Several of their bug classes are cheap to flag from source:

* ``withdrawal-queue-accounting``: a ``completeQueuedWithdrawal`` / claim path
  that pays out a queued withdrawal without marking it processed (delete / a
  ``completed`` flag / zeroing) — the same queued withdrawal is completed twice.
* ``exchange-rate-donation``: an LST/LRT exchange rate built from
  ``totalUnderlying`` over ``totalShares`` (raw division or ``mulDiv``) with no
  donation / inflation mitigation in the file — a first staker donates
  underlying directly and inflates the rate so later stakes round to zero shares.
* ``slashing-accounting``: a ``slash`` path that divides to compute the loss
  with no explicit rounding, so rounding under slashing leaks value or fails to
  socialise the loss across the pool.
* ``delegation-share-math``: an ``undelegate`` / share-removal path that converts
  shares to underlying with a raw division and no explicit rounding, letting a
  staker withdraw slightly more underlying than their shares are worth.
* ``collateral-depeg``: a dependent protocol that values LST collateral off a
  live rate (``stEthPerToken`` / ``getPooledEthByShares`` / ``getRate``) with no
  depeg / deviation guard, so a collateral depeg is not handled. Only reported
  where the file actually consumes the rate for valuation (a lending /
  collateral surface, or a price-feed adapter) — the LST or wrapper that
  *defines* the rate is not a consumer.

Scoped to restaking-like files. Heuristic, folds into triage. Separate from and
does not touch the ERC-4626 ``vault_scan`` or ERC-7540 ``async_vault_scan``
passes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Recognise restaking / LST-LRT files: EigenLayer-style managers, delegation,
# withdrawal queue, operator/AVS registration, or an LST rate source.
_SCOPE_RE = re.compile(
    r"EigenLayer|IStrategyManager|IDelegationManager|DelegationManager|StrategyBase"
    r"|delegateTo\b|queueWithdrawal|completeQueuedWithdrawal|queuedWithdrawals"
    r"|sharesToUnderlying|underlyingToShares|operatorShares|delegatedShares"
    r"|registerOperator|\bAVS\b|EigenPod|restak\w*|LiquidRestaking|\bLRT\b"
    r"|totalUnderlying|totalPooledEther|getPooledEthByShares|stEthPerToken"
    r"|wstETH|stETH|rETH|cbETH|sfrxETH|slashing|\bslash\b")


# -- exchange-rate donation / inflation --------------------------------------
# A rate built from a pooled-underlying total over a shares total (or reverse),
# by raw division or mulDiv. Matched by identifier *stem* so a rate assembled
# from cached state vars (``reserveUnderlying``, ``_totalPooledEther``,
# ``issuedShares``, ``storedAssets``) is caught, not only the literal
# ``totalUnderlying``/``totalShares`` call names. (#1893)
_RATE_NUM = r"(?:\w*[Uu]nderlying|\w*[Pp]ooledEth\w*|\w*[Aa]ssets)"
_RATE_DEN = r"(?:\w*[Ss]hares|\w*[Ss]upply)"
_RATE_MATH_RE = re.compile(
    rf"{_RATE_NUM}\s*(?:\(\s*\))?[^;]*/[^;]*{_RATE_DEN}\s*(?:\(\s*\))?"
    rf"|{_RATE_DEN}\s*(?:\(\s*\))?[^;]*/[^;]*{_RATE_NUM}\s*(?:\(\s*\))?"
    rf"|mulDiv\s*\([^;]*{_RATE_NUM}[^;]*{_RATE_DEN}"
    rf"|mulDiv\s*\([^;]*{_RATE_DEN}[^;]*{_RATE_NUM}")
_RATE_MITIGATION_RE = re.compile(
    r"_decimalsOffset|decimalsOffset|virtualShares|virtualAssets|deadShares"
    r"|MINIMUM_LIQUIDITY|bootstrap|BOOTSTRAP|INITIAL_DEPOSIT|initialMint"
    r"|_mint\s*\(\s*address\s*\(\s*0")

# -- explicit rounding control (shared by slashing + delegation math) --------
_ROUNDING_RE = re.compile(
    r"mulDiv|mulDivUp|Rounding\.|Math\.(?:Rounding|mulDiv|ceilDiv)|ceilDiv|roundUp"
    r"|roundDown|\bceil\b|\bfloor\b|\+\s*\w+\s*-\s*1")

# A real division operator: a ``/`` that does not start a ``//`` line or ``/*``
# block comment. Bodies are matched only after strip_noncode has blanked
# comments/strings, so a ``//`` note no longer counts as division; the negative
# lookahead keeps the division test unambiguous regardless. (#1893)
_DIV_RE = re.compile(r"/(?![/*])")

_SLASH_FNS = ("slash", "slashOperator", "slashShares", "recordSlashing",
              "applySlashing", "executeSlashing")
_UNDELEGATE_FNS = ("undelegate", "decreaseDelegatedShares", "removeShares",
                   "_removeShares", "withdrawSharesAsTokens", "redeemShares",
                   "completeQueuedWithdrawal")
_CLAIM_FNS = ("completeQueuedWithdrawal", "completeWithdrawal", "claimWithdrawal",
              "claim", "processWithdrawal", "finalizeWithdrawal")

# A queued-withdrawal record being read, and a payout of it.
_WITHDRAWAL_REC_RE = re.compile(
    r"queuedWithdrawals|pendingWithdrawals?|withdrawals?\s*\[|withdrawalRoot"
    r"|Withdrawal\s+(?:memory|storage)|\brequests?\s*\[")
_PAYOUT_RE = re.compile(
    r"\b_mint\s*\(|\.transfer\s*\(|\.safeTransfer\s*\(|_withdraw\s*\(|_burn\s*\("
    r"|payable\s*\([^)]*\)\s*\.\s*(?:transfer|send)\s*\(")
# Marking a queued withdrawal processed so it cannot be replayed. Restricted to
# the record's own delete / flag / zeroing / pop / a replay guard — a bare `-=`
# (any decrement, e.g. the payout itself) and a bare `require(arr[…])` are NOT
# record-specific and used to suppress the finding on any decrement. (#1075)
_MARK_DONE_RE = re.compile(
    r"delete\s+\w|completed?\w*\s*=\s*true|claimed\w*\s*=\s*true"
    r"|processed\w*\s*=\s*true|finalized\w*\s*=\s*true"
    r"|\w+\s*\[[^\]]*\]\s*=\s*(?:0|false)|\.pop\s*\(|require\s*\(\s*!\s*\w")

# -- collateral depeg ---------------------------------------------------------
_LST_RATE_READ_RE = re.compile(
    r"\.stEthPerToken\s*\(|\.getPooledEthByShares\s*\(|\.getExchangeRate\s*\("
    r"|\.getRate\s*\(|\.pricePerShare\s*\(|\.exchangeRate\s*\(")
# A genuine depeg / deviation guard. The bare word ``peg`` and any
# ``require(...rate...)`` were dropped: they silenced the finding on unrelated
# tokens or bare non-zero sanity checks (``require(rate > 0)``). The require
# alternative now only counts a rate *bounded* against a named floor/ceiling
# (``rate >= minRate``, ``lower <= rate``), not merely mentioned. (#1893)
_DEPEG_GUARD_RE = re.compile(
    r"depeg|deviation|MAX_DEVIATION|minRate|maxRate|priceBound"
    r"|staleness|lowerBound|upperBound"
    r"|require\s*\([^;{}]*\brate\w*\b\s*(?:<=?|>=?)\s*[A-Za-z_]"
    r"|require\s*\([^;{}]*[A-Za-z_]\w*\s*(?:<=?|>=?)\s*\brate\w*\b")
# The rationale for this shape is about a *dependent* protocol — bad debt
# accrues "before liquidation can react" — so reading the rate is not on its own
# enough to fire. The read alone flagged the LST itself: Lido's ``WstETH.sol``
# calls ``stETH.getPooledEthByShares(...)`` because it *defines* the stETH
# conversion, and a deviation guard there is neither possible nor meaningful.
# Require the consuming context in the same file: a lending / collateral
# surface, or a price-feed adapter that publishes the rate onward. With no such
# context the exposure cannot be established, so the signal is withheld rather
# than guessed. Matched against the comment-stripped text, so a "collateral"
# mentioned only in a comment does not qualify. (#2808)
_COLLATERAL_CTX_RE = re.compile(
    r"collateral|liquidat|borrow|\bdebts?\b|health_?factor|\bLTV\b|\bloan\w*"
    r"|repay|solvenc|\bmargin\w*"
    r"|latestAnswer|latestRoundData|AggregatorV3|priceFeed|getAssetPrice"
    r"|\boracle\w*", re.IGNORECASE)


@dataclass(frozen=True)
class RestakingIssue:
    """A restaking / LST-LRT safety exposure."""

    shape: str  # withdrawal-queue-accounting | exchange-rate-donation
    #             | slashing-accounting | delegation-share-math | collateral-depeg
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


def _is_restaking(text: str) -> bool:
    return bool(_SCOPE_RE.search(text))


def find_restaking_issues(
    sources: list[tuple[str, str]],
) -> list[RestakingIssue]:
    """Flag restaking / LST-LRT hazards in restaking-like files."""
    issues: list[RestakingIssue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching so a ``//`` note or a
        # string literal cannot masquerade as code: every ``//`` line comment
        # contains a ``/``, so the old ``"/" in body`` division test fired on any
        # commented ``slash``/``undelegate`` body (a false positive), and a
        # ``"depeg"`` message string could be read as a guard. strip_noncode
        # blanks each span to same-length spaces, so every offset — and hence the
        # line math below — stays correct. (#1893)
        text = strip_noncode(raw)
        if not _is_restaking(text):
            continue

        # 1. Exchange-rate donation / inflation (file-level, once).
        rate = _RATE_MATH_RE.search(text)
        if rate and not _RATE_MITIGATION_RE.search(text):
            issues.append(RestakingIssue(
                "exchange-rate-donation", path, _line_of(text, rate.start()),
                rate.group(0).strip()[:80],
                "LST/LRT exchange rate computed from pooled underlying over total "
                "shares with no donation mitigation (virtual shares, a bootstrap "
                "or seeded deposit); a first staker can donate underlying directly "
                "and inflate the rate so later stakes round down to zero shares"))

        # 5. Collateral depeg in a dependent protocol (file-level, once).
        depeg = _LST_RATE_READ_RE.search(text)
        if depeg and _COLLATERAL_CTX_RE.search(text) \
                and not _DEPEG_GUARD_RE.search(text):
            issues.append(RestakingIssue(
                "collateral-depeg", path, _line_of(text, depeg.start()),
                depeg.group(0).strip(),
                "LST collateral valued off a live restaking exchange rate "
                f"({depeg.group(0).strip()}) with no depeg / deviation guard; a "
                "collateral depeg is priced 1:1 and is not handled, so bad debt "
                "accrues before liquidation can react"))

        for name, body, line in _func_bodies(text):
            # 2. Withdrawal-queue: claim pays out without marking processed.
            if name in _CLAIM_FNS and _WITHDRAWAL_REC_RE.search(body) \
                    and _PAYOUT_RE.search(body) \
                    and not _MARK_DONE_RE.search(body):
                issues.append(RestakingIssue(
                    "withdrawal-queue-accounting", path, line,
                    f"function {name}",
                    f"{name} pays out a queued withdrawal but never marks it "
                    "processed (delete, a completed/claimed flag, or zeroing); "
                    "the same queued withdrawal can be completed more than once, "
                    "draining the strategy"))

            # 3. Slashing accounting: loss computed by division, no rounding.
            if name in _SLASH_FNS and (slash_div := _DIV_RE.search(body)) \
                    and not _ROUNDING_RE.search(body):
                issues.append(RestakingIssue(
                    "slashing-accounting", path,
                    line + body.count("\n", 0, slash_div.start()),
                    f"function {name}",
                    f"{name} computes the slashing loss by raw division with no "
                    "explicit rounding; rounding under slashing leaks value or "
                    "fails to socialise the loss cleanly across the pool"))

            # 4. Delegation / undelegation share math without explicit rounding.
            if name in _UNDELEGATE_FNS and (share_div := _DIV_RE.search(body)) \
                    and not _ROUNDING_RE.search(body) \
                    and re.search(r"\bshares?\b", body):
                issues.append(RestakingIssue(
                    "delegation-share-math", path,
                    line + body.count("\n", 0, share_div.start()),
                    f"function {name}",
                    f"{name} converts delegated shares to underlying with a raw "
                    "division and no explicit rounding direction; rounding in the "
                    "staker's favour lets them withdraw slightly more underlying "
                    "than their shares are worth, over many calls draining the pool"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "restaking-lst-lrt"
_META = {
    "withdrawal-queue-accounting": ("high", "medium"),
    "exchange-rate-donation": ("high", "medium"),
    "slashing-accounting": ("medium", "low"),
    "delegation-share-math": ("medium", "low"),
    "collateral-depeg": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_restaking_issues(sources):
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
        tool="restaking-scan", command="audit-core restaking-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
