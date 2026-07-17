"""Ground-truth graded findings for the 4-target validation benchmark (#1978).

Each entry is a *mechanism-level* graded finding from a published contest, with
the classification that reflects its real impact and the severity the judges
assigned. The regression in ``test_validation_benchmark.py`` asserts that the
severity model, given the correct mechanism, never calibrates below the graded
severity — guarding #1972 (calibration under-rating) so the buried-High
regression that the LEND run exposed (18 detected, only 5 surfaced) can't recur
silently.

Classifications use the p7 vocabulary (``theft``/``insolvency``/
``permanent-freeze``/``replay``/``oracle-abuse``/``dilution``/…); ``crossChain``
splits cross-instance findings from single-chain ones so the two are scored
separately, per the issue.

Leakage caveat: the three 2024 C4 targets are pre-cutoff; LEND (Sherlock
2025-05) is lower-leakage. These fixtures assert *calibration floors*, not
detection, so leakage does not affect what they guard.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class GradedFinding:
    id: str
    title: str
    mechanism: str
    classification: str      # p7 classification vocabulary
    gradedSeverity: str      # Critical | High | Medium
    crossChain: bool = False


@dataclass(frozen=True)
class Target:
    key: str
    name: str
    ecosystem: str
    platform: str
    findings: list[GradedFinding] = field(default_factory=list)


# ── LEND / tenfinance Lend-V2 (Sherlock 2025-05) — cross-chain lending ────────
# The most damning severity evidence: 18/24 Highs detected at mechanism level,
# only 5 rated High. The demoted Highs below are exactly the ones #1972 tracks.
_LEND = Target(
    key="lend", name="LEND / tenfinance Lend-V2", ecosystem="cross-chain lending",
    platform="sherlock",
    findings=[
        GradedFinding("H-2", "Stuck protocolReward (no withdrawal)",
                      "value credited to protocolReward with no drain path",
                      "permanent-freeze", "High"),
        GradedFinding("H-5", "Wrong seize exchange rate across chains",
                      "liquidation seize priced with the wrong chain's rate",
                      "theft", "High", crossChain=True),
        GradedFinding("H-9", "exchangeRateStored vs exchangeRateCurrent",
                      "redemption uses stale stored rate",
                      "theft", "High"),
        GradedFinding("H-10", "Liquidate without paying collateral",
                      "liquidation path seizes without transferring repayment",
                      "theft", "High", crossChain=True),
        GradedFinding("H-12", "Reward distribution basis wrong",
                      "rewards distributed on cross-chain-inclusive borrows",
                      "theft", "High", crossChain=True),
        GradedFinding("H-16", "Cross-chain repay writes same-chain balance",
                      "repay on dst mutates src-chain balance incorrectly",
                      "insolvency", "High", crossChain=True),
        GradedFinding("H-17", "Redemption ignores in-flight liquidation",
                      "redemption math ignores pending liquidation status",
                      "insolvency", "High"),
        GradedFinding("H-18", "Wrong srcEid check",
                      "inbound message accepts wrong source endpoint id",
                      "replay", "High", crossChain=True),
        GradedFinding("H-19", "Seize amount encoded as repayment",
                      "seize amount mis-encoded into the repayment field",
                      "theft", "High", crossChain=True),
        GradedFinding("H-22", "Seize treated as borrow param",
                      "seize value routed into a borrow parameter",
                      "theft", "High", crossChain=True),
    ],
)

# ── Coinbase Smart Wallet (C4 2024-03) — AA / smart wallet ────────────────────
_COINBASE = Target(
    key="coinbase", name="Coinbase Smart Wallet", ecosystem="AA / smart wallet",
    platform="code4rena",
    findings=[
        GradedFinding("H-01", "Same-address cross-chain signature replay",
                      "a signature valid on one instance replays on another",
                      "replay", "High", crossChain=True),
        GradedFinding("M-02", "Paymaster signature reuse / front-run",
                      "paymaster signature reusable / front-runnable",
                      "replay", "Medium"),
        GradedFinding("M-01", "MagicSpend balance accounting",
                      "withdraw-asset balance can be manipulated",
                      "theft", "Medium"),
    ],
)

# ── Karak Restaking (C4 2024-07) — restaking / vault ──────────────────────────
_KARAK = Target(
    key="karak", name="Karak Restaking", ecosystem="restaking / vault",
    platform="code4rena",
    findings=[
        GradedFinding("H-01", "Unvalidated extraData (F-005)",
                      "attacker-controlled extraData drives a privileged path",
                      "theft", "High"),
        GradedFinding("H-02", "Second extraData consequence",
                      "a distinct consequence of the same attacker input",
                      "theft", "High"),
        GradedFinding("H-04", "Slashing of unregistered operators",
                      "slash lifecycle applies to unregistered operators",
                      "theft", "High"),
        GradedFinding("H-03", "Rounding griefing",
                      "share rounding lets an attacker grief deposits",
                      "dilution", "Medium"),
    ],
)

# ── Revert Lend (C4 2024-03) — Uniswap-v3 LP lending ──────────────────────────
_REVERT = Target(
    key="revert", name="Revert Lend", ecosystem="Uniswap-v3 LP lending",
    platform="code4rena",
    findings=[
        GradedFinding("H-04", "R-01 core lending bug",
                      "a confirmed loss-of-funds path in the lending core",
                      "theft", "High"),
        GradedFinding("H-02", "transform/onERC721Received theft (R-03)",
                      "transform callback surface lets value be stolen",
                      "theft", "High"),
        GradedFinding("H-03", "Second transform consequence",
                      "a distinct theft on the same transform surface",
                      "theft", "High"),
    ],
)

TARGETS: list[Target] = [_LEND, _COINBASE, _KARAK, _REVERT]


def all_findings() -> list[tuple[Target, GradedFinding]]:
    return [(t, f) for t in TARGETS for f in t.findings]
