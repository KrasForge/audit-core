"""Tests for Phase 6D real protocol-parameter extraction (``protocol_params``)."""

from __future__ import annotations

from audit_core.phases.p6_exploit_development.protocol_params import (
    eval_numeric,
    extract_emission_params,
    extract_governance_params,
    extract_liquidation_params,
    normalize,
    penalty_from_bonus,
)

# ── eval_numeric ──────────────────────────────────────────────────────────────


def test_eval_plain_int():
    assert eval_numeric("8000") == 8000.0


def test_eval_scientific():
    assert eval_numeric("0.5e18") == 0.5e18


def test_eval_product():
    assert eval_numeric("50 * 1e16") == 50 * 1e16


def test_eval_digit_separator():
    assert eval_numeric("1_000_000e18") == 1_000_000e18


def test_eval_decimal():
    assert eval_numeric("0.05") == 0.05


def test_eval_rejects_identifier():
    # An identifier RHS (e.g. a reference to another constant) is not evaluable.
    assert eval_numeric("OTHER_CONSTANT") is None


def test_eval_rejects_power_operator():
    # ``**`` is rejected (a big-int power expression could burn CPU).
    assert eval_numeric("2 ** 256") is None


def test_eval_rejects_empty():
    assert eval_numeric("") is None
    assert eval_numeric("   ") is None


# ── normalize ─────────────────────────────────────────────────────────────────


def test_normalize_bps():
    frac, basis = normalize("LIQUIDATION_THRESHOLD", "8000", 8000.0)
    assert basis == "bps"
    assert abs(frac - 0.80) < 1e-9


def test_normalize_bps_above_one():
    # Aave liquidation bonus 10500 bps => 1.05 (a 5% penalty once decoded).
    frac, basis = normalize("LIQUIDATION_BONUS", "10500", 10500.0)
    assert basis == "bps"
    assert abs(frac - 1.05) < 1e-9


def test_normalize_mantissa_e18():
    frac, basis = normalize("closeFactorMantissa", "0.5e18", 0.5e18)
    assert basis == "mantissa-1e18"
    assert abs(frac - 0.5) < 1e-9


def test_normalize_mantissa_product():
    # ``50 * 1e16`` == 5e17 == 0.5 in 1e18-fixed-point.
    frac, basis = normalize("bonus", "50 * 1e16", 50 * 1e16)
    assert basis == "mantissa-1e18"
    assert abs(frac - 0.5) < 1e-9


def test_normalize_ray_e27():
    frac, basis = normalize("chop", "1.13e27", 1.13e27)
    assert basis == "ray-1e27"
    assert abs(frac - 1.13) < 1e-9


def test_normalize_mantissa_by_identifier():
    # A ``mantissa`` identifier forces 1e18 scaling even for a plain integer.
    frac, basis = normalize(
        "liquidationIncentiveMantissa", "1080000000000000000", 1.08e18)
    assert basis == "mantissa-1e18"
    assert abs(frac - 1.08) < 1e-9


def test_normalize_percent_small_int():
    frac, basis = normalize("LTV", "75", 75.0)
    assert basis == "percent"
    assert abs(frac - 0.75) < 1e-9


def test_normalize_decimal_fraction():
    frac, basis = normalize("penalty", "0.05", 0.05)
    assert basis == "fraction"
    assert abs(frac - 0.05) < 1e-9


# ── penalty_from_bonus ────────────────────────────────────────────────────────


def test_penalty_from_bonus_above_one():
    params = extract_liquidation_params(
        [("Lending.sol", "uint256 constant LIQUIDATION_BONUS = 10500;")])
    bonus = params.bonuses[0]
    assert abs(penalty_from_bonus(bonus) - 0.05) < 1e-9


def test_penalty_from_bonus_direct_fraction():
    params = extract_liquidation_params(
        [("Lending.sol", "uint256 constant liquidationPenalty = 0.08e18;")])
    bonus = params.bonuses[0]
    assert abs(penalty_from_bonus(bonus) - 0.08) < 1e-9


# ── extract_liquidation_params ────────────────────────────────────────────────

_LENDING_SRC = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Lending {
    uint256 public constant LIQUIDATION_THRESHOLD = 8000;                    // 80%
    uint256 public constant LIQUIDATION_BONUS = 10500;                       // 5% penalty
    uint256 public constant CLOSE_FACTOR = 5000;                             // 50%
    uint256 public constant LTV = 7500;                                      // 75%
    uint256 public constant HEALTH_FACTOR_LIQUIDATION_THRESHOLD = 1e18;
}
"""


def test_extract_liquidation_all_categories():
    p = extract_liquidation_params([("contracts/Lending.sol", _LENDING_SRC)])
    assert p.found()
    assert len(p.thresholds) == 1
    assert p.thresholds[0].identifier == "LIQUIDATION_THRESHOLD"
    assert p.thresholds[0].percent == "80%"
    assert len(p.bonuses) == 1
    assert len(p.closeFactors) == 1
    assert len(p.ltvs) == 1
    assert len(p.healthFactorThresholds) == 1


def test_extract_liquidation_threshold_excludes_health_factor():
    # HEALTH_FACTOR_LIQUIDATION_THRESHOLD must land only in healthFactorThresholds,
    # not double-counted as a liquidation threshold.
    p = extract_liquidation_params([("contracts/Lending.sol", _LENDING_SRC)])
    ids = [t.identifier for t in p.thresholds]
    assert "HEALTH_FACTOR_LIQUIDATION_THRESHOLD" not in ids
    assert p.healthFactorThresholds[0].fraction == 1.0


def test_extract_liquidation_carries_citation():
    p = extract_liquidation_params([("contracts/Lending.sol", _LENDING_SRC)])
    cite = p.thresholds[0].cite()
    assert "LIQUIDATION_THRESHOLD=8000" in cite
    assert "contracts/Lending.sol:" in cite


def test_extract_liquidation_ignores_comment():
    # A constant that appears only in a comment must not be extracted.
    src = "contract C { // LIQUIDATION_THRESHOLD = 9999;\n uint256 x = 1; }"
    p = extract_liquidation_params([("C.sol", src)])
    assert p.thresholds == []


def test_extract_liquidation_empty_when_no_source():
    assert extract_liquidation_params([]).found() is False


# ── extract_governance_params ─────────────────────────────────────────────────

_GOV_SRC = """
pragma solidity ^0.8.0;
contract Gov {
    uint256 public constant QUORUM = 4;
    uint256 public constant PROPOSAL_THRESHOLD = 100000e18;
    uint256 public constant MAX_SUPPLY = 1_000_000e18;
    constructor() GovernorVotesQuorumFraction(4) {}
}
"""


def test_extract_governance_quorum_constant_and_call():
    p = extract_governance_params([("contracts/Gov.sol", _GOV_SRC)])
    # Both the QUORUM constant and the QuorumFraction(4) constructor arg.
    idents = {q.identifier for q in p.quorums}
    assert "QUORUM" in idents
    assert "quorumNumerator" in idents
    assert any(q.percent == "4%" for q in p.quorums)


def test_extract_governance_supply_and_threshold():
    p = extract_governance_params([("contracts/Gov.sol", _GOV_SRC)])
    assert any(s.identifier == "MAX_SUPPLY" for s in p.supplies)
    assert any(t.identifier == "PROPOSAL_THRESHOLD" for t in p.proposalThresholds)


# ── extract_emission_params ───────────────────────────────────────────────────

_EMIT_SRC = """
pragma solidity ^0.8.0;
contract Farm {
    uint256 public rewardPerBlock = 1e18;
    uint256 public constant MAX_SUPPLY = 100_000_000e18;
}
"""


def test_extract_emission_rate_and_cap():
    p = extract_emission_params([("contracts/Farm.sol", _EMIT_SRC)])
    assert any(r.identifier == "rewardPerBlock" for r in p.rates)
    assert any(c.identifier == "MAX_SUPPLY" for c in p.caps)
    assert p.found()
