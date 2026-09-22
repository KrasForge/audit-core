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


# ── divisor evidence (#3700) ──────────────────────────────────────────────────

# DeltaPrime declares two different percentage bases in one repo, so the
# magnitude heuristic must get one of them wrong: ``140`` over
# ``_PERCENTAGE_PRECISION = 1000`` is a 14% liquidation fee (it was reported as
# 1.4%), while ``800`` over ``MAX_BPS = 10000`` really is 8%. Only the divisor at
# the use site separates them.
# The accessor is a branching one, exactly as DeltaPrime writes it: a whole-body
# ``function f() { return C; }`` pattern matched neither tier.
_TWO_BASES_SRC = """
pragma solidity 0.8.17;

contract Liquidation {
    uint256 public constant LIQUIDATION_FEE_PERCENT_BASIC = 140;
    uint256 public constant LIQUIDATION_FEE_PERCENT_PREMIUM = 70;
    uint256 private constant MAX_BPS = 10000;
    uint256 private constant LIQUIDATION_BONUS_BPS = 800;

    function getLiquidationFeePercent() public view returns (uint256) {
        if (isPremium()) {
            return LIQUIDATION_FEE_PERCENT_PREMIUM;
        } else {
            return LIQUIDATION_FEE_PERCENT_BASIC;
        }
    }

    function liquidate(uint256 initialDebt, uint256 snapshot) external pure {
        uint256 fee = initialDebt * getLiquidationFeePercent()
            / DeploymentConstants.getPercentagePrecision();
        uint256 maxLoss = (snapshot * LIQUIDATION_BONUS_BPS) / MAX_BPS;
    }
}
"""

# The precision constant lives in a ``lib`` directory, which the extraction
# corpus skips — so it is reachable only through the wider evidence corpus.
_PRECISION_LIB_SRC = """
pragma solidity 0.8.17;

library DeploymentConstants {
    uint256 private constant _PERCENTAGE_PRECISION = 1000;
    function getPercentagePrecision() internal pure returns (uint256) {
        return _PERCENTAGE_PRECISION;
    }
}
"""


def test_divisor_evidence_beats_magnitude_guess_both_ways():
    scan = [("contracts/facets/Liq.sol", _TWO_BASES_SRC)]
    evidence = scan + [
        ("contracts/lib/avalanche/DeploymentConstants.sol", _PRECISION_LIB_SRC)]
    p = extract_liquidation_params(scan, evidence)
    by_ident = {b.identifier: b for b in p.bonuses}

    # 140 / _PERCENTAGE_PRECISION(1000) == 14%, not the 1.4% a bps guess gave.
    fee = by_ident["LIQUIDATION_FEE_PERCENT_BASIC"]
    assert fee.basis == "divisor-1000"
    assert abs(fee.fraction - 0.14) < 1e-9
    assert fee.percent == "14%"

    # The other tier is reached through the same branching accessor. A "plain
    # integer <= 100 is a percent" guess read it as 70%.
    premium = by_ident["LIQUIDATION_FEE_PERCENT_PREMIUM"]
    assert premium.basis == "divisor-1000"
    assert abs(premium.fraction - 0.07) < 1e-9

    # 800 / MAX_BPS(10000) really is 8% — the same repo, the other basis.
    bonus = by_ident["LIQUIDATION_BONUS_BPS"]
    assert bonus.basis == "divisor-10000"
    assert abs(bonus.fraction - 0.08) < 1e-9
    assert bonus.percent == "8%"


def test_divisor_evidence_corpus_is_not_an_extraction_corpus():
    # A parameter declared only in the evidence corpus is never extracted from it.
    lib = [("contracts/lib/Other.sol",
            "contract O { uint256 constant LIQUIDATION_BONUS = 10500; }")]
    p = extract_liquidation_params([("contracts/facets/Liq.sol", _TWO_BASES_SRC)],
                                   lib)
    assert "LIQUIDATION_BONUS" not in {b.identifier for b in p.bonuses}


def test_divisor_unresolvable_keeps_heuristic():
    # Without the library, ``getPercentagePrecision()`` resolves to nothing; the
    # magnitude heuristic still runs rather than the extractor going silent.
    p = extract_liquidation_params([("contracts/facets/Liq.sol", _TWO_BASES_SRC)])
    fee = {b.identifier: b for b in p.bonuses}["LIQUIDATION_FEE_PERCENT_BASIC"]
    assert fee.basis == "bps"


def test_divisor_evidence_falls_back_when_use_site_absent():
    # No division of the constant anywhere: the magnitude heuristic still runs.
    p = extract_liquidation_params(
        [("Lending.sol", "uint256 constant LIQUIDATION_BONUS = 10500;")])
    assert p.bonuses[0].basis == "bps"


def test_divisor_evidence_ignores_conflicting_use_sites():
    # Two use sites disagreeing on the denominator is not evidence; fall back.
    src = """
    contract C {
        uint256 constant LIQUIDATION_FEE = 140;
        function a(uint256 x) external pure { uint256 y = x * LIQUIDATION_FEE / 1000; }
        function b(uint256 x) external pure { uint256 y = x * LIQUIDATION_FEE / 10000; }
    }
    """
    p = extract_liquidation_params([("C.sol", src)])
    assert p.bonuses[0].basis == "bps"


def test_divisor_evidence_rejects_implausible_ratio():
    # A supply divided by 1e18 is not a percentage; the ratio guard keeps the
    # mantissa rendering the supply display depends on.
    src = """
    contract C {
        uint256 constant MAX_SUPPLY = 1_000_000e18;
        function share(uint256 x) external pure { uint256 y = x * MAX_SUPPLY / 1e18; }
    }
    """
    p = extract_governance_params([("C.sol", src)])
    assert p.supplies[0].basis == "mantissa-1e18"


def test_gather_evidence_sources_reaches_lib_the_scan_corpus_skips(tmp_path):
    # The scan corpus skips every ``lib`` path, which is where DeltaPrime keeps
    # its precision constant; the evidence corpus must still read it.
    from audit_core.phases.p6_exploit_development.protocol_params import (
        gather_evidence_sources,
        gather_sources,
    )
    (tmp_path / "contracts" / "facets").mkdir(parents=True)
    (tmp_path / "contracts" / "lib" / "avalanche").mkdir(parents=True)
    (tmp_path / "contracts" / "node_modules").mkdir(parents=True)
    (tmp_path / "contracts" / "facets" / "Liq.sol").write_text(_TWO_BASES_SRC)
    (tmp_path / "contracts" / "lib" / "avalanche" / "DeploymentConstants.sol"
     ).write_text(_PRECISION_LIB_SRC)
    (tmp_path / "contracts" / "node_modules" / "Dep.sol").write_text("contract D {}")

    scan = {p for p, _ in gather_sources(tmp_path)}
    evidence = {p for p, _ in gather_evidence_sources(tmp_path)}
    assert not any("lib" in p for p in scan)
    assert any("DeploymentConstants.sol" in p for p in evidence)
    assert not any("node_modules" in p for p in evidence)
