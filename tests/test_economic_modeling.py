"""Tests for Phase 6D — Economic Modeling."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import (
    AttackProfitabilityReport,
    EconomicModelingReport,
    ErcPropertiesReport,
    GovernanceAttackCostReport,
    LiquidationCascadeReport,
    MevExtractionReport,
    RadCadSimulationReport,
    TokenEmissionReport,
    TokenSinkSourceReport,
)
from audit_core.phases.p6_exploit_development.economic_modeling import (
    _cheapest_cost,
    _economic_severity,
    _fmt_gwei,
    _fmt_usd,
    _parse_usd,
    _scope_chains,
    analyze_governance_attack_cost,
    analyze_mev_extraction,
    analyze_token_emission,
    calculate_attack_profitability,
    detect_erc_properties,
    model_liquidation_cascade,
    parse_radcad_summary,
    resolve_live_prices,
    run_economic_modeling,
    scaffold_radcad_simulation,
)

# ── Shared sample data ────────────────────────────────────────────────────────

SCOPE_WITH_TVL = {
    "target": {"tvl": "$10M", "chains": [{"name": "mainnet", "gasPrice": "30 gwei"}]},
    "dependencies": [{"name": "aave-v3", "type": "flash-loan"}],
}

SCOPE_EMPTY = {}

EXPLOIT_PREP_CANDIDATES = {
    "candidates": [
        {
            "id": "CAND-001",
            "title": "Steal funds via flash loan",
            "suggestedClassification": "theft",
            "privilegeFlag": "untrusted",
            # flash-loan availability is pre-screened by 6A onto the candidate
            "economicsTemplate": {"flashLoanAvailable": True},
        },
        {
            "id": "CAND-002",
            "title": "Oracle manipulation",
            "suggestedClassification": "oracle-abuse",
            "privilegeFlag": "untrusted",
        },
        {
            "id": "CAND-003",
            "title": "Governance capture",
            "suggestedClassification": "governance-capture",
            "privilegeFlag": "trusted",
        },
    ]
}

VALUE_FLOW_MEV = {
    "mevExposure": {
        "sandwichTargets": ["swap (contracts/Pool.sol)"],
        "frontrunTargets": ["deposit (contracts/Vault.sol)"],
        "backrunTargets": ["liquidate (contracts/Lending.sol)"],
        "slippageProtection": "NOT DETECTED: review needed",
        "uselessDeadlines": ["Pool.sol: deadline = block.timestamp"],
        "sequencerRisk": False,
    },
    "oracleRisks": {
        "timeStalenessGaps": ["Vault.sol: latestRoundData without staleness check"],
        "twapShortWindows": [],
        "roundCompletenessGaps": [],
    },
    "economicParams": {
        "feeRates": ["feeRate", "managementFee"],
        "magicNumbers": ["10000"],
        "hardcodedConstants": ["BPS_DENOMINATOR"],
    },
}

VALUE_FLOW_EMPTY = {}

FINGERPRINT_LENDING = {
    "name": "TestLendingProtocol",
    "protocolCategory": "lending",
    "ercs": ["ERC-20", "ERC-4626"],
    "contracts": ["Governor.sol", "Vault.sol"],
    "actors": [{"name": "GovToken", "trustLevel": "governance"}],
}

FINGERPRINT_MINIMAL = {
    "name": "MinimalProtocol",
    "protocolCategory": "amm",
    "ercs": ["ERC-20"],
    "contracts": [],
}

THREAT_MODEL_GOV = {
    "lanes": [
        {
            "hypotheses": [
                {"description": "governance capture via quorum exploit"},
                {"description": "liquidation cascade and bad debt accumulation"},
            ],
            "attackerObjectives": ["governance takeover"],
        }
    ]
}

THREAT_MODEL_EMPTY = {"lanes": []}


# ── _parse_usd ────────────────────────────────────────────────────────────────

def test_parse_usd_millions():
    assert _parse_usd("$10M") == 10_000_000.0


def test_parse_usd_thousands():
    assert _parse_usd("$500K") == 500_000.0


def test_parse_usd_plain():
    assert _parse_usd("1000000") == 1_000_000.0


def test_parse_usd_billions():
    assert _parse_usd("$1.5B") == 1_500_000_000.0


def test_parse_usd_empty():
    assert _parse_usd("") == 0.0


def test_parse_usd_invalid():
    assert _parse_usd("no-number") == 0.0


# ── _fmt_usd ──────────────────────────────────────────────────────────────────

def test_fmt_usd_millions():
    assert _fmt_usd(2_500_000) == "$2.50M"


def test_fmt_usd_thousands():
    assert _fmt_usd(75_000) == "$75.0K"


def test_fmt_usd_small():
    assert _fmt_usd(5.5) == "$5.50"


# ── _economic_severity ────────────────────────────────────────────────────────

def test_economic_severity_critical():
    assert _economic_severity(1_500_000, 10_000_000) == "critical"


def test_economic_severity_high():
    assert _economic_severity(150_000, 10_000_000) == "high"


def test_economic_severity_medium():
    assert _economic_severity(15_000, 10_000_000) == "medium"


def test_economic_severity_low():
    assert _economic_severity(5, 10_000_000) == "low"


def test_economic_severity_negligible():
    assert _economic_severity(0, 10_000_000) == "negligible"


def test_economic_severity_no_tvl():
    assert _economic_severity(1_200_000, 0) == "critical"


# ── calculate_attack_profitability ────────────────────────────────────────────

def test_profitability_report_type():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert isinstance(report, AttackProfitabilityReport)


def test_profitability_candidate_count():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert len(report.results) == 3


def test_profitability_has_tvl():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert report.tvlContext == "$10M"


def test_profitability_theft_has_economic_severity():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    theft = next(r for r in report.results if r.classification == "theft")
    assert theft.economicSeverity in {"critical", "high", "medium", "low", "negligible"}


def test_profitability_flash_loan_feasible():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    theft = next(r for r in report.results if r.classification == "theft")
    assert theft.flashLoanFeasible is True


def test_profitability_trusted_floors_severity():
    # A privileged-only ("trusted") candidate must NOT be amplified by zeroing
    # its cost; its economic severity is floored to negligible. (#1168)
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    gov = next(r for r in report.results if r.classification == "governance-capture")
    assert gov.economicSeverity == "negligible"


def test_profitability_flash_loan_from_candidate_not_scope_deps():
    # Flash-loan availability is read from the candidate's economicsTemplate,
    # not scope.dependencies; a candidate without it is not flash-feasible. (#1167)
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    oracle = next(r for r in report.results if r.classification == "oracle-abuse")
    assert oracle.flashLoanFeasible is False  # no economicsTemplate on that candidate


def test_profitability_break_even_tvl_not_circular():
    # min TVL solves net_profit(tvl)=0; it must exceed the fixed gas cost and not
    # collapse to total_cost/extract_ratio. (#1171)
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    theft = next(r for r in report.results if r.classification == "theft")
    assert theft.minimumTvlRequiredUsd not in ("", "unknown", "$0.00")


def test_profitability_empty_candidates():
    report = calculate_attack_profitability({}, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert report.results == []


def test_profitability_no_tvl_unknown():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_EMPTY)
    for r in report.results:
        assert r.extractableValueUsd == "unknown"


def test_profitability_to_dict():
    report = calculate_attack_profitability(EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    d = report.to_dict()
    assert "results" in d
    assert isinstance(d["results"], list)


# ── #1149: extractable is bounded by exploitability, not TVL × class ratio ────

SCOPE_HIGH_TVL = {
    "target": {"tvl": "$500M", "chains": [{"name": "mainnet", "gasPrice": "30 gwei"}]},
}

EXPLOIT_PREP_EXPLOITABILITY = {
    "candidates": [
        {
            # Same high-value class + same huge TVL as the reachable one, but no
            # evidence an untrusted actor can reach it (privilegeFlag "unknown").
            "id": "CAND-UNPROVEN",
            "title": "High-value theft, attacker-reachability unproven",
            "suggestedClassification": "theft",
            "privilegeFlag": "unknown",
        },
        {
            "id": "CAND-REACHABLE",
            "title": "High-value theft reachable by an untrusted actor",
            "suggestedClassification": "theft",
            "privilegeFlag": "untrusted",
        },
    ]
}


def test_profitability_unproven_exploitability_not_critical():
    # #1149: on a high-TVL target a candidate whose attacker-reachability is not
    # evidenced (privilegeFlag "unknown") must NOT read "critical" purely from
    # TVL × class ratio, and must not assert an extractable value ≈ TVL.
    report = calculate_attack_profitability(
        EXPLOIT_PREP_EXPLOITABILITY, VALUE_FLOW_EMPTY, SCOPE_HIGH_TVL)
    unproven = next(r for r in report.results if r.candidateId == "CAND-UNPROVEN")
    assert unproven.economicSeverity != "critical"
    assert unproven.extractableValueUsd == "unknown"


def test_profitability_reachable_exploitability_still_critical():
    # #1149: a finding with real exploitability evidence (untrusted actor on a
    # high-value class) still reads critical and asserts TVL-scaled extraction —
    # identical TVL/class to the unproven candidate, so only the evidence differs.
    report = calculate_attack_profitability(
        EXPLOIT_PREP_EXPLOITABILITY, VALUE_FLOW_EMPTY, SCOPE_HIGH_TVL)
    reachable = next(r for r in report.results if r.candidateId == "CAND-REACHABLE")
    assert reachable.economicSeverity == "critical"
    assert reachable.extractableValueUsd != "unknown"


# ── #1166: total attack cost includes mevCost (doc §3.1) ──────────────────────

def test_profitability_total_cost_includes_mev_cost():
    # #1166: doc §3.1 — profit = extracted − gasCost − flashLoanFee − mevCost −
    # capitalCost. For a candidate exposed to public-mempool MEV, mevCostUsd is
    # nonzero and the reported components reconcile to totalCostUsd.
    report = calculate_attack_profitability(
        EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    theft = next(r for r in report.results if r.classification == "theft")
    c = theft.costs
    assert _parse_usd(c.mevCostUsd) > 0  # MEV-exposed surface → nonzero MEV cost
    component_sum = (
        _parse_usd(c.gasCostUsd)
        + _parse_usd(c.flashLoanFeeUsd)
        + _parse_usd(c.capitalCostUsd)
        + _parse_usd(c.mevCostUsd)
    )
    total = _parse_usd(c.totalCostUsd)
    # totalCostUsd now sums all four components (MEV was previously omitted).
    assert abs(component_sum - total) <= max(total * 0.02, 1.0)


def test_profitability_mev_cost_reduces_net_profit():
    # #1166: a nonzero mevCost lowers net profit by ~its amount. Same candidate
    # and TVL; the only difference is public-mempool MEV exposure in the
    # value-flow, so the exposed run must report strictly lower net profit.
    with_mev = calculate_attack_profitability(
        EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    without_mev = calculate_attack_profitability(
        EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_EMPTY, SCOPE_WITH_TVL)
    theft_mev = next(r for r in with_mev.results if r.classification == "theft")
    theft_clean = next(r for r in without_mev.results if r.classification == "theft")

    net_mev = _parse_usd(theft_mev.netProfitUsd)
    net_clean = _parse_usd(theft_clean.netProfitUsd)
    mev_cost = _parse_usd(theft_mev.costs.mevCostUsd)

    assert mev_cost > 0
    assert _parse_usd(theft_clean.costs.mevCostUsd) == 0  # no exposure → no MEV cost
    assert net_mev < net_clean  # MEV cost is subtracted from net profit
    # the drop tracks the MEV cost (tolerance covers _fmt_usd rounding at $M scale)
    assert abs((net_clean - net_mev) - mev_cost) <= max(net_clean * 0.05, 1.0)


# ── #1148: flash-loan fee is charged on the borrowed principal, not profit ────

SCOPE_FLASH_TVL = {
    "target": {"tvl": "$500M", "chains": [{"name": "mainnet", "gasPrice": "30 gwei"}]},
}

EXPLOIT_PREP_FLASH = {
    "candidates": [
        {
            # High extraction (theft = 20% of TVL) — a large realised profit.
            "id": "CAND-FLASH-HIGH",
            "title": "Flash-loan theft, high extraction",
            "suggestedClassification": "theft",
            "privilegeFlag": "untrusted",
            "economicsTemplate": {"flashLoanAvailable": True},
        },
        {
            # Small extraction (mev = 5% of TVL) at the SAME pool depth: a large
            # borrowed principal but a comparatively tiny realised profit.
            "id": "CAND-FLASH-LOW",
            "title": "Flash-loan attack, small extraction",
            "suggestedClassification": "mev",
            "privilegeFlag": "untrusted",
            "economicsTemplate": {"flashLoanAvailable": True},
        },
    ]
}


def test_flash_fee_charged_on_borrowed_principal_not_profit():
    # #1148: the flash-loan fee is feeRate × borrowed principal (≈ pool depth,
    # proxied by TVL), NOT feeRate × extracted profit. On a $500M pool the fee is
    # 0.05% × $500M = $250K regardless of how much profit the attack realises, so
    # the canonical "$10M loan for $100 profit" fee is finally represented.
    report = calculate_attack_profitability(
        EXPLOIT_PREP_FLASH, VALUE_FLOW_EMPTY, SCOPE_FLASH_TVL)
    fee_rate = 0.0005
    tvl = 500_000_000.0
    principal_fee = _parse_usd(_fmt_usd(fee_rate * tvl))  # 0.05% × $500M = $250K

    high = next(r for r in report.results if r.candidateId == "CAND-FLASH-HIGH")
    low = next(r for r in report.results if r.candidateId == "CAND-FLASH-LOW")
    high_fee = _parse_usd(high.costs.flashLoanFeeUsd)
    low_fee = _parse_usd(low.costs.flashLoanFeeUsd)

    # Fee equals feeRate × principal (the borrowed pool depth ≈ TVL).
    assert high_fee == principal_fee

    # Fee tracks the principal, not the profit: both attacks borrow the same pool
    # depth, so they pay the SAME flash-loan fee even though CAND-FLASH-HIGH
    # extracts 4× the profit of CAND-FLASH-LOW (20% vs 5% of TVL). A fee charged
    # on extracted profit would differ between them — hence a large principal
    # with a tiny profit still pays a fee proportional to the principal.
    assert high_fee == low_fee == principal_fee

    # It is NOT the old buggy feeRate × extracted-profit: the principal ($500M) is
    # larger than the extracted value (20% of TVL = $100M), so the correct fee is
    # strictly larger than the understated profit-based fee (0.05% × $100M = $50K).
    high_extractable = 0.20 * tvl
    assert high_fee != _parse_usd(_fmt_usd(fee_rate * high_extractable))
    assert high_fee > fee_rate * high_extractable


# ── model_liquidation_cascade ─────────────────────────────────────────────────

def test_cascade_type():
    report = model_liquidation_cascade(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV)
    assert isinstance(report, LiquidationCascadeReport)


def test_cascade_lending_has_steps():
    report = model_liquidation_cascade(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV)
    assert len(report.cascadeScenarios) > 0


def test_cascade_non_lending_no_steps():
    report = model_liquidation_cascade(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_EMPTY)
    assert report.cascadeScenarios == []


def test_cascade_has_mitigations_for_lending():
    report = model_liquidation_cascade(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV)
    assert len(report.mitigations) > 0


def test_cascade_to_dict():
    report = model_liquidation_cascade(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV)
    d = report.to_dict()
    assert "cascadeScenarios" in d


# ── model_liquidation_cascade: real thresholds from source ────────────────────

_LENDING_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Lending {
    uint256 public constant LIQUIDATION_THRESHOLD = 8000;  // 80%
    uint256 public constant LIQUIDATION_BONUS = 10500;      // 5% penalty
    uint256 public constant CLOSE_FACTOR = 10000;           // 100% (full liquidation)
    uint256 public constant HEALTH_FACTOR_LIQUIDATION_THRESHOLD = 1e18;
}
"""


def _write_repo(tmp_path, relpath, source):
    f = tmp_path / relpath
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(source)
    return tmp_path


def test_cascade_uses_real_threshold_from_source(tmp_path):
    # With a repo, the position's threshold/penalty/HF come from the target's
    # real constants (with a citation), not the illustrative placeholders.
    repo = _write_repo(tmp_path, "contracts/Lending.sol", _LENDING_SOL)
    report = model_liquidation_cascade(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, repo=repo)
    pos = report.exposedPositions[0]
    assert "80%" in pos.liquidationThreshold
    assert "LIQUIDATION_THRESHOLD=8000" in pos.liquidationThreshold
    assert "5%" in pos.liquidationPenalty
    assert "LIQUIDATION_BONUS" in pos.liquidationPenalty
    assert "HF" in pos.healthFactor
    assert "extracted from source" in report.notes


def test_cascade_full_close_factor_adds_mitigation(tmp_path):
    # A 100% close factor (full liquidation) surfaces a dedicated mitigation.
    repo = _write_repo(tmp_path, "contracts/Lending.sol", _LENDING_SOL)
    report = model_liquidation_cascade(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, repo=repo)
    assert any("100%" in m and "full liquidation" in m for m in report.mitigations)


def test_cascade_illustrative_when_no_source():
    # No repo → the numbers are clearly labeled illustrative, not fake precision.
    report = model_liquidation_cascade(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, repo=None)
    pos = report.exposedPositions[0]
    assert "illustrative" in pos.liquidationThreshold
    assert "illustrative" in report.notes


# ── analyze_governance_attack_cost ───────────────────────────────────────────

def test_governance_type():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    assert isinstance(report, GovernanceAttackCostReport)


def test_governance_has_vectors():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    assert len(report.vectors) > 0


def test_governance_vector_ids_unique():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    ids = [v.vectorId for v in report.vectors]
    assert len(ids) == len(set(ids))


def test_governance_flash_loan_vector():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    gov001 = next(v for v in report.vectors if v.vectorId == "GOV-001")
    assert gov001.flashLoanFeasible is True


def test_governance_has_defenses():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    assert len(report.defenses) > 0


def test_governance_to_dict():
    report = analyze_governance_attack_cost(VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    d = report.to_dict()
    assert "vectors" in d


_GOV_SOL = """
pragma solidity ^0.8.0;
contract Gov {
    uint256 public constant QUORUM = 4;
    uint256 public constant MAX_SUPPLY = 1_000_000e18;
}
"""


def test_governance_uses_real_quorum_and_supply(tmp_path):
    # With a repo, quorum and supply are read from source (with citation), not
    # left as "unknown".
    f = tmp_path / "contracts" / "Gov.sol"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(_GOV_SOL)
    report = analyze_governance_attack_cost(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL,
        repo=tmp_path)
    assert "4%" in report.quorumPercent
    assert "QUORUM" in report.quorumPercent
    assert "1,000,000 tokens" in report.totalSupply
    assert "extracted from source" in report.notes
    gov001 = next(v for v in report.vectors if v.vectorId == "GOV-001")
    assert "4%" in gov001.requiredVotingPower


def test_governance_unknown_when_no_source():
    # No repo → quorum/supply remain unknown, honestly labeled.
    report = analyze_governance_attack_cost(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_WITH_TVL)
    assert report.quorumPercent == "unknown"
    assert report.totalSupply == "unknown"


def test_governance_protocol_and_token_from_correct_artifacts():
    # protocol name comes from fingerprint.protocol (not the nonexistent .name),
    # and the governance token from scope.actors (not fingerprint.actors). (#1172)
    scope = {"target": {"tvl": "$10M"}, "actors": [{"name": "GovToken"}]}
    report = analyze_governance_attack_cost(
        VALUE_FLOW_MEV, {"protocol": "AcmeDAO", "category": "governance"},
        THREAT_MODEL_GOV, scope)
    assert report.protocol == "AcmeDAO"
    assert report.governanceToken == "GovToken"


SCOPE_TIMELOCKED_GOV = {
    "target": {"tvl": "$10M"},
    "actors": [
        {
            "name": "GovTimelock",
            "trustLevel": "governance",
            "timelocked": True,
            "timelockDelay": "48 hours",
        }
    ],
}

SCOPE_INSTANT_GOV = {
    "target": {"tvl": "$10M"},
    "actors": [
        {"name": "GovToken", "trustLevel": "governance", "timelocked": False}
    ],
}


def test_governance_timelock_blocks_flash_capture():
    # #1170: a timelocked governance action cannot be captured in a single block,
    # so GOV-001 must NOT be modeled as flash-loan-feasible and its feasibility is
    # "infeasible"; the delay is parsed from the actor's timelockDelay into
    # timelockSeconds. An otherwise-identical non-timelocked action still is.
    timelocked = analyze_governance_attack_cost(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_TIMELOCKED_GOV)
    instant = analyze_governance_attack_cost(
        VALUE_FLOW_MEV, FINGERPRINT_LENDING, THREAT_MODEL_GOV, SCOPE_INSTANT_GOV)

    tl_gov001 = next(v for v in timelocked.vectors if v.vectorId == "GOV-001")
    assert tl_gov001.flashLoanFeasible is False
    assert tl_gov001.feasibility == "infeasible"
    assert timelocked.timelockSeconds == 172800  # 48h parsed from timelockDelay

    inst_gov001 = next(v for v in instant.vectors if v.vectorId == "GOV-001")
    assert inst_gov001.flashLoanFeasible is True
    assert inst_gov001.feasibility == "feasible"
    assert instant.timelockSeconds == 0


# ── analyze_mev_extraction ────────────────────────────────────────────────────

def test_mev_type():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert isinstance(report, MevExtractionReport)


def test_mev_sandwich_detected():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert len(report.sandwichOpportunities) == 1


def test_mev_frontrun_detected():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert len(report.frontrunOpportunities) == 1


def test_mev_gas_scales_with_live_prices():
    # gas cost derives from live ETH/gas prices, not a hardcoded $3000 / 30 gwei;
    # a cheaper chain and a pricier chain must not report the same gas. (#1169)
    cheap = analyze_mev_extraction(
        VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL,
        live_prices={"eth_price_usd": 100.0, "gas_price_gwei": 1.0})
    dear = analyze_mev_extraction(
        VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL,
        live_prices={"eth_price_usd": 4000.0, "gas_price_gwei": 200.0})
    assert (cheap.sandwichOpportunities[0].gasCostUsd
            != dear.sandwichOpportunities[0].gasCostUsd)


def test_mev_liquidation_in_backrun():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    # "liquidate" should be classified as liquidation, not backrun
    assert len(report.liquidationOpportunities) == 1
    assert report.backrunOpportunities == []


def test_mev_slippage_gap_detected():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert len(report.slippageProtectionGaps) > 0


def test_mev_has_artemis_strategy():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    sand = report.sandwichOpportunities[0]
    assert "Artemis" in sand.artemisStrategy


def test_mev_total_is_set():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert report.totalEstimatedMevUsd  # non-empty


def test_mev_has_mitigations():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert len(report.mitigations) > 0


def test_mev_empty_value_flow():
    report = analyze_mev_extraction(VALUE_FLOW_EMPTY, FINGERPRINT_MINIMAL, SCOPE_EMPTY)
    assert report.sandwichOpportunities == []
    assert report.frontrunOpportunities == []


def test_mev_to_dict():
    report = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    d = report.to_dict()
    assert "sandwichOpportunities" in d


def test_mev_liquidation_penalty_from_source(tmp_path):
    # The liquidation MEV profit uses the market's real liquidation bonus (5%)
    # when the source declares it, instead of the hardcoded 8% assumption.
    f = tmp_path / "contracts" / "Lending.sol"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("contract L { uint256 constant LIQUIDATION_BONUS = 10500; }")
    sourced = analyze_mev_extraction(
        VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL, repo=tmp_path)
    default = analyze_mev_extraction(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)

    liq_s = sourced.liquidationOpportunities[0]
    liq_d = default.liquidationOpportunities[0]
    assert "LIQUIDATION_BONUS" in liq_s.notes and "5%" in liq_s.notes
    assert "assumed" in liq_d.notes
    # A real 5% penalty is below the 8% assumption → strictly lower liquidator take.
    assert _parse_usd(liq_s.estimatedProfitUsd) < _parse_usd(liq_d.estimatedProfitUsd)


def test_mev_list_valued_slippage_protection_does_not_crash():
    # slippageProtection may arrive as a list/dict, not a string; the analyzer
    # must coerce before .upper() rather than raising AttributeError. (#1676)
    value_flow = {
        "mevExposure": {
            "sandwichTargets": ["swap (contracts/Pool.sol)"],
            "slippageProtection": ["NOT DETECTED: review needed"],
        },
    }
    report = analyze_mev_extraction(value_flow, FINGERPRINT_MINIMAL, SCOPE_WITH_TVL)
    assert isinstance(report, MevExtractionReport)


# ── analyze_token_emission ────────────────────────────────────────────────────

def test_emission_type():
    report = analyze_token_emission(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    assert isinstance(report, TokenEmissionReport)


def test_emission_has_risks():
    report = analyze_token_emission(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    # emission vars detected from fee_rates in VALUE_FLOW_MEV
    assert isinstance(report.dilutionRisks, list)


def test_emission_sustainability_set():
    report = analyze_token_emission(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    assert report.rewardSustainability in {"sustainable", "at-risk", "unsustainable", "unknown"}


def test_emission_to_dict():
    report = analyze_token_emission(VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    d = report.to_dict()
    assert "dilutionRisks" in d


_EMIT_SOL = """
pragma solidity ^0.8.0;
contract Farm {
    uint256 public rewardPerBlock = 1e18;
    uint256 public constant MAX_SUPPLY = 100_000_000e18;
}
"""


def test_emission_uses_real_cap_and_rate(tmp_path):
    # With a repo, maxSupply and the emission schedule come from source constants.
    f = tmp_path / "src" / "Farm.sol"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(_EMIT_SOL)
    report = analyze_token_emission(
        VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV, repo=tmp_path)
    assert "100,000,000 tokens" in report.maxSupply
    assert "MAX_SUPPLY" in report.maxSupply
    assert any("rewardPerBlock" in e.newTokens for e in report.emissionSchedule)
    assert "extracted from source" in report.notes


def test_emission_check_contract_when_no_source():
    report = analyze_token_emission(
        VALUE_FLOW_MEV, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    assert report.maxSupply == "check contract"


# ── detect_erc_properties ─────────────────────────────────────────────────────

def test_erc_properties_type():
    report = detect_erc_properties(FINGERPRINT_LENDING, Path("/tmp"))
    assert isinstance(report, ErcPropertiesReport)


def test_erc_detects_standards():
    report = detect_erc_properties(FINGERPRINT_LENDING, Path("/tmp"))
    assert "ERC-20" in report.detectedStandards
    assert "ERC-4626" in report.detectedStandards


def test_erc_harness_count():
    report = detect_erc_properties(FINGERPRINT_LENDING, Path("/tmp"))
    assert len(report.harnesses) == 2  # ERC-20 + ERC-4626


def test_erc_property_counts():
    report = detect_erc_properties(FINGERPRINT_LENDING, Path("/tmp"))
    erc4626 = next(h for h in report.harnesses if h.ercStandard == "ERC-4626")
    assert erc4626.propertyCount == 37


def test_erc_not_applicable_initialized():
    report = detect_erc_properties(FINGERPRINT_LENDING, Path("/tmp"))
    assert report.notApplicableCount > 0
    assert report.failedCount == 0


def test_erc_harness_writes_file(tmp_path):
    fingerprint = {"name": "Test", "ercs": ["ERC-4626"]}
    detect_erc_properties(fingerprint, tmp_path / "repo", output_dir=tmp_path)
    harness = tmp_path / "erc_property_harnesses" / "ERC4626PropertiesHarness.t.sol"
    assert harness.exists()
    content = harness.read_text()
    assert "CryticERC4626PropertyTests" in content


def test_erc_unknown_standard_ignored():
    fp = {"ercs": ["ERC-1155", "ERC-721"]}
    report = detect_erc_properties(fp, Path("/tmp"))
    assert "ERC-721" in report.detectedStandards
    assert "ERC-1155" not in report.detectedStandards


def test_erc_to_dict():
    report = detect_erc_properties(FINGERPRINT_MINIMAL, Path("/tmp"))
    d = report.to_dict()
    assert "detectedStandards" in d


# ── scaffold_radcad_simulation ────────────────────────────────────────────────

def test_radcad_type():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert isinstance(report, RadCadSimulationReport)


def test_radcad_has_parameters():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    param_names = [p.name for p in report.sweepParameters]
    assert "emission_rate" in param_names
    assert "quorum_pct" in param_names


def test_radcad_critical_params():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert "emission_rate" in report.criticalParameters


def test_radcad_writes_script(tmp_path):
    report = scaffold_radcad_simulation(
        FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL, output_dir=tmp_path
    )
    script = tmp_path / "radcad_simulation" / "radcad_simulation.py"
    assert script.exists()
    assert report.simulationScript == str(script)
    content = script.read_text()
    assert "from radcad import" in content
    assert "INITIAL_STATE" in content
    assert "invariant" in content.lower()


def test_radcad_includes_fee_rate_param():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    param_names = [p.name for p in report.sweepParameters]
    assert "fee_rate" in param_names  # because VALUE_FLOW_MEV has feeRates


def test_radcad_monte_carlo_runs():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    assert report.monteCarloRuns == 5


def test_radcad_to_dict():
    report = scaffold_radcad_simulation(FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL)
    d = report.to_dict()
    assert "sweepParameters" in d


def test_radcad_tvl_in_script(tmp_path):
    scaffold_radcad_simulation(
        FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL, output_dir=tmp_path
    )
    script = (tmp_path / "radcad_simulation" / "radcad_simulation.py").read_text()
    # $10M should appear as 10000000 in the script
    assert "10000000" in script


def test_radcad_absent_stays_scaffold_only(tmp_path):
    # Posture B gate: with radCAD NOT importable, the sweep is written but never
    # executed — the report stays scaffold-only (no runs, no violations).
    import importlib.util

    if importlib.util.find_spec("radcad") is not None:
        import pytest

        pytest.skip("radcad is installed in this environment")
    report = scaffold_radcad_simulation(
        FINGERPRINT_MINIMAL, VALUE_FLOW_MEV, SCOPE_WITH_TVL, output_dir=tmp_path
    )
    assert report.simulationScript  # scaffold emitted
    assert report.runs == []
    assert report.invariantViolationCount == 0


def test_parse_radcad_summary_ingests_captured_output():
    # Fixture-driven ingestion: feed a CAPTURED radCAD stdout to the parser
    # (the real sweep is never executed).
    captured = (
        "Simulation complete: 9125 rows, 2 invariant violations\n"
        "  [!] VIOLATION: TVL dropped below zero, an insolvency scenario\n"
        "  [!] VIOLATION: governance attack profitable in at least one simulation run\n"
    )
    summary = parse_radcad_summary(captured)
    assert summary == {"rows": 9125, "violations": 2, "ran": True}
    # No summary line → not ran.
    assert parse_radcad_summary("")["ran"] is False


# ── run_economic_modeling (orchestrator) ─────────────────────────────────────

def test_orchestrator_type():
    report = run_economic_modeling(
        repo=Path("/tmp"),
        exploit_prep=EXPLOIT_PREP_CANDIDATES,
        value_flow=VALUE_FLOW_MEV,
        fingerprint=FINGERPRINT_LENDING,
        threat_model=THREAT_MODEL_GOV,
        scope=SCOPE_WITH_TVL,
    )
    assert isinstance(report, EconomicModelingReport)


def test_orchestrator_all_submodules():
    report = run_economic_modeling(
        repo=Path("/tmp"),
        exploit_prep=EXPLOIT_PREP_CANDIDATES,
        value_flow=VALUE_FLOW_MEV,
        fingerprint=FINGERPRINT_LENDING,
        threat_model=THREAT_MODEL_GOV,
        scope=SCOPE_WITH_TVL,
    )
    assert isinstance(report.attackProfitability, AttackProfitabilityReport)
    assert isinstance(report.liquidationCascade, LiquidationCascadeReport)
    assert isinstance(report.governanceAttackCost, GovernanceAttackCostReport)
    assert isinstance(report.mevExtraction, MevExtractionReport)
    assert isinstance(report.tokenEmission, TokenEmissionReport)
    assert isinstance(report.ercProperties, ErcPropertiesReport)
    assert isinstance(report.radCadSimulation, RadCadSimulationReport)
    assert isinstance(report.tokenSinkSource, TokenSinkSourceReport)


def test_orchestrator_to_dict():
    report = run_economic_modeling(
        repo=Path("/tmp"),
        exploit_prep=EXPLOIT_PREP_CANDIDATES,
        value_flow=VALUE_FLOW_MEV,
        fingerprint=FINGERPRINT_LENDING,
        threat_model=THREAT_MODEL_GOV,
        scope=SCOPE_WITH_TVL,
    )
    d = report.to_dict()
    for key in (
        "attackProfitability",
        "liquidationCascade",
        "governanceAttackCost",
        "mevExtraction",
        "tokenEmission",
        "ercProperties",
        "radCadSimulation",
        "tokenSinkSource",
    ):
        assert key in d


def test_orchestrator_with_output_dir(tmp_path):
    run_economic_modeling(
        repo=tmp_path,
        exploit_prep=EXPLOIT_PREP_CANDIDATES,
        value_flow=VALUE_FLOW_MEV,
        fingerprint=FINGERPRINT_LENDING,
        threat_model=THREAT_MODEL_GOV,
        scope=SCOPE_WITH_TVL,
        output_dir=tmp_path,
    )
    # radCAD script should be written
    assert (tmp_path / "radcad_simulation" / "radcad_simulation.py").exists()
    # ERC harnesses should be written
    assert (tmp_path / "erc_property_harnesses").exists()
    # 6D.8 token sink/source sweep scripts should be written
    assert (tmp_path / "token_sink_source" / "cadcad_sink_source.py").exists()
    assert (tmp_path / "token_sink_source" / "tokenspice_sink_source.py").exists()


def test_orchestrator_threads_repo_into_liquidation_model(tmp_path):
    # The orchestrator passes `repo` down so 6D.2 uses the target's real
    # liquidation constants end-to-end.
    f = tmp_path / "contracts" / "Lending.sol"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(_LENDING_SOL)
    report = run_economic_modeling(
        repo=tmp_path,
        exploit_prep=EXPLOIT_PREP_CANDIDATES,
        value_flow=VALUE_FLOW_MEV,
        fingerprint=FINGERPRINT_LENDING,
        threat_model=THREAT_MODEL_GOV,
        scope=SCOPE_WITH_TVL,
    )
    pos = report.liquidationCascade.exposedPositions[0]
    assert "LIQUIDATION_THRESHOLD=8000" in pos.liquidationThreshold


def test_orchestrator_empty_inputs():
    report = run_economic_modeling(
        repo=Path("/tmp"),
        exploit_prep={},
        value_flow={},
        fingerprint={},
        threat_model={},
        scope={},
    )
    assert isinstance(report, EconomicModelingReport)
    assert report.attackProfitability.results == []
    assert report.mevExtraction.sandwichOpportunities == []


# ── #1783: exploitability gate must not fabricate TVL-scaled value ────────────

def test_profitability_untrusted_non_value_class_not_scaled():
    # #1783 (High): a non-value class (dos/permanent-freeze/replay/…) reachable
    # by an untrusted actor must NOT get a fabricated TVL-scaled extractable
    # value. Before the fix, `_exploitability_factor` returned 1.0 for ANY
    # non-empty classification, so a DoS on a $500M protocol read "$5.00M"
    # / critical. The value-class filter now zeroes it.
    exploit_prep = {
        "candidates": [
            {
                "id": "CAND-DOS",
                "title": "Griefing DoS — extracts no value",
                "suggestedClassification": "dos",
                "privilegeFlag": "untrusted",
            }
        ]
    }
    report = calculate_attack_profitability(
        exploit_prep, VALUE_FLOW_EMPTY, SCOPE_HIGH_TVL)
    dos = next(r for r in report.results if r.candidateId == "CAND-DOS")
    assert dos.extractableValueUsd == "unknown"
    assert dos.economicSeverity != "critical"


def test_break_even_tvl_zero_when_not_exploitable():
    # #1783 (Medium): a non-exploitable candidate reports extractableValueUsd
    # "unknown"; its minimumTvlRequiredUsd must not be a concrete positive figure
    # (the break-even denominator now includes the exploitability factor).
    exploit_prep = {
        "candidates": [
            {
                "id": "CAND-UNREACH",
                "title": "High-value class, attacker-reachability unproven",
                "suggestedClassification": "theft",
                "privilegeFlag": "unknown",
            }
        ]
    }
    report = calculate_attack_profitability(
        exploit_prep, VALUE_FLOW_EMPTY, SCOPE_HIGH_TVL)
    r = report.results[0]
    assert r.extractableValueUsd == "unknown"
    # It reads "undetermined" rather than "$0.00" since #3702: this candidate is
    # unreachable-as-far-as-we-know, not decided-unreachable, and "$0.00" is a
    # concrete claim of its own ("no TVL is needed for this to pay"). The #1783
    # invariant — never a concrete positive break-even for a candidate with no
    # evidenced extraction path — still holds.
    assert r.minimumTvlRequiredUsd == "undetermined"


# ── #1783: numeric TVL must not crash the tool ────────────────────────────────

def test_parse_usd_numeric_input_does_not_crash():
    # #1783 (Medium): a scope may carry `tvl` as a JSON number; _parse_usd must
    # coerce it instead of calling .strip() on an int (AttributeError).
    assert _parse_usd(10_000_000) == 10_000_000.0
    assert _parse_usd(2_500_000.5) == 2_500_000.5
    assert _parse_usd(True) == 0.0  # bool is not a dollar amount
    assert _parse_usd(None) == 0.0


def test_profitability_numeric_tvl_end_to_end():
    # #1783 (Medium): a numeric tvl flows through the whole calculator without
    # aborting economic_modeling; the TVL is parsed rather than dropped.
    scope = {"target": {"tvl": 500_000_000, "chains": [{"name": "mainnet"}]}}
    report = calculate_attack_profitability(
        EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, scope)
    assert isinstance(report, AttackProfitabilityReport)
    theft = next(r for r in report.results if r.classification == "theft")
    assert theft.extractableValueUsd != "unknown"


# ── graceful degradation: malformed inputs must not crash ─────────────────────

def test_profitability_non_dict_candidate_does_not_crash():
    # A non-dict entry in the candidates list must be skipped, not crash with
    # AttributeError on `.get` (graceful-degradation contract).
    report = calculate_attack_profitability({"candidates": ["x"]}, {}, {})
    assert isinstance(report, AttackProfitabilityReport)
    assert report.results == []


def test_profitability_none_scope_does_not_crash():
    # scope=None must not crash at the tvl read (sibling of the guarded chains
    # read); it is coerced to an empty scope.
    report = calculate_attack_profitability({"candidates": []}, {}, None)
    assert isinstance(report, AttackProfitabilityReport)
    assert report.results == []


# ── #1783: gas provenance surfaced distinctly from the price source ───────────

def test_profitability_summary_reports_gas_source_distinct_from_price():
    # #1783: the summary must report the gas figure's OWN source, not the price
    # source. With price_source != gas_source, both are surfaced distinctly and
    # the legacy `source` alias still carries the price provenance (back-compat).
    scope = {"target": {"tvl": "$10M"}}  # no scope gasPrice → gas from live_prices
    live_prices = {
        "eth_price_usd": 2500.0,
        "gas_price_gwei": 42.0,
        "source": "coingecko",       # price source (legacy alias)
        "price_source": "coingecko",
        "gas_source": "etherscan",   # gas figure's own source — different
    }
    report = calculate_attack_profitability(
        EXPLOIT_PREP_CANDIDATES, VALUE_FLOW_MEV, scope, live_prices=live_prices)
    assert "Price source: coingecko" in report.notes
    assert "gas source: etherscan" in report.notes  # gas provenance, not price


# ── #1783: signed USD formatting ──────────────────────────────────────────────

def test_fmt_usd_negative_is_signed():
    # #1783 (Nit): a net loss keeps its sign/magnitude ("-$2.00M"), not
    # "$-2000000.00", and round-trips through _parse_usd.
    assert _fmt_usd(-2_000_000) == "-$2.00M"
    assert _fmt_usd(-500) == "-$500.00"
    assert _parse_usd(_fmt_usd(-2_000_000)) == -2_000_000.0


# ── #1783: cheapest attack cost compares numerically ──────────────────────────

def test_cheapest_cost_compares_numerically_not_lexicographically():
    # #1783 (Nit): as strings "$10.0K" sorts before "$9.00"; the cheapest attack
    # must be chosen by parsed magnitude, and non-$ prose ignored.
    assert _cheapest_cost(["$10.0K", "$9.00"]) == "$9.00"
    assert _cheapest_cost(["depends on market depth", "$1.2M", "$900.0K"]) == "$900.0K"
    assert _cheapest_cost(["no dollar values"]) == "unknown"
    assert _cheapest_cost([]) == "unknown"


# ── #1783: non-string emission entries must not crash ─────────────────────────

def test_emission_non_string_fee_rate_does_not_crash():
    # #1783 (Nit): a numeric/dict entry in feeRates/hardcodedConstants must be
    # coerced to str before regex matching, not raise TypeError.
    value_flow = {
        "economicParams": {
            "feeRates": [123, {"name": "rewardRate"}, "emissionPerBlock"],
            "hardcodedConstants": [456],
            "magicNumbers": [],
        }
    }
    report = analyze_token_emission(
        value_flow, FINGERPRINT_MINIMAL, THREAT_MODEL_GOV)
    assert isinstance(report, TokenEmissionReport)


# ── #1783: price-source vs gas-source tracked separately ──────────────────────

class _FakeResp:
    """Minimal urlopen() context manager returning a fixed body."""

    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


def test_resolve_live_prices_tracks_gas_source_separately_from_price():
    # #1783 (Nit): a scope-provided gas figure must not be mislabelled with the
    # ETH-price source. With CoinGecko mocked to succeed, price_source stays
    # "coingecko" while gas is separately sourced from scope.
    scope = {"target": {"chains": [{"chainId": 1, "gasPrice": "42 gwei"}]}}
    fake = _FakeResp(b'{"ethereum": {"usd": 2500}}')
    with patch("urllib.request.urlopen", return_value=fake):
        prices = resolve_live_prices(scope)

    assert prices["eth_price_usd"] == 2500.0
    assert prices["price_source"] == "coingecko"
    assert prices["source"] == "coingecko"  # back-compat alias == price source
    assert prices["gas_price_gwei"] == 42.0
    assert prices["gas_source"] == "scope"  # gas provenance tracked separately


def test_scope_chains_prefers_target_over_toplevel():
    # #1783 (Nit): one shared precedence — target.chains wins over top-level
    # chains — with junk coerced to [].
    scope = {
        "target": {"chains": [{"name": "arbitrum"}]},
        "chains": [{"name": "mainnet"}],
    }
    assert _scope_chains(scope) == [{"name": "arbitrum"}]
    assert _scope_chains({"chains": [{"name": "base"}]}) == [{"name": "base"}]
    assert _scope_chains({"chains": "not-a-list"}) == []
    assert _scope_chains(None) == []


# ── #2209 — uniform None-scope hardening across the 6D scope readers ──────


def test_governance_attack_cost_degrades_on_none_scope():
    # #2209: #1783 hardened calculate_attack_profitability against a None scope
    # but left three sibling readers doing a bare `scope.get(...)`, which raises
    # before the nested `or {}` can help.
    rep = analyze_governance_attack_cost({}, {"category": "governance"}, {}, None)
    assert isinstance(rep, GovernanceAttackCostReport)


def test_mev_extraction_degrades_on_none_scope():
    rep = analyze_mev_extraction({}, {}, None)
    assert isinstance(rep, MevExtractionReport)


def test_radcad_scaffold_degrades_on_none_scope(tmp_path: Path):
    rep = scaffold_radcad_simulation({}, {}, None, output_dir=tmp_path)
    assert isinstance(rep, RadCadSimulationReport)


# ── #2211 — a later chain's gas price must stay reachable ────────────────


def test_scope_gas_read_from_later_chain_when_first_has_none():
    # #2211: the loop used to `break` on the first chainId-bearing chain whether
    # or not it supplied gas, so a later chain's explicit price was never read
    # and gas_price_gwei silently kept its 30.0 default.
    scope = {"target": {"chains": [
        {"chainId": 42161, "name": "arbitrum"},          # chainId, no gas
        {"chainId": 8453, "gasPrice": "7 gwei"},         # gas lives here
    ]}}
    with patch("urllib.request.urlopen", side_effect=OSError("offline")):
        prices = resolve_live_prices(scope)

    assert prices["gas_price_gwei"] == 7.0
    assert prices["gas_source"] == "scope"


def test_chain_id_precedence_is_the_first_declaring_chain():
    # chain_id precedence is deliberate and independent of where gas is found:
    # it stays the first chain that declares one, because it gates the step-3
    # mainnet Etherscan fallback.
    scope = {"target": {"chains": [
        {"chainId": 1},                                  # mainnet, no gas
        {"chainId": 8453, "gasPrice": "7 gwei"},
    ]}}
    with patch.dict("os.environ", {"ETHERSCAN_API_KEY": ""}, clear=False):
        with patch("urllib.request.urlopen", side_effect=OSError("offline")):
            prices = resolve_live_prices(scope)
    # Gas came from the later chain; the mainnet fallback did not overwrite it.
    assert prices["gas_price_gwei"] == 7.0


def test_unparseable_gas_falls_through_to_a_later_chain():
    scope = {"target": {"chains": [
        {"chainId": 10, "gasPrice": "cheap"},            # unparseable
        {"chainId": 8453, "gasPrice": "9 gwei"},
    ]}}
    with patch("urllib.request.urlopen", side_effect=OSError("offline")):
        prices = resolve_live_prices(scope)

    assert prices["gas_price_gwei"] == 9.0
    assert prices["gas_source"] == "scope"


# ── #2212 — ERC id normalization is a prefix strip, not a char-set strip ──


def test_erc_normalization_rejects_leading_erc_letters():
    # #2212: lstrip('ERC-') strips the character set {E,R,C,-}, so "C20"/"RC20"
    # normalized to the *valid* key ERC-20 and passed the membership gate,
    # generating a spurious ERC-20 property harness.
    for bogus in ("C20", "RC20"):
        rep = detect_erc_properties({"ercsDetected": [bogus]}, {})
        assert [h.ercStandard for h in rep.harnesses] == [], (
            f"{bogus!r} must not normalize to a real ERC id"
        )


def test_erc_normalization_keeps_real_ids():
    for good, want in (("20", "ERC-20"), ("4626", "ERC-4626"),
                       ("erc-721", "ERC-721"), ("ERC20", "ERC-20")):
        rep = detect_erc_properties({"ercsDetected": [good]}, {})
        assert [h.ercStandard for h in rep.harnesses] == [want], f"{good!r} -> {want}"


class TestUnknownValueIsNotEvidenceOfSafety:
    """#3435 — an absent TVL was silently converted into evidence of safety."""

    PREP = {
        "candidates": [{
            "id": "CAND-004",
            "title": "Late bond drains ~100% of a basket's inventory for zero cost",
            "suggestedClassification": "theft",
            "privilegeFlag": "untrusted",
        }]
    }

    def _row(self, scope):
        return calculate_attack_profitability(
            self.PREP, VALUE_FLOW_EMPTY, scope).results[0]

    def test_the_derived_fields_propagate_the_unknown(self):
        # `-1.0x` is (0 - cost) / cost with the unknown profit coerced to zero,
        # and `negligible` follows from the same zero. Both are positive claims
        # and both were false: on the run that motivated this, all 100 rows read
        # `negligible` and one was a runnable PoC draining the whole protocol.
        r = self._row(SCOPE_EMPTY)
        assert r.extractableValueUsd == "unknown"
        assert r.netProfitUsd == "unknown"
        assert r.profitabilityRatio == "undetermined"
        assert r.economicSeverity == "undetermined"

    def test_the_missing_input_and_its_scope_key_are_named(self):
        report = calculate_attack_profitability(
            self.PREP, VALUE_FLOW_EMPTY, SCOPE_EMPTY)
        assert "undetermined rather than measured" in report.coverageLimitation
        assert "scope.economics.custodiedValueUsd" in report.coverageLimitation

    def test_a_measured_tvl_still_produces_a_verdict(self):
        r = self._row({"economics": {"custodiedValueUsd": 10_000_000}})
        assert r.extractableValueUsd != "unknown"
        assert r.economicSeverity in {"critical", "high", "medium", "low",
                                      "negligible"}
        assert r.profitabilityRatio.endswith("x")

    def test_negligible_stays_reachable_from_a_decided_zero(self):
        # exploitability 0 (unproven reachability, #1783) and a trusted-only
        # requirement (#1168) are DECIDED verdicts, not unknowns, whatever the
        # TVL. Collapsing them into "undetermined" would lose a real answer.
        trusted = {"candidates": [{
            "id": "CAND-T", "title": "Governance capture",
            "suggestedClassification": "governance-capture",
            "privilegeFlag": "trusted",
        }]}
        r = calculate_attack_profitability(
            trusted, VALUE_FLOW_EMPTY, SCOPE_EMPTY).results[0]
        assert r.economicSeverity == "negligible"

    def test_the_economics_block_reaches_this_tool_at_all(self):
        # It read `scope.target.tvl` alone, one of four mutually incompatible
        # locations, so a correctly supplied block produced "unknown" on every
        # row. (#3436)
        r = self._row({"economics": {"tvlUsd": 1_000_000}})
        assert r.extractableValueUsd != "unknown"


class TestUndeterminedPrivilegeIsNotEvidenceOfSafety:
    """#3702 — the #3435 guard could not fire when 6A decided no privilege.

    The guard keyed on ``exploitability > 0``, and ``_exploitability_factor``
    returns 0.0 for a DECIDED "trusted" and an UNDETERMINED "unknown" alike, so
    a run whose privilege pre-screen decided nothing reproduced #3435 exactly:
    82 of 82 rows "negligible", two of them Criticals with runnable PoCs.
    """

    @staticmethod
    def _prep(privilege):
        return {"candidates": [{
            "id": "CAND-001",
            "title": "Any caller buys the whole presale for ~0",
            "suggestedClassification": "theft",
            "privilegeFlag": privilege,
        }]}

    def _row(self, privilege, scope):
        return calculate_attack_profitability(
            self._prep(privilege), VALUE_FLOW_EMPTY, scope).results[0]

    def test_an_undecided_privilege_does_not_read_negligible(self):
        r = self._row("unknown", SCOPE_EMPTY)
        assert r.economicSeverity == "undetermined"
        assert r.profitabilityRatio == "undetermined"
        assert r.minimumTvlRequiredUsd == "undetermined"

    def test_an_absent_privilege_field_is_the_same_absence(self):
        # `.get("privilegeFlag", "unknown")` supplies the default, so a
        # candidate that never carried the field took the same path.
        prep = {"candidates": [{
            "id": "CAND-002", "title": "no privilege field at all",
            "suggestedClassification": "theft"}]}
        r = calculate_attack_profitability(
            prep, VALUE_FLOW_EMPTY, SCOPE_EMPTY).results[0]
        assert r.economicSeverity == "undetermined"

    def test_a_known_tvl_does_not_rescue_an_undecided_privilege(self):
        # The other leg of the same failure: with TVL supplied, `extractable`
        # is still 0 because reachability was never decided, so "negligible"
        # was still asserted next to an "unknown" extractable value.
        r = self._row("unknown", {"economics": {"custodiedValueUsd": 10_000_000}})
        assert r.extractableValueUsd == "unknown"
        assert r.economicSeverity == "undetermined"

    def test_the_undecided_row_states_its_own_cause(self):
        report = calculate_attack_profitability(
            self._prep("unknown"), VALUE_FLOW_EMPTY,
            {"economics": {"custodiedValueUsd": 10_000_000}})
        assert "privilege pre-screen" in report.coverageLimitation
        assert "requiredActor" in report.coverageLimitation

    def test_a_decided_trusted_still_reads_negligible(self):
        # "trusted" is a DECISION (#1168) and must not be laundered into
        # "undetermined" — that would lose a real answer.
        assert self._row("trusted", SCOPE_EMPTY).economicSeverity == "negligible"

    def test_a_decided_untrusted_with_tvl_is_still_measured(self):
        # The fix must not make an unknown privilege optimistic, nor damp down
        # a genuinely evidenced one.
        r = self._row("untrusted", {"economics": {"custodiedValueUsd": 10_000_000}})
        assert r.extractableValueUsd != "unknown"
        assert r.economicSeverity == "critical"

    def test_an_unrecognised_value_class_stays_undetermined(self):
        # An unsupported taxonomy label is missing model coverage.
        prep = {"candidates": [{
            "id": "CAND-003", "title": "spec drift",
            "suggestedClassification": "spec-drift",
            "privilegeFlag": "unknown"}]}
        r = calculate_attack_profitability(
            prep, VALUE_FLOW_EMPTY, SCOPE_EMPTY).results[0]
        assert r.economicSeverity == "undetermined"


class TestUndeterminedClassificationIsNotEvidenceOfSafety:
    """#3811 — the same failure through the classification leg.

    ``value_class`` collapses a DECIDED non-value class ("dos") and an EMPTY
    classification (the taxonomy matched nothing) to the same ``""``, so
    ``bool(value_class)`` gated both out of the #3435/#3702 guard and the empty
    ones fell through to ``negligible`` / ``-1.0x``. On the DeltaPrime run 45 of
    142 rows carried no classification and every one read "negligible" beside an
    ``extractableValueUsd`` of "unknown".
    """

    @staticmethod
    def _prep(classification, privilege="unknown"):
        return {"candidates": [{
            "id": "CAND-023",
            "title": "initiate*FeesBenchMark overwrites a solvent GM cost basis",
            "suggestedClassification": classification,
            "privilegeFlag": privilege,
        }]}

    def _row(self, classification, privilege="unknown", scope=SCOPE_EMPTY):
        return calculate_attack_profitability(
            self._prep(classification, privilege),
            VALUE_FLOW_EMPTY, scope).results[0]

    def test_an_empty_classification_does_not_read_negligible(self):
        r = self._row("")
        assert r.extractableValueUsd == "unknown"
        assert r.netProfitUsd == "unknown"
        assert r.economicSeverity == "undetermined"
        assert r.profitabilityRatio == "undetermined"
        # A $0.00 break-even TVL reads "profitable at any TVL, however small" —
        # the most optimistic reading of an unmeasured value. (#1783)
        assert r.minimumTvlRequiredUsd == "undetermined"

    def test_an_absent_classification_field_is_the_same_absence(self):
        prep = {"candidates": [{"id": "CAND-X", "title": "no class field",
                                "privilegeFlag": "unknown"}]}
        r = calculate_attack_profitability(
            prep, VALUE_FLOW_EMPTY, SCOPE_EMPTY).results[0]
        assert r.economicSeverity == "undetermined"

    def test_a_known_tvl_does_not_rescue_an_empty_classification(self):
        # With no class there is no ratio to scale TVL by, so `extractable`
        # stays 0 however much money is at risk.
        r = self._row("", scope={"economics": {"custodiedValueUsd": 10_000_000}})
        assert r.extractableValueUsd == "unknown"
        assert r.economicSeverity == "undetermined"

    def test_a_decided_untrusted_actor_with_no_class_is_undetermined(self):
        # The sharpest row: reachability WAS decided (a permissionless actor
        # gets there) and the taxonomy still said nothing.
        assert self._row("", "untrusted").economicSeverity == "undetermined"

    def test_the_freeze_and_dos_family_still_reads_negligible(self):
        # An attacker extracts nothing from a freeze, and saying so is the
        # useful thing this tool says about that family. Widening the fix to
        # these would delete it.
        for cls in ("dos", "permanent-freeze", "temporary-freeze",
                    "misconfiguration"):
            r = self._row(cls)
            assert r.economicSeverity == "negligible", cls
            assert r.profitabilityRatio == "-1.0x", cls

    def test_a_trusted_empty_classification_still_reads_negligible(self):
        # "trusted" is a decision that the candidate is not independently
        # exploitable (#1168), and it outranks the missing class.
        assert self._row("", "trusted").economicSeverity == "negligible"

    def test_a_measured_value_class_is_still_measured(self):
        r = self._row("theft", "untrusted",
                      scope={"economics": {"custodiedValueUsd": 10_000_000}})
        assert r.extractableValueUsd != "unknown"
        assert r.economicSeverity == "critical"

    def test_the_unclassified_row_states_its_own_cause(self):
        report = calculate_attack_profitability(
            self._prep(""), VALUE_FLOW_EMPTY,
            {"economics": {"custodiedValueUsd": 10_000_000}})
        assert "no classification" in report.coverageLimitation
        assert "suggestedClassification" in report.coverageLimitation


_SOULBOUND_GOV_SOL = """
pragma solidity ^0.8.20;
import {ERC20Votes} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";

contract NexusToken is ERC20Permit, ERC20Votes, Ownable2Step {
    uint256 public constant QUORUM = 4;
    error SoulboundTransferNotAllowed();

    function _update(address from, address to, uint256 amount)
        internal override(ERC20, ERC20Votes) {
        if (from != address(0) && to != address(0)) revert SoulboundTransferNotAllowed();
        super._update(from, to, amount);
    }
}
"""

_TRANSFERABLE_GOV_SOL = """
pragma solidity ^0.8.20;
import {ERC20Votes} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";

contract FreeToken is ERC20Permit, ERC20Votes {
    uint256 public constant QUORUM = 4;

    function _update(address from, address to, uint256 amount)
        internal override(ERC20, ERC20Votes) {
        super._update(from, to, amount);
    }
}
"""


class TestGovernanceVectorsNeedAnAcquirableToken:
    """#3703 — flash-loan capture reported "feasible" against a soulbound token.

    Every GOV vector is an ACQUISITION attack, but the module never identified
    the governance token and derived ``flashLoanFeasible`` from
    ``not is_timelocked`` — the absence of a timelock in a scope.actors list
    that is routinely empty. On a token whose transfers revert, all three
    vectors are structurally impossible.
    """

    @staticmethod
    def _report(tmp_path, source, name="Gov.sol"):
        f = tmp_path / "contracts" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(source)
        return analyze_governance_attack_cost(
            VALUE_FLOW_MEV, {"protocol": "TCG", "category": "governance"},
            THREAT_MODEL_GOV, SCOPE_WITH_TVL, repo=tmp_path)

    def test_a_soulbound_token_makes_every_vector_infeasible(self, tmp_path):
        report = self._report(tmp_path, _SOULBOUND_GOV_SOL)
        gov001 = next(v for v in report.vectors if v.vectorId == "GOV-001")
        assert gov001.flashLoanFeasible is False
        assert gov001.feasibility == "infeasible"
        assert all("infeasible" in v.feasibility for v in report.vectors)

    def test_the_infeasible_vector_cites_the_restriction(self, tmp_path):
        report = self._report(tmp_path, _SOULBOUND_GOV_SOL)
        gov001 = next(v for v in report.vectors if v.vectorId == "GOV-001")
        assert "contracts/Gov.sol:" in gov001.tokenAcquisitionCostUsd
        # No profit may be asserted for an impossible vector.
        assert gov001.netProfitUsd == "n/a: vector infeasible"

    def test_the_governance_token_is_named_from_source(self, tmp_path):
        # It came from a scope actor whose name contains "gov"/"token", so it
        # was "" on every scope that declares no actors — and the vectors were
        # priced anyway.
        report = self._report(tmp_path, _SOULBOUND_GOV_SOL)
        assert report.governanceToken == "NexusToken"

    def test_a_transferable_votes_token_is_still_feasible(self, tmp_path):
        # The detector must not silence a real governance-capture finding.
        report = self._report(tmp_path, _TRANSFERABLE_GOV_SOL)
        gov001 = next(v for v in report.vectors if v.vectorId == "GOV-001")
        assert gov001.flashLoanFeasible is True
        assert gov001.feasibility == "feasible"

    def test_a_supply_from_another_contract_is_labelled_as_such(self, tmp_path):
        # The supply constant is matched by name across the repo, so on a
        # two-token system it lands on the other token's cap and was printed
        # as the governance token's supply.
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Sale.sol").write_text(
            "pragma solidity ^0.8.20;\n"
            "contract Sale { uint256 public constant HARD_CAP = 600_000_000e18; }\n"
        )
        report = self._report(tmp_path, _SOULBOUND_GOV_SOL)
        assert "not in the governance token NexusToken" in report.totalSupply


# ── #3866: a chain-registry gas default must never beat a live measurement ────


_GAS_PRECEDENCE_CANDIDATES = {
    "candidates": [
        {
            "id": "CAND-001",
            "chainId": 1,  # This measurement prices the Ethereum candidate.
            "title": "Unauthorised withdrawal",
            "suggestedClassification": "theft",
            "privilegeFlag": "untrusted",
        }
    ]
}

# A scope that names a registry-KNOWN chain but declares no gasPrice — the shape
# every real scope.json has, and the one that triggered the defect.
_SCOPE_REGISTRY_CHAIN_NO_GAS = {
    "chains": [
        {"name": "ethereum", "chainId": 1},
        {"name": "whitechain", "chainId": 1875},  # not in the registry
    ]
}

# A successful live fetch: sub-gwei gas, its own provenance.
_LIVE_SUBGWEI = {
    "eth_price_usd": 2493.25,
    "gas_price_gwei": 0.135568739,
    "source": "coingecko",
    "price_source": "coingecko",
    "gas_source": "etherscan",
}


def test_registry_gas_default_does_not_override_a_live_gas_price():
    # #3866: `profile.gas_default` was assigned into the same `gas_price_str`
    # that holds an auditor's scope-declared gas price, so the hardcoded
    # "~30 gwei" constant outranked a gas price resolve_live_prices had just
    # fetched. Every row was then priced at 30 gwei instead of the measured
    # 0.1356 — a ~221x overstatement of attacker gas cost, in the direction that
    # makes a thin-margin attack read unprofitable and go unflagged.
    report = calculate_attack_profitability(
        _GAS_PRECEDENCE_CANDIDATES, {}, _SCOPE_REGISTRY_CHAIN_NO_GAS,
        live_prices=_LIVE_SUBGWEI)
    # 500_000 gas × 0.135568739 gwei × $2493.25 ≈ $0.17, not $37.40.
    assert report.results[0].costs.gasCostUsd == "$0.17"
    assert "30" not in report.chainGasPrice


def test_scope_declared_gas_price_still_outranks_a_live_one():
    # The other half of the precedence must not regress: an auditor's declared
    # gasPrice is a measurement of the deployment and still beats a live API.
    scope = {"chains": [{"name": "ethereum", "chainId": 1, "gasPrice": "42 gwei"}]}
    report = calculate_attack_profitability(
        _GAS_PRECEDENCE_CANDIDATES, {}, scope, live_prices=_LIVE_SUBGWEI)
    assert report.chainGasPrice == "42.0 gwei"
    assert "gas source: scope" in report.notes


def test_registry_gas_default_applies_when_there_is_no_live_gas_figure():
    # The registry is still the right answer when nothing else spoke — it just
    # speaks last, and says so in its own name rather than borrowing the live
    # feed's provenance label.
    no_live_gas = {
        "eth_price_usd": 3000.0,
        "gas_price_gwei": 30.0,
        "source": "coingecko",
        "gas_source": "default",
    }
    report = calculate_attack_profitability(
        _GAS_PRECEDENCE_CANDIDATES, {}, _SCOPE_REGISTRY_CHAIN_NO_GAS,
        live_prices=no_live_gas)
    assert "gas source: chain-registry" in report.notes


def test_reported_gas_price_and_its_source_describe_the_same_figure():
    # #3866: `notes` re-read `gas_source` from live_prices while the value had
    # been overwritten from the scope/registry string, so one sentence carried
    # the registry's number under the live feed's label — "gas=30.0 gwei (gas
    # source: etherscan)" on a run whose etherscan figure was 0.1356.
    report = calculate_attack_profitability(
        _GAS_PRECEDENCE_CANDIDATES, {}, _SCOPE_REGISTRY_CHAIN_NO_GAS,
        live_prices=_LIVE_SUBGWEI)
    assert "gas=0.136 gwei (gas source: etherscan)" in report.notes
    # The header field must quote the figure the cost model used, too.
    assert report.chainGasPrice == "0.136 gwei"


def test_subgwei_gas_price_is_not_rounded_to_zero():
    # `f"{gwei:.1f}"` printed a 0.0135 gwei app-chain as "0.0 gwei", which reads
    # as free rather than as cheap.
    assert _fmt_gwei(0.0135) == "0.0135 gwei"
    assert _fmt_gwei(0.135568739) == "0.136 gwei"
    assert _fmt_gwei(30.0) == "30.0 gwei"


# ── #3867: the coverage limitation must not overclaim ─────────────────────────


def test_coverage_limitation_counts_undetermined_rows_rather_than_saying_every():
    # #3867: the string said "every extractable value, profitability ratio and
    # economic severity below is undetermined" while its own gate is `any`. On a
    # mixed run the header contradicted the rows — a DECIDED non-value class
    # correctly reads "negligible" (#3811) — and a reader who trusted the header
    # read that correct row as a tool bug.
    prep = {
        "candidates": [
            {"id": "CAND-001", "title": "a", "suggestedClassification": "theft",
             "privilegeFlag": "untrusted"},
            {"id": "CAND-003", "title": "b", "suggestedClassification": "dos",
             "privilegeFlag": "untrusted"},
        ]
    }
    report = calculate_attack_profitability(prep, {}, {"chains": []})
    severities = [r.economicSeverity for r in report.results]
    assert severities == ["undetermined", "negligible"]  # the mix that matters
    assert "every extractable value" not in report.coverageLimitation
    assert "1 of 2 candidates" in report.coverageLimitation


# ── L2 gas routing lives in the shared resolver, not in one consumer ──────────

_L2_SCOPE = {"chains": [{"name": "base", "chainId": 8453}]}


def test_resolve_live_prices_routes_the_gas_default_by_chain():
    # The 30.0 gwei seed is an ETHEREUM base fee. Steps 2/3 could only replace
    # it from a scope-declared gasPrice or from Etherscan on chainId 1, so on an
    # L2 the resolver handed back a mainnet gas price. #3866 taught only the
    # attack-profitability consumer to consult the registry; the resolver now
    # does it, so every consumer gets the target's chain.
    fake = _FakeResp(b'{"ethereum": {"usd": 2500}}')
    with patch("urllib.request.urlopen", return_value=fake):
        prices = resolve_live_prices(_L2_SCOPE)

    assert prices["gas_price_gwei"] == 0.001  # Base, from the chain registry
    assert prices["gas_source"] == "chain-registry"
    assert prices["price_source"] == "coingecko"  # price provenance unchanged


def test_resolve_live_prices_registry_never_outranks_a_declared_gas_price():
    # The registry speaks LAST. An auditor's scope-declared figure is a
    # measurement of the deployment and still wins on an L2.
    scope = {"chains": [{"name": "base", "chainId": 8453, "gasPrice": "7 gwei"}]}
    fake = _FakeResp(b'{"ethereum": {"usd": 2500}}')
    with patch("urllib.request.urlopen", return_value=fake):
        prices = resolve_live_prices(scope)

    assert prices["gas_price_gwei"] == 7.0
    assert prices["gas_source"] == "scope"


def test_mev_extraction_prices_gas_on_the_targets_chain():
    # The sibling consumer #3866 left behind. `analyze_mev_extraction` read
    # `live_prices` raw, so on a Base target the SAME artefact priced the
    # attack-profitability rows at 0.001 gwei and every MEV row at 30 gwei —
    # ~30000x over, which made each sandwich read `netProfitUsd: -$5.00` and
    # turned a real opportunity into a "not profitable" verdict.
    lp = {
        "eth_price_usd": 2500.0, "gas_price_gwei": 0.001,
        "source": "coingecko", "price_source": "coingecko",
        "gas_source": "chain-registry",
    }
    value_flow = {"mevExposure": {"sandwichTargets": ["swap (Pool.sol)"]}}
    report = analyze_mev_extraction(value_flow, {}, _L2_SCOPE, live_prices=lp)

    # 2 txs × 33_000 gas × 0.001 gwei × $2500 ≈ $0.00017, not $5.00.
    assert report.sandwichOpportunities[0].gasCostUsd == "$0.00017"


def test_fmt_usd_keeps_a_sub_cent_cost_visible():
    # `.2f` rendered a real 500k-gas Base transaction (~$0.0013) as "$0.00",
    # which sits beside `extractableValueUsd: "unknown"` and reads as an
    # unpriced sentinel rather than the priced number it is. Cheap is not free.
    # Two significant figures keeps it a NUMBER that `_parse_usd` round-trips.
    assert _fmt_usd(0.0013) == "$0.0013"
    assert _fmt_usd(0.00042) == "$0.00042"
    assert _parse_usd(_fmt_usd(0.00042)) == 0.00042
    assert _fmt_usd(-0.0013) == "-$0.0013"
    assert _fmt_usd(0.0) == "$0.00"  # a TRUE zero is still a plain zero
    assert _fmt_usd(0.01) == "$0.01"  # the cent boundary is unchanged
