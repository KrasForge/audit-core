"""Tests for the Phase 6.3 profitability-ledger engine (#1618)."""

from __future__ import annotations

import json

from audit_core.models import LedgerEntry
from audit_core.phases.p6_exploit_development.profitability_ledger import (
    DEFAULT_ESTIMATORS,
    BriberyVoteBuyingEstimator,
    CostOfCorruptionEstimator,
    DirectCustodyDrainEstimator,
    EstimatorContext,
    LedgerEstimator,
    run_profitability_ledger,
)
from audit_core.render import render

# A value-flow with one direct custody site → the demo estimator fires.
_VALUE_FLOW = {"valueCustody": {"direct": [{"contract": "Vault"}], "external": []}}
# Economics params carrying a concrete custodied value and cheap gas.
_CONFIG = {"economics": {"custodiedValueUsd": 1_000_000.0, "gasUnits": 200_000}}


def test_demo_estimator_produces_flagged_row_offline():
    res = run_profitability_ledger(
        _VALUE_FLOW, None, _CONFIG, skip_tools=True,
    )
    assert res["entries"], "ledger must be non-empty on a custody fixture"
    row = res["entries"][0]
    # profit (1M) hugely exceeds cost (gas + tiny flash fee) → flagged.
    assert row["attackProfit"] == 1_000_000.0
    assert row["margin"] == round(row["attackProfit"] - row["attackCost"], 2)
    assert row["flagged"] is True
    assert row["confidence"] == "medium"  # config-sourced, not on-chain
    assert res["flaggedCount"] == 1
    assert "direct-custody-drain" in res["estimatorsRun"]


def test_margin_and_flag_computed_by_engine():
    """Engine must (re)derive margin and flagged, not trust the estimator."""

    class _Fixed:
        name = "fixed"

        def estimate(self, ctx: EstimatorContext) -> list[LedgerEntry]:
            # Deliberately leave margin/flagged at defaults; engine fills them.
            return [LedgerEntry(assumption="x", attackCost=100.0, attackProfit=150.0)]

    res = run_profitability_ledger(estimators=[_Fixed()], safety_factor=1.0)
    row = res["entries"][0]
    assert row["margin"] == 50.0
    assert row["flagged"] is True

    # Raise the safety factor above the ratio → no longer flagged.
    res2 = run_profitability_ledger(estimators=[_Fixed()], safety_factor=2.0)
    assert res2["entries"][0]["flagged"] is False
    assert res2["flaggedCount"] == 0


def test_no_custody_yields_empty_but_records_estimator():
    res = run_profitability_ledger({"valueCustody": {"direct": []}}, skip_tools=True)
    # No custody and no trusted sets → no rows, but every estimator is recorded.
    assert res["entries"] == []
    # Additive registry: the demo estimator is still present; other estimators
    # (e.g. bribery/vote-buying) are inapplicable without their params and add
    # no rows here.
    assert "direct-custody-drain" in res["estimatorsRun"]
    assert res["flaggedCount"] == 0


def test_offline_records_coverage_limitation():
    res = run_profitability_ledger(_VALUE_FLOW, None, _CONFIG, skip_tools=True)
    assert any("cast unavailable" in lim for lim in res["coverageLimitations"])


def test_failing_estimator_does_not_sink_ledger():
    class _Boom:
        name = "boom"

        def estimate(self, ctx: EstimatorContext) -> list[LedgerEntry]:
            raise RuntimeError("kaboom")

    res = run_profitability_ledger(estimators=[_Boom()])
    assert res["entries"] == []
    assert any("boom raised" in lim for lim in res["coverageLimitations"])


def test_writes_artifact_to_output_dir(tmp_path):
    res = run_profitability_ledger(
        _VALUE_FLOW, None, _CONFIG, skip_tools=True, output_dir=tmp_path,
    )
    out = tmp_path / "profitability-ledger.json"
    assert out.exists()
    assert json.loads(out.read_text()) == res


def test_default_estimator_is_registered_and_conforms():
    assert DEFAULT_ESTIMATORS
    est = DEFAULT_ESTIMATORS[0]
    assert isinstance(est, DirectCustodyDrainEstimator)
    assert isinstance(est, LedgerEstimator)  # runtime-checkable Protocol


def test_render_produces_markdown():
    res = run_profitability_ledger(_VALUE_FLOW, None, _CONFIG, skip_tools=True)
    md = render("profitability-ledger.json", res)
    assert "Profitability Ledger" in md
    assert "Flagged" in md


# ── Cost-of-corruption estimator (taxonomy 22.7, #1625) ──────────────────────

# An under-budgeted validator set: corrupting a majority costs 100 members ×
# $10k = $1M in stake to acquire, but the corrupted set can drain a $50M bridge.
_UNDER_BUDGETED = {
    "economics": {
        "trustedSets": [
            {
                "name": "bridge-validators",
                "kind": "validators",
                "setSize": 100,
                "threshold": 0.5,
                "stakePerMemberUsd": 10_000.0,
                "valueAtRiskUsd": 50_000_000.0,
            },
        ],
    },
}

# An over-collateralized governance quorum: bribing the quorum costs far more
# than the treasury it controls, so the assumption holds.
_OVER_COLLATERALIZED = {
    "economics": {
        "trustedSets": [
            {
                "name": "governance-quorum",
                "kind": "governance",
                "setSize": 100,
                "threshold": 0.5,
                "bribePerMemberUsd": 5_000_000.0,
                "valueAtRiskUsd": 1_000_000.0,
            },
        ],
    },
}


# ── Bribery / vote-buying estimator (taxonomy 22.2, #1626) ───────────────────

# A liquid governance token whose quorum is cheap to buy, guarding a large
# treasury the passed proposal can drain → the vote-buying attack pays for itself.
_GOV_CHEAP = {
    "economics": {
        "governance": {
            "votesToQuorum": 100_000,
            "tokenPriceUsd": 1.0,
            "extractableValueUsd": 50_000_000.0,
        },
    },
}
# A vote-escrow-locked, time-locked governance: the attacker must buy-and-lock
# weight and sustain the bribe past the timelock → cost is pushed above profit.
_GOV_DEFENDED = {
    "economics": {
        "governance": {
            "votesToQuorum": 100_000,
            "tokenPriceUsd": 5.0,
            "extractableValueUsd": 3_000_000.0,
            "veLocked": True,
            "veLockDays": 1_460,   # 4-year Curve-style max lock
            "timelockDays": 14,
        },
    },
}


def _cost_rows(res):
    return [
        e for e in res["entries"]
        if e["inputs"].get("trustedSet") is not None
    ]


def test_under_budgeted_trusted_set_flags():
    res = run_profitability_ledger(
        None, None, _UNDER_BUDGETED, skip_tools=True,
    )
    rows = _cost_rows(res)
    assert len(rows) == 1
    row = rows[0]
    # 50 of 100 members × $10k = $500k cost; $50M reachable → flagged.
    assert row["attackCost"] == 500_000.0
    assert row["attackProfit"] == 50_000_000.0
    assert row["margin"] == round(50_000_000.0 - 500_000.0, 2)
    assert row["flagged"] is True
    assert row["inputs"]["membersToCorrupt"] == 50
    assert row["inputs"]["mechanism"] == "acquire/slash-stake"
    assert row["confidence"] == "medium"  # config-sourced, not on-chain
    assert "cost-of-corruption" in res["estimatorsRun"]


def test_over_collateralized_trusted_set_does_not_flag():
    res = run_profitability_ledger(
        None, None, _OVER_COLLATERALIZED, skip_tools=True,
    )
    rows = _cost_rows(res)
    assert len(rows) == 1
    row = rows[0]
    # 50 × $5M = $250M to bribe the quorum; only $1M reachable → safe.
    assert row["attackCost"] == 250_000_000.0
    assert row["attackProfit"] == 1_000_000.0
    assert row["flagged"] is False
    assert res["flaggedCount"] == 0


def test_explicit_corruption_cost_is_used():
    cfg = {"economics": {"trustedSets": [{
        "name": "dvn-set",
        "kind": "dvn",
        "corruptionCostUsd": 2_000_000.0,
        "valueAtRiskUsd": 3_000_000.0,
    }]}}
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _cost_rows(res)[0]
    assert row["attackCost"] == 2_000_000.0
    assert row["attackProfit"] == 3_000_000.0
    assert row["flagged"] is True


def test_trusted_set_detected_from_threat_model_actors():
    """An actor flagged as a trust set (with no economics params) still surfaces
    as a low-confidence row rather than being dropped."""
    cfg = {"threatModel": {"actors": [
        {"name": "oracle-committee", "type": "oracle"},
        {"name": "eoa-user", "type": "user"},  # not a trusted set
    ]}}
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    rows = _cost_rows(res)
    assert len(rows) == 1  # only the oracle committee, not the plain user
    row = rows[0]
    assert row["inputs"]["trustedSet"] == "oracle-committee"
    assert row["inputs"]["detectedFrom"] == "actor"
    assert row["confidence"] == "low"  # no params → default placeholders


def test_economics_params_merge_onto_detected_actor():
    cfg = {
        "economics": {"trustedSets": [{
            "name": "validator-set",
            "kind": "validators",
            "setSize": 10,
            "threshold": 0.5,
            "stakePerMemberUsd": 100_000.0,
            "valueAtRiskUsd": 9_000_000.0,
        }]},
        "threatModel": {"actors": [
            {"name": "validator-set", "type": "validator"},
        ]},
    }
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    rows = _cost_rows(res)
    assert len(rows) == 1  # merged, not duplicated
    row = rows[0]
    assert row["inputs"]["detectedFrom"] == "config+actor"
    # 5 of 10 × $100k = $500k; $9M reachable → flagged.
    assert row["attackCost"] == 500_000.0
    assert row["flagged"] is True


def test_no_trusted_sets_records_limitation():
    res = run_profitability_ledger(None, None, {}, skip_tools=True)
    assert _cost_rows(res) == []
    assert any(
        "no trusted sets detected" in lim
        for lim in res["coverageLimitations"]
    )


def test_cost_of_corruption_registered_and_conforms():
    est = next(
        e for e in DEFAULT_ESTIMATORS
        if isinstance(e, CostOfCorruptionEstimator)
    )
    assert est.name == "cost-of-corruption"
    assert isinstance(est, LedgerEstimator)  # runtime-checkable Protocol
    # Additive registration: the demo estimator remains first for merge safety.
    assert isinstance(DEFAULT_ESTIMATORS[0], DirectCustodyDrainEstimator)
def _bribery_row(res: dict) -> dict:
    return next(e for e in res["entries"] if e["inputs"].get("taxonomy") == "22.2")


def test_bribery_cheap_quorum_large_treasury_flags():
    res = run_profitability_ledger(None, None, _GOV_CHEAP, skip_tools=True)
    row = _bribery_row(res)
    # 100k tokens × $1 = $100k to reach quorum; guards a $50M treasury → flags.
    assert row["attackCost"] == 100_000.0
    assert row["attackProfit"] == 50_000_000.0
    assert row["margin"] == round(row["attackProfit"] - row["attackCost"], 2)
    assert row["flagged"] is True
    assert row["confidence"] == "medium"  # config-sourced, no defenses
    assert row["inputs"]["voteAcquisitionRoute"] == "token-purchase"
    assert row["inputs"]["defensesRaiseCost"] is False
    assert "bribery-vote-buying" in res["estimatorsRun"]


def test_bribery_velocked_timelocked_does_not_flag():
    res = run_profitability_ledger(None, None, _GOV_DEFENDED, skip_tools=True)
    row = _bribery_row(res)
    # ve-lock carry (×5) + timelock sustain (×2) push $500k acquisition to $5M,
    # above the $3M the proposal could extract → not profitable.
    assert row["inputs"]["voteAcquisitionCostUsd"] == 500_000.0
    assert row["attackCost"] > row["attackProfit"]
    assert row["flagged"] is False
    assert row["inputs"]["defensesRaiseCost"] is True
    assert row["inputs"]["defenses"]  # non-empty: ve-lock + timelock recorded
    assert res["flaggedCount"] == 0


def test_bribery_prefers_cheaper_gauge_bribe_market():
    config = {
        "economics": {
            "governance": {
                "votesToQuorum": 1_000_000,
                "tokenPriceUsd": 10.0,       # buying outright = $10M
                "bribeMarketInScope": True,
                "bribeMarketRateUsd": 200_000.0,  # renting via Votium = $200k
                "extractableValueUsd": 5_000_000.0,
            },
        },
    }
    res = run_profitability_ledger(None, None, config, skip_tools=True)
    row = _bribery_row(res)
    # Rational briber rents the weight through the in-scope bribe marketplace.
    assert row["inputs"]["voteAcquisitionRoute"] == "bribe-market"
    assert row["attackCost"] == 200_000.0
    assert row["flagged"] is True


def test_bribery_not_applicable_without_governance():
    res = run_profitability_ledger(_VALUE_FLOW, None, _CONFIG, skip_tools=True)
    assert all(e["inputs"].get("taxonomy") != "22.2" for e in res["entries"])
    # Estimator still ran (and simply produced no row) — records as inapplicable.
    assert "bribery-vote-buying" in res["estimatorsRun"]


def test_bribery_estimator_registered_and_conforms():
    est = next(e for e in DEFAULT_ESTIMATORS if isinstance(e, BriberyVoteBuyingEstimator))
    assert isinstance(est, LedgerEstimator)  # runtime-checkable Protocol
    assert est.name == "bribery-vote-buying"
