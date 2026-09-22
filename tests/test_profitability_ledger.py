"""Tests for the Phase 6.3 profitability-ledger engine (#1618)."""

from __future__ import annotations

import json
from unittest.mock import patch

import audit_core.phases.p6_exploit_development.profitability_ledger as pl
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


# ── #1787 High: ve-lock carry must gate on the *chosen* route, not on a bribe
#    market merely being in scope ──────────────────────────────────────────────

def test_ve_lock_carry_applies_when_token_route_chosen_despite_bribe_market():
    """A ve-locked target whose token-purchase route is cheaper than an in-scope
    bribe market must still pay the buy-and-lock illiquidity carry. Regression
    for the inverted verdict where the carry was skipped whenever a bribe market
    merely existed."""
    cfg = {
        "economics": {
            "governance": {
                "votesToQuorum": 100_000,
                "tokenPriceUsd": 1.0,            # buy-and-lock = $100k (chosen)
                "bribeMarketInScope": True,
                "bribeMarketRateUsd": 500_000.0,  # bribe market exists but dearer
                "veLocked": True,
                "veLockDays": 1_460,             # 4y carry ⇒ ×5 premium
                "extractableValueUsd": 300_000.0,
            },
        },
    }
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _bribery_row(res)
    # token-purchase is the cheaper route and IS chosen.
    assert row["inputs"]["voteAcquisitionRoute"] == "token-purchase"
    assert row["inputs"]["voteAcquisitionCostUsd"] == 100_000.0
    # ve-lock carry is charged (×5) → cost $500k > $300k profit → NOT flagged.
    assert row["inputs"]["defensesRaiseCost"] is True
    assert any("vote-escrow" in d for d in row["inputs"]["defenses"])
    assert row["attackCost"] == 500_000.0
    assert row["attackProfit"] == 300_000.0
    assert row["flagged"] is False
    assert res["flaggedCount"] == 0


def test_ve_lock_carry_skipped_when_bribe_market_route_chosen():
    """The complementary case: when the bribe-market rental IS the chosen route,
    the buy-and-lock carry does not apply (the market already holds the weight)."""
    cfg = {
        "economics": {
            "governance": {
                "votesToQuorum": 1_000_000,
                "tokenPriceUsd": 10.0,            # buy-and-lock = $10M (dearer)
                "bribeMarketInScope": True,
                "bribeMarketRateUsd": 200_000.0,   # bribe market = $200k (chosen)
                "veLocked": True,
                "veLockDays": 1_460,
                "extractableValueUsd": 5_000_000.0,
            },
        },
    }
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _bribery_row(res)
    assert row["inputs"]["voteAcquisitionRoute"] == "bribe-market"
    assert row["attackCost"] == 200_000.0            # no ve-lock carry premium
    assert not any("vote-escrow" in d for d in row["inputs"]["defenses"])
    assert row["flagged"] is True


# ── #1787 Medium: partial on-chain reads must not be labelled high confidence ──

def test_partial_onchain_read_degrades_and_is_not_high_confidence():
    """When only some of N custody addresses read on-chain, the sum under-counts
    the profit side — it must degrade (not stay 'onchain'/'high') and record a
    limitation, else a real exploit is unflagged under a high-confidence label."""
    addr_a = "0x" + "11" * 20
    addr_b = "0x" + "22" * 20
    vf = {"valueCustody": {"direct": [
        {"contract": "A", "address": addr_a},
        {"contract": "B", "address": addr_b},
    ]}}

    def fake_balance(addr, rpc, repo):
        return 5 * 10**18 if addr == addr_a else None  # 2nd read fails

    with patch.object(pl, "_cast_available", return_value=True), \
            patch.object(pl, "_cast_balance_wei", side_effect=fake_balance):
        res = run_profitability_ledger(
            vf, None, {}, rpc="http://rpc.local", skip_tools=False,
            estimators=[pl.DirectCustodyDrainEstimator()],
        )
    row = res["entries"][0]
    assert row["inputs"]["custodiedValueSource"] != "onchain"
    assert row["confidence"] != "high"
    assert any(
        "only 1 of 2" in lim and "partial" in lim
        for lim in res["coverageLimitations"]
    )


def test_full_onchain_read_stays_high_confidence():
    """Control for the partial-read guard: when *all* addresses read, the sum is
    trustworthy and keeps 'onchain'/'high'."""
    addr_a = "0x" + "11" * 20
    addr_b = "0x" + "22" * 20
    vf = {"valueCustody": {"direct": [
        {"contract": "A", "address": addr_a},
        {"contract": "B", "address": addr_b},
    ]}}

    with patch.object(pl, "_cast_available", return_value=True), \
            patch.object(pl, "_cast_balance_wei", return_value=10**18):
        res = run_profitability_ledger(
            vf, None, {}, rpc="http://rpc.local", skip_tools=False,
            estimators=[pl.DirectCustodyDrainEstimator()],
        )
    row = res["entries"][0]
    assert row["inputs"]["custodiedValueSource"] == "onchain"
    assert row["confidence"] == "high"


# ── #1787 Medium: one malformed numeric field must not drop an estimator's rows

def test_malformed_numeric_field_does_not_drop_valid_sibling_rows():
    """A present ``null`` in set #2 previously raised (int(None)) and — because
    the estimator builds every row in one loop — lost set #1's valid row too.
    Tolerant coercion keeps both."""
    cfg = {"economics": {"trustedSets": [
        {"name": "good", "kind": "validators", "setSize": 10, "threshold": 0.5,
         "stakePerMemberUsd": 100_000.0, "valueAtRiskUsd": 9_000_000.0},
        {"name": "bad", "kind": "validators", "setSize": None,
         "threshold": None, "stakePerMemberUsd": 1_000.0,
         "valueAtRiskUsd": 5_000_000.0},
    ]}}
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    rows = _cost_rows(res)
    names = {r["inputs"]["trustedSet"] for r in rows}
    assert "good" in names                       # valid row survives
    assert len(rows) == 2                          # malformed set degrades, no crash
    good = next(r for r in rows if r["inputs"]["trustedSet"] == "good")
    assert good["attackCost"] == 500_000.0         # 5 of 10 × $100k, unchanged


def test_cost_of_corruption_isolates_a_failing_set():
    """Belt-and-suspenders: even if a single set truly raises inside its row
    builder, the per-set try/except keeps its siblings' rows."""
    cfg = {"economics": {"trustedSets": [
        {"name": "good", "kind": "validators", "setSize": 10, "threshold": 0.5,
         "stakePerMemberUsd": 100_000.0, "valueAtRiskUsd": 9_000_000.0},
        {"name": "bad", "kind": "validators", "setSize": 10, "threshold": 0.5,
         "stakePerMemberUsd": 100_000.0, "valueAtRiskUsd": 9_000_000.0},
    ]}}
    est = CostOfCorruptionEstimator()
    original = est._row_for_set

    def boom(ctx, desc, eth_price):
        if desc.get("name") == "bad":
            raise ValueError("bad set blew up")
        return original(ctx, desc, eth_price)

    with patch.object(est, "_row_for_set", side_effect=boom):
        res = run_profitability_ledger(
            None, None, cfg, skip_tools=True, estimators=[est],
        )
    rows = _cost_rows(res)
    assert [r["inputs"]["trustedSet"] for r in rows] == ["good"]
    assert any(
        "bad" in lim and "failed" in lim for lim in res["coverageLimitations"]
    )


# ── #1787 Low/Nit: clamp membersToCorrupt & validate threshold as a fraction ──

def test_members_to_corrupt_clamped_and_threshold_validated():
    """An out-of-range ``threshold`` (an absolute count mis-supplied as a
    fraction) must not scale membersToCorrupt past the set size."""
    cfg = {"economics": {"trustedSets": [{
        "name": "s", "kind": "validators", "setSize": 10,
        "threshold": 7,  # absolute misuse — would be ceil(7×10)=70 members
        "stakePerMemberUsd": 100_000.0, "valueAtRiskUsd": 9_000_000.0,
    }]}}
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _cost_rows(res)[0]
    assert row["inputs"]["membersToCorrupt"] <= row["inputs"]["setSize"]
    # threshold reset to the documented 0.5 fraction → ceil(0.5×10) = 5.
    assert row["inputs"]["membersToCorrupt"] == 5


def test_explicit_members_to_corrupt_clamped_to_set_size():
    cfg = {"economics": {"trustedSets": [{
        "name": "s", "kind": "validators", "setSize": 10, "threshold": 0.5,
        "membersToCorrupt": 999, "stakePerMemberUsd": 1.0,
        "valueAtRiskUsd": 9_000_000.0,
    }]}}
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _cost_rows(res)[0]
    assert row["inputs"]["membersToCorrupt"] == 10  # clamped down to setSize


# ── #1787 Low/Nit: cast available but reserves not a list → record limitation ─

def test_non_list_reserves_records_limitation_when_cast_available():
    cfg = {"economics": {"trustedSets": [{
        "name": "vs", "kind": "validators", "corruptionCostUsd": 1_000.0,
        "reserveAddresses": "0xabc",  # a string, not a list
    }]}}
    with patch.object(pl, "_cast_available", return_value=True):
        res = run_profitability_ledger(
            None, None, cfg, rpc="http://rpc.local", skip_tools=False,
        )
    assert any(
        "reserve" in lim.lower() and "vs" in lim
        for lim in res["coverageLimitations"]
    )


# ── #1787 Nit: bool is not a number; json imported at module scope ────────────

def test_is_number_rejects_bool_and_json_at_module_scope():
    assert pl._is_number(1) is True
    assert pl._is_number(1.5) is True
    assert pl._is_number(True) is False   # a bool is not an economic quantity
    assert pl._is_number(None) is False
    assert pl._is_number("3") is False
    # json is imported once at module scope (not inside the writer function).
    assert pl.json.__name__ == "json"


def test_coercion_helpers_degrade_instead_of_raising():
    assert pl._as_float(None, 2.0) == 2.0
    assert pl._as_float("bad", 2.0) == 2.0
    assert pl._as_float(True, 2.0) == 2.0    # bool rejected
    assert pl._as_float("3.5", 0.0) == 3.5
    assert pl._as_int(None, 7) == 7
    assert pl._as_int("bad", 7) == 7
    assert pl._as_int(True, 7) == 7
    assert pl._as_int("4", 0) == 4


# ── #2210 — a bool is not an economic quantity ───────────────────────────


def test_first_num_skips_bools():
    # #2210: `float(True) == 1.0` raises nothing, so a bare float() silently
    # accepted a malformed bool config figure. _is_number / _as_float already
    # reject bools; _first_num bypassed that stated policy.
    keys = ("valueAtRiskUsd", "tvlUsd")
    assert pl._first_num({"valueAtRiskUsd": True}, keys) is None
    assert pl._first_num({"valueAtRiskUsd": False}, keys) is None
    # A bool must not shadow a real figure under a later key.
    assert pl._first_num({"valueAtRiskUsd": True, "tvlUsd": 250.0}, keys) == 250.0
    # Genuine numbers are unaffected.
    assert pl._first_num({"valueAtRiskUsd": 1.0}, keys) == 1.0
    assert pl._first_num({"valueAtRiskUsd": "12.5"}, keys) == 12.5
    assert pl._first_num({}, keys) is None


def test_estimator_paths_ignore_bool_config_figures(tmp_path):
    # Both _first_num consumers must fall through to their defaults rather than
    # present `true` -> 1.0 as a sourced figure.
    est = CostOfCorruptionEstimator()
    ctx = EstimatorContext(repo=tmp_path, skip_tools=True)

    val, source, confidence = est._value_at_risk(ctx, {"valueAtRiskUsd": True}, 3000.0)
    assert (source, confidence) == ("default", "low")
    assert val == float(pl._DEFAULT_VALUE_AT_RISK_USD)

    _cost, c_source, _c_conf, _meta = est._corruption_cost({"stakePerMemberUsd": True})
    assert c_source == "default"


class TestCustodyContradictionIsNotNotApplicable:
    """#3437 — `direct: []` beside a populated `custodiedAssets` is a
    contradiction in the input, and the empty side used to win."""

    CUSTODIED = {"valueCustody": {
        "direct": [],
        "custodiedAssets": [
            {"kind": "erc20", "selector": "basketToken",
             "evidence": "fixed token held in state: basketToken"},
            {"kind": "erc20", "selector": "token",
             "evidence": "fixed token held in state: token"},
        ],
    }}

    def test_the_estimator_falls_back_to_the_custodied_assets(self):
        # A protocol whose whole job is holding other people's ERC20s reported
        # "no estimator was applicable" with degraded:false.
        res = run_profitability_ledger(
            self.CUSTODIED, None,
            {"economics": {"custodiedValueUsd": 1_000_000.0}}, skip_tools=True)
        assert res["entries"], "a pure-custody target must produce a row"
        assert res["entries"][0]["attackProfit"] == 1_000_000.0
        assert res["entries"][0]["inputs"]["custodySites"] == 2

    def test_the_fallback_is_recorded_not_silent(self):
        res = run_profitability_ledger(
            self.CUSTODIED, None, {}, skip_tools=True)
        assert any("valueCustody.direct was empty but custodiedAssets"
                   in lim for lim in res["coverageLimitations"])

    def test_a_genuinely_empty_custody_still_produces_nothing(self):
        res = run_profitability_ledger(
            {"valueCustody": {"direct": [], "custodiedAssets": []}},
            skip_tools=True)
        assert res["entries"] == []

    def test_an_empty_ledger_points_at_its_limitations(self):
        # "No estimator was applicable" is a confident claim, and it was false.
        res = run_profitability_ledger(
            {"valueCustody": {"direct": [], "custodiedAssets": []}},
            skip_tools=True)
        assert "No estimator was applicable" not in res["notes"]
        assert "estimator(s) ran and none produced a row" in res["notes"]


class TestTheEconomicsBlockIsReadWhereverItWasWritten:
    """#3436 — the ledger read `economics.custodiedValueUsd` and nothing else."""

    def test_tvl_usd_is_accepted_as_an_alias(self):
        res = run_profitability_ledger(
            _VALUE_FLOW, None, {"economics": {"tvlUsd": 1_000_000}},
            skip_tools=True)
        row = res["entries"][0]
        assert row["attackProfit"] == 1_000_000.0
        assert row["inputs"]["custodiedValueSource"] != "default"

    def test_the_documented_key_still_works(self):
        res = run_profitability_ledger(
            _VALUE_FLOW, None, _CONFIG, skip_tools=True)
        assert res["entries"][0]["attackProfit"] == 1_000_000.0

    def test_a_block_naming_no_value_is_flagged_rather_than_defaulted_silently(self):
        res = run_profitability_ledger(
            _VALUE_FLOW, None,
            {"economics": {"gasPriceGwei": 30, "ethPriceUsd": 3000}},
            skip_tools=True)
        assert res["entries"][0]["inputs"]["custodiedValueSource"] == "default"
        assert any("none of them names the value at risk" in lim
                   for lim in res["coverageLimitations"])


class TestTheWrappersActuallyLoadValidatedFindings:
    """#3689 — the per-candidate estimator was fed `{}` on every real run.

    `run_profitability_ledger` has taken `validated_findings` since #3489, and
    the engine tests above pass it directly — but neither wrapper ever loaded
    the artefact, so the parameter kept its `{}` default on every CLI and MCP
    invocation. The estimator then reported "validated-findings.json was not
    supplied" while the file sat in `p6_exploit_development/`, the same
    directory the ledger wrote itself into, and the ledger collapsed to one
    generic protocol-level row at `confidence: "low"`. That row is what p7
    ranks severity likelihood from.

    Both wrappers are pinned because the defect existed in both copies.
    """

    FINDINGS = {"findings": [
        {"id": "CAND-001", "title": "drain via unchecked withdraw",
         "economics": {"determined": True, "outcome": "profitable",
                       "attackCostUsd": 120.5, "attackProfitUsd": 9000.0,
                       "capitalRequired": "1 ETH"}},
        {"id": "CAND-002", "title": "undetermined one",
         "economics": {"determined": False, "capitalRequired": "unknown"}},
    ]}

    def _out(self, tmp_path):
        out = tmp_path / "out"
        p6 = out / "p6_exploit_development"
        p6.mkdir(parents=True)
        (p6 / "validated-findings.json").write_text(json.dumps(self.FINDINGS))
        return out

    def _repo(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "V.sol").write_text("contract V { }")
        return repo

    def _assert_priced_per_finding(self, res):
        rows = {r["findingId"]: r for r in res["entries"] if r.get("findingId")}
        assert set(rows) == {"CAND-001", "CAND-002"}, (
            "one row per validated finding, not a single protocol-level row")
        assert rows["CAND-001"]["attackProfit"] == 9000.0
        assert rows["CAND-001"]["inputs"]["valueSource"] == "measured"
        assert rows["CAND-002"]["inputs"]["valueSource"] == "default"
        assert not any("was not supplied" in lim
                       for lim in res["coverageLimitations"]), (
            "the artefact was on disk in the conventional location")

    def test_cli_loads_the_artefact_from_the_p6_dir(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        repo, out = self._repo(tmp_path), self._out(tmp_path)
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "profitability-ledger", str(repo),
            "--output-dir", str(out), "--skip-tools"])
        main()
        res = json.loads(
            (out / "p6_exploit_development" / "profitability-ledger.json").read_text())
        self._assert_priced_per_finding(res)

    def test_mcp_tool_loads_the_artefact_from_the_p6_dir(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import profitability_ledger

        repo, out = self._repo(tmp_path), self._out(tmp_path)
        res = asyncio.run(profitability_ledger(
            str(repo), str(out), skip_tools=True))
        self._assert_priced_per_finding(res)

    def test_the_not_supplied_limitation_survives_a_genuinely_absent_file(
            self, tmp_path, monkeypatch):
        # The message must stay available for the case it actually describes,
        # so the fix cannot be read as deleting the limitation.
        import sys

        from audit_core.cli import main

        repo = self._repo(tmp_path)
        out = tmp_path / "empty-out"
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "profitability-ledger", str(repo),
            "--output-dir", str(out), "--skip-tools"])
        main()
        res = json.loads(
            (out / "p6_exploit_development" / "profitability-ledger.json").read_text())
        assert any("was not supplied" in lim for lim in res["coverageLimitations"])

    def test_an_explicit_path_flag_overrides_the_default_location(
            self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        repo = self._repo(tmp_path)
        out = tmp_path / "out2"
        elsewhere = tmp_path / "elsewhere.json"
        elsewhere.write_text(json.dumps(self.FINDINGS))
        monkeypatch.setattr(sys, "argv", [
            "audit-core", "profitability-ledger", str(repo),
            "--output-dir", str(out), "--skip-tools",
            "--validated-findings", str(elsewhere)])
        main()
        res = json.loads(
            (out / "p6_exploit_development" / "profitability-ledger.json").read_text())
        self._assert_priced_per_finding(res)


class TestUndeterminedRowsAreNotFlaggedAsProfitable:
    """An unpriced row must not read as a profitable attack. (#3690)

    `PerCandidateEstimator` read `economics.determined` and spent it on
    `confidence` / `inputs` only, so the engine saw a row of
    `attackCost: 0.0, attackProfit: 0.0` and evaluated `0.0 >= 0.0 *
    safety_factor` -- True at every safety factor. On the run that motivated
    this, 11 of 12 rows were unquantified, every one of them was flagged, and
    `notes` said "12 of 12 row(s) flagged: attack profit clears attack cost".
    One of the 11 was a pure griefing freeze with no attacker revenue at all,
    so the ledger did not merely inflate a count, it inverted the verdict on a
    real finding -- and p7 reads this artefact as the LIKELIHOOD axis.
    """

    FINDINGS = {"findings": [
        {"id": "CAND-001", "title": "measured drain",
         "economics": {"determined": True, "outcome": "extraction",
                       "attackCostUsd": 40.0, "attackProfitUsd": 9000.0}},
        {"id": "CAND-002", "title": "never quantified",
         "economics": {"determined": False, "capitalRequired": "unknown"}},
        {"id": "CAND-003", "title": "measured griefing freeze",
         "economics": {"determined": True, "outcome": "destruction",
                       "attackCostUsd": 120.0, "attackProfitUsd": 0.0}},
    ]}

    def _run(self, **kw):
        return run_profitability_ledger(
            estimators=[pl.PerCandidateEstimator()],
            validated_findings=self.FINDINGS, **kw)

    def _rows(self, res):
        return {r["findingId"]: r for r in res["entries"]}

    def test_an_unquantified_row_is_undetermined_and_never_flagged(self):
        rows = self._rows(self._run())
        assert rows["CAND-002"]["determined"] is False
        assert rows["CAND-002"]["flagged"] is False, (
            "0.0 >= 0.0 * factor must not read as 'profit clears cost'")

    def test_a_measured_profitable_row_is_still_flagged(self):
        # The fix must narrow nothing but the unpriced case: a real drain that
        # clears its cost still flags, or this trades one wrong answer for
        # another.
        rows = self._rows(self._run())
        assert rows["CAND-001"]["determined"] is True
        assert rows["CAND-001"]["flagged"] is True

    def test_a_measured_zero_profit_freeze_stays_measured_and_unflagged(self):
        # Distinct from CAND-002: this one WAS priced and the answer is "no
        # attacker revenue". `determined` must keep saying so, otherwise the
        # fix erases a real measurement to silence a wrong flag.
        rows = self._rows(self._run())
        assert rows["CAND-003"]["determined"] is True
        assert rows["CAND-003"]["flagged"] is False
        assert rows["CAND-003"]["outcome"] == "destruction"

    def test_counts_report_the_split(self):
        res = self._run()
        assert res["flaggedCount"] == 1
        assert res["undeterminedCount"] == 1

    def test_notes_do_not_count_unpriced_rows_among_the_flagged(self):
        notes = self._run()["notes"]
        assert "3 of 3" not in notes and "3 row(s) flagged" not in notes
        assert "1 of 2 priced row(s) flagged" in notes
        assert "UNDETERMINED" in notes

    def test_an_all_unpriced_ledger_does_not_read_as_measured_and_safe(self):
        res = run_profitability_ledger(
            estimators=[pl.PerCandidateEstimator()],
            validated_findings={"findings": [self.FINDINGS["findings"][1]]})
        assert res["flaggedCount"] == 0
        assert res["undeterminedCount"] == 1
        # "no rows flagged among 1 row(s)" would claim a measurement nobody made.
        assert "no rows flagged among" not in res["notes"]
        assert "UNDETERMINED" in res["notes"]

    def test_a_zero_zero_row_from_any_estimator_is_demoted(self):
        """The guard is on the engine, not on one estimator's honesty."""

        class _Blank:
            name = "blank"

            def estimate(self, ctx: EstimatorContext) -> list[LedgerEntry]:
                # `determined` defaults to True: an estimator that never
                # thought about the question still must not produce a flag out
                # of two zeros.
                return [LedgerEntry(assumption="unpriced")]

        res = run_profitability_ledger(estimators=[_Blank()])
        assert res["entries"][0]["determined"] is False
        assert res["entries"][0]["flagged"] is False
        assert res["flaggedCount"] == 0
        assert res["undeterminedCount"] == 1

    def test_markdown_shows_three_states_not_two(self):
        md = render("profitability-ledger.json", self._run())
        # "no" beside a row nobody priced reads as a measured "not profitable".
        assert "undetermined" in md.lower()
        assert "Undetermined:** 1" in md


class TestADefaultsOnlyRowIsUndeterminedNotProfitable:
    """A protocol-level row built entirely on this module's own defaults must
    not be flagged as a profitable attack. (#3771)

    #3690 introduced `determined` and wired it into `PerCandidateEstimator`
    only, so the four protocol-level estimators kept the dataclass default
    `determined = True`. On a live ERC-4337 run the ledger's headline was
    `flaggedCount: 1` from the direct-custody row: `attackProfit: 3000.0` off
    `custodiedValueSource: "default"`, `attackCost: 29.7` off the default gas
    units / gas price / ETH price, `confidence: "low"`, and a coverage
    limitation saying nothing had been measured. The flag was decided by the
    constants at the top of this module -- $3,000 profit clears $29.70 cost at
    any safety factor -- so it fired on every target that never supplied a
    value at risk, and p7 reads it as the likelihood axis. The run's own
    Phase 5 had proved the opposite conclusion inductively.
    """

    def test_the_direct_custody_row_off_pure_defaults_is_undetermined(self):
        res = run_profitability_ledger(_VALUE_FLOW, None, {}, skip_tools=True)
        row = res["entries"][0]
        assert row["inputs"]["custodiedValueSource"] == "default"
        assert row["determined"] is False
        assert row["flagged"] is False
        assert res["flaggedCount"] == 0
        assert res["undeterminedCount"] == 1

    def test_a_partially_configured_economics_block_does_not_restore_the_flag(self):
        # The gas side being configured says nothing about the value at risk,
        # and the value at risk is what `flagged` claims was cleared.
        res = run_profitability_ledger(
            _VALUE_FLOW, None,
            {"economics": {"gasUnits": 200_000, "gasPriceGwei": 0.1,
                           "ethPriceUsd": 1_886.0}},
            skip_tools=True)
        row = res["entries"][0]
        assert row["inputs"]["custodiedValueSource"] == "default"
        assert row["determined"] is False
        assert row["flagged"] is False

    def test_a_configured_custodied_value_is_still_determined_and_flags(self):
        # The fix must narrow nothing but the unquantified case: a real value
        # at risk still prices, and still flags when it clears the cost.
        res = run_profitability_ledger(_VALUE_FLOW, None, _CONFIG,
                                       skip_tools=True)
        row = res["entries"][0]
        assert row["inputs"]["custodiedValueSource"] != "default"
        assert row["determined"] is True
        assert row["flagged"] is True
        assert res["flaggedCount"] == 1

    def test_a_trusted_set_with_no_params_is_undetermined(self):
        # Same shape in the second copy: an actor-detected trusted set prices a
        # default value at risk against a default per-member cost.
        cfg = {"threatModel": {"actors": [
            {"name": "oracle-committee", "type": "oracle"}]}}
        res = run_profitability_ledger(None, None, cfg, skip_tools=True)
        row = _cost_rows(res)[0]
        assert row["inputs"]["valueAtRiskSource"] == "default"
        assert row["determined"] is False
        assert row["flagged"] is False

    def test_a_parameterised_trusted_set_still_flags(self):
        res = run_profitability_ledger(None, None, _UNDER_BUDGETED,
                                       skip_tools=True)
        row = _cost_rows(res)[0]
        assert row["determined"] is True
        assert row["flagged"] is True

    def test_an_optimistic_oracle_with_no_params_is_undetermined(self):
        # Third copy. The default $100k settled value against the default $500
        # bond flags by construction; the row must still SURFACE (unknown is
        # not clean), it must not claim a measurement.
        res = run_profitability_ledger(
            None, {"unusualPatterns": ["assertTruth / settleAssertion (UMA)"]},
            {}, skip_tools=True)
        row = next(e for e in res["entries"] if "optimistic-oracle" in e["assumption"])
        assert row["inputs"]["valueSettledSource"] == "default"
        assert row["determined"] is False
        assert row["flagged"] is False
        assert res["undeterminedCount"] >= 1

    def test_an_optimistic_oracle_with_a_configured_value_still_flags(self):
        res = run_profitability_ledger(
            None, None,
            {"economics": {"optimisticOracle": {
                "bondUsd": 500.0, "valueSettledUsd": 2_000_000.0}}},
            skip_tools=True)
        row = next(e for e in res["entries"] if "optimistic-oracle" in e["assumption"])
        assert row["determined"] is True
        assert row["flagged"] is True

    def test_a_bribery_row_off_a_default_treasury_is_undetermined(self):
        # Fourth copy. The vote-acquisition cost is priced from config; the
        # extractable value is the default.
        res = run_profitability_ledger(
            None, None,
            {"economics": {"governance": {
                "votesToQuorum": 1_000, "tokenPriceUsd": 1.0}}},
            skip_tools=True)
        row = _bribery_row(res)
        assert row["inputs"]["extractableValueSource"] == "default"
        assert row["determined"] is False
        assert row["flagged"] is False

    def test_notes_report_the_defaults_only_ledger_as_saying_nothing(self):
        res = run_profitability_ledger(_VALUE_FLOW, None, {}, skip_tools=True)
        assert "UNDETERMINED" in res["notes"]
        # "no rows flagged" would be a measured all-clear nobody performed.
        assert "no rows flagged among" not in res["notes"]


class TestAnUnavailableFlashLoanIsNotPriced:
    """#3760 — the direct-custody drain charged `value * feeBps` even when the
    scope's economics block declared `flashLoanAvailable: false`.

    Found on a live Arbitrum target whose operator had MEASURED that neither
    engine token is flash-borrowable: the row carried a $104.15 flash-loan fee
    out of a $104.16 attack cost, so a phantom cost was 99.99% of the cost
    side. It errs towards making an attack look more expensive, which is the
    direction that silently unflags a thin-margin exploit.
    """

    ECON = {"custodiedValueUsd": 1_000_000.0, "gasUnits": 200_000,
            "gasPriceGwei": 0.01, "ethPriceUsd": 3_000.0}

    def _row(self, **econ):
        res = run_profitability_ledger(
            _VALUE_FLOW, None, {"economics": {**self.ECON, **econ}},
            skip_tools=True)
        return res, res["entries"][0]

    def test_an_explicit_false_charges_no_flash_loan_fee(self):
        _, row = self._row(flashLoanAvailable=False)
        assert row["inputs"]["flashLoanFeeUsd"] == 0.0
        # Gas is then the whole cost side.
        assert row["attackCost"] == row["inputs"]["gasCostUsd"]

    def test_the_row_records_that_the_attack_is_self_funded(self):
        # A zero fee alone is ambiguous (a free flash loan reads the same), so
        # the funding route is on the row.
        _, row = self._row(flashLoanAvailable=False)
        assert row["inputs"]["capitalSource"] == "self-funded"

    def test_the_suppression_is_recorded_not_silent(self):
        res, _ = self._row(flashLoanAvailable=False)
        assert any("economics.flashLoanAvailable is false" in lim
                   for lim in res["coverageLimitations"])

    def test_a_string_false_is_honoured_too(self):
        # Hand-written scope blocks carry the string spellings.
        _, row = self._row(flashLoanAvailable="false")
        assert row["inputs"]["flashLoanFeeUsd"] == 0.0

    def test_an_absent_key_keeps_the_borrowed_capital_default(self):
        # Unknown is not "unavailable": an operator who never measured the
        # venue has said nothing, so the default path must not move.
        _, row = self._row()
        assert row["inputs"]["flashLoanFeeUsd"] == 1_000_000.0 * 9 / 1e4
        assert row["inputs"]["capitalSource"] == "flash-loan"

    def test_an_explicit_true_keeps_the_fee(self):
        _, row = self._row(flashLoanAvailable=True)
        assert row["inputs"]["flashLoanFeeUsd"] == 1_000_000.0 * 9 / 1e4
        assert row["inputs"]["capitalSource"] == "flash-loan"

    def test_an_unrecognised_value_is_unknown_not_unavailable(self):
        _, row = self._row(flashLoanAvailable="maybe")
        assert row["inputs"]["capitalSource"] == "flash-loan"

    def test_a_configured_fee_bps_still_applies_when_borrowing_is_possible(self):
        _, row = self._row(flashLoanFeeBps=50)
        assert row["inputs"]["flashLoanFeeUsd"] == 1_000_000.0 * 50 / 1e4


class TestGasPriceIsRoutedByTheTargetsChain:
    """`config` is scope.json, so the target's chain was always right here —
    and the ledger never looked. It fell back to `_DEFAULT_GAS_PRICE_GWEI`,
    an ETHEREUM base fee, on every chain. On a Base target (registry ~0.001
    gwei) that priced the direct-custody drain at 30 gwei, ~30000x over, and an
    overstated attack COST is the direction that hides findings: it shrinks
    `margin = profit - cost` until the row fails the safety factor and goes
    unflagged. Second copy of the same chain-blindness the sibling economics
    lane had already fixed for itself (economic_modeling, #3866).
    """

    _VALUE_FLOW = {
        "valueCustody": {"direct": [{"asset": "WETH", "site": "Vault.sol"}]}
    }

    def _row(self, scope: dict) -> dict:
        res = run_profitability_ledger(
            self._VALUE_FLOW, {}, scope, skip_tools=True,
        )
        return json.loads(json.dumps(res, default=lambda o: o.__dict__))["entries"][0]

    def test_an_l2_target_is_priced_at_l2_gas(self):
        row = self._row({"chains": [{"name": "base", "chainId": 8453}]})
        assert row["inputs"]["gasPriceGwei"] == 0.001
        assert row["inputs"]["gasPriceSource"] == "chain-registry"
        # 300_000 gas × 0.001 gwei × $3000 = $0.0009, not $27.
        assert row["inputs"]["gasCostUsd"] == 0.0

    def test_mainnet_is_unchanged(self):
        row = self._row({"chains": [{"name": "ethereum", "chainId": 1}]})
        assert row["inputs"]["gasPriceGwei"] == 30.0
        assert row["inputs"]["gasCostUsd"] == 27.0

    def test_an_undeclared_chain_keeps_the_documented_default(self):
        # No chain to route by is not a licence to invent one: the documented
        # mainnet placeholder still applies, and says so in its own name.
        row = self._row({})
        assert row["inputs"]["gasPriceGwei"] == 30.0
        assert row["inputs"]["gasPriceSource"] == "default"

    def test_a_configured_gas_price_still_outranks_the_registry(self):
        scope = {
            "chains": [{"name": "base", "chainId": 8453}],
            "economics": {"gasPriceGwei": 12.5},
        }
        row = self._row(scope)
        assert row["inputs"]["gasPriceGwei"] == 12.5
        assert row["inputs"]["gasPriceSource"] == "config"
