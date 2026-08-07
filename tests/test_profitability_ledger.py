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
