"""Tests for the Phase 6.3 profitability-ledger engine (#1618)."""

from __future__ import annotations

import json

from audit_core.models import LedgerEntry
from audit_core.phases.p6_exploit_development.profitability_ledger import (
    DEFAULT_ESTIMATORS,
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
    assert res["entries"] == []
    assert res["estimatorsRun"] == ["direct-custody-drain"]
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
