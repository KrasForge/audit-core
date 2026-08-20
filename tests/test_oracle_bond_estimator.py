"""Tests for the optimistic-oracle bond-vs-profit estimator (taxonomy 4.16, #1624).

A consumer of the Phase 6.3 profitability-ledger engine (#1618): one estimator
appended to ``DEFAULT_ESTIMATORS``. The core inequality is *dispute bond vs the
value a false assertion settles* — a bad case (bond ≪ settled value) must flag,
a safe case (bond ≥ settled value + safety factor) must not.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import LedgerEntry
from audit_core.phases.p6_exploit_development.profitability_ledger import (
    DEFAULT_ESTIMATORS,
    EstimatorContext,
    LedgerEstimator,
    OptimisticOracleBondEstimator,
    run_profitability_ledger,
)

# A bad optimistic-oracle integration: a $500 bond gates a $2M position.
_BAD_CONFIG = {
    "economics": {
        "optimisticOracle": {
            "bondUsd": 500.0,
            "livenessSeconds": 7_200,
            "valueSettledUsd": 2_000_000.0,
        }
    }
}
# A safe integration: the bond exceeds the value the assertion settles.
_SAFE_CONFIG = {
    "economics": {
        "optimisticOracle": {
            "bondUsd": 250_000.0,
            "livenessSeconds": 7_200,
            "valueSettledUsd": 50_000.0,
        }
    }
}
# The surface can also be detected from the fingerprint (no explicit params).
_FINGERPRINT_UMA = {"integrations": ["UMA OptimisticOracleV3 (assertTruth)"]}


def _oo_row(res: dict) -> dict:
    rows = [
        e for e in res["entries"]
        if "optimistic-oracle" in e["assumption"]
    ]
    assert rows, "estimator produced no optimistic-oracle row"
    return rows[0]


def test_bad_bond_flags_offline():
    res = run_profitability_ledger(None, None, _BAD_CONFIG, skip_tools=True)
    row = _oo_row(res)
    assert row["attackProfit"] == 2_000_000.0
    # cost is the bond plus a small opportunity-cost term; far below profit.
    assert row["attackCost"] >= 500.0
    assert row["margin"] == round(row["attackProfit"] - row["attackCost"], 2)
    assert row["flagged"] is True
    assert row["confidence"] == "medium"  # config-sourced, not on-chain
    assert row["inputs"]["bondSource"] == "config"
    assert "optimistic-oracle-bond" in res["estimatorsRun"]


def test_safe_bond_does_not_flag_offline():
    res = run_profitability_ledger(None, None, _SAFE_CONFIG, skip_tools=True)
    row = _oo_row(res)
    assert row["attackProfit"] == 50_000.0
    assert row["attackCost"] >= 250_000.0
    assert row["flagged"] is False
    assert res["flaggedCount"] == 0


def test_no_oracle_surface_yields_no_row():
    # No optimisticOracle config, no fingerprint/value-flow markers → estimator
    # is not applicable and stays silent (does not fabricate a clean row).
    res = run_profitability_ledger({}, {}, {"economics": {}}, skip_tools=True)
    assert not [
        e for e in res["entries"] if "optimistic-oracle" in e["assumption"]
    ]
    assert "optimistic-oracle-bond" in res["estimatorsRun"]


def test_surface_detected_from_fingerprint_degrades_to_default():
    # Detected from the fingerprint with no params → a default parametric row at
    # low confidence. It must not read as "clean": an unknown bond is unknown.
    #
    # This asserted `flagged is True` when it was written (#1624, 2026-07), and
    # that was the only way to say "unknown" while the ledger had two states.
    # `LedgerEntry.determined` (#3690, a month later) added the third, and a row
    # whose bond AND settled value are both this module's documented defaults
    # would flag on those constants alone -- $100,000 settled against a $500
    # bond, on every target with an OO surface and no params. So the row now
    # says UNDETERMINED, which is the same claim ("not clean") without the
    # fabricated measurement, and it is still counted and still surfaced.
    # (#3771)
    res = run_profitability_ledger(None, _FINGERPRINT_UMA, None, skip_tools=True)
    row = _oo_row(res)
    assert row["confidence"] == "low"
    assert row["inputs"]["bondSource"] == "default"
    assert row["inputs"]["valueSettledSource"] == "default"
    assert row["determined"] is False
    assert row["flagged"] is False
    # Not clean: the row exists, it is counted as unpriced, and `notes` says so.
    assert res["undeterminedCount"] >= 1
    assert "UNDETERMINED" in res["notes"]
    assert any(
        "no economics.optimisticOracle params" in lim
        for lim in res["coverageLimitations"]
    )


def test_short_liveness_recorded_as_griefable():
    cfg = {
        "economics": {
            "optimisticOracle": {
                "bondUsd": 500.0,
                "livenessSeconds": 60,  # far below the griefable threshold
                "valueSettledUsd": 1_000_000.0,
            }
        }
    }
    res = run_profitability_ledger(None, None, cfg, skip_tools=True)
    row = _oo_row(res)
    assert row["inputs"]["livenessGriefable"] is True
    assert any("griefable threshold" in lim for lim in res["coverageLimitations"])


def test_safety_factor_tightens_flag():
    # bond 40k vs value 50k: flagged at factor 1.0, not at 2.0.
    cfg = {
        "economics": {
            "optimisticOracle": {"bondUsd": 40_000.0, "valueSettledUsd": 50_000.0}
        }
    }
    res1 = run_profitability_ledger(None, None, cfg, skip_tools=True, safety_factor=1.0)
    assert _oo_row(res1)["flagged"] is True
    res2 = run_profitability_ledger(None, None, cfg, skip_tools=True, safety_factor=2.0)
    assert _oo_row(res2)["flagged"] is False


def test_estimator_registered_and_conforms():
    ests = [e for e in DEFAULT_ESTIMATORS if isinstance(e, OptimisticOracleBondEstimator)]
    assert len(ests) == 1
    est = ests[0]
    assert isinstance(est, LedgerEstimator)  # runtime-checkable Protocol
    assert est.name == "optimistic-oracle-bond"


def test_estimator_returns_ledger_entries():
    est = OptimisticOracleBondEstimator()
    ctx = EstimatorContext(
        repo=Path("."),
        config=_BAD_CONFIG,
        skip_tools=True,
    )
    rows = est.estimate(ctx)
    assert rows and all(isinstance(r, LedgerEntry) for r in rows)
