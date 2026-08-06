"""The p10 producer that finally drives `logic/monitor_placement` (#3367 / #2092).

The solver itself is covered by `tests/test_monitor_placement.py`; this covers
the orchestrator that assembles its two inputs from real artefacts, which is the
half that did not exist. Which monitors to run stayed a hand pick and the
unwatched set was never written down.

The property that carries this module is the uncovered split: "no monitor names
this flow" and "a monitor covers it but the budget did not reach it" call for
opposite actions, and merging them into one silent absence is what made the
manual pick unauditable.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p10_monitoring.monitor_placement import (
    DEFAULT_COST,
    build_monitor_placement,
    monitor_cost,
    run_monitor_placement,
    value_flows,
)

VALUE_FLOW = {
    "valueCustody": {"ledgers": ["balances", "totalShares"],
                     "custodiedAssets": ["WETH"]},
    "feeExtractionPoints": ["protocolFee"],
    "oracleRisks": {"feeds": [{"feed": "ETH/USD"}]},
}
MONITORING = {"monitoringPlan": {"monitors": [
    {"id": "M-1", "type": "value-movement",
     "trigger": "large WETH transfer out of balances"},
    {"id": "M-2", "type": "invariant",
     "trigger": "totalShares consistency checked each block"},
    {"id": "M-3", "type": "failed-tx", "trigger": "protocolFee call reverts"},
]}}
PATTERNS = {"patterns": [
    {"id": "P-1", "name": "oracle drift", "type": "oracle-deviation",
     "description": "ETH/USD moves more than 2% between blocks"},
]}


class TestFlows:
    def test_flows_come_from_where_value_rests_moves_and_is_priced(self) -> None:
        assert value_flows(VALUE_FLOW) == [
            "balances", "totalShares", "WETH", "protocolFee", "ETH/USD",
        ]

    def test_no_value_flow_is_a_skip_not_an_empty_plan(self) -> None:
        absent = build_monitor_placement(None)
        assert absent.status == "skipped"
        assert "Run value-flow-scan" in absent.skippedReason

        empty = build_monitor_placement({"valueCustody": {}})
        assert empty.status == "skipped"
        assert "UNKNOWN" in empty.skippedReason


class TestCost:
    def test_an_event_watcher_is_cheaper_than_a_per_block_read(self) -> None:
        cheap, _ = monitor_cost({"type": "failed-tx"})
        dear, _ = monitor_cost({"type": "invariant"})
        assert cheap < dear

    def test_an_unknown_type_is_priced_at_the_top_tier_not_the_bottom(self) -> None:
        # Under-pricing an unknown monitor buys it a place the budget cannot
        # actually afford, which is the failure that matters here.
        cost, basis = monitor_cost({"type": "something-new"})
        assert cost == DEFAULT_COST
        assert "most expensive tier" in basis

    def test_cost_never_claims_to_be_measured(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, MONITORING, budget=10)
        assert all(c.costMeasured is False for c in r.chosen)
        assert "not measured" in r.notes


class TestPlacement:
    def test_a_tight_budget_buys_the_cheap_broad_monitors_first(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, MONITORING, budget=4)
        assert r.status == "run"
        assert r.spent <= 4
        assert [c.id for c in r.chosen] == ["M-1", "M-3"]

    def test_a_generous_budget_reaches_the_expensive_one(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, MONITORING, PATTERNS, budget=20)
        assert {c.id for c in r.chosen} >= {"M-1", "M-2", "M-3", "P-1"}
        assert r.fullCoverage

    def test_patterns_are_candidates_beside_the_plan(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, None, PATTERNS, budget=10)
        assert [c.source for c in r.chosen] == ["monitor-patterns"]

    def test_no_proposed_monitor_is_a_skip_with_the_command_to_run(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, None, None)
        assert r.status == "skipped"
        assert "monitor-scaffold" in r.skippedReason


class TestUncoveredSplit:
    def test_a_budget_gap_and_a_monitor_gap_read_differently(self) -> None:
        r = build_monitor_placement(VALUE_FLOW, MONITORING, budget=4)
        by_flow = {u.flow: u for u in r.uncovered}
        # totalShares has a monitor (M-2) the budget could not reach.
        assert "budget did not reach" in by_flow["totalShares"].reason
        assert by_flow["totalShares"].coveredBy == ["M-2"]
        # ETH/USD has no monitor at all in this plan.
        assert "no proposed monitor names" in by_flow["ETH/USD"].reason
        assert by_flow["ETH/USD"].coveredBy == []

    def test_an_unnamed_flow_is_uncovered_rather_than_assumed_watched(self) -> None:
        vague = {"monitoringPlan": {"monitors": [
            {"id": "M-9", "type": "invariant", "trigger": "watch everything"}]}}
        r = build_monitor_placement(VALUE_FLOW, vague, budget=99)
        assert not r.fullCoverage
        assert len(r.uncovered) == len(r.flows)


class TestShell:
    def test_it_writes_the_artifact(self, tmp_path: Path) -> None:
        run_monitor_placement(VALUE_FLOW, MONITORING, output_dir=tmp_path)
        assert (tmp_path / "monitor-placement.json").is_file()

    def test_malformed_input_does_not_crash(self) -> None:
        for bad in (None, {}, {"valueCustody": "nope"}, {"feeExtractionPoints": [1, 2]}):
            assert build_monitor_placement(bad).status == "skipped"
        assert build_monitor_placement(
            VALUE_FLOW, {"monitoringPlan": "nope"}).status == "skipped"
        assert build_monitor_placement(
            VALUE_FLOW, MONITORING, {"patterns": [None]}).status == "run"
