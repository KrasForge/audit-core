"""Tests for the Datalog taint / dataflow pilot (#1988)."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import DfgFact
from audit_core.phases.p3_automated_triage.taint_datalog import (
    assign_facts_from_dfg,
    run_taint_analysis,
    taint_flows,
)


def test_local_flow_reaches_sink() -> None:
    flows = taint_flows({
        "source": [("userInput",)],
        "assign": [("amount", "userInput")],
        "sink": [("amount", "external-call")],
    })
    assert len(flows) == 1
    assert flows[0].variable == "amount"
    assert flows[0].sink == "external-call"


def test_transitive_local_flow() -> None:
    flows = taint_flows({
        "source": [("a",)],
        "assign": [("b", "a"), ("c", "b"), ("d", "c")],
        "sink": [("d", "transfer")],
    })
    assert [f.variable for f in flows] == ["d"]


def test_interprocedural_flow_through_call_boundary() -> None:
    # tainted `x` is passed as arg 0 to `helper`, whose param 0 is `p`, which is
    # then assigned to `y` and reaches a sink — reachability crosses the boundary.
    flows = taint_flows({
        "source": [("x",)],
        "passes_to": [("x", 0, "helper")],
        "param_of": [("helper", 0, "p")],
        "assign": [("y", "p")],
        "sink": [("y", "delegatecall")],
    })
    assert len(flows) == 1
    assert flows[0].variable == "y"
    assert flows[0].sink == "delegatecall"
    # The provenance path names the inter-procedural facts.
    joined = " ".join(flows[0].path)
    assert "passes_to" in joined
    assert "param_of" in joined
    assert "source" in joined


def test_untainted_value_not_flagged() -> None:
    flows = taint_flows({
        "source": [("a",)],
        "assign": [("b", "a")],
        "sink": [("c", "transfer")],  # c is not tainted
    })
    assert flows == []


def test_assign_facts_from_dfg() -> None:
    dfg = [
        DfgFact(contract="Vault", function="withdraw", variable="amount",
                dependsOn=["userShares", "totalAssets"]),
    ]
    rows = set(assign_facts_from_dfg(dfg))
    assert ("Vault.withdraw:amount", "Vault.withdraw:userShares") in rows
    assert ("Vault.withdraw:amount", "Vault.withdraw:totalAssets") in rows


def test_dfg_derived_facts_drive_taint() -> None:
    dfg = [DfgFact(contract="V", function="f", variable="out", dependsOn=["arg"])]
    flows = taint_flows({
        "source": [("V.f:arg",)],
        "assign": assign_facts_from_dfg(dfg),
        "sink": [("V.f:out", "send")],
    })
    assert [f.variable for f in flows] == ["V.f:out"]


def test_run_taint_analysis_degrades_without_slither(tmp_path: Path) -> None:
    res = run_taint_analysis(tmp_path, skip_tools=True)
    assert res["ran"] is False
    assert res["skippedReason"]
    assert res["flows"] == []
