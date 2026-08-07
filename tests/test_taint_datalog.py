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


# ── an empty graph is not a naming problem (#3516) ─────────────────────────

class TestTheDiagnosisBranchesOnTheGraph:
    """The calling convention here is strict and easy to get wrong, which makes
    a convention-blaming message extremely credible -- and it is exactly what an
    operator acts on. On a run where slither compiled 0 contracts they rewrite
    correct arguments, try both forms, and still get UNDECIDED."""

    def _note(self, graph_size, sample=()):
        from audit_core.phases.p3_automated_triage.taint_datalog import (
            unmatched_name_note,
        )
        return unmatched_name_note(
            ["a"], ["Swivel.filled"], graph_size, list(sample))

    def test_an_empty_graph_names_the_empty_graph(self):
        note = self._note(0)
        assert "dependency graph is EMPTY" in note
        assert "compiled 0 contracts" in note
        assert "not a naming problem" in note

    def test_an_empty_graph_does_not_blame_the_convention(self):
        assert "must be bare" not in self._note(0)

    def test_a_populated_graph_keeps_the_convention_message(self):
        assert "must be bare" in self._note(12, ["Swivel.fills", "a", "m"])

    def test_a_populated_graph_lists_names_it_does_contain(self):
        # Showing the available names turns a guess into a lookup.
        assert "Swivel.fills" in self._note(12, ["Swivel.fills", "a", "m"])

    def test_an_absent_graph_size_falls_back_to_the_convention(self):
        assert "must be bare" in self._note(None)

    def test_nothing_unmatched_says_nothing(self):
        from audit_core.phases.p3_automated_triage.taint_datalog import (
            unmatched_name_note,
        )
        assert unmatched_name_note([], [], 0) == ""
