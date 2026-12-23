"""Tests for the Datalog taint / dataflow pilot (#1988)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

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
        # "slither compiled 0 contracts" named only one of the two ways the
        # printer yields nothing; a tree of flat sources with incompatible
        # pragmas is the other, and it is not a scope problem either. (#3701)
        assert "no data-dependency table" in note
        assert "NOT a naming problem" in note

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


# ── #3648: the inter-procedural rule had an empty premise on every real run ──

_LEDGER = """
pragma solidity ^0.8.0;
contract Staking {
    uint128 public totalGlobalShares;
    uint128 public globalExchangeRate;

    function _tokensToShares(uint128 amount, uint128 rate)
        internal pure returns (uint128)
    {
        return amount / rate;
    }

    function stake(uint128 amount) external {
        uint128 globalSharesToAdd = _tokensToShares(amount, globalExchangeRate);
        totalGlobalShares += globalSharesToAdd;
    }
}
"""


def test_the_call_facts_are_actually_extracted():
    """`passes_to` and `param_of` were listed in `_FACT_PREDS` and accepted by
    `taint_flows`, so hand-authored test facts could exercise the rule — and
    nothing in the tree derived them from a real target. The third rule of
    `taint.dl` had an empty premise on every invocation the CLI or the MCP tool
    could make. (#3648)"""
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        call_facts_from_sources,
    )

    facts = call_facts_from_sources([("S.sol", _LEDGER)])
    assert ("Staking.stake:amount", "0", "Staking._tokensToShares") in \
        facts["passes_to"]
    assert ("Staking._tokensToShares", "0", "Staking._tokensToShares:amount") in \
        facts["param_of"]
    assert ("Staking.stake:globalSharesToAdd", "Staking._tokensToShares") in \
        facts["returns_to"]


def test_taint_crosses_the_call_and_comes_back():
    """`amount` -> `_tokensToShares` -> return -> `globalSharesToAdd` ->
    `totalGlobalShares`. `assign` edges exist on both sides of the call and are
    scoped `Contract.function:` on BOTH sides, so they cannot join across it —
    which is why the pass said nothing about the one state variable the whole
    protocol's accounting rests on. (#3648)"""
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        call_facts_from_sources,
        taint_flows,
    )

    facts = dict(call_facts_from_sources([("S.sol", _LEDGER)]))
    facts["source"] = [("Staking.stake:amount",)]
    facts["assign"] = [
        ("Staking.stake:totalGlobalShares", "Staking.stake:globalSharesToAdd"),
    ]
    facts["sink"] = [("Staking.stake:totalGlobalShares", "state-write")]
    flows = taint_flows(facts)
    assert [f.variable for f in flows] == ["Staking.stake:totalGlobalShares"]


def test_a_composite_argument_is_not_guessed_at():
    """The argument-position join needs ONE variable. Picking a sub-term of
    `a + b` would be an invention, and taint invents nothing."""
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        call_facts_from_sources,
    )

    src = """
    pragma solidity ^0.8.0;
    contract C {
        function g(uint256 x) internal pure returns (uint256) { return x; }
        function f(uint256 a, uint256 b) external pure returns (uint256) {
            return g(a + b);
        }
    }
    """
    assert call_facts_from_sources([("C.sol", src)])["passes_to"] == []


def test_an_external_member_call_is_not_a_local_callee():
    """`token.transfer(to, amt)` has no body here, so naming its parameters
    would be a fact about a contract that is not in scope."""
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        call_facts_from_sources,
    )

    src = """
    pragma solidity ^0.8.0;
    interface IERC20 { function transfer(address, uint256) external; }
    contract C {
        IERC20 t;
        function f(address to, uint256 amt) external {
            t.transfer(to, amt);
        }
    }
    """
    assert call_facts_from_sources([("C.sol", src)])["passes_to"] == []


def test_malformed_sources_degrade_to_empty_facts():
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        call_facts_from_sources,
    )

    for junk in ("", "contract A {", "function f() { g(", "\x00\x01"):
        facts = call_facts_from_sources([("T.sol", junk)])
        assert facts == {"param_of": [], "passes_to": [], "returns_to": []} or all(
            isinstance(v, list) for v in facts.values())


# ── one `slither .` is not the only compilation unit (#3701) ────────────────

_TABLE_A = """INFO:Printers:
Contract Vault
+---------------------+---------------------+
| Variable            | Dependencies        |
+---------------------+---------------------+
| Vault.totalAssets   | ['Vault.totalAssets'] |
+---------------------+---------------------+

Function deposit(uint256)
+-------------------+---------------+
| Variable          | Dependencies  |
+-------------------+---------------+
| amount            | []            |
| Vault.totalAssets | ['amount']    |
+-------------------+---------------+
"""

_TABLE_B = """INFO:Printers:
Function withdraw(uint256)
+-------------------+---------------+
| Variable          | Dependencies  |
+-------------------+---------------+
| shares            | []            |
| Pool.totalShares  | ['shares']    |
+-------------------+---------------+
"""


class TestAnEmptyWholeProjectGraphFallsBackToPerFile:
    """`slither .` needs a build system OR one compatible pragma across the
    tree. A flat folder mixing 0.6.9, 0.6.11 and ^0.8 has neither, so the
    data-dependency printer emitted NOTHING, every state-variable sink was
    unmatched, and the run blamed the caller's naming convention. Per source
    file the same code path recovered an 811-node graph and 14 flows. (#3701)
    """

    def _tree(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "A.sol").write_text(
            "pragma solidity 0.6.9;\ncontract Vault "
            "{ uint256 totalAssets; function deposit(uint256 amount) external "
            "{ totalAssets += amount; } }\n")
        (tmp_path / "contracts" / "B.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Pool "
            "{ uint256 totalShares; function withdraw(uint256 shares) external "
            "{ totalShares -= shares; } }\n")
        return tmp_path

    def _stub(self, whole: str):
        """`slither .` prints *whole*; a named source prints its own table."""
        def _run(cmd, cwd=None, timeout=600, **kwargs):
            named = [str(c) for c in cmd if str(c).endswith(".sol")]
            out = whole
            if named:
                out = _TABLE_A if named[0].endswith("A.sol") else _TABLE_B
            return SimpleNamespace(stdout=out, stderr="", returncode=0)
        return _run

    def _analyse(self, tmp_path: Path, whole: str, **kw):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        with patch.object(mod, "run", side_effect=self._stub(whole)), \
                patch.object(mod, "which", return_value="/usr/bin/slither"):
            return mod.run_taint_analysis(self._tree(tmp_path), **kw)

    def test_the_graph_is_unioned_from_the_individual_sources(
        self, tmp_path: Path,
    ):
        res = self._analyse(
            tmp_path, "INFO:Slither:. analyzed (0 contracts)\n",
            sources=[("amount",), ("shares",)],
            sinks=[("Vault.totalAssets", "state-write"),
                   ("Pool.totalShares", "state-write")])
        assert res["graphSize"] > 0, "the fallback recovered no graph"
        assert not res.get("unmatchedNames"), res.get("unmatchedNames")
        assert {f["variable"].split(":")[1] for f in res["flows"]} == {
            "Vault.totalAssets", "Pool.totalShares"}

    def test_the_fallback_is_named_in_the_artefact(self, tmp_path: Path):
        res = self._analyse(
            tmp_path, "INFO:Slither:. analyzed (0 contracts)\n",
            sources=[("amount",)],
            sinks=[("Vault.totalAssets", "state-write")])
        assert "analysed individually" in res["graphSource"]
        assert "analysed individually" in res["coverageLimitation"]

    def test_a_working_whole_project_run_never_pays_for_the_fallback(
        self, tmp_path: Path,
    ):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        calls: list[list[str]] = []

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            calls.append([str(c) for c in cmd])
            return SimpleNamespace(stdout=_TABLE_A, stderr="", returncode=0)

        with patch.object(mod, "run", side_effect=_run), \
                patch.object(mod, "which", return_value="/usr/bin/slither"):
            res = mod.run_taint_analysis(
                self._tree(tmp_path), sources=[("amount",)],
                sinks=[("Vault.totalAssets", "state-write")])
        assert res["graphSource"].startswith("slither . --print data-dependency")
        assert not [c for c in calls if any(x.endswith(".sol") for x in c)]


class TestAnEmptyGraphIsNotBlamedOnTheCallersNaming:
    """`graphSize` existed for exactly this branch (#3516) and could not fire:
    it counted the AST-derived `param_of` names too, and those need no
    compiler, so an EMPTY Slither graph still measured in the hundreds. (#3701)
    """

    def test_the_graph_size_counts_the_dependency_graph_alone(
        self, tmp_path: Path,
    ):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "A.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract V { uint256 s; "
            "function f(uint256 amount) external { } }\n")

        def _nothing(cmd, cwd=None, timeout=600, **kwargs):
            return SimpleNamespace(
                stdout="INFO:Slither:. analyzed (0 contracts)\n",
                stderr="", returncode=0)

        with patch.object(mod, "run", side_effect=_nothing), \
                patch.object(mod, "which", return_value="/usr/bin/slither"):
            res = mod.run_taint_analysis(
                tmp_path, sources=[("amount",)], sinks=[("V.s", "state-write")])

        # `param_of` supplies `V.f:amount` with no compiler at all, and that is
        # what used to make the empty graph look populated.
        assert res["interproceduralFacts"]["paramOf"] > 0
        assert res["graphSize"] == 0
        assert res["graphSample"] == []

    def test_the_message_stops_blaming_the_convention(self):
        from audit_core.phases.p3_automated_triage.taint_datalog import (
            unmatched_name_note,
        )

        note = unmatched_name_note([], ["V.s"], 0, [])
        assert "NOT a naming problem" in note
        assert "must be bare" not in note

    def test_a_populated_graph_still_gets_the_convention(self):
        from audit_core.phases.p3_automated_triage.taint_datalog import (
            unmatched_name_note,
        )

        note = unmatched_name_note([], ["V.typo"], 12, ["V.f:amount"])
        assert "TWO naming forms" in note
        assert "V.f:amount" in note


class TestTheGraphEvidenceReachesTheArtefact:
    """A caller cannot tell a naming mistake from an empty graph without the
    three fields `run_taint_analysis` computes — and `run_taint_scan` dropped
    all three on the floor, so `taint.json` carried the accusation without the
    evidence. (#3701)"""

    def test_taint_scan_keeps_the_graph_evidence(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        raw = {
            "tool": "slither (data-dependency)", "ran": True,
            "skippedReason": "", "flows": [],
            "graphSize": 0, "graphSample": [], "graphSource": "per-file union",
            "unmatchedNames": {"sources": [], "sinks": ["V.s"]},
            "coverageLimitation": "the graph is EMPTY",
        }
        with patch.object(mod, "run_taint_analysis", return_value=raw):
            scan = mod.run_taint_scan(
                tmp_path, sinks=[("V.s", "state-write")], derive_default=False)

        assert scan.graphSize == 0
        assert scan.graphSource == "per-file union"
        assert scan.unmatchedNames == {"sources": [], "sinks": ["V.s"]}
        assert scan.coverageLimitation == "the graph is EMPTY"


def test_the_convention_no_longer_denies_a_form_it_emits() -> None:
    """The text asserted "There is no `Contract.function:var` form" while its
    own graph sample was full of them, and `_expand_against_graph` matches one
    exactly when supplied. (#3701)"""
    from audit_core.phases.p3_automated_triage.taint_datalog import (
        _expand_against_graph,
    )
    from audit_core.phases.p3_automated_triage.taint_default_spec import (
        SPEC_CONVENTION,
    )

    assert "There is no `Contract.function:var` form" not in SPEC_CONVENTION
    facts, unmatched = _expand_against_graph(
        [("V.f:amount",)], {"V.f:amount", "V.f:V.s"})
    assert facts == [("V.f:amount",)] and not unmatched
