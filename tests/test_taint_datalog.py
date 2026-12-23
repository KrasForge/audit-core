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


class TestEveryProjectRootBuildsTheGraph:
    """`slither .` from the repo root is one compilation unit, and a staged
    multi-project engagement has none. The reported target held 26 independent
    Solidity projects under `contracts/`, each with its own remappings and its
    own vendored `@openzeppelin/`: the root run compiled nothing, the per-file
    fallback then spent its whole 60-file budget on the first trees in path
    order (35 of those 60 files were stock OpenZeppelin), and the graph never
    reached the `Vault` every sink named -- so all 20 sinks came back unmatched
    and the run reported UNDECIDED. Third copy of the #3729 single-root
    defect. (#3732)
    """

    def _tree(self, tmp_path: Path) -> Path:
        for name in ("ProjA", "ProjB"):
            root = tmp_path / "contracts" / name
            (root / "src").mkdir(parents=True)
            (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
        (tmp_path / "contracts" / "ProjA" / "src" / "A.sol").write_text(
            "pragma solidity 0.6.9;\ncontract Vault { uint256 totalAssets; "
            "function deposit(uint256 amount) external { totalAssets += amount; } }\n")
        (tmp_path / "contracts" / "ProjB" / "src" / "B.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Pool { uint256 totalShares; "
            "function withdraw(uint256 shares) external { totalShares -= shares; } }\n")
        vendored = tmp_path / "contracts" / "ProjB" / "@openzeppelin" / "contracts"
        vendored.mkdir(parents=True)
        for i in range(3):
            (vendored / f"Address{i}.sol").write_text(
                f"pragma solidity ^0.8.0;\nlibrary Address{i} {{}}\n")
        return tmp_path

    def _record(self, whole: dict[str, str]):
        """`slither .` prints `whole[<root name>]`; a named source prints B."""
        calls: list[tuple[str, list[str]]] = []

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            argv = [str(c) for c in cmd]
            calls.append((Path(str(cwd)).name, argv))
            named = [a for a in argv if a.endswith(".sol")]
            if named:
                return SimpleNamespace(
                    stdout=_TABLE_B if named[0].endswith("B.sol") else "",
                    stderr="", returncode=0)
            return SimpleNamespace(
                stdout=whole.get(Path(str(cwd)).name, ""), stderr="", returncode=0)
        return calls, _run

    def _graph(self, tmp_path: Path, whole: dict[str, str]):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        calls, runner = self._record(whole)
        with patch.object(mod, "run", side_effect=runner):
            graph = mod.slither_dependency_graph(self._tree(tmp_path))
        return graph, calls

    def test_each_root_gets_its_own_whole_project_run(self, tmp_path: Path):
        _, calls = self._graph(
            tmp_path, {"ProjA": _TABLE_A, "ProjB": _TABLE_B})
        project_runs = sorted(cwd for cwd, argv in calls if "." in argv)
        assert project_runs == ["ProjA", "ProjB"], calls

    def test_both_roots_reach_the_graph(self, tmp_path: Path):
        graph, _ = self._graph(
            tmp_path, {"ProjA": _TABLE_A, "ProjB": _TABLE_B})
        variables = {f.variable for f in graph.facts}
        assert {"Vault.totalAssets", "Pool.totalShares"} <= variables, graph.facts
        assert graph.note == "", graph.note

    def test_a_root_that_compiles_nothing_falls_back_within_itself(
        self, tmp_path: Path,
    ):
        graph, calls = self._graph(tmp_path, {"ProjA": _TABLE_A})
        # ProjA compiled as a project; ProjB did not, so its own sources were
        # analysed one by one -- from ProjB, not from the repo root.
        variables = {f.variable for f in graph.facts}
        assert {"Vault.totalAssets", "Pool.totalShares"} <= variables, graph.facts
        per_file = [(cwd, argv) for cwd, argv in calls
                    if any(a.endswith(".sol") for a in argv)]
        assert per_file and all(cwd == "ProjB" for cwd, _ in per_file), per_file
        assert "1 of 2 project root(s) compiled" in graph.note, graph.note

    def test_the_fallback_spends_its_budget_on_first_party_code_first(
        self, tmp_path: Path,
    ):
        _, calls = self._graph(tmp_path, {"ProjA": _TABLE_A})
        named = [a for _, argv in calls for a in argv if a.endswith(".sol")]
        assert named[0].endswith("B.sol"), named
        assert all("@openzeppelin" in n for n in named[1:]), named

    def test_a_single_root_repo_runs_once_and_is_unchanged(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        (tmp_path / "contracts").mkdir()
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "contracts" / "A.sol").write_text(
            "pragma solidity 0.6.9;\ncontract Vault { uint256 totalAssets; }\n")
        calls, runner = self._record({tmp_path.name: _TABLE_A})
        with patch.object(mod, "run", side_effect=runner):
            graph = mod.slither_dependency_graph(tmp_path)
        assert len(calls) == 1, calls
        assert graph.note == "", graph.note
        assert graph.facts


class TestARootThatWasNeverAnalysedIsNotClean:
    """#3776 — 8 of 11 project roots never reached the graph, and the artefact
    said ``status: "run"``, ``flowCount: 0``.

    On the reported Nx/pnpm monorepo a coverage-poisoned build cache killed the
    whole-project run on eight packages. The three that survived produced a
    551-node graph, three of the twenty sinks matched something inside them,
    and the run was therefore not "every sink unmatched" -- so it fell through
    to the clean branch and reported no flows. The coverage was recorded, in
    prose, in a `coverageLimitation` string no consumer reads. A zero-flow
    result is only a statement about the code that entered the graph.
    """

    def _scan(self, monkeypatch, tmp_path, flows, coverage):
        from audit_core.phases.p3_automated_triage import taint_datalog

        monkeypatch.setattr(
            taint_datalog, "run_taint_analysis",
            lambda *a, **k: {
                "tool": "slither (data-dependency)", "ran": True,
                "skippedReason": "", "flows": flows,
                "graphSize": 551, "graphSample": [],
                "unmatchedNames": {"sources": [], "sinks": ["Timestamp.records"]},
                "rootCoverage": coverage,
            },
        )
        return taint_datalog.run_taint_scan(
            tmp_path,
            sources=[("amount",)],
            sinks=[("Vault.feeReserves",), ("Timestamp.records",)],
            derive_default=False,
        )

    def test_zero_flows_over_partial_root_coverage_is_undecided(
        self, monkeypatch, tmp_path,
    ):
        scan = self._scan(monkeypatch, tmp_path, [], {
            "total": 11,
            "analysed": ["contracts/beacon-proxy", "contracts/bootstrap",
                         "contracts/deploy-toolkit"],
            "uncovered": ["contracts/package-b", "contracts/timestamp"],
        })
        assert scan.status == "skipped", scan.status
        assert "UNDECIDED" in scan.notes
        assert scan.skippedReason, "an undecided run must carry its reason"

    def test_it_names_the_roots_nothing_was_learned_about(
        self, monkeypatch, tmp_path,
    ):
        # Naming only the roots that WORKED left the ones that did not to be
        # inferred by subtraction from a list the artefact does not carry.
        scan = self._scan(monkeypatch, tmp_path, [], {
            "total": 11, "analysed": ["contracts/bootstrap"],
            "uncovered": ["contracts/package-b", "contracts/timestamp"],
        })
        assert "contracts/package-b" in scan.notes
        assert "contracts/timestamp" in scan.notes

    def test_full_root_coverage_with_no_flows_is_still_a_clean_run(
        self, monkeypatch, tmp_path,
    ):
        # The whole point of the distinction: analysed-and-clean must survive.
        scan = self._scan(monkeypatch, tmp_path, [], {
            "total": 2,
            "analysed": ["contracts/ProjA", "contracts/ProjB"],
            "uncovered": [],
        })
        assert scan.status == "run", scan.notes
        assert scan.flowCount == 0

    def test_a_flow_found_over_partial_coverage_still_counts(
        self, monkeypatch, tmp_path,
    ):
        # A found flow is a found flow however partial the graph; only the
        # EMPTY result is demoted.
        scan = self._scan(monkeypatch, tmp_path, [
            {"variable": "Vault.deposit:Vault.feeReserves",
             "sink": "sensitive", "path": []},
        ], {"total": 11, "analysed": ["contracts/bootstrap"],
            "uncovered": ["contracts/timestamp"]})
        assert scan.status == "run", scan.notes
        assert scan.flowCount == 1


class TestASolidityLessRootIsNotACoverageGap:
    """#3776 — a warning that fires on every run is a warning nobody reads.

    ``_find_solidity_project_roots`` keys off build config, so the Nx
    monorepo's ``api`` package — a ``hardhat.config.ts`` and zero ``.sol``
    files — counts as a project root. Reporting it as "never analysed" would
    make every taint run on that target UNDECIDED for a package with nothing
    in it to analyse.
    """

    def _tree(self, tmp_path: Path) -> Path:
        root = tmp_path / "contracts" / "ProjA"
        (root / "src").mkdir(parents=True)
        (root / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n")
        (root / "src" / "A.sol").write_text(
            "pragma solidity 0.6.9;\ncontract Vault { uint256 totalAssets; }\n")
        api = tmp_path / "api"
        api.mkdir()
        (api / "foundry.toml").write_text("[profile.default]\n")
        return tmp_path

    def test_the_note_stays_empty_when_every_solidity_root_was_covered(
        self, tmp_path: Path,
    ):
        # The Solidity-less root is blank, which used to route the run through
        # the "the graph is INCOMPLETE and nothing is known about " branch --
        # with an empty list after "about", and a `coverageLimitation` that
        # contradicted a fully covered run.
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            name = Path(str(cwd)).name
            return SimpleNamespace(
                stdout=_TABLE_A if name == "ProjA" else "",
                stderr="", returncode=0)

        with patch.object(mod, "run", side_effect=_run):
            graph = mod.slither_dependency_graph(self._tree(tmp_path))

        assert graph.note == "", graph.note

    def test_it_is_left_out_of_the_coverage_denominator(self, tmp_path: Path):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            name = Path(str(cwd)).name
            return SimpleNamespace(
                stdout=_TABLE_A if name == "ProjA" else "",
                stderr="", returncode=0)

        with patch.object(mod, "run", side_effect=_run):
            graph = mod.slither_dependency_graph(self._tree(tmp_path))

        assert "api" not in graph.roots, graph.roots
        assert graph.uncoveredRoots == (), graph.uncoveredRoots
        assert not graph.partial


class TestThePrinterPathRecoversFromAPoisonedCache:
    """#3776 — the retry existed on the ``--json`` path only.

    ``run_slither_json`` has dropped a poisoned build cache and retried once
    since #3474, so every detector call site recovered. This path shells
    slither for a PRINTER through plain ``run``, so it never had the retry: a
    root whose cache made crytic-compile die with ``InvalidCompilation`` was
    read as "the printer had nothing to say". Same run, same tree: ``slither``
    reported 9 of 9 roots analysed, ``taint_scan`` reported 3 of 11.
    """

    STALE = (
        "crytic_compile.platform.exceptions.InvalidCompilation: Unknown file: "
        "__NomicFoundationCoverage-1fe87c59-dedc-4831-8918-604bc223bbfa.sol"
    )

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir()
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        (tmp_path / "contracts" / "A.sol").write_text(
            "pragma solidity 0.6.9;\ncontract Vault { uint256 totalAssets; }\n")
        return tmp_path

    def test_the_root_is_retried_once_and_its_facts_are_kept(self, tmp_path):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        calls: list[list[str]] = []

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            calls.append([str(c) for c in cmd])
            if len(calls) == 1:
                return SimpleNamespace(
                    stdout="", stderr=self.STALE, returncode=1)
            return SimpleNamespace(stdout=_TABLE_A, stderr="", returncode=0)

        with patch.object(mod, "run", side_effect=_run):
            graph = mod.slither_dependency_graph(self._repo(tmp_path))

        assert len(calls) == 2, calls
        assert "--ignore-compile" not in calls[1]
        assert {f.variable for f in graph.facts} == {"Vault.totalAssets"}
        assert graph.note == "", graph.note

    def test_an_unrelated_failure_is_not_retried(self, tmp_path):
        from audit_core.phases.p3_automated_triage import taint_datalog as mod

        calls: list[list[str]] = []

        def _run(cmd, cwd=None, timeout=600, **kwargs):
            calls.append([str(c) for c in cmd])
            return SimpleNamespace(
                stdout="", stderr="slither: command not found", returncode=127)

        with patch.object(mod, "run", side_effect=_run):
            mod.slither_dependency_graph(self._repo(tmp_path))

        project_runs = [c for c in calls if "." in c]
        assert len(project_runs) == 1, calls


class TestNotesSeparateReachedSinksFromUnmatchedOnes:
    """#3775 — the artefact presented the UNMATCHED sinks as the reached ones.

    ``taint.json`` read ``"18 source-to-sink flow(s); sinks
    ['FastPriceFeed.prices', 'LiquidCro.totalCroToBridge', …] matched no
    variable"``: a flow count and a list of sink names joined by a semicolon,
    where the list is the half that matched NOTHING. Two phase leads read that
    list as the sinks the taint reached and drew opposite conclusions about
    coverage from it.
    """

    def _scan(self, monkeypatch, tmp_path, flows, unmatched_sinks):
        from audit_core.phases.p3_automated_triage import taint_datalog

        monkeypatch.setattr(
            taint_datalog, "run_taint_analysis",
            lambda *a, **k: {
                "tool": "slither (data-dependency)", "ran": True,
                "skippedReason": "", "flows": flows,
                "graphSize": 1680, "graphSample": [],
                "unmatchedNames": {"sources": [], "sinks": unmatched_sinks},
            },
        )
        return taint_datalog.run_taint_scan(
            tmp_path,
            sources=[("amount",)],
            sinks=[("Vault.feeReserves",), *[(s,) for s in unmatched_sinks]],
            derive_default=False,
        )

    def test_the_reached_sinks_are_named_and_are_the_variables(
        self, monkeypatch, tmp_path,
    ):
        # `row.sink` is the datalog LABEL ("sensitive"); the reached node is
        # `row.variable`, and its `Contract.stateVar` tail is the form the
        # spec's sinks are written in.
        scan = self._scan(monkeypatch, tmp_path, [
            {"variable": "Vault._collectSwapFees:Vault.feeReserves",
             "sink": "sensitive", "path": []},
        ], ["FastPriceFeed.prices"])
        assert "reaching sink(s) ['Vault.feeReserves']" in scan.notes
        assert "'sensitive'" not in scan.notes

    def test_the_unmatched_sinks_are_marked_as_not_reached(
        self, monkeypatch, tmp_path,
    ):
        scan = self._scan(monkeypatch, tmp_path, [
            {"variable": "Vault._collectSwapFees:Vault.feeReserves",
             "sink": "sensitive", "path": []},
        ], ["FastPriceFeed.prices"])
        reached = scan.notes.index("reaching sink(s)")
        separately = scan.notes.index("SEPARATELY, and NOT among the sink(s)")
        assert reached < separately
        # The unmatched name appears only AFTER the disclaimer.
        assert scan.notes.index("FastPriceFeed.prices") > separately
