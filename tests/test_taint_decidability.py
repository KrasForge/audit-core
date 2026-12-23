"""`taint_scan` could never decide anything (issue #3301).

Three independent defects stacked, and each alone was enough to make the pass
vacuous:

1. **The dependency graph was always empty.**
   ``parse_slither_data_dependency`` only understood an arrow form
   (``varA (uint256) -> [ varB ]``) and required ``Function`` to be *indented*.
   Slither actually prints an ASCII table with the headers at column 0, so on a
   real target 13.6 MB of output parsed to **zero** facts. No test fed the
   function, so nothing caught it.
2. **Neither entrypoint exposed sources/sinks.** ``run_taint_scan`` accepted them
   from the start; the CLI and MCP tool both dropped them, so the reachability
   join had nothing to join.
3. **Unqualified names could not match.** ``assign_facts_from_dfg`` qualifies
   variables as ``Contract.function:var``; a caller supplies ``amount``. Feeding
   the bare name in produced ``taint("amount")``, joining with nothing — so even
   a correct spec yielded ``flows: 0``.

And an empty result had to stop reading as a clean one.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.graph_analysis import (
    parse_slither_data_dependency,
)
from audit_core.phases.p3_automated_triage.taint_datalog import (
    DEFAULT_SINK_LABEL,
    TaintSpecError,
    _expand_against_graph,
    assign_facts_from_dfg,
    normalise_taint_spec,
    run_taint_scan,
    taint_flows,
)

# Verbatim shape of `slither . --print data-dependency`.
SLITHER_TABLE = """INFO:Printers:
Contract AssetManager
+---------------+--------------------------------------+
| Variable      | Dependencies                         |
+---------------+--------------------------------------+
| _assetManager | ['_assetManager', 'newAssetManager'] |
+---------------+--------------------------------------+

Function setAssetManager(address)
+----------------------------+---------------------+
| Variable                   | Dependencies        |
+----------------------------+---------------------+
| newAssetManager            | []                  |
|                            | []                  |
| AssetManager._assetManager | ['newAssetManager'] |
+----------------------------+---------------------+
"""


class TestSlitherTableParsing:
    def test_the_real_table_format_yields_facts(self) -> None:
        facts = parse_slither_data_dependency(SLITHER_TABLE)
        assert facts, "the table format must parse — it is what slither emits"
        got = {(f.contract, f.function, f.variable, tuple(f.dependsOn)) for f in facts}
        assert got == {
            ("AssetManager", "", "_assetManager",
             ("_assetManager", "newAssetManager")),
            ("AssetManager", "setAssetManager", "AssetManager._assetManager",
             ("newAssetManager",)),
        }

    def test_function_header_at_column_zero_is_recognised(self) -> None:
        """The regex required indentation; slither does not indent it."""
        facts = parse_slither_data_dependency(SLITHER_TABLE)
        assert any(f.function == "setAssetManager" for f in facts)

    def test_header_row_is_not_a_fact(self) -> None:
        assert not [
            f for f in parse_slither_data_dependency(SLITHER_TABLE)
            if f.variable.lower() == "variable"
        ]

    def test_blank_variable_and_empty_deps_are_skipped(self) -> None:
        """`|  | [] |` is an unnamed temporary, not a dependency edge."""
        facts = parse_slither_data_dependency(SLITHER_TABLE)
        assert all(f.variable and f.dependsOn for f in facts)

    def test_the_arrow_format_still_parses(self) -> None:
        """Kept for other slither versions and hand-authored fixtures."""
        text = (
            "Contract V\n"
            "\tFunction f(uint256)\n"
            "\t\tamount (uint256) -> [ x, y ]\n"
        )
        [f] = parse_slither_data_dependency(text)
        assert (f.contract, f.function, f.variable) == ("V", "f", "amount")
        assert f.dependsOn == ["x", "y"]

    def test_double_quoted_deps_parse(self) -> None:
        text = 'Contract V\n| a | ["b", "c"] |\n'
        [f] = parse_slither_data_dependency(text)
        assert f.dependsOn == ["b", "c"]


class TestNormaliseTaintSpec:
    def test_all_accepted_sink_shapes(self) -> None:
        sources, sinks = normalise_taint_spec({
            "sources": ["amount"],
            "sinks": [
                {"variable": "balances", "label": "state-write"},
                ["target", "external-call"],
                "owner",
            ],
        })
        assert sources == [("amount",)]
        assert sinks == [
            ("balances", "state-write"),
            ("target", "external-call"),
            ("owner", DEFAULT_SINK_LABEL),
        ]

    def test_bare_list_is_read_as_sources(self) -> None:
        assert normalise_taint_spec(["a", "b"]) == ([("a",), ("b",)], [])

    def test_none_is_empty(self) -> None:
        assert normalise_taint_spec(None) == ([], [])

    @pytest.mark.parametrize("bad", [
        "nope",
        {"sources": [""]},
        {"sources": [None]},
        {"sinks": [{"label": "x"}]},
        {"sinks": [123]},
        {"sinks": [["a", "b", "c"]]},
    ])
    def test_malformed_specs_are_rejected_loudly(self, bad: object) -> None:
        with pytest.raises(TaintSpecError):
            normalise_taint_spec(bad)


class TestNameExpansion:
    GRAPH = {"Vault.deposit:net", "Vault.deposit:amount", "Vault.withdraw:amount"}

    def test_unqualified_name_expands_to_every_scope(self) -> None:
        """A name may legitimately occur in several functions."""
        facts, unmatched = _expand_against_graph([("amount",)], self.GRAPH)
        assert facts == [("Vault.deposit:amount",), ("Vault.withdraw:amount",)]
        assert not unmatched

    def test_the_sink_label_survives_expansion(self) -> None:
        facts, _ = _expand_against_graph([("amount", "state-write")], self.GRAPH)
        assert facts == [
            ("Vault.deposit:amount", "state-write"),
            ("Vault.withdraw:amount", "state-write"),
        ]

    def test_already_qualified_name_is_used_as_given(self) -> None:
        facts, unmatched = _expand_against_graph(
            [("Vault.deposit:net",)], self.GRAPH)
        assert facts == [("Vault.deposit:net",)]
        assert not unmatched

    def test_a_name_matching_nothing_is_reported(self) -> None:
        facts, unmatched = _expand_against_graph([("amountt",)], self.GRAPH)
        assert facts == []
        assert unmatched == {"amountt"}


class TestEndToEndDecidability:
    """With the graph populated and names resolved, the rules flag a real flow."""

    def test_unqualified_spec_now_reaches_a_sink(self) -> None:
        dfg = parse_slither_data_dependency(
            "Contract Vault\n"
            "Function deposit(uint256)\n"
            "| Vault.net | ['amount'] |\n"
        )
        assign = assign_facts_from_dfg(dfg)
        graph = {str(v) for row in assign for v in row}
        src, _ = _expand_against_graph([("amount",)], graph)
        snk, _ = _expand_against_graph([("Vault.net", "state-write")], graph)
        flows = taint_flows({"assign": assign, "source": src, "sink": snk})
        assert [(f.variable, f.sink) for f in flows] == [
            ("Vault.deposit:Vault.net", "state-write"),
        ]
        assert flows[0].path, "provenance must record why the flow was flagged"


class TestUndecidedIsNotClean:
    def test_no_spec_reports_skipped_not_a_clean_run(self, tmp_path: Path) -> None:
        result = run_taint_scan(tmp_path, skip_tools=True)
        assert result.status == "skipped"
        assert result.flowCount == 0

    def test_all_names_unmatched_reports_undecided(self, monkeypatch) -> None:
        """A typo must not look like "no flow exists"."""
        import audit_core.phases.p3_automated_triage.taint_datalog as td

        monkeypatch.setattr(td, "run_taint_analysis", lambda *a, **k: {
            "tool": "slither (data-dependency)", "ran": True, "skippedReason": "",
            "flows": [], "unmatchedNames": {"sources": ["typo"], "sinks": []},
        })
        result = td.run_taint_scan(Path("."), sources=[("typo",)])
        assert result.status == "skipped"
        assert "UNDECIDED" in result.notes
        assert "typo" in result.notes

    def test_partially_unmatched_still_decides_but_says_so(self, monkeypatch) -> None:
        import audit_core.phases.p3_automated_triage.taint_datalog as td

        monkeypatch.setattr(td, "run_taint_analysis", lambda *a, **k: {
            "tool": "slither (data-dependency)", "ran": True, "skippedReason": "",
            "flows": [{"variable": "V.f:net", "sink": "state-write", "path": ["x"]}],
            "unmatchedNames": {"sources": [], "sinks": ["typo"]},
        })
        result = td.run_taint_scan(
            Path("."), sources=[("amount",)], sinks=[("net",), ("typo",)])
        assert result.status == "run"
        assert result.flowCount == 1
        assert "typo" in result.notes
        assert "matched no variable" in result.notes


class TestBothEntrypointsExposeTheSpec:
    """Gating only one interface is the entrypoint-drift class all over again."""

    def test_cli_has_the_flags(self) -> None:
        from audit_core.cli import build_parser

        parser = build_parser(include_packs=False)
        sub = next(a for a in parser._actions
                   if hasattr(a, "choices") and a.choices and "taint-scan" in a.choices)
        opts = {
            s for action in sub.choices["taint-scan"]._actions
            for s in action.option_strings
        }
        assert {"--taint-spec", "--source", "--sink"} <= opts

    def test_mcp_tool_accepts_sources_and_sinks(self) -> None:
        import inspect

        from audit_core.mcp_server import taint_scan

        params = inspect.signature(taint_scan).parameters
        assert "sources" in params
        assert "sinks" in params

    def test_a_malformed_mcp_spec_returns_an_error_not_a_clean_scan(self) -> None:
        import asyncio

        from audit_core.mcp_server import mcp

        loop = asyncio.new_event_loop()
        try:
            res = loop.run_until_complete(mcp.call_tool(
                "taint_scan", {"repo": ".", "sinks": [123]}))
        finally:
            loop.close()
        data = json.loads(res.content[0].text)
        assert "error" in data
        assert "flowCount" not in data
