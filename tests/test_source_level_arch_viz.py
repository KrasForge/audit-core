"""Tests for Phase 1.7.1 — Source-Level Architecture Visualization."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import VisualizationEntry, Visualizations
from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
    find_source_root,
    run_sol2uml_class,
    run_solgraph,
    run_sol2seq,
    run_slither_call_graph,
    run_slither_inheritance_graph,
    run_source_level_arch_viz,
    run_surya_graph,
    run_surya_inheritance,
    _scope_contracts,
)


# ── helpers ─────────────────────────────────────────────────────────────────


def _make_sol(repo: Path, rel: str = "src/Vault.sol") -> Path:
    """Create a minimal .sol file in the repo."""
    f = repo / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n")
    return f


def _fake_run_ok(stdout: str = "", stderr: str = ""):
    """Return a fake CompletedProcess with given stdout/stderr."""
    import subprocess

    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)


def _fake_run_empty():
    return _fake_run_ok("", "")


# ── find_source_root ────────────────────────────────────────────────────────


class TestFindSourceRoot:
    def test_detects_src(self, tmp_path):
        _make_sol(tmp_path, "src/A.sol")
        assert find_source_root(tmp_path) == tmp_path / "src"

    def test_detects_contracts(self, tmp_path):
        _make_sol(tmp_path, "contracts/A.sol")
        assert find_source_root(tmp_path) == tmp_path / "contracts"

    def test_env_source_root(self, tmp_path):
        _make_sol(tmp_path, "custom/A.sol")
        root = find_source_root(tmp_path, {"sourceRoot": "custom"})
        assert root == tmp_path / "custom"

    def test_fallback_repo(self, tmp_path):
        assert find_source_root(tmp_path) == tmp_path


# ── _scope_contracts ────────────────────────────────────────────────────────


class TestScopeContracts:
    def test_target_contracts(self):
        assert _scope_contracts({"target": {"contracts": ["A.sol"]}}) == ["A.sol"]

    def test_scope_contracts(self):
        assert _scope_contracts({"scope": {"contracts": ["B.sol"]}}) == ["B.sol"]

    def test_flat_contracts(self):
        assert _scope_contracts({"contracts": ["C.sol"]}) == ["C.sol"]

    def test_empty(self):
        assert _scope_contracts({}) == []


# ── tool runners (mocked) ──────────────────────────────────────────────────


class TestRunSol2umlClass:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        result = run_sol2uml_class(tmp_path, tmp_path, tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        svg_path = out_dir / "sol2uml-class.svg"

        def side_effect(cmd, cwd, timeout):
            svg_path.write_text("<svg>diagram</svg>")
            return _fake_run_ok("generated")

        mock_run.side_effect = side_effect
        result = run_sol2uml_class(tmp_path, tmp_path / "src", out_dir)
        assert result is not None
        assert result.tool == "sol2uml"
        assert result.format == "svg"

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", return_value=_fake_run_empty())
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_empty_output(self, mock_which, mock_run, tmp_path):
        result = run_sol2uml_class(tmp_path, tmp_path, tmp_path)
        assert result is None


class TestRunSuryaGraph:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        _make_sol(tmp_path)
        result = run_surya_graph(tmp_path, tmp_path / "src", tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")
        result = run_surya_graph(tmp_path, tmp_path / "src", out_dir)
        assert result is not None
        assert result.tool == "surya"
        assert result.format == "dot"
        assert (out_dir / "surya-call-graph.dot").exists()

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_no_sol_files(self, mock_which, mock_run, tmp_path):
        result = run_surya_graph(tmp_path, tmp_path / "src", tmp_path)
        assert result is None
        mock_run.assert_not_called()


class TestRunSuryaInheritance:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        _make_sol(tmp_path)
        result = run_surya_inheritance(tmp_path, tmp_path / "src", tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")
        result = run_surya_inheritance(tmp_path, tmp_path / "src", out_dir)
        assert result is not None
        assert result.tool == "surya"
        assert (out_dir / "surya-inheritance.dot").exists()


class TestRunSlitherCallGraph:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        result = run_slither_call_graph(tmp_path, tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        # Simulate slither writing a .dot file in repo
        dot = tmp_path / "all_contracts.dot"
        dot.write_text("digraph { X -> Y }")
        mock_run.return_value = _fake_run_ok("printed call-graph")

        result = run_slither_call_graph(tmp_path, out_dir)
        assert result is not None
        assert result.tool == "slither"
        assert result.format == "dot"

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", return_value=_fake_run_empty())
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_no_dot_files(self, mock_which, mock_run, tmp_path):
        result = run_slither_call_graph(tmp_path, tmp_path)
        assert result is None


class TestRunSlitherInheritanceGraph:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        result = run_slither_inheritance_graph(tmp_path, tmp_path)
        assert result is None


class TestRunSolgraph:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        assert run_solgraph(tmp_path, tmp_path, tmp_path) == []

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { f1 -> f2 }")
        entries = run_solgraph(tmp_path, tmp_path / "src", out_dir)
        assert len(entries) == 1
        assert entries[0].tool == "solgraph"
        assert entries[0].format == "dot"

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", return_value=_fake_run_empty())
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_empty_output(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        entries = run_solgraph(tmp_path, tmp_path / "src", tmp_path)
        assert entries == []


class TestRunSol2seq:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        assert run_sol2seq(tmp_path, tmp_path, tmp_path) == []

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("sequenceDiagram\nA->>B: call")
        entries = run_sol2seq(tmp_path, tmp_path / "src", out_dir)
        assert len(entries) == 1
        assert entries[0].tool == "sol2seq"
        assert entries[0].format == "mermaid"

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", return_value=_fake_run_empty())
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_empty_output(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path)
        entries = run_sol2seq(tmp_path, tmp_path / "src", tmp_path)
        assert entries == []


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunSourceLevelArchViz:
    def test_skip_tools(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out, skip_tools=True,
        )
        assert isinstance(result, Visualizations)
        assert result.callGraphs == []
        assert result.inheritanceGraphs == []
        assert result.sequenceDiagrams == []

    def test_raw_output_saved(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out, skip_tools=True,
        )
        raw = out / "raw" / "source-level-arch-viz.txt"
        assert raw.exists()
        content = raw.read_text()
        assert "Phase 1.7.1" in content

    def test_preserves_notes(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={"notes": "check slither output"},
            output_dir=out, skip_tools=True,
        )
        assert result.notes == "check slither output"

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_no_tools_available(self, mock_which, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out,
        )
        assert result.callGraphs == []
        assert result.inheritanceGraphs == []
        assert result.sequenceDiagrams == []

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_sol2seq", return_value=[])
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_solgraph", return_value=[])
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_slither_inheritance_graph", return_value=None)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_slither_call_graph", return_value=None)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_surya_inheritance")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_surya_graph")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_sol2uml_class")
    def test_collects_tool_outputs(
        self, mock_sol2uml, mock_surya_g, mock_surya_i,
        mock_sl_cg, mock_sl_ig, mock_solgraph, mock_sol2seq, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"

        mock_sol2uml.return_value = VisualizationEntry(
            tool="sol2uml", scope="src", format="svg", path="sol2uml-class.svg",
        )
        mock_surya_g.return_value = VisualizationEntry(
            tool="surya", scope="src", format="dot", path="surya-call-graph.dot",
        )
        mock_surya_i.return_value = VisualizationEntry(
            tool="surya", scope="src", format="dot", path="surya-inheritance.dot",
        )

        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out,
        )

        assert len(result.callGraphs) == 2  # sol2uml + surya
        assert len(result.inheritanceGraphs) == 1  # surya
        assert result.callGraphs[0].tool == "sol2uml"
        assert result.callGraphs[1].tool == "surya"
        assert result.inheritanceGraphs[0].tool == "surya"

    def test_env_source_root(self, tmp_path):
        _make_sol(tmp_path, "custom_src/Token.sol")
        out = tmp_path / "out"
        result = run_source_level_arch_viz(
            tmp_path, scope={},
            environment={"sourceRoot": "custom_src"},
            fingerprint={}, existing_viz={},
            output_dir=out, skip_tools=True,
        )
        raw = (out / "raw" / "source-level-arch-viz.txt").read_text()
        assert "custom_src" in raw


# ── model serialization ─────────────────────────────────────────────────────


class TestModelSerialization:
    def test_visualizations_to_dict(self):
        viz = Visualizations(
            callGraphs=[
                VisualizationEntry("surya", "src", "dot", "surya-cg.dot"),
            ],
            inheritanceGraphs=[
                VisualizationEntry("surya", "src", "dot", "surya-inh.dot"),
            ],
            sequenceDiagrams=[
                VisualizationEntry("sol2seq", "src/A.sol", "mermaid", "A.mmd"),
            ],
            notes="review manually",
        )
        d = viz.to_dict()
        assert len(d["callGraphs"]) == 1
        assert d["callGraphs"][0]["tool"] == "surya"
        assert d["inheritanceGraphs"][0]["format"] == "dot"
        assert d["sequenceDiagrams"][0]["format"] == "mermaid"
        assert d["notes"] == "review manually"

    def test_empty_visualizations(self):
        viz = Visualizations()
        d = viz.to_dict()
        assert d["callGraphs"] == []
        assert d["inheritanceGraphs"] == []
        assert d["sequenceDiagrams"] == []
        assert d["notes"] == ""
