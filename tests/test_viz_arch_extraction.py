"""Tests for Phase 3.1.4 — Visualization and Architecture Extraction."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.models import VisualizationEntry, Visualizations
from audit_core.phases.p3_automated_triage.viz_arch_extraction import (
    _has_tool,
    run_slither_cfg,
    run_slither_dfg,
    run_soroban_call_graph,
    run_soroban_cargo_tree,
    run_soroban_trait_diagram,
    run_surya_describe,
    run_viz_arch_extraction,
)

# ── helpers ─────────────────────────────────────────────────────────────────

_MOD = "audit_core.phases.p3_automated_triage.viz_arch_extraction"


def _make_sol(repo: Path, rel: str = "src/Vault.sol") -> Path:
    f = repo / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n")
    return f


def _fake_run_ok(stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)


def _fake_run_empty():
    return _fake_run_ok("", "")


# ── _has_tool ───────────────────────────────────────────────────────────────


class TestHasTool:
    def test_dict_entries(self):
        assert _has_tool([{"tool": "surya"}], "surya") is True
        assert _has_tool([{"tool": "surya"}], "slither") is False

    def test_dataclass_entries(self):
        e = VisualizationEntry(tool="sol2uml")
        assert _has_tool([e], "sol2uml") is True
        assert _has_tool([e], "surya") is False

    def test_empty(self):
        assert _has_tool([], "surya") is False


# ── run_surya_describe ──────────────────────────────────────────────────────


class TestRunSuryaDescribe:
    @patch(f"{_MOD}.which", return_value=False)
    def test_skip_when_not_installed(self, _w, tmp_path):
        result = run_surya_describe(tmp_path, tmp_path, tmp_path)
        assert result is None

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_success(self, _w, mock_run, tmp_path):
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("+ [Pub] transfer\n  - [Ext] approve")
        result = run_surya_describe(tmp_path, tmp_path / "src", out_dir)
        assert result is not None
        assert "transfer" in result

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_empty_output(self, _w, _r, tmp_path):
        _make_sol(tmp_path)
        result = run_surya_describe(tmp_path, tmp_path / "src", tmp_path)
        assert result is None

    @patch(f"{_MOD}.which", return_value=True)
    def test_no_sol_files(self, _w, tmp_path):
        result = run_surya_describe(tmp_path, tmp_path, tmp_path)
        assert result is None


# ── run_slither_cfg ─────────────────────────────────────────────────────────


class TestRunSlitherCfg:
    @patch(f"{_MOD}.which", return_value=False)
    def test_skip_when_not_installed(self, _w, tmp_path):
        assert run_slither_cfg(tmp_path, tmp_path) == []

    # The CFG / DFG printers now run once per Solidity project root (#3774),
    # so the invocation to stand in for is the sweep's, not this module's own.
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{_MOD}.which", return_value=True)
    def test_success(self, _w, _sw, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        # Simulate slither writing .dot files into its cwd during the run.
        def _side_effect(cmd, cwd, timeout, **kwargs):
            (Path(cwd) / "Token.transfer.dot").write_text("digraph { entry -> body }")
            (Path(cwd) / "Token.approve.dot").write_text("digraph { entry -> check }")
            return _fake_run_ok("printed cfg\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        entries = run_slither_cfg(tmp_path, out_dir)
        assert len(entries) == 2
        assert all(e.tool == "slither" for e in entries)
        assert all(e.format == "dot" for e in entries)
        # Files copied to cfg/ subdir
        assert (out_dir / "cfg").is_dir()
        # Generated .dot files cleaned up from the repo root (#1861)
        assert list(tmp_path.glob("*.dot")) == []

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{_MOD}.which", return_value=True)
    def test_ignores_preexisting_dot(self, _w, _sw, mock_run, tmp_path):
        """Stale/pre-existing .dot files must not be attributed to slither. (#1861)"""
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        stale = tmp_path / "stale.dot"
        stale.write_text("digraph { pre existing }")

        def _side_effect(cmd, cwd, timeout, **kwargs):
            (Path(cwd) / "Token.transfer.dot").write_text("digraph { entry -> body }")
            return _fake_run_ok("printed cfg\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        entries = run_slither_cfg(tmp_path, out_dir)
        # Only the newly-generated .dot is captured, not the stale one.
        assert len(entries) == 1
        assert entries[0].address == "Token.transfer"
        # Stale file left untouched; generated file cleaned up.
        assert stale.exists()
        assert not (tmp_path / "Token.transfer.dot").exists()

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_no_dot_files(self, _w, _r, tmp_path):
        assert run_slither_cfg(tmp_path, tmp_path) == []

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_preexisting_dot_only_produces_no_entries(self, _w, _r, tmp_path):
        """A run that generates nothing must not emit entries for stale .dot. (#1861)"""
        (tmp_path / "stale.dot").write_text("digraph { pre existing }")
        assert run_slither_cfg(tmp_path, tmp_path) == []
        # The stale file is left as-is (not deleted, not misattributed).
        assert (tmp_path / "stale.dot").exists()


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunVizArchExtraction:
    def test_skip_tools(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=True,
        )
        assert isinstance(result, Visualizations)
        assert result.callGraphs == []
        assert result.inheritanceGraphs == []
        assert result.cfgs == []

    def test_carries_forward_existing(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        existing = {
            "callGraphs": [
                {"tool": "surya", "scope": "src", "format": "dot",
                 "path": "surya-call-graph.dot"},
            ],
            "inheritanceGraphs": [],
            "sequenceDiagrams": [
                {"tool": "sol2seq", "scope": "src/A.sol", "format": "mermaid",
                 "path": "A.mmd"},
            ],
            "cfgs": [],
            "notes": "old note",
        }
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz=existing,
            output_dir=out, skip_tools=True,
        )
        assert len(result.callGraphs) == 1
        assert result.callGraphs[0].tool == "surya"
        assert len(result.sequenceDiagrams) == 1
        assert result.notes == "old note"

    def test_preserves_storage_maps_and_decomps(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        existing = {
            "storageMaps": [
                {"tool": "forge", "contract": "Token", "format": "txt",
                 "path": "storage.txt", "upgradeBaseline": False},
            ],
            "decompilations": [
                {"tool": "heimdall", "address": "0xabc", "format": "sol",
                 "path": "heimdall.sol"},
            ],
        }
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz=existing,
            output_dir=out, skip_tools=True,
        )
        assert len(result.storageMaps) == 1
        assert result.storageMaps[0].tool == "forge"
        assert len(result.decompilations) == 1
        assert result.decompilations[0].tool == "heimdall"

    def test_raw_summary_saved(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=True,
        )
        raw = out / "raw" / "phase-3.1.4-summary.txt"
        assert raw.exists()
        assert "Phase 3.1.4" in raw.read_text()

    @patch(f"{_MOD}.run_surya_describe", return_value=None)
    @patch(f"{_MOD}.run_slither_cfg", return_value=[])
    @patch(f"{_MOD}.run_slither_inheritance_graph", return_value=None)
    @patch(f"{_MOD}.run_slither_call_graph", return_value=None)
    @patch(f"{_MOD}.run_surya_inheritance")
    @patch(f"{_MOD}.run_surya_graph")
    @patch(f"{_MOD}.run_sol2uml_class")
    def test_runs_tools_when_no_existing(
        self, mock_sol2uml, mock_surya_g, mock_surya_i,
        mock_sl_cg, mock_sl_ig, mock_sl_cfg, mock_sd, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"

        mock_sol2uml.return_value = VisualizationEntry(
            tool="sol2uml", scope="src", format="svg", path="sol2uml-class.svg",
        )
        mock_surya_g.return_value = VisualizationEntry(
            tool="surya", scope="src", format="dot", path="surya-cg.dot",
        )
        mock_surya_i.return_value = VisualizationEntry(
            tool="surya", scope="src", format="dot", path="surya-inh.dot",
        )

        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={}, output_dir=out,
        )
        assert len(result.callGraphs) == 2  # sol2uml + surya
        assert len(result.inheritanceGraphs) == 1  # surya
        mock_sol2uml.assert_called_once()
        mock_surya_g.assert_called_once()
        mock_surya_i.assert_called_once()
        mock_sl_cg.assert_called_once()
        mock_sl_ig.assert_called_once()
        mock_sd.assert_called_once()

    @patch(f"{_MOD}.run_surya_describe", return_value=None)
    @patch(f"{_MOD}.run_slither_cfg", return_value=[])
    @patch(f"{_MOD}.run_slither_inheritance_graph", return_value=None)
    @patch(f"{_MOD}.run_slither_call_graph", return_value=None)
    @patch(f"{_MOD}.run_surya_inheritance", return_value=None)
    @patch(f"{_MOD}.run_surya_graph", return_value=None)
    @patch(f"{_MOD}.run_sol2uml_class", return_value=None)
    def test_skips_tools_already_present(
        self, mock_sol2uml, mock_surya_g, mock_surya_i,
        mock_sl_cg, mock_sl_ig, mock_sl_cfg, mock_sd, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        existing = {
            "callGraphs": [
                {"tool": "sol2uml", "scope": "src", "format": "svg",
                 "path": "sol2uml-class.svg"},
                {"tool": "surya", "scope": "src", "format": "dot",
                 "path": "surya-cg.dot"},
                {"tool": "slither", "scope": ".", "format": "dot",
                 "path": "slither-cg.dot"},
            ],
            "inheritanceGraphs": [
                {"tool": "surya", "scope": "src", "format": "dot",
                 "path": "surya-inh.dot"},
                {"tool": "slither", "scope": ".", "format": "dot",
                 "path": "slither-inh.dot"},
            ],
            "cfgs": [
                {"tool": "slither", "address": "Token.transfer",
                 "format": "dot", "path": "cfg/Token.transfer.dot"},
            ],
        }
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz=existing, output_dir=out,
        )
        # All tools skipped — counts unchanged
        assert len(result.callGraphs) == 3
        assert len(result.inheritanceGraphs) == 2
        assert len(result.cfgs) == 1
        # sol2uml/surya graph runners should NOT have been called
        mock_sol2uml.assert_not_called()
        mock_surya_g.assert_not_called()
        mock_surya_i.assert_not_called()
        mock_sl_cg.assert_not_called()
        mock_sl_ig.assert_not_called()
        # slither cfg skipped too
        mock_sl_cfg.assert_not_called()
        # surya describe always runs
        mock_sd.assert_called_once()

    def test_to_dict_roundtrip(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=True,
        )
        d = result.to_dict()
        assert "callGraphs" in d
        assert "cfgs" in d
        dumped = json.dumps(d)
        loaded = json.loads(dumped)
        assert loaded["callGraphs"] == []

    def test_output_dir_none_writes_summary(self, tmp_path):
        """output_dir=None writes the summary under repo/raw, not a silent no-op. (#1861)"""
        _make_sol(tmp_path)
        run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=None, skip_tools=True,
        )
        raw = tmp_path / "raw" / "phase-3.1.4-summary.txt"
        assert raw.exists()
        assert "Phase 3.1.4" in raw.read_text()

    def test_output_dir_none_viz_dir_not_double_nested(self, tmp_path):
        """output_dir=None resolves the viz dir to repo/visualizations. (#1861)"""
        _make_sol(tmp_path)
        run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=None, skip_tools=True,
        )
        assert (tmp_path / "visualizations").is_dir()
        assert not (tmp_path / "visualizations" / "visualizations").exists()


# ── Soroban / Rust helpers ──────────────────────────────────────────────────

def _make_rs(repo: Path, rel: str = "contracts/src/lib.rs") -> Path:
    f = repo / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(
        "#![no_std]\nuse soroban_sdk::*;\n"
        "pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {}\n"
    )
    return f


# ── run_soroban_cargo_tree ──────────────────────────────────────────────────


class TestRunSorobanCargoTree:
    @patch(f"{_MOD}.which", return_value=False)
    def test_skip_when_cargo_missing(self, _w, tmp_path):
        result = run_soroban_cargo_tree(tmp_path, tmp_path)
        assert result is None

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_success(self, _w, mock_run, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        mock_run.return_value = _fake_run_ok("my-contract v0.1.0\n└── soroban-sdk v21.0.0\n")
        result = run_soroban_cargo_tree(tmp_path, out)
        assert result is not None
        assert "soroban-sdk" in result

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_empty_output(self, _w, _r, tmp_path):
        result = run_soroban_cargo_tree(tmp_path, tmp_path)
        assert result is None


# ── run_soroban_call_graph ──────────────────────────────────────────────────


class TestRunSorobanCallGraph:
    @patch(f"{_MOD}._generate_soroban_mermaid_call_graph", return_value="")
    @patch(f"{_MOD}._collect_rs_source_files_viz", return_value=[])
    @patch(f"{_MOD}.which", return_value=False)
    def test_no_files_returns_empty(self, _w, _col, _gen, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        entries = run_soroban_call_graph(tmp_path, out)
        assert entries == []

    @patch(f"{_MOD}.which", return_value=False)
    @patch(f"{_MOD}._generate_soroban_mermaid_call_graph")
    @patch(f"{_MOD}._collect_rs_source_files_viz")
    def test_mermaid_graph_produced(self, mock_col, mock_gen, _w, tmp_path):
        mock_col.return_value = [tmp_path / "lib.rs"]
        mock_gen.return_value = "graph LR\n  A --> B"
        out = tmp_path / "out"
        out.mkdir()
        entries = run_soroban_call_graph(tmp_path, out)
        assert len(entries) == 1
        assert entries[0].tool == "source-parse"
        assert entries[0].format == "mermaid"
        assert (out / "visualizations" / "soroban-call-graph.mmd").exists()

    @patch(f"{_MOD}.which", return_value=True)
    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}._generate_soroban_mermaid_call_graph")
    @patch(f"{_MOD}._collect_rs_source_files_viz")
    def test_cargo_call_stack_added(self, mock_col, mock_gen, mock_run, _w, tmp_path):
        mock_col.return_value = [tmp_path / "lib.rs"]
        mock_gen.return_value = ""  # no source-parsed graph
        mock_run.return_value = _fake_run_ok("digraph { main -> sub }")
        mock_run.return_value.returncode = 0
        out = tmp_path / "out"
        out.mkdir()
        entries = run_soroban_call_graph(tmp_path, out)
        assert len(entries) == 1
        assert entries[0].tool == "cargo-call-stack"
        assert entries[0].format == "dot"


# ── run_soroban_trait_diagram ───────────────────────────────────────────────


class TestRunSorobanTraitDiagram:
    @patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram", return_value="")
    @patch(f"{_MOD}._collect_rs_source_files_viz", return_value=[])
    def test_no_traits_returns_none(self, _col, _gen, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        result = run_soroban_trait_diagram(tmp_path, out)
        assert result is None

    @patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram")
    @patch(f"{_MOD}._collect_rs_source_files_viz")
    def test_trait_diagram_produced(self, mock_col, mock_gen, tmp_path):
        mock_col.return_value = [tmp_path / "lib.rs"]
        mock_gen.return_value = "classDiagram\n  Token ..|> Contract"
        out = tmp_path / "out"
        out.mkdir()
        entry = run_soroban_trait_diagram(tmp_path, out)
        assert entry is not None
        assert entry.tool == "source-parse"
        assert entry.format == "mermaid"
        assert (out / "visualizations" / "soroban-trait-diagram.mmd").exists()


# ── orchestrator — Soroban dispatch ────────────────────────────────────────


class TestRunVizArchExtractionSoroban:
    def test_skip_tools_soroban(self, tmp_path):
        """skip_tools=True bypasses tools for Soroban too."""
        _make_rs(tmp_path)
        out = tmp_path / "out"
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=True,
            fingerprint={"framework": "soroban"},
        )
        assert isinstance(result, Visualizations)
        assert result.callGraphs == []

    @patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None)
    @patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None)
    @patch(f"{_MOD}.run_soroban_call_graph", return_value=[])
    def test_soroban_calls_soroban_tools(self, mock_cg, mock_td, mock_ct, tmp_path):
        """framework=soroban dispatches to Soroban runners."""
        _make_rs(tmp_path)
        out = tmp_path / "out"
        run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=False,
            fingerprint={"framework": "soroban"},
        )
        mock_cg.assert_called_once()
        mock_td.assert_called_once()
        mock_ct.assert_called_once()

    @patch(f"{_MOD}.run_surya_describe", return_value=None)
    @patch(f"{_MOD}.run_slither_cfg", return_value=[])
    @patch(f"{_MOD}.run_slither_inheritance_graph", return_value=None)
    @patch(f"{_MOD}.run_slither_call_graph", return_value=None)
    @patch(f"{_MOD}.run_surya_inheritance", return_value=None)
    @patch(f"{_MOD}.run_surya_graph", return_value=None)
    @patch(f"{_MOD}.run_sol2uml_class", return_value=None)
    def test_soroban_skips_solidity_tools(
        self, mock_sol2uml, mock_sg, mock_si, mock_scg, mock_sig,
        mock_sl_cfg, mock_sd, tmp_path,
    ):
        """Soroban path must NOT call Solidity tools."""
        _make_rs(tmp_path)
        out = tmp_path / "out"
        with patch(f"{_MOD}.run_soroban_call_graph", return_value=[]), \
             patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None), \
             patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None):
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={},
                output_dir=out, skip_tools=False,
                fingerprint={"framework": "soroban"},
            )
        mock_sol2uml.assert_not_called()
        mock_sg.assert_not_called()
        mock_si.assert_not_called()
        mock_scg.assert_not_called()
        mock_sig.assert_not_called()
        mock_sl_cfg.assert_not_called()
        mock_sd.assert_not_called()

    @patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None)
    @patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None)
    @patch(f"{_MOD}.run_soroban_call_graph")
    def test_soroban_call_graph_carried(self, mock_cg, _td, _ct, tmp_path):
        """Generated Soroban call graphs appear in result."""
        mock_cg.return_value = [
            VisualizationEntry(
                tool="source-parse", scope="all-contracts",
                format="mermaid", path="visualizations/soroban-call-graph.mmd",
            ),
        ]
        out = tmp_path / "out"
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=False,
            fingerprint={"framework": "soroban"},
        )
        assert len(result.callGraphs) == 1
        assert result.callGraphs[0].tool == "source-parse"

    @patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None)
    @patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None)
    @patch(f"{_MOD}.run_soroban_call_graph", return_value=[])
    def test_soroban_skips_existing_call_graph(self, mock_cg, _td, _ct, tmp_path):
        """source-parse call graph already present → skip re-run."""
        existing = {
            "callGraphs": [
                {"tool": "source-parse", "scope": "all-contracts",
                 "format": "mermaid", "path": "visualizations/soroban-call-graph.mmd"},
            ],
        }
        out = tmp_path / "out"
        run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz=existing,
            output_dir=out, skip_tools=False,
            fingerprint={"framework": "soroban"},
        )
        mock_cg.assert_not_called()

    def test_no_fingerprint_defaults_to_solidity_path(self, tmp_path):
        """Without fingerprint, Solidity path is used (skip_tools for speed)."""
        out = tmp_path / "out"
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz={},
            output_dir=out, skip_tools=True,
        )
        assert isinstance(result, Visualizations)

    def test_soroban_summary_saved(self, tmp_path):
        """Summary file is written for Soroban runs."""
        _make_rs(tmp_path)
        out = tmp_path / "out"
        with patch(f"{_MOD}.run_soroban_call_graph", return_value=[]), \
             patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None), \
             patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None):
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={},
                output_dir=out, skip_tools=False,
                fingerprint={"framework": "soroban"},
            )
        raw = out / "raw" / "phase-3.1.4-summary.txt"
        assert raw.exists()
        assert "Phase 3.1.4" in raw.read_text()

    def test_soroban_output_dir_none_no_double_nest(self, tmp_path):
        """output_dir=None must land Soroban artifacts in repo/visualizations,
        not repo/visualizations/visualizations. (#1861)"""
        _make_rs(tmp_path)
        with patch(f"{_MOD}._collect_rs_source_files_viz",
                   return_value=[tmp_path / "lib.rs"]), \
             patch(f"{_MOD}._generate_soroban_mermaid_call_graph",
                   return_value="graph LR\n  A --> B"), \
             patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram",
                   return_value=""), \
             patch(f"{_MOD}.which", return_value=False):
            result = run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={},
                output_dir=None, skip_tools=False,
                fingerprint={"framework": "soroban"},
            )
        # Artifact lands in repo/visualizations, not doubly nested.
        assert (tmp_path / "visualizations" / "soroban-call-graph.mmd").exists()
        assert not (tmp_path / "visualizations" / "visualizations").exists()
        # Summary is written (save_raw base is repo, not None).
        assert (tmp_path / "raw" / "phase-3.1.4-summary.txt").exists()
        # And the entry's recorded path is relative to the base (repo).
        assert len(result.callGraphs) == 1
        # …and the recorded path is relative to `viz_dir`, because that is what
        # `graph_analysis` resolves against (`viz_dir / rel_path`,
        # graph_analysis.py:3240,3254). #1861 fixed the doubled directory ON
        # DISK but pinned the base-relative path form, which made the consumer
        # look for `visualizations/visualizations/…` and log the artefact as
        # not found. (#2660)
        assert result.callGraphs[0].path == "soroban-call-graph.mmd"

    def test_soroban_helpers_receive_base_not_viz_dir(self, tmp_path):
        """The Soroban helpers must be handed the output base, so they append
        their own visualizations/ exactly once. (#1861)"""
        _make_rs(tmp_path)
        out = tmp_path / "out"
        with patch(f"{_MOD}.run_soroban_call_graph", return_value=[]) as mock_cg, \
             patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None) as mock_td, \
             patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None) as mock_ct:
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={},
                output_dir=out, skip_tools=False,
                fingerprint={"framework": "soroban"},
            )
        # Base handed to helpers is `out`, not `out/visualizations`.
        assert mock_cg.call_args.args[1] == out
        assert mock_td.call_args.args[1] == out
        assert mock_ct.call_args.args[1] == out


# ── run_slither_cfg — malformed .dot degradation (#2779) ────────────────────


class TestRunSlitherCfgUndecodable:
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{_MOD}.which", return_value=True)
    def test_non_utf8_dot_does_not_abort_the_phase(self, _w, _sw, mock_run, tmp_path):
        # A slither .dot containing a non-UTF-8 byte used to raise
        # UnicodeDecodeError out of phase 3.1.4, so the CFG step aborted and
        # every valid sibling .dot was lost — an auditor saw a crash instead of
        # the control-flow graphs. (#2779)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout, **kwargs):
            (Path(cwd) / "A.dot").write_bytes(b'digraph { "\xff\xfeX" }')
            (Path(cwd) / "B.dot").write_text("digraph { entry -> body }")
            return _fake_run_ok("printed cfg\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        entries = run_slither_cfg(tmp_path, out_dir)
        # Both files are captured; the undecodable one is copied lossily.
        assert sorted(e.address for e in entries) == ["A", "B"]
        assert "�" in (out_dir / "cfg" / "A.dot").read_text()

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_non_utf8_dot_still_cleans_up_the_repo(self, _w, mock_run, tmp_path):
        # The bare read_text() aborted before the unlink, leaving slither's
        # generated .dot files in the target repo — where the next run's
        # snapshot treats them as pre-existing and silently drops them. (#2779)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout, **kwargs):
            (Path(cwd) / "A.dot").write_bytes(b'digraph { "\xff\xfeX" }')
            (Path(cwd) / "B.dot").write_text("digraph { entry -> body }")
            return _fake_run_ok("printed cfg\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        run_slither_cfg(tmp_path, out_dir)
        assert list(tmp_path.glob("*.dot")) == []


# ── run_slither_dfg (#2823) ─────────────────────────────────────────────────


class TestRunSlitherDfg:
    @patch(f"{_MOD}.which", return_value=False)
    def test_skip_when_not_installed(self, _w, tmp_path):
        # A missing slither binary must degrade to no DFG entries rather than
        # raise; the sibling run_slither_cfg was covered, this one was executed
        # by no test at all. (#2823)
        assert run_slither_dfg(tmp_path, tmp_path) == []

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{_MOD}.which", return_value=True)
    def test_success_writes_entry_and_file(self, _w, _sw, mock_run, tmp_path):
        # The data-dependency text must land in dfg/data-dependency.txt with an
        # entry whose path is relative to the output dir — otherwise the
        # artefact an auditor is pointed at cannot be opened. (#2823)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok(
            "Contract Token\n  balances (state variable) depends on: amount\n"
            ". analyzed (1 contracts)\n"
        )

        entries = run_slither_dfg(tmp_path, out_dir)
        assert len(entries) == 1
        assert entries[0].tool == "slither"
        assert entries[0].address == "all"
        assert entries[0].format == "text"
        assert entries[0].path == "dfg/data-dependency.txt"
        dest = out_dir / entries[0].path
        assert dest.exists()
        assert "balances" in dest.read_text()

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_empty_output_produces_no_entries(self, _w, _r, tmp_path):
        # No stdout means slither produced no dependency info — that must stay
        # empty rather than record an entry pointing at an empty file. (#2823)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        assert run_slither_dfg(tmp_path, out_dir) == []
        assert not (out_dir / "dfg").exists()

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{_MOD}.which", return_value=True)
    def test_raw_output_saved(self, _w, _sw, mock_run, tmp_path):
        # The raw stdout+stderr must be saved so a failed/partial printer run is
        # inspectable after the fact. (#2823)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok(
            "deps\n. analyzed (1 contracts)", "warning: reduced output")
        run_slither_dfg(tmp_path, out_dir)
        raw = out_dir / "raw" / "slither-dfg.txt"
        assert raw.exists()
        assert "warning: reduced output" in raw.read_text()


# ── orchestrator — framework routing (#2617) ───────────────────────────────


def _soroban_patches():
    """Patch every Soroban runner; returns the three mocks' patchers."""
    return (
        patch(f"{_MOD}.run_soroban_call_graph", return_value=[]),
        patch(f"{_MOD}.run_soroban_trait_diagram", return_value=None),
        patch(f"{_MOD}.run_soroban_cargo_tree", return_value=None),
    )


class TestFrameworkRouting:
    def test_scope_target_framework_routes_to_soroban(self, tmp_path):
        # Routing only read fingerprint["framework"], and no caller passes
        # fingerprint= at all, so a Soroban target was driven down the Solidity
        # path and the whole phase produced nothing. scope IS passed by both
        # callers, so scope.target.framework must route. (#2617)
        _make_rs(tmp_path)
        out = tmp_path / "out"
        p_cg, p_td, p_ct = _soroban_patches()
        with p_cg as mock_cg, p_td as mock_td, p_ct as mock_ct:
            run_viz_arch_extraction(
                tmp_path, scope={"target": {"framework": "soroban"}},
                existing_viz={}, output_dir=out, skip_tools=False,
            )
        mock_cg.assert_called_once()
        mock_td.assert_called_once()
        mock_ct.assert_called_once()

    def test_environment_kwarg_routes_to_soroban(self, tmp_path):
        # The framework lives on Environment (environment.json), not on the
        # Fingerprint — an explicit environment= must route, and a compound
        # value like "soroban-workspace" must not fall through to Solidity.
        # (#2617)
        _make_rs(tmp_path)
        out = tmp_path / "out"
        p_cg, p_td, p_ct = _soroban_patches()
        with p_cg as mock_cg, p_td, p_ct:
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={}, output_dir=out,
                skip_tools=False,
                environment={"framework": "Soroban-workspace"},
            )
        mock_cg.assert_called_once()

    def test_environment_artefact_routes_to_soroban(self, tmp_path):
        # With neither kwarg supplied, environment.json sitting next to the
        # phase dir is the authority the CLI/MCP callers actually write — read
        # it rather than silently defaulting to the Solidity toolchain. (#2617)
        _make_rs(tmp_path)
        base = tmp_path / "audit-output"
        (base / "p1_fingerprinting").mkdir(parents=True)
        (base / "p1_fingerprinting" / "environment.json").write_text(
            json.dumps({"framework": "soroban"})
        )
        p_cg, p_td, p_ct = _soroban_patches()
        with p_cg as mock_cg, p_td, p_ct:
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={},
                output_dir=base / "p3_automated_triage", skip_tools=False,
            )
        mock_cg.assert_called_once()

    def test_repo_config_routes_to_soroban(self, tmp_path):
        # Last resort: a soroban-sdk crate in the repo is direct evidence of the
        # toolchain, so the branch is reachable even when no upstream artefact
        # recorded a framework. (#2617)
        _make_rs(tmp_path)
        (tmp_path / "Cargo.toml").write_text(
            '[dependencies]\nsoroban-sdk = "21.0.0"\n'
        )
        out = tmp_path / "out"
        p_cg, p_td, p_ct = _soroban_patches()
        with p_cg as mock_cg, p_td, p_ct:
            run_viz_arch_extraction(
                tmp_path, scope={}, existing_viz={}, output_dir=out,
                skip_tools=False,
            )
        mock_cg.assert_called_once()

    @patch(f"{_MOD}.run_surya_describe", return_value=None)
    @patch(f"{_MOD}.run_slither_cfg", return_value=[])
    @patch(f"{_MOD}.run_slither_inheritance_graph", return_value=None)
    @patch(f"{_MOD}.run_slither_call_graph", return_value=None)
    @patch(f"{_MOD}.run_surya_inheritance", return_value=None)
    @patch(f"{_MOD}.run_surya_graph", return_value=None)
    @patch(f"{_MOD}.run_sol2uml_class", return_value=None)
    def test_malformed_environment_artefact_degrades_to_solidity(
        self, mock_sol2uml, _sg, _si, _scg, _sig, _cfg, _sd, tmp_path,
    ):
        # A truncated/malformed environment.json must degrade the lookup, not
        # raise out of the phase — the Solidity default still runs. (#2617)
        _make_sol(tmp_path)
        base = tmp_path / "audit-output"
        (base / "p1_fingerprinting").mkdir(parents=True)
        (base / "p1_fingerprinting" / "environment.json").write_text("{not json")
        run_viz_arch_extraction(
            tmp_path, scope={"target": None}, existing_viz={},
            output_dir=base / "p3_automated_triage", skip_tools=False,
        )
        mock_sol2uml.assert_called_once()
