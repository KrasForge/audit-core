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

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_success(self, _w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        # slither writes the .dot files *during* the run.
        def _side(*_a, **_k):
            (tmp_path / "Token.transfer.dot").write_text("digraph { entry -> body }")
            (tmp_path / "Token.approve.dot").write_text("digraph { entry -> check }")
            return _fake_run_ok("printed cfg")
        mock_run.side_effect = _side

        entries = run_slither_cfg(tmp_path, out_dir)
        assert len(entries) == 2
        assert all(e.tool == "slither" for e in entries)
        assert all(e.format == "dot" for e in entries)
        # Files copied to cfg/ subdir
        assert (out_dir / "cfg").is_dir()
        # The run's dots are cleaned up from the repo, not left to linger.
        assert list(tmp_path.glob("*.dot")) == []

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_ignores_preexisting_stray_dot(self, _w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        # A leftover call-graph dot present BEFORE the CFG run must not be
        # mislabeled as a CFG, and must be left untouched.
        (tmp_path / "surya-call-graph.dot").write_text("digraph { A -> B }")

        def _side(*_a, **_k):
            (tmp_path / "Token.transfer.dot").write_text("digraph { entry -> body }")
            return _fake_run_ok("printed cfg")
        mock_run.side_effect = _side

        entries = run_slither_cfg(tmp_path, out_dir)
        assert len(entries) == 1
        assert entries[0].address == "Token.transfer"
        # Stray pre-existing dot untouched; this run's own dot cleaned up.
        assert (tmp_path / "surya-call-graph.dot").exists()
        assert not (tmp_path / "Token.transfer.dot").exists()

    @patch(f"{_MOD}.run", return_value=_fake_run_empty())
    @patch(f"{_MOD}.which", return_value=True)
    def test_no_dot_files(self, _w, _r, tmp_path):
        assert run_slither_cfg(tmp_path, tmp_path) == []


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
                {"tool": "panoramix", "address": "0xabc", "format": "sol",
                 "path": "panoramix.sol"},
            ],
        }
        result = run_viz_arch_extraction(
            tmp_path, scope={}, existing_viz=existing,
            output_dir=out, skip_tools=True,
        )
        assert len(result.storageMaps) == 1
        assert result.storageMaps[0].tool == "forge"
        assert len(result.decompilations) == 1
        assert result.decompilations[0].tool == "panoramix"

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
