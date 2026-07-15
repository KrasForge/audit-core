"""Tests for Phase 1.7.1 — Source-Level Architecture Visualization."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from audit_core.models import VisualizationEntry, Visualizations
from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
    _generate_soroban_mermaid_call_graph,
    _run_soroban_arch_viz,
    _scope_contracts,
    find_source_root,
    run_forge_flatten,
    run_slither_call_graph,
    run_slither_inheritance_graph,
    run_sol2seq,
    run_sol2uml_class,
    run_solgraph,
    run_source_level_arch_viz,
    run_surya_graph,
    run_surya_inheritance,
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

        # Simulate slither writing a .dot file into cwd *during* the run.
        def _side_effect(cmd, cwd, timeout):
            (Path(cwd) / "all_contracts.call-graph.dot").write_text(
                "digraph { X -> Y }"
            )
            return _fake_run_ok("printed call-graph")

        mock_run.side_effect = _side_effect

        result = run_slither_call_graph(tmp_path, out_dir)
        assert result is not None
        assert result.tool == "slither"
        assert result.format == "dot"
        # The produced dot is cleaned up from the repo root afterwards. (#955)
        assert list(tmp_path.glob("*.dot")) == []

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", return_value=_fake_run_empty())
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_no_dot_files(self, mock_which, mock_run, tmp_path):
        result = run_slither_call_graph(tmp_path, tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_preexisting_dot_not_collected(self, mock_which, mock_run, tmp_path):
        # #955: a .dot already in the repo (not produced by this run) must not
        # be picked up as this printer's output.
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        (tmp_path / "stale.dot").write_text("digraph { STALE }")
        mock_run.return_value = _fake_run_ok("printed call-graph")

        result = run_slither_call_graph(tmp_path, out_dir)
        assert result is None
        # The pre-existing dot is left untouched (only produced dots are removed).
        assert (tmp_path / "stale.dot").exists()


class TestRunSlitherInheritanceGraph:
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False)
    def test_skip_when_not_installed(self, mock_which, tmp_path):
        result = run_slither_inheritance_graph(tmp_path, tmp_path)
        assert result is None

    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_inheritance_not_polluted_by_call_graph(
        self, mock_which, mock_run, tmp_path,
    ):
        # #955: the call-graph printer's dots must not be re-collected into the
        # inheritance graph.
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout):
            printer = cmd[cmd.index("--print") + 1]
            if printer == "call-graph":
                (Path(cwd) / "all_contracts.call-graph.dot").write_text(
                    "digraph { CALLGRAPH }"
                )
            elif printer == "inheritance-graph":
                (Path(cwd) / "inheritance-graph.dot").write_text(
                    "digraph { INHERITANCE }"
                )
            return _fake_run_ok("ok")

        mock_run.side_effect = _side_effect

        cg = run_slither_call_graph(tmp_path, out_dir)
        ih = run_slither_inheritance_graph(tmp_path, out_dir)
        assert cg is not None and ih is not None

        ih_content = (out_dir / "slither-inheritance-graph.dot").read_text()
        assert "INHERITANCE" in ih_content
        assert "CALLGRAPH" not in ih_content
        # No stray dots left behind in the repo root.
        assert list(tmp_path.glob("*.dot")) == []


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

    @patch(
        "audit_core.phases.p1_fingerprinting.source_level_arch_viz._run_soroban_arch_viz"
    )
    def test_soroban_dispatch_case_insensitive(self, mock_soroban, tmp_path):
        # #956: "Soroban" / "soroban-sdk" must route to the Rust toolchain,
        # not fall through to the Solidity tools on a Rust repo.
        mock_soroban.return_value = Visualizations()
        for fw in ("soroban", "Soroban", "soroban-sdk"):
            mock_soroban.reset_mock()
            run_source_level_arch_viz(
                tmp_path, scope={}, environment={"framework": fw},
                fingerprint={}, existing_viz={}, output_dir=tmp_path / "o",
            )
            mock_soroban.assert_called_once()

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
        run_source_level_arch_viz(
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


# ── #1768 regressions ───────────────────────────────────────────────────────

_MOD = "audit_core.phases.p1_fingerprinting.source_level_arch_viz"


class TestPerFileNameCollision:
    """#1768 MEDIUM: per-file outputs must not collide on basename."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_solgraph_no_basename_collision(self, mock_which, mock_run, tmp_path):
        # Same basename in two directories used to both write solgraph/Vault.dot.
        _make_sol(tmp_path, "src/v1/Vault.sol")
        _make_sol(tmp_path, "src/v2/Vault.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { f1 -> f2 }")

        entries = run_solgraph(tmp_path, tmp_path / "src", out_dir)

        assert len(entries) == 2
        # Distinct output paths, and both files actually survive on disk.
        assert len({e.path for e in entries}) == 2
        assert len(list((out_dir / "solgraph").glob("*.dot"))) == 2

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2seq_no_basename_collision(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path, "interfaces/IERC20.sol")
        _make_sol(tmp_path, "mocks/IERC20.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("sequenceDiagram\nA->>B: call")

        entries = run_sol2seq(tmp_path, tmp_path, out_dir)

        assert len(entries) == 2
        assert len({e.path for e in entries}) == 2
        assert len(list((out_dir / "sol2seq").glob("*.mmd"))) == 2

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_forge_flatten_no_basename_collision(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path, "src/v1/Vault.sol")
        _make_sol(tmp_path, "src/v2/Vault.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout):
            out_path = Path(cmd[cmd.index("--output") + 1])
            out_path.write_text("// flattened")
            return _fake_run_ok("ok")

        mock_run.side_effect = _side_effect

        entries = run_forge_flatten(tmp_path, tmp_path / "src", out_dir)

        assert len(entries) == 2
        assert len({e.path for e in entries}) == 2
        assert len(list((out_dir / "flattened").glob("*.flat.sol"))) == 2


class TestSuryaDependencyFilter:
    """#1768 LOW: surya argv must exclude vendored-dependency dirs."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_surya_graph_excludes_dependency_dirs(self, mock_which, mock_run, tmp_path):
        # find_source_root falls back to repo → rglob would otherwise pull in deps.
        _make_sol(tmp_path, "Core.sol")
        _make_sol(tmp_path, "lib/forge-std/Std.sol")
        _make_sol(tmp_path, "node_modules/oz/ERC20.sol")
        _make_sol(tmp_path, "out/Compiled.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")

        run_surya_graph(tmp_path, tmp_path, out_dir)

        cmd = mock_run.call_args[0][0]
        joined = " ".join(cmd)
        assert "Core.sol" in joined
        assert "forge-std" not in joined
        assert "node_modules" not in joined
        assert "/out/" not in joined

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_surya_inheritance_excludes_dependency_dirs(self, mock_which, mock_run, tmp_path):
        _make_sol(tmp_path, "Core.sol")
        _make_sol(tmp_path, "lib/forge-std/Std.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")

        run_surya_inheritance(tmp_path, tmp_path, out_dir)

        joined = " ".join(mock_run.call_args[0][0])
        assert "Core.sol" in joined
        assert "forge-std" not in joined


class TestMermaidCallGraphEscaping:
    """#1768 LOW: call-graph node ids/labels built from raw stems must be
    sanitized/escaped."""

    def test_node_ids_and_labels_sanitized(self, tmp_path):
        import re as _re

        # A file whose stem contains a quote is valid on Linux; unescaped it
        # would inject `a")["a")"]` and break the Mermaid diagram.
        weird = tmp_path / 'a").rs'
        weird.write_text("pub fn f() { invoke_contract(); }\n")

        result = _generate_soroban_mermaid_call_graph(tmp_path, [weird])

        assert result  # an edge (caller -> invoke_contract) was produced
        assert 'a")["a")"]' not in result          # no raw injection
        assert "#quot;" in result                    # the quote was escaped
        # Every node-declaration line must use a Mermaid-safe identifier.
        for line in result.splitlines():
            stripped = line.strip()
            if not stripped or stripped == "flowchart TD" or "-->" in stripped:
                continue
            m = _re.match(r"([^\[\s]+)\[", stripped)
            assert m, stripped
            assert _re.fullmatch(r"[A-Za-z0-9_]+", m.group(1)), m.group(1)


class TestSorobanCargoCallStack:
    """#1768 MEDIUM: cargo-call-stack entry path must be relative to
    output_dir (like its siblings), not repo."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which")
    def test_cargo_path_relative_to_output_dir(self, mock_which, mock_run, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        out = repo / "audit-output"
        mock_which.side_effect = lambda tool: tool == "cargo-call-stack"
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")

        result = _run_soroban_arch_viz(repo, {}, {}, {}, output_dir=out)

        cargo = [e for e in result.callGraphs if e.tool == "cargo-call-stack"]
        assert len(cargo) == 1
        # Sibling entries use relative_to(output_dir); this must match.
        assert cargo[0].path == "visualizations/cargo-call-stack.dot"

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which")
    def test_cargo_output_dir_outside_repo_no_crash(self, mock_which, mock_run, tmp_path):
        # With output_dir outside repo, relative_to(repo) used to raise
        # ValueError and crash the whole Soroban viz.
        repo = tmp_path / "repo"
        repo.mkdir()
        out = tmp_path / "external-output"
        mock_which.side_effect = lambda tool: tool == "cargo-call-stack"
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")

        result = _run_soroban_arch_viz(repo, {}, {}, {}, output_dir=out)

        cargo = [e for e in result.callGraphs if e.tool == "cargo-call-stack"]
        assert len(cargo) == 1
        assert cargo[0].path == "visualizations/cargo-call-stack.dot"
