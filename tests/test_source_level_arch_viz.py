"""Tests for Phase 1.7.1 — Source-Level Architecture Visualization."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.models import VisualizationEntry, Visualizations
from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
    _generate_soroban_mermaid_call_graph,
    _generate_soroban_mermaid_trait_diagram,
    _in_scope_sol_files,
    _rs_module_name,
    _run_soroban_arch_viz,
    _scope_contracts,
    find_source_root,
    merge_visualizations,
    run_forge_flatten,
    run_slither_call_graph,
    run_slither_inheritance_graph,
    run_sol2seq,
    run_sol2uml_class,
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

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_success(self, mock_which, mock_sweep_which, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        # Simulate slither writing a .dot file into cwd *during* the run.
        # cwd is the project root the sweep ran from, which for a single-root
        # repo is still the repo. (#3774)
        def _side_effect(cmd, cwd, timeout, **kwargs):
            (Path(cwd) / "all_contracts.call-graph.dot").write_text(
                "digraph { X -> Y }"
            )
            return _fake_run_ok("printed call-graph\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        result = run_slither_call_graph(tmp_path, out_dir)
        assert result is not None
        assert result.tool == "slither"
        assert result.format == "dot"
        # The produced dot is cleaned up from the repo root afterwards. (#955)
        assert list(tmp_path.glob("*.dot")) == []

    @patch("audit_core.slither_multiroot.run", return_value=_fake_run_empty())
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_no_dot_files(self, mock_which, mock_sweep_which, mock_run, tmp_path):
        result = run_slither_call_graph(tmp_path, tmp_path)
        assert result is None

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_preexisting_dot_not_collected(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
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

    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_inheritance_not_polluted_by_call_graph(
        self, mock_which, mock_sweep_which, mock_run, tmp_path,
    ):
        # #955: the call-graph printer's dots must not be re-collected into the
        # inheritance graph.
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout, **kwargs):
            printer = cmd[cmd.index("--print") + 1]
            if printer == "call-graph":
                (Path(cwd) / "all_contracts.call-graph.dot").write_text(
                    "digraph { CALLGRAPH }"
                )
            elif printer == "inheritance-graph":
                (Path(cwd) / "inheritance-graph.dot").write_text(
                    "digraph { INHERITANCE }"
                )
            return _fake_run_ok("ok\n. analyzed (1 contracts)")

        mock_run.side_effect = _side_effect

        cg = run_slither_call_graph(tmp_path, out_dir)
        ih = run_slither_inheritance_graph(tmp_path, out_dir)
        assert cg is not None and ih is not None

        ih_content = (out_dir / "slither-inheritance-graph.dot").read_text()
        assert "INHERITANCE" in ih_content
        assert "CALLGRAPH" not in ih_content
        # No stray dots left behind in the repo root.
        assert list(tmp_path.glob("*.dot")) == []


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
        # Equality became containment when the phase started recording its own
        # skipped-tool line in notes; the carried-forward note must still be
        # there untouched. (#3250)
        assert "check slither output" in result.notes.splitlines()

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
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_slither_inheritance_graph", return_value=None)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_slither_call_graph", return_value=None)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_surya_inheritance")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_surya_graph")
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run_sol2uml_class")
    def test_collects_tool_outputs(
        self, mock_sol2uml, mock_surya_g, mock_surya_i,
        mock_sl_cg, mock_sl_ig, mock_sol2seq, tmp_path,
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
    """#1768 MEDIUM: cargo-call-stack entry path must follow the same
    convention as its siblings, not be built from repo."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which")
    def test_cargo_path_relative_to_viz_dir(self, mock_which, mock_run, tmp_path):
        # Rewritten for #2660/#2903: this used to assert the old, broken
        # output-dir-relative form ("visualizations/cargo-call-stack.dot"),
        # which graph_analysis resolves to visualizations/visualizations/...
        repo = tmp_path / "repo"
        repo.mkdir()
        out = repo / "audit-output"
        mock_which.side_effect = lambda tool: tool == "cargo-call-stack"
        mock_run.return_value = _fake_run_ok("digraph { A -> B }")

        result = _run_soroban_arch_viz(repo, {}, {}, {}, output_dir=out)

        cargo = [e for e in result.callGraphs if e.tool == "cargo-call-stack"]
        assert len(cargo) == 1
        # Sibling EVM entries are relative to viz_dir; this must match.
        assert cargo[0].path == "cargo-call-stack.dot"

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
        assert cargo[0].path == "cargo-call-stack.dot"


# ── #2660 / #2892 / #2893 / #2896 / #2897 / #2900 / #2903 / #2906 / #2909 ────


def _fake_run_fail(stdout: str = "", stderr: str = "", code: int = 1):
    """Fake CompletedProcess for a tool that exited non-zero."""
    import subprocess

    return subprocess.CompletedProcess([], code, stdout=stdout, stderr=stderr)


def _make_rs(repo: Path, rel: str, body: str) -> Path:
    f = repo / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(body)
    return f


class TestSorobanEntryPathConvention:
    """#2660 / #2903: Soroban entries recorded a path relative to the base
    output dir while Phase 1.7.5 resolves it under ``<output_dir>/
    visualizations`` — every Soroban graph resolved to a doubled
    ``visualizations/visualizations/…`` and was dropped."""

    def test_call_graph_path_resolves_under_viz_dir(self, tmp_path):
        # graph_analysis joins output_dir/"visualizations" + entry.path; with
        # the doubled prefix it logged "call graph not found" and the whole
        # Soroban cross-contract analysis produced nothing. (#2660)
        repo = tmp_path / "repo"
        _make_rs(repo, "src/pool.rs",
                 "pub fn f(e: Env, a: Address) "
                 "{ let c = OracleClient::new(&e, &a); }\n")
        _make_rs(repo, "src/oracle.rs", "pub fn price() -> u32 { 1 }\n")
        out = tmp_path / "out"

        result = _run_soroban_arch_viz(repo, {}, {}, {}, output_dir=out,
                                       skip_tools=True)

        assert len(result.callGraphs) == 1
        entry = result.callGraphs[0]
        assert entry.path == "soroban-call-graph.mmd"
        assert (out / "visualizations" / entry.path).is_file()

    def test_trait_diagram_path_resolves_under_viz_dir(self, tmp_path):
        # Same defect on the inheritance side: graph_analysis logged "trait
        # diagram not found" and returned an empty traitAnalysis. (#2903)
        repo = tmp_path / "repo"
        _make_rs(repo, "src/traits.rs",
                 "pub trait Vault { fn deposit(&self); }\n"
                 "impl Vault for MyVault { fn deposit(&self) {} }\n")
        out = tmp_path / "out"

        result = _run_soroban_arch_viz(repo, {}, {}, {}, output_dir=out,
                                       skip_tools=True)

        assert len(result.inheritanceGraphs) == 1
        entry = result.inheritanceGraphs[0]
        assert entry.path == "soroban-trait-diagram.mmd"
        assert (out / "visualizations" / entry.path).is_file()


class TestRunnerExitCodes:
    """#2892: success was inferred from output presence, never the exit code."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2uml_failure_does_not_report_stale_svg(
        self, mock_which, mock_run, tmp_path,
    ):
        # A failed sol2uml left last run's SVG on disk, so the phase logged
        # "class diagram generated" and handed the auditor a diagram of the
        # *previous* source as if it described the code under review. (#2892)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        (out_dir / "sol2uml-class.svg").write_text("STALE DIAGRAM FROM LAST WEEK")
        mock_run.return_value = _fake_run_fail(
            stderr="Error: Failed to parse solidity code",
        )

        result = run_sol2uml_class(tmp_path, tmp_path / "src", out_dir)

        assert result is None
        # The stale diagram is cleared, not left to be picked up next time.
        assert not (out_dir / "sol2uml-class.svg").exists()

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_surya_graph_partial_output_on_failure_not_recorded(
        self, mock_which, mock_run, tmp_path,
    ):
        # surya streamed a partial DOT then bailed; recording it advertises an
        # incomplete call graph as a complete one. (#2892)
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_fail(
            stdout="digraph { A -> ", stderr="parse error",
        )

        assert run_surya_graph(tmp_path, tmp_path / "src", out_dir) is None

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_surya_inheritance_partial_output_on_failure_not_recorded(
        self, mock_which, mock_run, tmp_path,
    ):
        # (#2892)
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_fail(stdout="digraph { A -> ")

        assert run_surya_inheritance(tmp_path, tmp_path / "src", out_dir) is None

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2seq_skips_failed_files(
        self, mock_which, mock_run, tmp_path,
    ):
        # (#2892)
        _make_sol(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_fail(stdout="digraph { f1 -> ")

        assert run_sol2seq(tmp_path, tmp_path / "src", out_dir) == []


class TestPerFileToolsSkipVendoredDirs:
    """#2893: sol2seq / forge-flatten used a raw ``rglob("*.sol")``,
    so a repo-root fallback source root graphed every dependency file."""

    @staticmethod
    def _monorepo(repo: Path) -> None:
        _make_sol(repo, "packages/core/contracts/Vault.sol")
        _make_sol(repo, "lib/forge-std/src/Test.sol")
        _make_sol(repo, "node_modules/@openzeppelin/contracts/ERC20.sol")
        _make_sol(repo, "out/Compiled.sol")

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2seq_only_in_scope_files(self, mock_which, mock_run, tmp_path):
        # (#2893)
        self._monorepo(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("sequenceDiagram\nA->>B: call")

        entries = run_sol2seq(tmp_path, tmp_path, out_dir)

        assert [e.scope for e in entries] == ["packages/core/contracts/Vault.sol"]
        assert mock_run.call_count == 1

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_forge_flatten_only_in_scope_files(self, mock_which, mock_run, tmp_path):
        # (#2893)
        self._monorepo(tmp_path)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def _side_effect(cmd, cwd, timeout):
            Path(cmd[cmd.index("--output") + 1]).write_text("// flattened")
            return _fake_run_ok("ok")

        mock_run.side_effect = _side_effect

        entries = run_forge_flatten(tmp_path, tmp_path, out_dir)

        assert [e.scope for e in entries] == ["packages/core/contracts/Vault.sol"]
        assert mock_run.call_count == 1

    def test_directory_named_dot_sol_is_not_a_contract(self, tmp_path):
        # Foundry's artifact layout creates directories called ``Vault.sol``;
        # rglob matches them and they were handed to per-file tools as if they
        # were contracts. (#2893)
        _make_sol(tmp_path, "src/Vault.sol")
        (tmp_path / "src" / "Artifacts.sol").mkdir(parents=True)

        files = _in_scope_sol_files(tmp_path, tmp_path / "src")

        assert [f.name for f in files] == ["Vault.sol"]


class TestSorobanModuleIdentity:
    """#2896: module identity was the bare file stem, so a Cargo workspace —
    every crate is ``<crate>/src/lib.rs`` — collapsed onto one node."""

    def test_workspace_crates_are_distinct_modules(self, tmp_path):
        # Every crate mapping to the stem "lib" meant no XxxClient::new could
        # resolve, so the call graph of a workspace whose cross-contract calls
        # are the entire point came out empty. (#2896)
        repo = tmp_path / "repo"
        oapp = _make_rs(
            repo, "contracts/oapp/src/lib.rs",
            "pub fn send(e: Env, a: Address) "
            "{ let c = EndpointClient::new(&e, &a); }\n",
        )
        endpoint = _make_rs(repo, "contracts/endpoint/src/lib.rs",
                            "pub fn recv() {}\n")

        assert _rs_module_name(oapp) == "oapp"
        assert _rs_module_name(endpoint) == "endpoint"

        graph = _generate_soroban_mermaid_call_graph(repo, [oapp, endpoint])

        assert "oapp --> endpoint" in graph

    def test_mod_rs_takes_its_directory_name(self, tmp_path):
        # (#2896)
        repo = tmp_path / "repo"
        mod = _make_rs(repo, "src/pool/mod.rs", "pub fn f() {}\n")
        assert _rs_module_name(mod) == "pool"

    def test_two_crates_callers_not_merged(self, tmp_path):
        # Both crates' clients used to land in one module_clients["lib"]
        # bucket, misattributing which crate makes the call. (#2896)
        repo = tmp_path / "repo"
        a = _make_rs(repo, "contracts/a/src/lib.rs",
                     "pub fn f(e: Env, x: Address) { OracleClient::new(&e, &x); }\n")
        b = _make_rs(repo, "contracts/b/src/lib.rs",
                     "pub fn g(e: Env, x: Address) { RouterClient::new(&e, &x); }\n")
        _make_rs(repo, "contracts/oracle/src/lib.rs", "pub fn price() {}\n")
        _make_rs(repo, "contracts/router/src/lib.rs", "pub fn route() {}\n")
        oracle = repo / "contracts/oracle/src/lib.rs"
        router = repo / "contracts/router/src/lib.rs"

        graph = _generate_soroban_mermaid_call_graph(repo, [a, b, oracle, router])

        assert "a --> oracle" in graph
        assert "b --> router" in graph
        assert "a --> router" not in graph
        assert "b --> oracle" not in graph


class TestResolveClientNoLoosePrefix:
    """#2897: the ``startswith`` fallback invented cross-contract edges."""

    def test_sdk_token_client_not_bound_to_local_module(self, tmp_path):
        # soroban_sdk's ubiquitous TokenClient::new was attached to any module
        # whose name merely starts with "token", asserting a trust boundary —
        # and a cross-contract call — that does not exist. (#2897)
        repo = tmp_path / "repo"
        vault = _make_rs(repo, "src/vault.rs",
                         "pub fn d(e: Env, a: Address) "
                         "{ let t = TokenClient::new(&e, &a); }\n")
        token_utils = _make_rs(repo, "src/token_utils.rs", "pub fn scale() {}\n")

        graph = _generate_soroban_mermaid_call_graph(repo, [vault, token_utils])

        assert "vault --> token_utils" not in graph
        assert "soroban-sdk" in graph  # recorded as an explicit external node

    def test_unresolvable_client_is_withheld(self, tmp_path):
        # "PoolManagerClient" used to prefix-match the unrelated module "pool".
        # An edge that cannot be established soundly is withheld. (#2897)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { PoolManagerClient::new(&e, &a); }\n",
        )
        pool = _make_rs(repo, "src/pool.rs", "pub fn p() {}\n")

        assert _generate_soroban_mermaid_call_graph(repo, [router, pool]) == ""

    def test_exact_match_still_resolves(self, tmp_path):
        # The sound matches must survive the fallback removal. (#2897)
        repo = tmp_path / "repo"
        a = _make_rs(repo, "src/vault.rs",
                     "pub fn f(e: Env, x: Address) { OracleClient::new(&e, &x); }\n")
        b = _make_rs(repo, "src/oracle.rs", "pub fn price() {}\n")

        assert "vault --> oracle" in _generate_soroban_mermaid_call_graph(repo, [a, b])


class TestTraitDiagramMermaidValidity:
    """#2900: a ``where`` clause was emitted verbatim as a Mermaid class name."""

    @staticmethod
    def _assert_renderable(diagram: str) -> None:
        import re as _re

        for line in diagram.splitlines()[1:]:
            stripped = line.strip()
            if stripped.startswith("class "):
                ident = stripped.split()[1]
                assert _re.fullmatch(r"[A-Za-z0-9_]+", ident), stripped
            else:
                parts = stripped.split()
                assert len(parts) == 3, stripped
                assert _re.fullmatch(r"[A-Za-z0-9_]+", parts[0]), stripped
                assert _re.fullmatch(r"[A-Za-z0-9_]+", parts[2]), stripped

    def test_where_clause_not_emitted_as_class_name(self, tmp_path):
        # `trait Vault: Base where Self: Sized,` wrote the whole where clause —
        # spaces, commas, newlines — into `class … { <<trait>> }`, so the file
        # was unrenderable and the entire inheritance diagram was lost while
        # inheritanceGraphs still advertised it as generated. (#2900)
        f = _make_rs(
            tmp_path, "traits.rs",
            "pub trait Vault: Base\n"
            "where\n"
            "    Self: Sized,\n"
            "{ fn deposit(&self); }\n"
            "impl Vault for MyVault { fn deposit(&self) {} }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "where" not in diagram
        assert "Self: Sized" not in diagram
        assert "    class Base { <<trait>> }" in diagram
        assert "    Vault --|> Base" in diagram
        self._assert_renderable(diagram)

    def test_multiline_bounds_still_collected(self, tmp_path):
        # Cutting at the `where` must not throw away bounds that legitimately
        # wrap onto the next line. (#2900)
        f = _make_rs(
            tmp_path, "traits.rs",
            "pub trait Vault:\n"
            "    Base\n"
            "    + Auth\n"
            "{ fn deposit(&self); }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "    Vault --|> Base" in diagram
        assert "    Vault --|> Auth" in diagram
        self._assert_renderable(diagram)


class TestVisualizationsFieldPreservation:
    """#2906 / #2909: re-running Phase 1.7.1 wiped the fields it does not own."""

    _EXISTING = {
        "storageMaps": [{"tool": "slither", "contract": "Vault",
                         "format": "md", "path": "storage/Vault.md"}],
        "cfgs": [{"tool": "slither", "address": "0xabc", "format": "dot",
                  "path": "cfg/Vault.dot"}],
        "dfgs": [{"tool": "slither", "address": "0xabc", "format": "dot",
                  "path": "dfg/Vault.dot"}],
        "decompilations": [{"tool": "heimdall", "address": "0xabc",
                            "format": "sol", "path": "decomp/0xabc.sol"}],
        "flattenedFiles": [{"tool": "forge-flatten", "scope": "src/Vault.sol",
                            "format": "sol", "path": "flattened/Vault.flat.sol"}],
        "notes": "keep me",
    }

    def test_rerun_preserves_other_phases_artifacts(self, tmp_path):
        # Re-running /fingerprint after installing a missing binary overwrote
        # visualizations.json and destroyed the storage maps, CFGs, DFGs,
        # decompilations and flattened files written by 1.7.2 / 1.7.3 / 3.1.4 —
        # Phase 1.7.5 and the Phase 8 report then saw no such artefacts.
        # (#2906)
        _make_sol(tmp_path)
        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz=dict(self._EXISTING),
            output_dir=tmp_path / "out", skip_tools=True,
        )

        assert [e.contract for e in result.storageMaps] == ["Vault"]
        assert [e.path for e in result.cfgs] == ["cfg/Vault.dot"]
        assert [e.path for e in result.dfgs] == ["dfg/Vault.dot"]
        assert [e.path for e in result.decompilations] == ["decomp/0xabc.sol"]
        assert [e.path for e in result.flattenedFiles] == ["flattened/Vault.flat.sol"]
        # The carried-forward note survives; the phase now also appends its own
        # skipped-tool line rather than leaving the skip out of the artifact
        # entirely, so this is containment rather than equality. (#3250)
        assert "keep me" in result.notes.splitlines()
        # …and the re-hydrated entries survive serialization back to disk.
        d = result.to_dict()
        assert d["cfgs"][0]["address"] == "0xabc"
        assert d["storageMaps"][0]["contract"] == "Vault"

    def test_soroban_rerun_preserves_other_phases_artifacts(self, tmp_path):
        # The Soroban branch had the same defect and additionally hardcoded
        # flattenedFiles=[]. (#2906)
        repo = tmp_path / "repo"
        repo.mkdir()
        result = _run_soroban_arch_viz(
            repo, {}, {}, dict(self._EXISTING),
            output_dir=tmp_path / "out", skip_tools=True,
        )

        assert [e.path for e in result.cfgs] == ["cfg/Vault.dot"]
        assert [e.path for e in result.dfgs] == ["dfg/Vault.dot"]
        assert [e.path for e in result.flattenedFiles] == ["flattened/Vault.flat.sol"]
        # As above: the prior note is kept, alongside the new skip line. (#3250)
        assert "keep me" in result.notes.splitlines()

    def test_produced_field_wins_over_existing(self):
        # A field this run populated must not be shadowed by the old one.
        # (#2909)
        produced = Visualizations(callGraphs=[
            VisualizationEntry("surya", "src", "dot", "surya-call-graph.dot"),
        ])
        merged = merge_visualizations(
            {"callGraphs": [{"tool": "stale", "scope": "old", "format": "dot",
                             "path": "old.dot"}]},
            produced,
        )
        assert [e.tool for e in merged.callGraphs] == ["surya"]

    def test_explicit_null_and_unknown_shape_degrade(self):
        # An explicit JSON null is not an absent key, and an entry carrying
        # fields the model does not declare must be carried through rather than
        # raise or be silently dropped. (#2909)
        merged = merge_visualizations(
            {"cfgs": None,
             "dfgs": [{"tool": "slither", "address": "0x1", "format": "dot",
                       "path": "d.dot", "unexpected": 1}]},
            Visualizations(),
        )
        assert merged.cfgs == []
        assert len(merged.dfgs) == 1
        assert merged.to_dict()["dfgs"][0]["path"] == "d.dot"


# ── #3149 / #3151 / #3153 / #3155 / #3157 / #3159 / #3161 / #3250 ───────────


class TestInScopeFileOrderIsStable:
    """#3149: ``rglob`` order made the artifact filesystem-dependent."""

    def test_in_scope_sol_files_sorted(self, tmp_path):
        # _in_scope_sol_files returned files in os.scandir order, so callGraphs /
        # sequenceDiagrams / flattenedFiles and the surya argv came out ordered
        # differently on a different checkout — a git diff of committed audit
        # output, and the Phase-10 re-audit delta, then reported an architecture
        # change where only the list order had moved. (#3149)
        for rel in ("src/zeta/Z.sol", "src/alpha/A.sol",
                    "src/mid/M.sol", "src/beta/B.sol"):
            _make_sol(tmp_path, rel)

        got = [str(p.relative_to(tmp_path))
               for p in _in_scope_sol_files(tmp_path, tmp_path / "src")]

        assert got == sorted(got)
        assert got == ["src/alpha/A.sol", "src/beta/B.sol",
                       "src/mid/M.sol", "src/zeta/Z.sol"]

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_per_file_entries_follow_sorted_order(self, mock_which, mock_run, tmp_path):
        # The per-file producers inherit the ordering, so the entry list itself
        # is reproducible. (#3149)
        for rel in ("src/zeta/Z.sol", "src/alpha/A.sol", "src/mid/M.sol"):
            _make_sol(tmp_path, rel)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fake_run_ok("digraph { a -> b }")

        entries = run_sol2seq(tmp_path, tmp_path / "src", out_dir)

        assert [e.scope for e in entries] == [
            "src/alpha/A.sol", "src/mid/M.sol", "src/zeta/Z.sol",
        ]


class TestOutOfRepoSourceRootDoesNotAbortPhase:
    """#3151: an absolute ``sourceRoot`` killed Phase 1.7.1 mid-way."""

    @staticmethod
    def _sol2uml_side_effect(cmd, cwd=None, timeout=None):
        # Only sol2uml takes ``-o``; the other binaries the orchestrator drives
        # simply produce nothing here.
        if "-o" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_text("<svg/>")
        return _fake_run_ok("ok" if "-o" in cmd else "")

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2uml_entry_records_out_of_repo_root(self, mock_which, mock_run, tmp_path):
        # environment.json can carry an absolute sourceRoot (a checkout mounted
        # outside the repo dir). sol2uml ran and produced the diagram, then the
        # unguarded source_root.relative_to(repo) raised ValueError out of
        # run_source_level_arch_viz: visualizations.json was never written and
        # the generated SVG was orphaned. (#3151)
        repo = tmp_path / "repo"
        repo.mkdir()
        shared = tmp_path / "shared"
        _make_sol(shared, "Vault.sol")
        mock_run.side_effect = self._sol2uml_side_effect

        entry = run_sol2uml_class(repo, shared, tmp_path / "viz")

        assert entry is not None
        assert entry.scope == str(shared)

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_surya_runners_survive_out_of_repo_root(self, mock_which, mock_run, tmp_path):
        # Same unguarded relative_to in the surya call/inheritance runners. (#3151)
        repo = tmp_path / "repo"
        repo.mkdir()
        shared = tmp_path / "shared"
        _make_sol(shared, "Vault.sol")
        mock_run.return_value = _fake_run_ok("digraph { a -> b }")

        assert run_surya_graph(repo, shared, tmp_path / "v1").scope == str(shared)
        assert run_surya_inheritance(repo, shared, tmp_path / "v2").scope == str(shared)

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_whole_phase_completes_with_out_of_repo_source_root(
        self, mock_which, mock_run, tmp_path,
    ):
        # The end-to-end symptom: the phase must return a Visualizations rather
        # than dying part-way through. (#3151)
        repo = tmp_path / "repo"
        repo.mkdir()
        shared = tmp_path / "shared"
        _make_sol(shared, "Vault.sol")
        mock_run.side_effect = self._sol2uml_side_effect

        result = run_source_level_arch_viz(
            repo, scope={}, environment={"sourceRoot": str(shared)},
            fingerprint={}, existing_viz={}, output_dir=tmp_path / "out",
        )

        assert isinstance(result, Visualizations)
        assert any(e.scope == str(shared) for e in result.callGraphs)


class TestForgeFlattenScopeContainment:
    """#3153: scope entries escaping the repo were flattened into the output."""

    @staticmethod
    def _copying_forge(cmd, cwd=None, timeout=None):
        Path(cmd[cmd.index("--output") + 1]).write_text(Path(cmd[2]).read_text())
        return _fake_run_ok("")

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_parent_traversal_entry_is_not_flattened(self, mock_which, mock_run, tmp_path):
        # A scope.json authored from a competition page listing
        # "../private/Secret.sol" had that file's contents copied verbatim into
        # audit-output/, from where Phase 8 report assembly can surface a file
        # the auditor never put in scope. (#3153)
        repo = tmp_path / "repo"
        repo.mkdir()
        secret = tmp_path / "private" / "Secret.sol"
        secret.parent.mkdir(parents=True, exist_ok=True)
        secret.write_text("// SECRET")
        out_dir = tmp_path / "viz"
        mock_run.side_effect = self._copying_forge

        entries = run_forge_flatten(repo, repo, out_dir, ["../private/Secret.sol"])

        assert entries == []
        assert mock_run.call_count == 0
        assert list((out_dir / "flattened").glob("*.sol")) == []

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_absolute_scope_entry_is_not_flattened(self, mock_which, mock_run, tmp_path):
        # ``repo / "/x.sol"`` is just ``/x.sol`` — an absolute entry escaped the
        # repo without needing any ``..`` at all. (#3153)
        repo = tmp_path / "repo"
        repo.mkdir()
        outside = tmp_path / "outside.sol"
        outside.write_text("// SECRET")
        mock_run.side_effect = self._copying_forge

        entries = run_forge_flatten(repo, repo, tmp_path / "viz", [str(outside)])

        assert entries == []
        assert mock_run.call_count == 0

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_non_string_scope_entry_does_not_raise(self, mock_which, mock_run, tmp_path):
        # ``c.endswith(".sol")`` raised AttributeError on a non-str entry; a
        # malformed scope file must degrade, not kill the phase. (#3153)
        repo = tmp_path / "repo"
        _make_sol(repo, "src/Vault.sol")
        mock_run.side_effect = self._copying_forge

        entries = run_forge_flatten(
            repo, repo, tmp_path / "viz", [None, 42, {"path": "x.sol"}, "src/Vault.sol"],
        )

        assert [e.scope for e in entries] == ["src/Vault.sol"]

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_in_repo_scope_entry_still_flattened(self, mock_which, mock_run, tmp_path):
        # The containment check must not cost the normal case. (#3153)
        repo = tmp_path / "repo"
        _make_sol(repo, "src/Vault.sol")
        out_dir = tmp_path / "viz"
        mock_run.side_effect = self._copying_forge

        entries = run_forge_flatten(repo, repo, out_dir, ["src/Vault.sol"])

        assert [e.scope for e in entries] == ["src/Vault.sol"]
        assert len(list((out_dir / "flattened").glob("*.flat.sol"))) == 1


class TestRustNestedGenericImpls:
    """#3155: ``<[^>]*>`` could not span a nested ``>``."""

    def test_impl_for_with_nested_generic_bound(self, tmp_path):
        # `impl<T: Into<Val>> Vault for TokenVault` matched nothing at all: the
        # inner `>` ended the generic group early, the following `\s+` failed,
        # and the optional group was then skipped. A real implementation
        # contributed no nodes and no edge, so the trait diagram omitted it —
        # and a crate whose impls all carry bounds emitted no diagram. (#3155)
        f = _make_rs(
            tmp_path, "vault.rs",
            "impl<T: Into<Val>> Vault for TokenVault { fn d(&self) {} }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "    class Vault { <<trait>> }" in diagram
        assert "    class TokenVault" in diagram
        assert "    TokenVault ..|> Vault" in diagram

    def test_impl_plain_with_nested_generic_bound(self, tmp_path):
        # Same defect in the plain `impl Struct {` pattern. (#3155)
        f = _make_rs(tmp_path, "h.rs", "impl<T: Into<Val>> Helper {\n}\n")

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "    class Helper" in diagram

    def test_trait_supertrait_with_nested_generic_bound(self, tmp_path):
        # And in the supertrait-bound pattern. (#3155)
        f = _make_rs(
            tmp_path, "t.rs",
            "pub trait Vault<T: Into<Val>>: Base { fn d(&self); }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "    Vault --|> Base" in diagram

    def test_simple_generics_still_match(self, tmp_path):
        # The un-nested case must keep working. (#3155)
        f = _make_rs(tmp_path, "s.rs", "impl<T> Vault for TokenVault { }\n")

        assert "TokenVault ..|> Vault" in _generate_soroban_mermaid_trait_diagram(
            tmp_path, [f])


class TestRustCommentAndStringStripping:
    """#3157: only whole-line ``//`` comments were stripped."""

    def test_trailing_and_block_comments_do_not_fabricate_traits(self, tmp_path):
        # `pub struct Foo;  // impl Ghost for Foo` and `/* impl Phantom for Foo */`
        # each produced a trait that does not exist plus an edge asserting Foo
        # implements it — the Phase-1 inheritance model a reviewer uses to reason
        # about trait dispatch and authorization was built out of prose. (#3157)
        f = _make_rs(
            tmp_path, "x.rs",
            "pub struct Foo;  // impl Ghost for Foo\n"
            "/* impl Phantom for Foo */\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "Ghost" not in diagram
        assert "Phantom" not in diagram
        assert diagram == ""

    def test_string_literal_is_not_scanned_as_code(self, tmp_path):
        # A `//` inside "https://…" must not start a comment, and the text of a
        # string literal is data, not code. (#3157)
        f = _make_rs(
            tmp_path, "x.rs",
            'const U: &str = "https://x/y";\n'
            'const S: &str = "impl Sneaky for Foo";\n'
            "impl Real for Thing { }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "Sneaky" not in diagram
        assert "    Thing ..|> Real" in diagram

    def test_block_comment_does_not_swallow_following_code(self, tmp_path):
        # Stripping must end at `*/`, not run to EOF. (#3157)
        f = _make_rs(
            tmp_path, "x.rs",
            "/* impl Ghost for Foo */\nimpl Real for Thing { }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "Ghost" not in diagram
        assert "    Thing ..|> Real" in diagram

    def test_lifetimes_are_not_mistaken_for_char_literals(self, tmp_path):
        # `'a` in `&'a str` is a lifetime; consuming it as an unterminated char
        # literal would blank out the rest of the file. (#3157)
        f = _make_rs(
            tmp_path, "x.rs",
            "fn f<'a>(x: &'a str) {}\nimpl Real for Thing { }\n",
        )

        assert "    Thing ..|> Real" in _generate_soroban_mermaid_trait_diagram(
            tmp_path, [f])

    def test_commented_out_client_call_makes_no_edge(self, tmp_path):
        # The call graph shares the stripper: a commented-out XxxClient::new must
        # not assert a cross-contract call, i.e. a trust boundary. (#3157)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { /* OracleClient::new(&e, &a); */ }\n",
        )
        oracle = _make_rs(repo, "src/oracle.rs", "pub fn price() {}\n")

        assert _generate_soroban_mermaid_call_graph(repo, [router, oracle]) == ""


class TestClientResolutionIsDeterministic:
    """#3159: the module index was built by iterating a ``set``."""

    def test_ambiguous_prefix_alias_is_withheld(self, tmp_path):
        # `layerzero_endpoint` and `lz_endpoint` both claim the alias `endpoint`,
        # so `EndpointClient::new` resolved to whichever the set yielded last:
        # the artifact named one of them on one run and the other on the next,
        # from byte-identical input, and one of the two edges was simply wrong.
        # An ambiguous client is withheld. (#3159)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { EndpointClient::new(&e, &a); }\n",
        )
        a = _make_rs(repo, "src/layerzero_endpoint.rs", "pub fn recv() {}\n")
        b = _make_rs(repo, "src/lz_endpoint.rs", "pub fn recv() {}\n")

        assert _generate_soroban_mermaid_call_graph(repo, [router, a, b]) == ""

    def test_ambiguous_collapsed_name_is_withheld(self, tmp_path):
        # `oapp_core` and `oappcore` collapse to the same string, and the
        # underscore-collapsing loop returned whichever the dict yielded first.
        # (#3159)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { OAppCoreClient::new(&e, &a); }\n",
        )
        a = _make_rs(repo, "src/oapp_core.rs", "pub fn x() {}\n")
        b = _make_rs(repo, "src/oappcore.rs", "pub fn y() {}\n")

        assert _generate_soroban_mermaid_call_graph(repo, [router, a, b]) == ""

    def test_exact_module_name_wins_over_prefix_alias(self, tmp_path):
        # A stripped-prefix alias could overwrite the *exact* name another
        # module owns, so `EndpointClient` landed on `layerzero_endpoint`
        # instead of the module actually called `endpoint`. (#3159)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { EndpointClient::new(&e, &a); }\n",
        )
        exact = _make_rs(repo, "src/endpoint.rs", "pub fn recv() {}\n")
        aliased = _make_rs(repo, "src/layerzero_endpoint.rs", "pub fn recv() {}\n")

        graph = _generate_soroban_mermaid_call_graph(repo, [router, exact, aliased])

        assert "router --> endpoint" in graph
        assert "router --> layerzero_endpoint" not in graph

    def test_unique_prefix_alias_still_resolves(self, tmp_path):
        # Withholding the ambiguous case must not cost the sound one. (#3159)
        repo = tmp_path / "repo"
        router = _make_rs(
            repo, "src/router.rs",
            "pub fn f(e: Env, a: Address) { EndpointClient::new(&e, &a); }\n",
        )
        ep = _make_rs(repo, "src/layerzero_endpoint.rs", "pub fn recv() {}\n")

        graph = _generate_soroban_mermaid_call_graph(repo, [router, ep])

        assert "router --> layerzero_endpoint" in graph


class TestTraitDiagramGeneratorRealRun:
    """#3161: the generator was only ever replaced by a mock."""

    def test_exact_class_diagram_body(self, tmp_path):
        # Every call site patched _generate_soroban_mermaid_trait_diagram out, so
        # 49 of its 57 statements never executed: a regression in the supertrait
        # split or in comment stripping would emit `::`-qualified paths or
        # doc-comment words as Mermaid class names — an unparseable diagram —
        # with the whole suite still green. This pins the real output. (#3161;
        # the prose words are held out by _strip_rs_comments, not by a word
        # table — see #3252)
        f = _make_rs(
            tmp_path, "lib.rs",
            "/// A trait implementation that provides the definition.\n"
            "pub trait A: B + core::fmt::Debug {}\n"
            "impl A for S {}\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert diagram == (
            "classDiagram\n"
            "    class A { <<trait>> }\n"
            "    class B { <<trait>> }\n"
            "    class Debug { <<trait>> }\n"
            "    class S\n"
            "    S ..|> A\n"
            "    A --|> B\n"
            "    A --|> Debug"
        )
        # The fully-qualified path is reduced to its last segment, and no prose
        # word from the doc comment survives as a class.
        assert "::" not in diagram
        assert "implementation" not in diagram
        assert "definition" not in diagram

    def test_duplicate_impls_emit_one_edge(self, tmp_path):
        # Duplicate-edge suppression was likewise never executed. (#3161)
        f = _make_rs(
            tmp_path, "lib.rs",
            "impl Vault for S { }\nimpl Vault for S { }\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert diagram.count("S ..|> Vault") == 1

    def test_no_traits_or_structs_yields_empty_string(self, tmp_path):
        # An empty diagram must be the empty string, not a bare `classDiagram`
        # header that a renderer would choke on. (#3161)
        f = _make_rs(tmp_path, "lib.rs", "pub fn helper() {}\n")

        assert _generate_soroban_mermaid_trait_diagram(tmp_path, [f]) == ""


class TestPerFileToolDiagnosticsAndSkipNotes:
    """#3250: total failure was indistinguishable from nothing-to-do."""

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_sol2seq_raw_keeps_tool_diagnostics(self, mock_which, mock_run, tmp_path):
        # Same for the sequence-diagram producer. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = subprocess.CompletedProcess(
            [], 3, stdout="", stderr="sol2seq: cannot resolve import",
        )

        run_sol2seq(tmp_path, tmp_path / "src", out_dir)

        raw = (out_dir / "raw" / "sol2seq.txt").read_text()
        assert "sol2seq: cannot resolve import" in raw
        assert "exit 3" in raw

    @patch(f"{_MOD}.run")
    @patch(f"{_MOD}.which", return_value=True)
    def test_forge_flatten_raw_keeps_tool_diagnostics(
        self, mock_which, mock_run, tmp_path,
    ):
        # And for forge flatten. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = subprocess.CompletedProcess(
            [], 1, stdout="", stderr="forge: compiler version not found",
        )

        run_forge_flatten(tmp_path, tmp_path / "src", out_dir)

        raw = (out_dir / "raw" / "forge-flatten.txt").read_text()
        assert "forge: compiler version not found" in raw

    @patch(f"{_MOD}.which", return_value=True)
    def test_no_in_scope_files_is_recorded_not_silent(self, mock_which, tmp_path):
        # "no .sol files" produced no raw artifact at all, so it read exactly
        # like a tool that ran and found nothing. (#3250)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        assert run_sol2seq(tmp_path, tmp_path / "src", out_dir) == []

        raw = (out_dir / "raw" / "sol2seq.txt").read_text()
        assert "no in-scope .sol files" in raw

    # The note is built through `tool_skip_reason`, which re-probes PATH via
    # `runner.which`. Patching only this module's `which` left the note naming
    # just the binaries genuinely missing from the machine, so the assertion
    # held only on a bare runner.
    @patch("audit_core.runner.which", return_value=None)
    @patch(f"{_MOD}.which", return_value=False)
    def test_absent_binaries_recorded_as_skipped_in_notes(
        self, mock_which, mock_runner_which, tmp_path,
    ):
        # No runner recorded a skippedReason anywhere in the artifact — an
        # absent binary was logged to stderr and nothing else — so an empty
        # callGraphs was indistinguishable from "the code has no call graph".
        # The run / N/A / skipped reconciliation that closes a phase could not
        # be done from visualizations.json at all. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")

        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=tmp_path / "out",
        )

        assert result.callGraphs == []
        assert "Phase 1.7.1 tools skipped:" in result.notes
        for binary in ("sol2uml", "surya", "slither", "sol2seq", "forge"):
            assert binary in result.notes
        assert "not found on PATH" in result.notes

    @patch(f"{_MOD}.which", return_value=False)
    def test_skip_note_is_replaced_not_stacked_on_rerun(self, mock_which, tmp_path):
        # notes is carried forward by merge_visualizations, so appending
        # unconditionally would stack an identical line per re-run. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")
        kwargs = {"scope": {}, "environment": {}, "fingerprint": {},
                  "output_dir": tmp_path / "out"}

        first = run_source_level_arch_viz(tmp_path, existing_viz={}, **kwargs)
        second = run_source_level_arch_viz(
            tmp_path, existing_viz={"notes": first.notes}, **kwargs,
        )

        assert second.notes.count("Phase 1.7.1 tools skipped:") == 1

    # ``tool_skip_reason`` consults runner.which, not this module's, so "every
    # binary is installed" is expressed by stubbing it directly.
    @patch(f"{_MOD}.tool_skip_reason", return_value="")
    @patch(f"{_MOD}.which", return_value=True)
    def test_stale_skip_note_dropped_once_binaries_installed(
        self, mock_which, mock_reason, tmp_path,
    ):
        # A re-run after installing the missing binary must not leave the stale
        # "skipped" claim behind, while an unrelated prior note survives. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")

        with patch(f"{_MOD}.run", return_value=_fake_run_empty()):
            result = run_source_level_arch_viz(
                tmp_path, scope={}, environment={}, fingerprint={},
                existing_viz={
                    "notes": "keep me\nPhase 1.7.1 tools skipped: surya — gone",
                },
                output_dir=tmp_path / "out",
            )

        assert result.notes == "keep me"

    def test_skip_tools_run_records_the_reason(self, tmp_path):
        # --skip-tools is a skip too, and must be visible in the artifact. (#3250)
        _make_sol(tmp_path, "src/Vault.sol")

        result = run_source_level_arch_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=tmp_path / "out", skip_tools=True,
        )

        assert "skipped (--skip-tools)" in result.notes


class TestDeadCodeAndDocAccuracy:
    """#3251 / #3252: code and comments that describe behaviour the module
    does not have."""

    @staticmethod
    def _module():
        import audit_core.phases.p1_fingerprinting.source_level_arch_viz as m

        return m

    def test_unreferenced_rust_regexes_are_gone(self):
        # `_RS_FN_DEF` and `_RS_USE_IMPORT` were compiled but referenced nowhere
        # in the repo, and `_RS_FN_DEF` was the only thing behind the call
        # graph's advertised "public entry points" — an auditor read the
        # flowchart as an entry-point map when no node has ever come from a
        # `pub fn`. (#3251)
        m = self._module()

        assert not hasattr(m, "_RS_FN_DEF")
        assert not hasattr(m, "_RS_USE_IMPORT")

    def test_module_header_does_not_document_a_missing_tool_table(self):
        # The header described a `(binary, output_kind, format,
        # run_args_builder)` tuple table that does not exist in the module, so a
        # maintainer looking for the tool registry looks for something that was
        # never written. (#3251)
        src = Path(self._module().__file__).read_text()
        header = src.split("_SOURCE_DIRS =")[0]

        assert "no tool dispatch table" in header

    def test_call_graph_docstring_disclaims_entry_points(self):
        # The docstring must state which edges it actually draws (client calls
        # and `invoke_contract`) and that the flowchart carries no entry-point
        # nodes, so an absent module reads as "no cross-contract call found"
        # rather than "no public API". (#3251)
        doc = _generate_soroban_mermaid_call_graph.__doc__ or ""

        assert "no entry-point nodes" in doc
        assert "invoke_contract" in doc

    def test_trait_diagram_docstring_credits_the_real_stripper(self):
        # The docstring credited "line comments" alone for keeping prose out,
        # which stopped being true at #3157 — comments *and* string literals are
        # blanked — so it pointed a maintainer at the wrong mechanism when
        # chasing a fabricated trait. (#3252)
        doc = _generate_soroban_mermaid_trait_diagram.__doc__ or ""

        assert "string literals" in doc
        assert "_strip_rs_comments" in doc

    def test_unreachable_common_words_filter_is_gone(self):
        # Every `_COMMON_WORDS` entry was lowercase but the table was only ever
        # consulted as `name[0].isupper() and name not in _COMMON_WORDS`, so the
        # clause could never be False: the advertised "exclude English words
        # captured from doc comments" behaviour did not exist, and the 40-entry
        # table gave maintainers false confidence that prose was filtered. (#3252)
        m = self._module()

        assert not hasattr(m, "_COMMON_WORDS")

    def test_std_trait_impl_still_yields_an_edge_and_a_node(self, tmp_path):
        # Reviving the table case-insensitively — the other fix on offer — would
        # have been worse than dead code: `From`/`Into`/`Type`/`Self` are real
        # Rust traits, so ordinary `impl From<Error> for ContractError` would
        # have lost both its `..|>` edge and the `ContractError` node, silently
        # deleting a relationship from the inheritance model. (#3252)
        f = _make_rs(
            tmp_path, "lib.rs",
            "impl From<Error> for ContractError {}\n"
            "impl Into<Val> for Amount {}\n",
        )

        diagram = _generate_soroban_mermaid_trait_diagram(tmp_path, [f])

        assert "    class ContractError" in diagram
        assert "    ContractError ..|> From" in diagram
        assert "    class Amount" in diagram
        assert "    Amount ..|> Into" in diagram


class TestCallGraphDotsReachTheDeliverable:
    """#3789 — the call-graph printer's dots were orphaned in the audited tree.

    Measured on a three-root target: 65 untracked ``*.call-graph.dot`` in the
    repo, ZERO ``*.call-graph.dot`` anywhere under audit-output, and
    ``callGraphs`` reported as an empty list by a phase that logged success.

    Two causes, and the test pins both, because either assertion alone admits
    the wrong fix. Asserting only that the tree is clean is satisfied by
    DELETING the graphs, which is #955's remedy and throws away output the
    audit paid to produce. Asserting only that the deliverable has them is
    satisfied by copying, which leaves the audited tree written to. The
    deliverable must gain them AND the tree must lose them.
    """

    @staticmethod
    def _multiroot(tmp_path: Path) -> Path:
        for name in ("RootA", "RootB"):
            root = tmp_path / name
            (root / "contracts").mkdir(parents=True)
            (root / "foundry.toml").write_text(
                '[profile.default]\nsrc = "contracts"\n'
            )
            (root / "contracts" / f"{name}.sol").write_text(
                f"pragma solidity ^0.8.24;\ncontract {name} {{}}\n"
            )
        return tmp_path

    @staticmethod
    def _slither_writes_dots(**_kw):
        """slither's call-graph printer, including its overwrite-in-place."""
        def _side_effect(cmd, cwd, timeout, **kwargs):
            printer = cmd[cmd.index("--print") + 1]
            if printer == "call-graph":
                for stem in ("all_contracts", Path(cwd).name):
                    (Path(cwd) / f"{stem}.call-graph.dot").write_text(
                        f"digraph {{ {Path(cwd).name}_{stem} }}"
                    )
            return _fake_run_ok("ok\n. analyzed (1 contracts)")

        return _side_effect

    @patch("audit_core.slither_multiroot.slither_compile_flags", return_value=[])
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_multiroot_dots_leave_the_tree_and_enter_the_output(
        self, mock_which, mock_sweep_which, mock_run, mock_flags, tmp_path,
    ):
        repo = self._multiroot(tmp_path / "repo")
        viz_dir = tmp_path / "audit-output" / "p1_fingerprinting" / "visualizations"
        viz_dir.mkdir(parents=True)
        mock_run.side_effect = self._slither_writes_dots()

        entry = run_slither_call_graph(repo, viz_dir)

        assert entry is not None
        # Half one: nothing of the printer's is left in the audited tree.
        assert list(repo.rglob("*.call-graph.dot")) == []
        # Half two: and it is all present in the deliverable.
        kept = sorted(p.name for p in viz_dir.rglob("*.call-graph.dot"))
        assert kept, "call graphs were disposed of instead of collected"
        # Per-root subpaths, because every root writes an `all_contracts`.
        assert (viz_dir / "call-graph" / "RootA" / "all_contracts.call-graph.dot").exists()
        assert (viz_dir / "call-graph" / "RootB" / "all_contracts.call-graph.dot").exists()

    @patch("audit_core.slither_multiroot.slither_compile_flags", return_value=[])
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_orphan_from_an_earlier_run_is_reclaimed(
        self, mock_which, mock_sweep_which, mock_run, mock_flags, tmp_path,
    ):
        """The absorbing state: a leftover occupied the name and was lost.

        slither writes deterministic filenames and overwrites them in place, so
        a set-difference of directory listings classified a dot left by an
        earlier interrupted run as pre-existing FOREVER. It was never collected
        and, because disposal only touched the diff, never removed either. This
        is the state the three-root target was actually found in.
        """
        repo = self._multiroot(tmp_path / "repo")
        viz_dir = tmp_path / "out" / "visualizations"
        viz_dir.mkdir(parents=True)
        for name in ("RootA", "RootB"):
            for stem in ("all_contracts", name):
                (repo / name / f"{stem}.call-graph.dot").write_text("digraph {}")
        mock_run.side_effect = self._slither_writes_dots()

        entry = run_slither_call_graph(repo, viz_dir)

        assert entry is not None, "orphans were classed pre-existing, so nothing was collected"
        assert list(repo.rglob("*.call-graph.dot")) == []
        assert len(list(viz_dir.rglob("*.call-graph.dot"))) == 4

    @patch("audit_core.slither_multiroot.slither_compile_flags", return_value=[])
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True)
    def test_a_dot_this_run_did_not_write_is_left_alone(
        self, mock_which, mock_sweep_which, mock_run, mock_flags, tmp_path,
    ):
        """The guard on the above: claiming by mtime, not by name pattern.

        Reclaiming an orphan must not become licence to take any ``.dot`` that
        happens to sit in the tree. A file the printer never wrote keeps its
        mtime, is not this invocation's output, and moving it would be a write
        into read-only evidence.
        """
        repo = self._multiroot(tmp_path / "repo")
        viz_dir = tmp_path / "out" / "visualizations"
        viz_dir.mkdir(parents=True)
        checked_in = repo / "RootA" / "Documented.call-graph.dot"
        checked_in.write_text("digraph { CHECKED_IN }")
        mock_run.side_effect = self._slither_writes_dots()

        run_slither_call_graph(repo, viz_dir)

        assert checked_in.exists()
        assert checked_in.read_text() == "digraph { CHECKED_IN }"
        assert not (viz_dir / "call-graph" / "RootA" / "Documented.call-graph.dot").exists()
