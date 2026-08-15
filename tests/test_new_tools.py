"""Tests for new Phase 1 tool additions.

Covers: solidity-metrics, bulloak, openchain, etherface,
        pyrometer, diffyscan, forge-flatten.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.models import SuiteScan, VisualizationEntry, Visualizations


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _cp(returncode: int = 0, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


# ── solidity-metrics ──────────────────────────────────────────────────────


class TestSolidityMetrics:
    """Tests for _run_solidity_metrics in surface_scan.py."""

    def test_no_binary(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _run_solidity_metrics,
        )
        with patch("audit_core.phases.p1_fingerprinting.surface_scan.which", return_value=False):
            result = _run_solidity_metrics(tmp_path, tmp_path / "out")
        assert result is None

    def test_no_sol_files(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _run_solidity_metrics,
        )
        with patch("audit_core.phases.p1_fingerprinting.surface_scan.which", return_value=True):
            result = _run_solidity_metrics(tmp_path, tmp_path / "out")
        assert result is None

    # These two used to feed the mock `'{"complexity": 5}'` and `"not-json"`,
    # because the wrapper passed `--json` and called `json.loads`. The tool has
    # no `--json` flag: it warns `Unknown option` and prints Markdown anyway, so
    # the JSON path could never have parsed a real run and the suite was green
    # against an interface that does not exist. The fixtures are now the tool's
    # actual `Totals` row. (#3382)
    # The tool's real table leads with a Type column, so `**Totals**` sits in
    # the SECOND cell; `tests/test_surface_scan.py` pins the same shape for the
    # pure parser.
    _REPORT = (
        "| Type | File | Logic Contracts | Interfaces | Lines | nLines | nSLOC "
        "| Comment Lines | Complex. Score | Capabilities |\n"
        "| ---- | ---- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
        "| 📝 | Vault.sol | 1 | **** | 120 | 118 | 90 | 22 | 47 | **** |\n"
        "| 📝 | **Totals** | **1** | **** | **120** | **118** | **90** "
        "| **22** | **47** | **** |\n"
    )

    def test_run_success(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _run_solidity_metrics,
        )
        _write(tmp_path / "Vault.sol", "contract Vault {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.surface_scan.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.surface_scan.run") as m,
        ):
            m.return_value = _cp(0, self._REPORT)
            result = _run_solidity_metrics(tmp_path, out_dir)
        assert result == {
            "logicContracts": 1, "lines": 120, "nLines": 118, "nSLOC": 90,
            "commentLines": 22, "complexityScore": 47,
        }
        # `****` is the tool's "not measured", and it is omitted rather than
        # recorded as 0 — "no interfaces reported" is not "zero interfaces".
        assert "interfaces" not in result

    def test_run_failure(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _run_solidity_metrics,
        )
        _write(tmp_path / "V.sol", "contract V {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.surface_scan.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.surface_scan.run") as m,
        ):
            m.return_value = _cp(1, "")
            result = _run_solidity_metrics(tmp_path, out_dir)
        assert result is None

    def test_run_invalid_json(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.surface_scan import (
            _run_solidity_metrics,
        )
        _write(tmp_path / "V.sol", "contract V {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.surface_scan.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.surface_scan.run") as m,
        ):
            m.return_value = _cp(0, "Unknown option '--json'\nno table here\n")
            result = _run_solidity_metrics(tmp_path, out_dir)
        assert result is None


# ── bulloak ──────────────────────────────────────────────────────────────


class TestBulloak:
    """Tests for bulloak additions in test_scan.py."""

    def test_find_tree_files(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _find_tree_files
        _write(tmp_path / "test" / "Vault.tree", "Vault\n└── deposit")
        _write(tmp_path / "test" / "Token.tree", "Token\n└── transfer")
        result = _find_tree_files(tmp_path)
        assert len(result) == 2

    def test_find_tree_files_none(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _find_tree_files
        (tmp_path / "test").mkdir()
        result = _find_tree_files(tmp_path)
        assert result == []

    def test_find_tree_files_tests_dir(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _find_tree_files
        _write(tmp_path / "tests" / "V.tree", "V\n└── x")
        result = _find_tree_files(tmp_path)
        assert len(result) == 1

    def test_bulloak_check_no_binary(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _run_bulloak_check
        with patch("audit_core.phases.p1_fingerprinting.test_scan.which", return_value=False):
            result = _run_bulloak_check(tmp_path, [], None)
        assert result == []

    def test_bulloak_check_no_issues(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _run_bulloak_check
        tree_file = tmp_path / "test" / "V.tree"
        _write(tree_file, "V\n└── deposit")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.test_scan.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.test_scan.run") as m,
        ):
            m.return_value = _cp(0, "All branches covered")
            result = _run_bulloak_check(tmp_path, [tree_file], out_dir)
        assert result == []

    def test_bulloak_check_missing_branches(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.test_scan import _run_bulloak_check
        tree_file = tmp_path / "test" / "V.tree"
        _write(tree_file, "V\n└── deposit")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.test_scan.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.test_scan.run") as m,
        ):
            m.return_value = _cp(
                1, "missing branch: test_deposit_revertsWhen\n"
                   "missing branch: test_deposit_emits\n"
            )
            result = _run_bulloak_check(tmp_path, [tree_file], out_dir)
        assert len(result) == 2

    def test_test_scan_model_bulloak_fields(self) -> None:
        ts = SuiteScan(bulloakTreeFiles=3, bulloakMissingBranches=["x", "y"])
        assert ts.bulloakTreeFiles == 3
        assert ts.bulloakMissingBranches == ["x", "y"]

    def test_test_scan_model_defaults(self) -> None:
        ts = SuiteScan()
        assert ts.bulloakTreeFiles == 0
        assert ts.bulloakMissingBranches == []


# ── openchain ────────────────────────────────────────────────────────────


class TestOpenchain:
    """Tests for _resolve_selector_openchain in selector_fingerprint.py."""

    def test_resolve_success(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_openchain,
        )
        response = '{"result":{"function":{"0xa9059cbb":[{"name":"transfer(address,uint256)"}]}}}'
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, response)
            result = _resolve_selector_openchain("a9059cbb", tmp_path)
        assert result == ["transfer(address,uint256)"]

    def test_resolve_empty(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_openchain,
        )
        response = '{"result":{"function":{"0xa9059cbb":[]}}}'
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, response)
            result = _resolve_selector_openchain("a9059cbb", tmp_path)
        assert result == []

    def test_resolve_curl_fail(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_openchain,
        )
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(1, "")
            result = _resolve_selector_openchain("a9059cbb", tmp_path)
        assert result == []

    def test_resolve_bad_json(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_openchain,
        )
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, "not-json")
            result = _resolve_selector_openchain("a9059cbb", tmp_path)
        assert result == []

    def test_resolve_multiple_results(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_openchain,
        )
        response = '{"result":{"function":{"0xa9059cbb":[{"name":"transfer(address,uint256)"},{"name":"foo(bytes32)"}]}}}'
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, response)
            result = _resolve_selector_openchain("a9059cbb", tmp_path)
        assert len(result) == 2


# ── etherface ────────────────────────────────────────────────────────────


class TestEtherface:
    """Tests for _resolve_selector_etherface in selector_fingerprint.py."""

    def test_resolve_success(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_etherface,
        )
        response = '[{"text":"transfer(address,uint256)"}]'
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, response)
            result = _resolve_selector_etherface("a9059cbb", tmp_path)
        assert result == ["transfer(address,uint256)"]

    def test_resolve_empty(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_etherface,
        )
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, "[]")
            result = _resolve_selector_etherface("a9059cbb", tmp_path)
        assert result == []

    def test_resolve_curl_fail(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_etherface,
        )
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(1, "")
            result = _resolve_selector_etherface("a9059cbb", tmp_path)
        assert result == []

    def test_resolve_bad_json(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
            _resolve_selector_etherface,
        )
        with patch("audit_core.phases.p1_fingerprinting.selector_fingerprint.run") as m:
            m.return_value = _cp(0, "{invalid}")
            result = _resolve_selector_etherface("a9059cbb", tmp_path)
        assert result == []


# ── pyrometer ────────────────────────────────────────────────────────────


class TestPyrometer:
    """p3 owns pyrometer; the p1 wrapper is gone.

    These used to exercise `structural_fingerprint._run_pyrometer`, which
    invoked `pyrometer analyze <path>` — a subcommand that does not exist, so
    clap rejected every call — and whose result p1 discarded anyway. (#3630)
    """

    def test_the_p1_wrapper_is_gone(self) -> None:
        from audit_core.phases.p1_fingerprinting import structural_fingerprint

        assert not hasattr(structural_fingerprint, "_run_pyrometer")

    def test_no_targets_is_skipped_not_clean(self, tmp_path: Path) -> None:
        """p3's wrapper gates on TARGETS, not on `which` — availability is the
        caller's probe. "0 sources collected" is UNKNOWN, not a clean scan."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_pyrometer,
        )
        result = run_pyrometer(tmp_path, [], output_dir=tmp_path)
        assert result.status == "skipped"
        assert result.error
        assert result.findings == []

    def test_run_saves_raw(self, tmp_path: Path) -> None:
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            run_pyrometer,
        )
        (tmp_path / "Vault.sol").write_text("contract Vault {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        MODP = "audit_core.phases.p3_automated_triage.standard_static_analyzers"
        with (
            patch(f"{MODP}.which", side_effect=lambda t: t == "pyrometer"),
            patch(f"{MODP}.run") as m,
        ):
            m.return_value = _cp(0, "range output")
            run_pyrometer(tmp_path, ["Vault.sol"], output_dir=out_dir)
        assert (out_dir / "raw" / "pyrometer-Vault.txt").exists()


# ── diffyscan ────────────────────────────────────────────────────────────


class TestDiffyscan:
    """Tests for _run_diffyscan in similarity_fingerprint.py."""

    def test_no_binary(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
            _run_diffyscan,
        )
        with patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.which", return_value=False):
            result = _run_diffyscan(
                tmp_path, "0x1234", "src/V.sol", "http://rpc", None,
            )
        # ``(compared, reason)`` since #3697.
        assert result == (False, "diffyscan is not installed")

    def test_run_success(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
            _run_diffyscan,
        )
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.run") as m,
        ):
            m.return_value = _cp(0, "No differences found")
            compared, result = _run_diffyscan(
                tmp_path, "0x1234abcd", "src/V.sol:Vault",
                "http://rpc", out_dir,
            )
        assert compared
        assert "No differences" in result

    def test_run_saves_raw(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
            _run_diffyscan,
        )
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.run") as m,
        ):
            m.return_value = _cp(0, "diff output")
            _run_diffyscan(
                tmp_path, "0x1234abcd", "src/V.sol",
                "http://rpc", out_dir,
            )
        raw_file = out_dir / "raw" / "diffyscan-0x1234abcd.txt"
        assert raw_file.exists()

    def test_run_cleans_temp_config(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
            _run_diffyscan,
        )
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.similarity_fingerprint.run") as m,
        ):
            m.return_value = _cp(0, "ok")
            _run_diffyscan(
                tmp_path, "0x1234", "src/V.sol",
                "http://rpc", out_dir,
            )
        # Temp config should be cleaned up
        json_files = list(tmp_path.glob("*.json"))
        assert len(json_files) == 0


# ── forge-flatten ────────────────────────────────────────────────────────


class TestForgeFlatten:
    """Tests for run_forge_flatten in source_level_arch_viz.py."""

    def test_no_binary(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
            run_forge_flatten,
        )
        with patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=False):
            result = run_forge_flatten(tmp_path, tmp_path / "src", tmp_path / "out")
        assert result == []

    def test_no_sol_files(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
            run_forge_flatten,
        )
        src = tmp_path / "src"
        src.mkdir()
        with patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True):
            result = run_forge_flatten(tmp_path, src, tmp_path / "out")
        assert result == []

    def test_flatten_success(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
            run_forge_flatten,
        )
        src = tmp_path / "src"
        _write(src / "Vault.sol", "contract Vault {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        def fake_run(cmd, cwd, timeout=60):
            # Simulate forge flatten creating the output file
            out_file = Path(cmd[cmd.index("--output") + 1])
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text("// flattened\ncontract Vault {}")
            return _cp(0, "")

        with (
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", side_effect=fake_run),
        ):
            result = run_forge_flatten(tmp_path, src, out_dir)
        assert len(result) == 1
        assert result[0].tool == "forge-flatten"
        assert result[0].format == "sol"

    def test_flatten_scope_contracts(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
            run_forge_flatten,
        )
        _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
        _write(tmp_path / "src" / "Token.sol", "contract Token {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()

        def fake_run(cmd, cwd, timeout=60):
            out_file = Path(cmd[cmd.index("--output") + 1])
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text("flattened")
            return _cp(0, "")

        with (
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run", side_effect=fake_run),
        ):
            # Only flatten Vault.sol via scope
            result = run_forge_flatten(
                tmp_path, tmp_path / "src", out_dir,
                scope_contracts=["src/Vault.sol"],
            )
        assert len(result) == 1
        assert "Vault" in result[0].scope

    def test_flatten_failure(self, tmp_path: Path) -> None:
        from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
            run_forge_flatten,
        )
        _write(tmp_path / "src" / "V.sol", "contract V {}")
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        with (
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.which", return_value=True),
            patch("audit_core.phases.p1_fingerprinting.source_level_arch_viz.run") as m,
        ):
            m.return_value = _cp(1, "error")
            result = run_forge_flatten(tmp_path, tmp_path / "src", out_dir)
        assert result == []

    def test_visualizations_model_flattened(self) -> None:
        viz = Visualizations(
            flattenedFiles=[
                VisualizationEntry(
                    tool="forge-flatten",
                    scope="src/V.sol",
                    format="sol",
                    path="flattened/V.flat.sol",
                )
            ]
        )
        d = viz.to_dict()
        assert len(d["flattenedFiles"]) == 1
        assert d["flattenedFiles"][0]["tool"] == "forge-flatten"

    def test_visualizations_model_default_empty(self) -> None:
        viz = Visualizations()
        assert viz.flattenedFiles == []
