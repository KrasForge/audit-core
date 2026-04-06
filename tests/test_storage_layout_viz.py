"""Tests for Phase 1.7.2 — Storage Layout Visualization."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import StorageMapEntry, Visualizations
from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
    _contract_names_from_files,
    _detect_framework,
    _find_source_root,
    _is_upgradeable,
    _scope_contracts,
    run_hardhat_storage_layout,
    run_oz_upgrades_validate,
    run_slither_storage_order,
    run_sol2uml_storage,
    run_storage_layout_viz,
)


# ── test helpers ────────────────────────────────────────────────────────────


def _make_sol(repo: Path, rel: str = "src/Vault.sol") -> Path:
    f = repo / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n")
    return f


def _ok(stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)


def _empty():
    return _ok("", "")


# ── helpers ─────────────────────────────────────────────────────────────────


class TestFindSourceRoot:
    def test_detects_src(self, tmp_path):
        _make_sol(tmp_path, "src/A.sol")
        assert _find_source_root(tmp_path) == tmp_path / "src"

    def test_detects_contracts(self, tmp_path):
        _make_sol(tmp_path, "contracts/A.sol")
        assert _find_source_root(tmp_path) == tmp_path / "contracts"

    def test_env_source_root(self, tmp_path):
        _make_sol(tmp_path, "custom/A.sol")
        assert _find_source_root(tmp_path, {"sourceRoot": "custom"}) == tmp_path / "custom"

    def test_fallback_repo(self, tmp_path):
        assert _find_source_root(tmp_path) == tmp_path


class TestIsUpgradeable:
    def test_uups(self):
        assert _is_upgradeable({"upgradeModel": "UUPS"}) is True

    def test_transparent(self):
        assert _is_upgradeable({"upgradeModel": "transparent"}) is True

    def test_none_string(self):
        assert _is_upgradeable({"upgradeModel": "none"}) is False

    def test_empty(self):
        assert _is_upgradeable({}) is False

    def test_missing(self):
        assert _is_upgradeable({"upgradeModel": ""}) is False


class TestScopeContracts:
    def test_target(self):
        assert _scope_contracts({"target": {"contracts": ["Vault"]}}) == ["Vault"]

    def test_scope(self):
        assert _scope_contracts({"scope": {"contracts": ["Token"]}}) == ["Token"]

    def test_flat(self):
        assert _scope_contracts({"contracts": ["X"]}) == ["X"]

    def test_empty(self):
        assert _scope_contracts({}) == []


class TestDetectFramework:
    def test_from_environment(self):
        assert _detect_framework({}, {"framework": "foundry"}) == "foundry"

    def test_from_scope(self):
        assert _detect_framework({"target": {"framework": "hardhat"}}, {}) == "hardhat"

    def test_empty(self):
        assert _detect_framework({}, {}) == ""


class TestContractNamesFromFiles:
    def test_extracts_names(self, tmp_path):
        _make_sol(tmp_path, "src/Vault.sol")
        _make_sol(tmp_path, "src/Token.sol")
        names = _contract_names_from_files(tmp_path / "src", tmp_path)
        assert sorted(names) == ["Token", "Vault"]

    def test_excludes_tests(self, tmp_path):
        _make_sol(tmp_path, "src/Vault.sol")
        _make_sol(tmp_path, "test/Vault.t.sol")
        _make_sol(tmp_path, "test/TestVault.sol")
        names = _contract_names_from_files(tmp_path / "src", tmp_path)
        assert names == ["Vault"]

    def test_excludes_deps(self, tmp_path):
        _make_sol(tmp_path, "src/Vault.sol")
        _make_sol(tmp_path, "lib/oz/ERC20.sol")
        names = _contract_names_from_files(tmp_path / "src", tmp_path)
        assert names == ["Vault"]

    def test_empty(self, tmp_path):
        (tmp_path / "src").mkdir()
        assert _contract_names_from_files(tmp_path / "src", tmp_path) == []


# ── tool runners (mocked) ──────────────────────────────────────────────────

MOD = "audit_core.phases.p1_fingerprinting.storage_layout_viz"


class TestRunSol2umlStorage:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_when_not_installed(self, mock_w, tmp_path):
        assert run_sol2uml_storage(tmp_path, tmp_path, tmp_path, ["Vault"]) == []

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def side_effect(cmd, cwd, timeout):
            svg = out_dir / "sol2uml-storage-Vault.svg"
            svg.write_text("<svg>storage</svg>")
            return _ok("done")

        mock_run.side_effect = side_effect
        entries = run_sol2uml_storage(tmp_path, tmp_path / "src", out_dir, ["Vault"])
        assert len(entries) == 1
        assert entries[0].tool == "sol2uml"
        assert entries[0].contract == "Vault"
        assert entries[0].format == "svg"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        entries = run_sol2uml_storage(tmp_path, tmp_path, tmp_path, ["Vault"])
        assert entries == []

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_auto_detect_contracts(self, mock_w, mock_run, tmp_path):
        _make_sol(tmp_path, "src/Token.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()

        def side_effect(cmd, cwd, timeout):
            name = cmd[4]  # -c <name>
            svg = out_dir / f"sol2uml-storage-{name}.svg"
            svg.write_text("<svg/>")
            return _ok()

        mock_run.side_effect = side_effect
        entries = run_sol2uml_storage(tmp_path, tmp_path / "src", out_dir, [])
        assert len(entries) == 1
        assert entries[0].contract == "Token"


class TestRunHardhatStorageLayout:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_no_npx(self, mock_w, tmp_path):
        assert run_hardhat_storage_layout(tmp_path, tmp_path, ["Vault"]) == []

    @patch(f"{MOD}.which", return_value=True)
    def test_skip_no_config(self, mock_w, tmp_path):
        assert run_hardhat_storage_layout(tmp_path, tmp_path, ["Vault"]) == []

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_json_output(self, mock_w, mock_run, tmp_path):
        (tmp_path / "hardhat.config.ts").write_text("export default {}")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        layout = json.dumps({"storage": [{"slot": "0", "label": "owner"}]})
        mock_run.return_value = _ok(layout)

        entries = run_hardhat_storage_layout(tmp_path, out_dir, ["Vault"])
        assert len(entries) == 1
        assert entries[0].tool == "hardhat-storage-layout"
        assert entries[0].format == "json"
        assert (out_dir / "hardhat-storage-Vault.json").exists()

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_text_fallback(self, mock_w, mock_run, tmp_path):
        (tmp_path / "hardhat.config.js").write_text("module.exports = {}")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("| slot | label | type |\n| 0 | owner | address |")

        entries = run_hardhat_storage_layout(tmp_path, out_dir, ["Vault"])
        assert len(entries) == 1
        assert entries[0].format == "text"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        (tmp_path / "hardhat.config.ts").write_text("")
        entries = run_hardhat_storage_layout(tmp_path, tmp_path, ["Vault"])
        assert entries == []


class TestRunOzUpgradesValidate:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_no_npx(self, mock_w, tmp_path):
        assert run_oz_upgrades_validate(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("All contracts are upgrade safe")

        entry = run_oz_upgrades_validate(tmp_path, out_dir)
        assert entry is not None
        assert entry.tool == "oz-upgrades-core"
        assert entry.upgradeBaseline is True
        assert (out_dir / "oz-upgrades-validate.txt").exists()

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        assert run_oz_upgrades_validate(tmp_path, tmp_path) is None


class TestRunSlitherStorageOrder:
    @patch(f"{MOD}.which", return_value=False)
    def test_skip_not_installed(self, mock_w, tmp_path):
        assert run_slither_storage_order(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_success(self, mock_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok("Vault:\n  slot 0: owner (address)")

        entry = run_slither_storage_order(tmp_path, out_dir)
        assert entry is not None
        assert entry.tool == "slither"
        assert entry.format == "text"

    @patch(f"{MOD}.run", return_value=_empty())
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_run, tmp_path):
        assert run_slither_storage_order(tmp_path, tmp_path) is None


# ── orchestrator ─────────────────────────────────────────────────────────────


class TestRunStorageLayoutViz:
    def test_skip_tools(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out, skip_tools=True,
        )
        assert isinstance(result, Visualizations)
        assert result.storageMaps == []

    def test_raw_output_saved(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out, skip_tools=True,
        )
        raw = out / "raw" / "storage-layout-viz.txt"
        assert raw.exists()
        assert "Phase 1.7.2" in raw.read_text()

    def test_preserves_existing_fields(self, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        existing = {
            "callGraphs": [{"tool": "surya", "scope": "src", "format": "dot", "path": "x.dot"}],
            "inheritanceGraphs": [],
            "sequenceDiagrams": [],
            "notes": "keep this",
        }
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz=existing, output_dir=out, skip_tools=True,
        )
        assert result.notes == "keep this"
        assert len(result.callGraphs) == 1
        assert result.callGraphs[0]["tool"] == "surya"

    @patch(f"{MOD}.which", return_value=False)
    def test_no_tools_available(self, mock_w, tmp_path):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out,
        )
        assert result.storageMaps == []

    @patch(f"{MOD}.run_oz_upgrades_validate", return_value=None)
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage")
    def test_collects_sol2uml_entries(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        mock_sol2uml.return_value = [
            StorageMapEntry(tool="sol2uml", contract="Vault", format="svg",
                            path="sol2uml-storage-Vault.svg"),
        ]
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out,
        )
        assert len(result.storageMaps) == 1
        assert result.storageMaps[0].tool == "sol2uml"

    @patch(f"{MOD}.run_oz_upgrades_validate")
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage", return_value=[])
    def test_oz_called_when_upgradeable(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        mock_oz.return_value = StorageMapEntry(
            tool="oz-upgrades-core", contract="(all)", format="text",
            path="oz-upgrades-validate.txt", upgradeBaseline=True,
        )
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={},
            fingerprint={"upgradeModel": "UUPS"},
            existing_viz={}, output_dir=out,
        )
        mock_oz.assert_called_once()
        assert any(sm.tool == "oz-upgrades-core" for sm in result.storageMaps)

    @patch(f"{MOD}.run_oz_upgrades_validate")
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage", return_value=[])
    def test_oz_skipped_when_not_upgradeable(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        run_storage_layout_viz(
            tmp_path, scope={}, environment={}, fingerprint={},
            existing_viz={}, output_dir=out,
        )
        mock_oz.assert_not_called()

    @patch(f"{MOD}.run_oz_upgrades_validate", return_value=None)
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage")
    def test_upgrade_baseline_flag(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        mock_sol2uml.return_value = [
            StorageMapEntry(tool="sol2uml", contract="Vault", format="svg",
                            path="x.svg"),
        ]
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={},
            fingerprint={"upgradeModel": "transparent"},
            existing_viz={}, output_dir=out,
        )
        assert all(sm.upgradeBaseline for sm in result.storageMaps)

    @patch(f"{MOD}.run_oz_upgrades_validate", return_value=None)
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage", return_value=[])
    def test_foundry_skips_hardhat(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        _make_sol(tmp_path)
        out = tmp_path / "out"
        run_storage_layout_viz(
            tmp_path, scope={},
            environment={"framework": "foundry"},
            fingerprint={}, existing_viz={}, output_dir=out,
        )
        mock_hh.assert_not_called()


# ── model serialization ─────────────────────────────────────────────────────


class TestModelSerialization:
    def test_storage_map_in_visualizations(self):
        viz = Visualizations(
            storageMaps=[
                StorageMapEntry("sol2uml", "Vault", "svg", "vault.svg", True),
            ],
        )
        d = viz.to_dict()
        assert len(d["storageMaps"]) == 1
        assert d["storageMaps"][0]["contract"] == "Vault"
        assert d["storageMaps"][0]["upgradeBaseline"] is True

    def test_empty_storage_maps(self):
        viz = Visualizations()
        d = viz.to_dict()
        assert d["storageMaps"] == []

    def test_full_roundtrip(self):
        viz = Visualizations(
            callGraphs=[{"tool": "surya", "scope": "src", "format": "dot", "path": "x"}],
            storageMaps=[
                StorageMapEntry("slither", "(all)", "text", "y.txt"),
            ],
            notes="combined",
        )
        d = viz.to_dict()
        assert d["callGraphs"][0]["tool"] == "surya"
        assert d["storageMaps"][0]["tool"] == "slither"
        assert d["notes"] == "combined"
