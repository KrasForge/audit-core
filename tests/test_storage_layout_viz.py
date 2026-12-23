"""Tests for Phase 1.7.2 — Storage Layout Visualization."""

from __future__ import annotations

import inspect
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from audit_core.models import StorageMapEntry, Visualizations
from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
    _NAMESPACE_SLOT_THRESHOLD,
    _contract_names_from_files,
    _detect_framework,
    _extract_enum_variants,
    _find_source_root,
    _gap_capacity,
    _is_upgradeable,
    _parse_storage_json,
    _run_soroban_storage_viz,
    _scope_contract_names,
    _scope_contracts,
    detect_erc7201_collisions,
    diff_storage_layouts,
    erc7201_slot,
    load_layout_argument,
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
            # A populated diagram: real sol2uml output carries one
            # `>slot` cell per slot row and is far larger than the
            # header-only SVG an ERC-7201 contract produces.
            svg.write_text("<svg>" + "<text>slot</text>" * 20
                           + "x" * 5000 + "</svg>")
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
            svg.write_text("<svg>" + "<text>slot</text>" * 20
                           + "x" * 5000 + "</svg>")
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

    # The printer now runs once per Solidity project root (#3774), so the
    # invocation to stand in for is the sweep's rather than this module's own.
    @patch("audit_core.slither_multiroot.run")
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{MOD}.which", return_value=True)
    def test_success(self, mock_w, mock_sweep_w, mock_run, tmp_path):
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _ok(
            "Vault:\n  slot 0: owner (address)\n. analyzed (1 contracts)")

        entry = run_slither_storage_order(tmp_path, out_dir)
        assert entry is not None
        assert entry.tool == "slither"
        assert entry.format == "text"

    @patch("audit_core.slither_multiroot.run", return_value=_empty())
    @patch("audit_core.slither_multiroot.which", return_value=True)
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_output(self, mock_w, mock_sweep_w, mock_run, tmp_path):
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
        # Re-hydrated into the model type this run produces (#3504).
        assert result.to_dict()["callGraphs"][0]["tool"] == "surya"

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

    @patch(f"{MOD}.run_oz_upgrades_validate")
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage")
    def test_upgrade_baseline_is_per_entry_not_per_target(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        """A diagram is not a validated upgrade baseline.

        This used to assert `all(sm.upgradeBaseline …)` — the flag was stamped
        over every entry whenever the TARGET was upgradeable, so a sol2uml SVG
        was labelled a validated baseline. #3166 fixed that shape one layer
        down, at the per-runner return sites; the blanket loop above them put
        it back. The entries that genuinely are a baseline set the flag
        themselves. (#3629)
        """
        _make_sol(tmp_path)
        out = tmp_path / "out"
        mock_sol2uml.return_value = [
            StorageMapEntry(tool="sol2uml", contract="Vault", format="svg",
                            path="x.svg"),
        ]
        mock_oz.return_value = StorageMapEntry(
            tool="oz-upgrades-validate", contract="Vault", format="txt",
            path="oz.txt", upgradeBaseline=True,
        )
        result = run_storage_layout_viz(
            tmp_path, scope={}, environment={},
            fingerprint={"upgradeModel": "transparent"},
            existing_viz={}, output_dir=out,
        )
        by_tool = {sm.tool: sm.upgradeBaseline for sm in result.storageMaps}
        assert by_tool["oz-upgrades-validate"] is True
        assert by_tool["sol2uml"] is False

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


# ── gap size-adequacy (issue #918) ────────────────────────────────────────


def _layout(entries):
    return {"storage": [dict(contract="Vault", offset=0, **e) for e in entries]}


_GAP = "t_array(t_uint256){}_storage"


class TestGapSizeAdequacy:
    def test_undersized_gap_flagged(self):
        # v1: owner + gap[50]; v2 appends two vars but leaves gap[50] unchanged,
        # so the layout grows by two slots — an unsafe upgrade the removal-only
        # check would have passed as safe.
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint256"},
            {"slot": "2", "label": "b", "type": "t_uint256"},
            {"slot": "3", "label": "__gap", "type": _GAP.format(50)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized, "undersized gap should be reported"
        assert "2 slot(s) added" in report.gapUndersized[0]
        assert report.safe is False

    def test_adequate_gap_not_flagged(self):
        # Correct upgrade: two vars appended, gap shrinks 50 -> 48 to compensate.
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint256"},
            {"slot": "2", "label": "b", "type": "t_uint256"},
            {"slot": "3", "label": "__gap", "type": _GAP.format(48)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized == []

    def test_no_gap_no_false_positive(self):
        # A contract without any gap must not be judged for gap adequacy.
        base = _layout([{"slot": "0", "label": "owner", "type": "t_address"}])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint256"},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized == []


# ── ERC-7201 namespaced-storage collisions (issue #918) ────────────────────


class TestErc7201:
    def test_known_slot_vector(self):
        # OpenZeppelin's documented reference vector.
        got = f"0x{erc7201_slot('openzeppelin.storage.Ownable'):064x}"
        assert got == (
            "0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300"
        )

    def test_layout_overlap_flagged(self):
        # Two distinct namespaced structs land on the same computed slot.
        slot = str(erc7201_slot("proto.storage.A"))
        layout = {"storage": [
            {"slot": slot, "label": "x", "type": "t_uint256", "contract": "A", "offset": 0},
            {"slot": slot, "label": "y", "type": "t_uint256", "contract": "B", "offset": 0},
        ]}
        collisions = detect_erc7201_collisions(layout)
        assert collisions
        assert "overlaps" in collisions[0]

    def test_distinct_namespaces_clean(self):
        layout = {"storage": [
            {"slot": str(erc7201_slot("proto.storage.A")), "label": "x",
             "type": "t_uint256", "contract": "A", "offset": 0},
            {"slot": str(erc7201_slot("proto.storage.B")), "label": "y",
             "type": "t_uint256", "contract": "B", "offset": 0},
            {"slot": "0", "label": "owner", "type": "t_address",
             "contract": "C", "offset": 0},
        ]}
        assert detect_erc7201_collisions(layout) == []

    def test_duplicate_namespace_id_flagged(self):
        collisions = detect_erc7201_collisions(
            {}, namespaces=["proto.storage.Vault", "proto.storage.Vault"],
        )
        assert collisions
        assert "more than once" in collisions[0]

    def test_namespace_ids_distinct_clean(self):
        assert detect_erc7201_collisions(
            {}, namespaces=["proto.storage.A", "proto.storage.B"],
        ) == []

    def test_missing_input_degrades(self):
        assert detect_erc7201_collisions({}) == []
        assert detect_erc7201_collisions([]) == []

    def test_diff_report_surfaces_collision(self):
        slot = str(erc7201_slot("proto.storage.A"))
        head = {"storage": [
            {"slot": slot, "label": "x", "type": "t_uint256", "contract": "A", "offset": 0},
            {"slot": slot, "label": "y", "type": "t_uint256", "contract": "B", "offset": 0},
        ]}
        report = diff_storage_layouts({"storage": []}, head)
        assert report.namespaceCollisions
        assert report.safe is False


# ── #1776 HIGH: canonical "append + shrink __gap" upgrade must be safe ──────


class TestAppendAndShrinkGapSafe:
    def test_append_var_and_shrink_gap_is_safe(self):
        # The standard OZ upgrade: insert a variable and shrink the __gap by the
        # same number of slots. The gap moves slot 5 -> 6 and its array length
        # drops 50 -> 49; that legitimate change must NOT be reported as a
        # critical slot collision (regression for #1776).
        base = {"storage": [
            {"slot": "5", "label": "__gap",
             "type": "t_array(t_uint256)50_storage", "contract": "C", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "5", "label": "newVar", "type": "t_uint256",
             "contract": "C", "offset": 0},
            {"slot": "6", "label": "__gap",
             "type": "t_array(t_uint256)49_storage", "contract": "C", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        # No critical/high diff must be emitted for the gap resize.
        assert all(d.risk not in ("high", "critical") for d in report.diffs)
        assert report.newSlotCollisions == []
        assert report.gapUndersized == []
        assert report.safe is True

    def test_gap_resize_never_type_changed(self):
        # Even when only the gap's array length changes, that is not a
        # type-changed collision.
        base = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address",
             "contract": "C", "offset": 0},
            {"slot": "1", "label": "__gap",
             "type": "t_array(t_uint256)50_storage", "contract": "C", "offset": 0},
        ]}
        head = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address",
             "contract": "C", "offset": 0},
            {"slot": "1", "label": "a", "type": "t_uint256",
             "contract": "C", "offset": 0},
            {"slot": "2", "label": "__gap",
             "type": "t_array(t_uint256)49_storage", "contract": "C", "offset": 0},
        ]}
        report = diff_storage_layouts(base, head)
        assert not any(d.change == "type-changed" for d in report.diffs)
        assert report.safe is True


# ── #1776 MEDIUM: bare storage array must not crash _parse_storage_json ─────


class TestParseStorageJsonList:
    def test_top_level_list_does_not_crash(self):
        raw = [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "bal", "type": "t_uint256", "offset": 0},
        ]
        entries = _parse_storage_json(raw)
        assert [e["label"] for e in entries] == ["owner", "bal"]

    def test_diff_accepts_bare_arrays(self):
        # diff_storage_layouts has no try/except around parsing, so a bare
        # array (which the docstring says some tools emit) must be handled.
        base = [{"slot": "0", "label": "owner", "type": "t_address", "offset": 0}]
        head = [
            {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
            {"slot": "1", "label": "added", "type": "t_uint256", "offset": 0},
        ]
        report = diff_storage_layouts(base, head)
        assert [d.change for d in report.diffs] == ["added"]

    def test_malformed_shapes_degrade(self):
        assert _parse_storage_json("not-a-layout") == []
        assert _parse_storage_json(None) == []
        # Non-dict items inside the array are skipped, not fatal.
        assert _parse_storage_json(["junk", {"slot": "0", "label": "x"}]) == [
            {"slot": "0", "label": "x", "type": "", "offset": 0, "contract": ""},
        ]


# ── #1776 MEDIUM: scoped inScope paths must map to contract names ───────────


class TestScopeContractNames:
    def test_sol_path_mapped_to_stem(self, tmp_path):
        _make_sol(tmp_path, "contracts/Vault.sol")
        names = _scope_contract_names(
            {"inScope": ["contracts/Vault.sol"]}, tmp_path,
        )
        assert names == ["Vault"]

    def test_sol_path_parses_declared_name(self, tmp_path):
        f = tmp_path / "contracts" / "Token.sol"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("pragma solidity ^0.8.0;\ncontract MyToken {}\n")
        names = _scope_contract_names(
            {"inScope": ["contracts/Token.sol"]}, tmp_path,
        )
        assert names == ["MyToken"]

    def test_missing_file_falls_back_to_stem(self, tmp_path):
        names = _scope_contract_names(
            {"inScope": ["contracts/Ghost.sol"]}, tmp_path,
        )
        assert names == ["Ghost"]

    def test_bare_names_pass_through(self, tmp_path):
        assert _scope_contract_names(
            {"target": {"contracts": ["Vault"]}}, tmp_path,
        ) == ["Vault"]

    def test_orchestrator_passes_name_not_path(self, tmp_path):
        # End-to-end: a scoped .sol path must reach sol2uml as a contract
        # *name*, not the raw path (which finds no contract -> zero maps).
        f = tmp_path / "contracts" / "Vault.sol"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("pragma solidity ^0.8.0;\ncontract Vault {}\n")
        out = tmp_path / "out"
        seen: list[str] = []

        def side_effect(cmd, cwd, timeout):
            if "-c" in cmd:
                seen.append(cmd[cmd.index("-c") + 1])
            return _ok()

        with patch(f"{MOD}.which", return_value=True), \
                patch(f"{MOD}.run", side_effect=side_effect):
            run_storage_layout_viz(
                tmp_path,
                scope={"inScope": ["contracts/Vault.sol"]},
                environment={"framework": "foundry"},
                fingerprint={}, existing_viz={}, output_dir=out,
            )
        assert seen == ["Vault"]


# ── #1776 LOW: gap adequacy is size-aware and bidirectional ────────────────


class TestGapAdequacySizeAware:
    def test_over_shrink_flagged(self):
        # Appending one slot but shrinking the gap by two shrinks the layout —
        # downstream inherited slots shift up. The old one-directional check
        # (shrink < added) missed this.
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint256"},
            {"slot": "2", "label": "__gap", "type": _GAP.format(48)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized, "over-shrink should be reported"
        assert "shrinks" in report.gapUndersized[0]
        assert report.safe is False

    def test_packed_vars_not_false_undersized(self):
        # Two uint128s appended pack into ONE slot, so the gap only needs to
        # shrink by one. Counting each added diff as a slot (the old behaviour)
        # would falsely demand a shrink of two.
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        # Both uint128s live on slot 1 (packed); the gap therefore starts at
        # slot 2 — one slot consumed, not two.
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint128"},
            {"slot": "1", "label": "b", "type": "t_uint128"},
            {"slot": "2", "label": "__gap", "type": _GAP.format(49)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized == []

    def test_multislot_struct_shortfall_flagged(self):
        # A struct occupying three slots is a single added diff, but the gap
        # must shrink by three. Shrinking by only one is undersized — the naive
        # one-diff-per-slot count would have missed the shortfall.
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "s", "type": "t_struct(Big)"},
            {"slot": "4", "label": "__gap", "type": _GAP.format(49)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.gapUndersized, "struct shortfall should be reported"
        assert "3 slot(s) added" in report.gapUndersized[0]
        assert report.safe is False


# ── #1776 LOW: single-line Rust enum variant extraction ────────────────────


class TestExtractEnumVariants:
    def test_single_line_enum_splits_on_commas(self):
        text = "enum FooKey { A, B, C }"
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["A", "B", "C"]

    def test_multiline_enum_still_works(self):
        text = "enum DataKey {\n    Owner,\n    Balance(Address),\n    Total,\n}"
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["Owner", "Balance", "Total"]

    def test_tuple_commas_do_not_leak_types(self):
        text = "enum K { A(u32, u64), B }"
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["A", "B"]


def test_extract_enum_variants_ignores_tuple_payload_commas():
    """Regression (#1776 re-review): commas inside a 3+-field tuple variant must
    not leak the interior fields as spurious variants."""
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        _extract_enum_variants,
    )
    text = "enum K { A(u32, u64, u128), B }"
    start = text.index("{") + 1
    assert _extract_enum_variants(text, start) == ["A", "B"]


def test_erc7201_packed_members_not_a_collision() -> None:
    # Two members packed into one namespaced slot (same slot, different offset)
    # is legal packing, not a collision — the check must compare offset. (#915)
    base = "0x" + "f0" * 32
    packed = [
        {"slot": base, "offset": 0, "label": "a", "contract": "C"},
        {"slot": base, "offset": 16, "label": "b", "contract": "C"},
    ]
    assert detect_erc7201_collisions(packed) == []


def test_erc7201_true_overlap_still_flagged() -> None:
    base = "0x" + "f0" * 32
    overlap = [
        {"slot": base, "offset": 0, "label": "x", "contract": "C"},
        {"slot": base, "offset": 0, "label": "y", "contract": "D"},
    ]
    assert len(detect_erc7201_collisions(overlap)) == 1


# ── #2910: solc AST ids in type identifiers are not layout changes ─────────


def test_ast_id_shift_is_not_a_type_change() -> None:
    # solc encodes the declaration's AST id into a user-defined type identifier
    # (t_contract(IERC20)1234) and that id moves whenever anything earlier in
    # the compilation unit changes, so an untouched `IERC20 token` at the same
    # slot was reported as a critical type-changed slot collision and the whole
    # layout-preserving upgrade was declared unsafe. (#2910)
    def _layout_with(typ: str) -> dict:
        return {"storage": [{
            "contract": "src/V.sol:V", "slot": "0", "offset": 0,
            "label": "token", "type": typ,
        }]}

    report = diff_storage_layouts(
        _layout_with("t_contract(IERC20)1234"),
        _layout_with("t_contract(IERC20)1290"),
    )
    assert report.diffs == []
    assert report.newSlotCollisions == []
    assert report.safe is True


def test_ast_id_stripped_for_structs_enums_and_udvts() -> None:
    # Same AST-id churn for struct / enum / user-defined-value-type variables,
    # including a struct reached through a mapping value. (#2910)
    def _layout_with(sid: str, eid: str, uid: str) -> dict:
        return {"storage": [
            {"contract": "C", "slot": "0", "offset": 0, "label": "pos",
             "type": f"t_struct(Position){sid}_storage"},
            {"contract": "C", "slot": "3", "offset": 0, "label": "status",
             "type": f"t_enum(Status){eid}"},
            {"contract": "C", "slot": "4", "offset": 0, "label": "amt",
             "type": f"t_userDefinedValueType(Amount){uid}"},
            {"contract": "C", "slot": "5", "offset": 0, "label": "byId",
             "type": f"t_mapping(t_uint256,t_struct(Position){sid}_storage)"},
        ]}

    report = diff_storage_layouts(
        _layout_with("11", "12", "13"), _layout_with("91", "92", "93"),
    )
    assert report.diffs == []
    assert report.safe is True


def test_fixed_array_length_change_still_type_changed() -> None:
    # The digits in t_array(t_uint256)10_storage are the array *length*, a real
    # layout property — stripping them along with AST ids would silently pass a
    # uint256[10] -> uint256[20] resize that overruns 10 downstream slots.
    # (#2910)
    def _layout_with(typ: str) -> dict:
        return {"storage": [{
            "contract": "C", "slot": "0", "offset": 0, "label": "buf",
            "type": typ,
        }]}

    report = diff_storage_layouts(
        _layout_with("t_array(t_uint256)10_storage"),
        _layout_with("t_array(t_uint256)20_storage"),
    )
    assert [(d.change, d.risk) for d in report.diffs] == [
        ("type-changed", "critical"),
    ]
    assert report.safe is False


def test_genuine_contract_type_change_still_flagged() -> None:
    # Normalisation must only drop the AST id: swapping the declared contract
    # type of a slot is still a critical collision. (#2910)
    def _layout_with(typ: str) -> dict:
        return {"storage": [{
            "contract": "C", "slot": "0", "offset": 0, "label": "token",
            "type": typ,
        }]}

    report = diff_storage_layouts(
        _layout_with("t_contract(IERC20)1234"),
        _layout_with("t_contract(IERC721)1234"),
    )
    assert [(d.change, d.risk) for d in report.diffs] == [
        ("type-changed", "critical"),
    ]
    assert report.newSlotCollisions
    assert report.safe is False


# ── #2911: wholesale __gap add/remove is a footprint change ────────────────


def test_wholesale_gap_removal_is_unsafe() -> None:
    # Deleting a contract's __gap[50] outright drops its reserved footprint
    # from 51 slots to 1, shifting every variable of anything that inherits it
    # by 50 slots. The wholesale-gap fallback only tested `shrink < added`, so
    # a pure deletion (shrink 50, added 0) never fired and the report came back
    # safe=True with nothing in gapUndersized. (#2911)
    base = _layout([
        {"slot": "0", "label": "owner", "type": "t_address"},
        {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
    ])
    head = _layout([{"slot": "0", "label": "owner", "type": "t_address"}])
    report = diff_storage_layouts(base, head)
    assert report.gapUndersized, "deleted gap should be reported"
    assert "shrinks by 50" in report.gapUndersized[0]
    assert report.safe is False


def test_wholesale_gap_addition_is_unsafe() -> None:
    # The mirror case: a __gap[50] appearing where none existed grows the
    # contract's reserved footprint by 50 slots, shifting every downstream
    # slot. The one-directional fallback missed this too. (#2911)
    base = _layout([{"slot": "0", "label": "owner", "type": "t_address"}])
    head = _layout([
        {"slot": "0", "label": "owner", "type": "t_address"},
        {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
    ])
    report = diff_storage_layouts(base, head)
    assert report.gapUndersized, "added gap should be reported"
    assert "grows by 50" in report.gapUndersized[0]
    assert report.safe is False


def test_gap_fully_consumed_is_not_flagged() -> None:
    # No false alarm for the footprint-preserving case: the gap disappears
    # because all 50 reserved slots were filled with real variables, so the
    # reserved slot count is unchanged. (#2911)
    base = _layout([
        {"slot": "0", "label": "owner", "type": "t_address"},
        {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
    ])
    head = _layout(
        [{"slot": "0", "label": "owner", "type": "t_address"}]
        + [{"slot": str(i), "label": f"v{i}", "type": "t_uint256"}
           for i in range(1, 51)]
    )
    report = diff_storage_layouts(base, head)
    assert report.gapUndersized == []


# ── #2913: 1.7.2 must not erase the other visualizations.json fields ───────


def test_orchestrator_preserves_all_unproduced_viz_fields(tmp_path):
    # 1.7.1 (source-level-arch-viz) writes flattenedFiles into
    # visualizations.json and the bytecode/p3 passes add cfgs/dfgs/
    # decompilations; 1.7.2 rebuilt the artifact and copied back only the
    # graphs and notes, and the CLI/MCP entry points overwrite the file
    # wholesale — so running the documented next phase silently erased the
    # flattened-source inventory for every downstream consumer. (#2913)
    _make_sol(tmp_path)
    existing = {
        "callGraphs": [{"tool": "surya"}],
        "inheritanceGraphs": [{"tool": "surya-inheritance"}],
        "sequenceDiagrams": [{"tool": "surya-ftrace"}],
        "flattenedFiles": [{"tool": "forge-flatten", "path": "flat/V.sol"}],
        "cfgs": [{"tool": "evm-cfg"}],
        "dfgs": [{"tool": "slither-dfg"}],
        "decompilations": [{"tool": "heimdall"}],
        "notes": "keep this",
    }
    result = run_storage_layout_viz(
        tmp_path, scope={}, environment={}, fingerprint={},
        existing_viz=existing, output_dir=tmp_path / "out", skip_tools=True,
    )
    # Carried forward and re-hydrated into the model type this run produces,
    # so `to_dict` round-trips them the same way as a freshly produced entry.
    # (#3504)
    out = result.to_dict()
    for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams",
                "flattenedFiles", "cfgs", "dfgs", "decompilations"):
        assert [e["tool"] for e in out[key]] == \
            [e["tool"] for e in existing[key]], key
    assert out["flattenedFiles"][0]["path"] == "flat/V.sol"
    assert result.notes == "keep this"


def test_soroban_path_preserves_unproduced_viz_fields(tmp_path):
    # The Soroban branch rebuilds Visualizations twice (early return + normal
    # return) and dropped the same fields. (#2913)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text("pub fn noop() {}\n")
    existing = {
        "flattenedFiles": [{"tool": "forge-flatten", "path": "flat/V.sol"}],
        "decompilations": [{"tool": "heimdall"}],
    }
    result = run_storage_layout_viz(
        tmp_path, scope={}, environment={"framework": "soroban"},
        fingerprint={}, existing_viz=existing, output_dir=tmp_path / "out",
    )
    out = result.to_dict()
    assert [e["path"] for e in out["flattenedFiles"]] == ["flat/V.sol"]
    assert [e["tool"] for e in out["decompilations"]] == ["heimdall"]


# ── #3163: a source root outside the repo must degrade, not abort ──────────


def _fail(rc: int = 127, stdout: str = "", stderr: str = ""):
    return subprocess.CompletedProcess([], rc, stdout=stdout, stderr=stderr)


def test_absolute_source_root_outside_repo_is_rejected(tmp_path):
    # environment.json recording an absolute sourceRoot ("/work/monorepo/
    # protocol") made `repo / env_root` resolve to that absolute path, i.e.
    # outside the checkout, and the auto-detect walk then died on
    # `sol.relative_to(repo)` with an uncaught ValueError that aborted the whole
    # phase. The configured root must be contained under the repo. (#3163)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "C.sol").write_text("contract C {}")
    repo = tmp_path / "checkout"
    repo.mkdir()
    assert _find_source_root(repo, {"sourceRoot": str(outside)}) == repo


def test_contract_names_from_files_survives_root_outside_repo(tmp_path):
    # Belt and braces for the same abort: even handed a source root outside the
    # repo (an absolute or symlinked sourceRoot), name extraction degrades to
    # the absolute path components instead of raising ValueError. (#3163)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "Vault.sol").write_text("contract Vault {}")
    repo = tmp_path / "checkout"
    repo.mkdir()
    assert _contract_names_from_files(outside, repo) == ["Vault"]


# ── #3164: only real contracts are storage targets ────────────────────────


def test_interfaces_libraries_and_comments_are_not_storage_targets(tmp_path):
    # Every name returned here costs a 120 s `sol2uml storage` run (and another
    # under hardhat), and an interface/library has no storage while a
    # commented-out contract does not exist at all — so a 50-file scope burned
    # hours on diagrams that can never be produced. (#3164)
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        _sol_path_to_names,
    )
    f = tmp_path / "V.sol"
    f.write_text(
        "/*\ncontract LegacyVault {}\n*/\n"
        "interface IVault {}\n"
        "library Math {}\n"
        "// contract Ghost {}\n"
        "abstract contract Base {}\n"
        "contract Vault {}\n"
    )
    assert _sol_path_to_names("V.sol", tmp_path) == ["Base", "Vault"]


def test_interface_only_file_names_nothing(tmp_path):
    # A file we parsed successfully that declares only an interface has no
    # storage to diagram: withhold the name rather than falling back to the
    # stem and paying a subprocess for it. (#3164)
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        _sol_path_to_names,
    )
    (tmp_path / "IVault.sol").write_text("interface IVault { function f() external; }")
    assert _sol_path_to_names("IVault.sol", tmp_path) == []


def test_unparseable_file_still_falls_back_to_stem(tmp_path):
    # The fallback must survive: a file with no declaration we recognise is
    # "parsed nothing", not "declares no contract". (#3164)
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        _sol_path_to_names,
    )
    (tmp_path / "Vault.sol").write_text("pragma solidity ^0.8.0;\n")
    assert _sol_path_to_names("Vault.sol", tmp_path) == ["Vault"]


# ── #3165: hardhat must auto-detect when the scope names no contracts ──────


class TestHardhatAutoDetect:
    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_empty_scope_falls_back_to_files(self, mock_w, mock_run, tmp_path):
        # An empty inScope means "audit everything", not "audit nothing": with
        # no fallback the per-contract loop never ran and a hardhat target whose
        # scope.json lists no contracts produced zero storage layouts even
        # though every contract could be enumerated from disk. (#3165)
        (tmp_path / "hardhat.config.ts").write_text("export default {}")
        _make_sol(tmp_path, "src/Vault.sol")
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        seen: list[str] = []

        def side_effect(cmd, cwd, timeout):
            seen.append(cmd[cmd.index("--contract") + 1])
            return _ok(json.dumps({"storage": []}))

        mock_run.side_effect = side_effect
        entries = run_hardhat_storage_layout(
            tmp_path, out_dir, [], source_root=tmp_path / "src",
        )
        assert seen == ["Vault"]
        assert [e.contract for e in entries] == ["Vault"]

    @patch(f"{MOD}.run_oz_upgrades_validate", return_value=None)
    @patch(f"{MOD}.run_slither_storage_order", return_value=None)
    @patch(f"{MOD}.run_hardhat_storage_layout", return_value=[])
    @patch(f"{MOD}.run_sol2uml_storage", return_value=[])
    def test_orchestrator_forwards_source_root(
        self, mock_sol2uml, mock_hh, mock_sl, mock_oz, tmp_path,
    ):
        # The orchestrator must hand hardhat the same source root sol2uml gets,
        # otherwise the auto-detect above walks the whole repo. (#3165)
        _make_sol(tmp_path, "src/Vault.sol")
        run_storage_layout_viz(
            tmp_path, scope={}, environment={"framework": "hardhat"},
            fingerprint={}, existing_viz={}, output_dir=tmp_path / "out",
        )
        assert mock_hh.call_args.kwargs["source_root"] == tmp_path / "src"


# ── #3166: a failed run is not a storage map ──────────────────────────────


class TestFailedRunsAreNotStorageMaps:
    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_oz_failure_is_not_an_upgrade_baseline(self, mock_w, mock_run, tmp_path):
        # Without @openzeppelin/upgrades-core installed, npx exits non-zero and
        # prints "could not determine executable to run" to stderr. Gating on
        # the text alone persisted that npm error log as a storage map with
        # upgradeBaseline=True — the artifact asserted an upgrade baseline that
        # was never validated. (#3166)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fail(
            127, stderr="npm ERR! could not determine executable to run",
        )
        assert run_oz_upgrades_validate(tmp_path, out_dir) is None
        assert not (out_dir / "oz-upgrades-validate.txt").exists()
        # The evidence is still kept: degraded, not erased.
        assert (out_dir / "raw" / "oz-upgrades-validate.txt").exists()

    @patch(f"{MOD}.run")
    @patch(f"{MOD}.which", return_value=True)
    def test_slither_timeout_is_not_a_storage_map(self, mock_w, mock_run, tmp_path):
        # runner.run reports rc 124 with a timeout note on stderr; recording it
        # handed the auditor a timeout log where a variable order should be.
        # (#3166)
        out_dir = tmp_path / "viz"
        out_dir.mkdir()
        mock_run.return_value = _fail(124, stderr="[runner] slither timed out")
        assert run_slither_storage_order(tmp_path, out_dir) is None
        assert (out_dir / "raw" / "slither-variable-order.txt").exists()


# ── #3168 / #3170: Rust enum variant extraction ───────────────────────────


class TestEnumVariantsCommentsAndAttributes:
    def test_closing_brace_in_comment_does_not_truncate(self):
        # Braces were counted over the raw text and comments stripped only
        # afterwards, so a '}' inside a comment ended the enum body at depth 0;
        # the body then held no identifiers and the caller's `if variants:`
        # guard dropped the enum, taking the whole ledger key set out of
        # soroban-storage-layout.mmd. (#3168)
        text = "enum DataKey {\n    // note: closing } here\n    Admin,\n    Total,\n}"
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["Admin", "Total"]

    def test_closing_brace_in_block_comment_and_string(self):
        # Same truncation for a '}' in a /* … */ block or a string literal.
        # (#3168)
        text = 'enum DataKey {\n    /* legacy } key */\n    A,\n    B("}"),\n}'
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["A", "B"]

    def test_attribute_does_not_swallow_its_variant(self):
        # Segments split on top-level commas, so an attribute stays glued to the
        # variant after it; skipping any segment starting with '#' discarded the
        # attribute *and* the variant, so the Admin storage key disappeared from
        # the diagram. (#3170)
        text = "enum DataKey {\n    #[default]\n    Admin,\n    Balance(Address),\n}"
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["Admin", "Balance"]

    def test_multi_argument_attribute_stripped(self):
        # The commas inside #[serde(rename = "a", alias = "b")] are bracketed,
        # so the whole attribute rides along in one segment. (#3170)
        text = 'enum K {\n    #[serde(rename = "a", alias = "b")]\n    Admin,\n    Total,\n}'
        start = text.index("{") + 1
        assert _extract_enum_variants(text, start) == ["Admin", "Total"]


# ── #3172: "ran and found nothing" must still leave evidence ──────────────


def test_soroban_writes_raw_summary_when_no_datakey_enum(tmp_path):
    # The `if not data_keys:` early return skipped save_raw and the "done" log,
    # so a Soroban target whose storage keys are declared under a name the regex
    # misses (`pub enum State`) left no raw/storage-layout-viz.txt at all — the
    # phase-completeness reconciliation then cannot tell "ran and found nothing"
    # from "never ran". (#3172)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text("pub enum State {\n    A,\n    B,\n}\n")
    out = tmp_path / "out"
    result = run_storage_layout_viz(
        tmp_path, scope={}, environment={"framework": "soroban"},
        fingerprint={}, existing_viz={}, output_dir=out,
    )
    raw = out / "raw" / "storage-layout-viz.txt"
    assert raw.exists()
    text = raw.read_text()
    assert "DataKey enums found: 0" in text
    assert "Rust files scanned: 1" in text
    assert result.storageMaps == []


# ── #3174: astId is not a contract identity ───────────────────────────────


def test_ast_id_is_not_used_as_contract_identity() -> None:
    # astId is a per-compilation integer that differs between the base and head
    # builds, so using it as the contract identity made an untouched variable
    # miss both the (contract,label) and the (contract,slot,offset) match: it
    # was reported as removed(high) + added(low) and the upgrade declared
    # unsafe, and contractsCompared (declared list[str]) held ints. (#3174)
    def _layout_with(ast_id: int) -> dict:
        return {"storage": [{
            "astId": ast_id, "slot": "0", "offset": 0,
            "label": "owner", "type": "t_address",
        }]}

    report = diff_storage_layouts(_layout_with(12), _layout_with(77))
    assert report.diffs == []
    assert report.safe is True
    assert report.contractsCompared == []


def test_mixed_contract_and_ast_id_layouts_do_not_crash() -> None:
    # A forge layout (with "contract") compared against a hardhat-plugin dump
    # (only "astId") mixed ints and strs in the sort key and aborted the whole
    # diff with `TypeError: '<' not supported between 'int' and 'str'`. (#3174)
    base = {"storage": [{
        "contract": "src/C.sol:C", "slot": "0", "offset": 0,
        "label": "owner", "type": "t_address",
    }]}
    head = {"storage": [{
        "astId": 77, "slot": "0", "offset": 0,
        "label": "x", "type": "t_uint256",
    }]}
    report = diff_storage_layouts(base, head)
    assert sorted(d.change for d in report.diffs) == ["added", "removed"]
    assert all(isinstance(c, str) for c in report.contractsCompared)


def test_explicit_null_contract_degrades_to_empty() -> None:
    # `dict.get(k, default)` only covers an ABSENT key: an explicit null
    # contract must not become the string "None" (or a None identity). (#3174)
    entries = _parse_storage_json({"storage": [
        {"contract": None, "slot": "0", "offset": 0, "label": "a", "type": "t_uint256"},
    ]})
    assert entries[0]["contract"] == ""


# ── #3175 / #3177 / #3179 / #3253: gap footprint, gap renames, Soroban TTL ──


class TestErc7201SequentialSignalRemoved:
    def test_namespace_root_can_never_hit_sequential_storage(self):
        # The docstring advertised a third signal — "a namespace's base slot
        # lands on a declared sequential-storage slot" — that no input could
        # reach: the candidate set only ever held slots below 2**64 while an
        # ERC-7201 root is a keccak-derived ~256-bit value. Advertising a check
        # that never fires reads to an auditor as coverage they do not have.
        # (#3175)
        assert erc7201_slot("proto.storage.A") >= _NAMESPACE_SLOT_THRESHOLD
        source = inspect.getsource(detect_erc7201_collisions)
        assert "seq_slots" not in source
        # The docstring must document the removal, not promise the signal.
        doc = detect_erc7201_collisions.__doc__ or ""
        assert "Two independent signals" in doc
        assert "used to be advertised" in doc

    def test_reachable_signals_survive_the_removal(self):
        # Removing the dead branch must not disturb the two signals that do
        # fire: declared-layout overlap and duplicate/colliding namespace ids.
        # (#3175)
        slot = str(erc7201_slot("proto.storage.A"))
        overlap = detect_erc7201_collisions({"storage": [
            {"slot": slot, "label": "x", "type": "t_uint256",
             "contract": "A", "offset": 0},
            {"slot": slot, "label": "y", "type": "t_uint256",
             "contract": "B", "offset": 0},
        ]})
        assert overlap and "overlaps" in overlap[0]
        dupes = detect_erc7201_collisions(
            {}, namespaces=["proto.storage.V", "proto.storage.V"],
        )
        assert dupes and "more than once" in dupes[0]

    def test_sequential_layout_plus_namespace_stays_clean(self):
        # The issue's exact reproduction: a plain slot-0 variable and one
        # namespace id. It reported nothing before and must still report
        # nothing — the point is that the code no longer pretends to check it.
        # (#3175)
        layout = {"storage": [
            {"slot": "0", "label": "owner", "type": "t_address",
             "contract": "C", "offset": 0},
        ]}
        assert detect_erc7201_collisions(
            layout, namespaces=["proto.storage.A"],
        ) == []


class TestGapElementTypeChange:
    def test_narrowed_gap_element_is_not_no_changes_detected(self):
        # `uint256[50]` -> `uint128[50]` halves the reserved footprint (50 slots
        # -> 25), shifting every inheriting contract's storage by 25 slots. Pass
        # 1 skipped on the `__gap` label alone, so the type was never compared
        # and the report came back safe=True / "no changes detected". (#3177)
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap",
             "type": "t_array(t_uint256)50_storage"},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap",
             "type": "t_array(t_uint128)50_storage"},
        ])
        report = diff_storage_layouts(base, head)
        assert report.safe is False
        assert any(d.change == "type-changed" for d in report.diffs)
        assert report.gapUndersized, "halved gap footprint must be reported"
        assert report.notes != "no changes detected"

    def test_gap_capacity_counts_slots_not_array_length(self):
        # `_gap_capacity` returned the array *length*, so a gap whose element
        # narrowed kept the same reported capacity and the footprint change was
        # invisible to the size-adequacy check. Two uint128 pack into one slot.
        # (#3177)
        assert _gap_capacity(
            {"label": "__gap", "type": "t_array(t_uint128)50_storage"},
        ) == 25
        assert _gap_capacity(
            {"label": "__gap", "type": "t_array(t_uint256)50_storage"},
        ) == 50
        # A 20-byte element cannot pack two to a slot.
        assert _gap_capacity(
            {"label": "__gap", "type": "t_array(t_address)50_storage"},
        ) == 50
        # 32 bools per slot.
        assert _gap_capacity(
            {"label": "__gap", "type": "t_array(t_bool)64_storage"},
        ) == 2
        # The plain `uint128[50]` spelling some tools emit resolves the same way.
        assert _gap_capacity({"label": "__gap", "type": "uint128[50]"}) == 25

    def test_gap_capacity_prefers_solc_number_of_bytes(self):
        # A struct element's width cannot be read off the type identifier, but
        # solc reports the array's `numberOfBytes` — 3200 bytes is 100 slots,
        # not the 50 the array length suggests. (#3177)
        typ = "t_array(t_struct(Point)7_storage)50_storage"
        types = {typ: {"numberOfBytes": "3200"}}
        assert _gap_capacity({"label": "__gap", "type": typ}, types) == 100
        # Without the types map it degrades to the length rather than to 0 —
        # a zero capacity would read as "no gap" and silence the check.
        assert _gap_capacity({"label": "__gap", "type": typ}) == 50

    def test_gap_length_only_resize_is_still_exempt(self):
        # The exemption must survive for its intended case: same element type,
        # shorter array, which is the canonical append+shrink upgrade. (#3177)
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "a", "type": "t_uint256"},
            {"slot": "2", "label": "__gap", "type": _GAP.format(49)},
        ])
        report = diff_storage_layouts(base, head)
        assert not any(d.change == "type-changed" for d in report.diffs)
        assert report.safe is True


class TestGapRenameSplitPass2:
    def test_layout_preserving_gap_split_is_not_a_critical_collision(self):
        # Splitting `__gap` uint256[50] into `__gapA` uint256[25] + `__gapB`
        # uint256[25] reserves byte-for-byte identical slots, but pass 2 had no
        # gap exemption: the two matched on (contract, slot, offset), differed
        # only in array length, and the upgrade was reported unsafe with a
        # critical newSlotCollision — blocking a safe upgrade. (#3179)
        base = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gap", "type": _GAP.format(50)},
        ])
        head = _layout([
            {"slot": "0", "label": "owner", "type": "t_address"},
            {"slot": "1", "label": "__gapA", "type": _GAP.format(25)},
            {"slot": "26", "label": "__gapB", "type": _GAP.format(25)},
        ])
        report = diff_storage_layouts(base, head)
        assert report.newSlotCollisions == []
        assert report.gapUndersized == []
        assert not any(d.risk == "critical" for d in report.diffs)
        assert report.safe is True
        renamed = [d for d in report.diffs if d.change == "renamed"]
        assert [(d.oldLabel, d.newLabel) for d in renamed] == [
            ("__gap", "__gapA"),
        ]

    def test_renamed_gap_with_narrowed_element_stays_critical(self):
        # The pass-2 downgrade is for a length-only change. A rename that also
        # narrows the element still changes the reserved footprint, so it must
        # not be laundered into a harmless `renamed`. (#3179)
        base = _layout([
            {"slot": "0", "label": "__gap", "type": "t_array(t_uint256)50_storage"},
        ])
        head = _layout([
            {"slot": "0", "label": "__gapA",
             "type": "t_array(t_uint128)50_storage"},
        ])
        report = diff_storage_layouts(base, head)
        assert any(d.change == "type-changed" for d in report.diffs)
        assert report.safe is False

    def test_non_gap_rename_with_type_change_still_collides(self):
        # The exemption must be keyed on both labels being gaps — an ordinary
        # variable renamed *and* retyped on the same slot is still a genuine
        # collision. (#3179)
        base = _layout([{"slot": "0", "label": "a", "type": "t_uint256"}])
        head = _layout([{"slot": "0", "label": "b", "type": "t_address"}])
        report = diff_storage_layouts(base, head)
        assert any(d.change == "type-changed" for d in report.diffs)
        assert report.newSlotCollisions
        assert report.safe is False


class TestSorobanDurabilityScan:
    def _repo(self, tmp_path: Path) -> Path:
        src = tmp_path / "src"
        src.mkdir(parents=True, exist_ok=True)
        (src / "storage.rs").write_text(
            "#[contracttype]\n"
            "pub enum DataKey { Admin, Balance }\n"
            "pub fn save(env: &Env, k: DataKey) {\n"
            "    env.storage().persistent().set(&k, &1i128);\n"
            "    env.storage().persistent().extend_ttl(&k, 100, 200);\n"
            "    env.storage().instance().set(&k, &1i128);\n"
            "}\n"
            "pub fn cache(env: &Env, k: DataKey) {\n"
            "    env.storage().temporary().set(&k, &0i128);\n"
            "}\n"
        )
        return tmp_path

    def test_durability_and_ttl_usage_reaches_the_artifact(self, tmp_path):
        # The docstring promised a persistent/temporary/instance picture but the
        # regexes were never referenced, so a Soroban audit reading phase 1.7.2
        # got DataKey names only — nothing about which keys are ledger-persistent,
        # which expire, or where TTL is extended. (#3253)
        repo = self._repo(tmp_path)
        out = repo / "out"
        result = _run_soroban_storage_viz(repo, {}, {}, {}, output_dir=out)
        entry = [
            e for e in result.storageMaps
            if e.contract == "soroban-storage-durability"
        ]
        assert entry, "durability map must be registered as a storage map"
        text = (out / "visualizations" / entry[0].path).read_text()
        assert "persistent (2 call site(s))" in text
        assert "temporary (1 call site(s))" in text
        assert "instance (1 call site(s))" in text
        assert "extend_ttl (1 call site(s))" in text

    def test_commented_out_durability_call_is_not_evidence(self, tmp_path):
        # Counting on raw source would let a `.persistent()` in a doc comment
        # stand in for a real persistent write — a signal the auditor cannot
        # act on. (#3253)
        src = tmp_path / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(
            "// env.storage().persistent().set(&k, &v);\n"
            "pub fn cache(env: &Env) {\n"
            "    env.storage().temporary().set(&k, &v);\n"
            "}\n"
        )
        out = tmp_path / "out"
        result = _run_soroban_storage_viz(tmp_path, {}, {}, {}, output_dir=out)
        entry = [
            e for e in result.storageMaps
            if e.contract == "soroban-storage-durability"
        ]
        assert entry
        text = (out / "visualizations" / entry[0].path).read_text()
        assert "persistent (0 call site(s))" in text
        assert "temporary (1 call site(s))" in text

    def test_raw_summary_records_a_scan_that_found_nothing(self, tmp_path):
        # "empty" must stay distinguishable from "never ran": a Soroban target
        # with no durability calls still gets the counts in the raw summary, so
        # the phase reconciliation can close the tool. (#3253)
        src = tmp_path / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text("pub fn noop() {}\n")
        out = tmp_path / "out"
        result = _run_soroban_storage_viz(tmp_path, {}, {}, {}, output_dir=out)
        assert not [
            e for e in result.storageMaps
            if e.contract == "soroban-storage-durability"
        ]
        raw = next(out.rglob("*storage-layout-viz*")).read_text()
        assert "Storage durability / TTL call sites:" in raw
        assert "persistent: 0" in raw

    def test_unused_generic_storage_regexes_are_gone(self, tmp_path):
        # `.get`/`.set`/`.has`/`.remove` matched any Rust receiver, so wiring
        # them up would have produced noise rather than a storage picture; they
        # were dead code and are deleted, not left compiled-but-unused. (#3253)
        import audit_core.phases.p1_fingerprinting.storage_layout_viz as mod
        for name in (
            "_RS_STORAGE_GET", "_RS_STORAGE_SET",
            "_RS_STORAGE_HAS", "_RS_STORAGE_REMOVE",
        ):
            assert not hasattr(mod, name)
        # The durability patterns that remain are actually referenced.
        assert [k for k, _ in mod._RS_DURABILITY] == [
            "persistent", "temporary", "instance", "extend_ttl",
        ]


# ── ERC-7201 namespace inventory + vacuous-diagram suppression (#3268) ─────

from audit_core.phases.p1_fingerprinting.storage_layout_viz import (  # noqa: E402
    _looks_empty,
    erc7201_namespaces,
)

_NS_SRC = '''\
pragma solidity 0.8.28;
contract Caliber {
    /// @custom:storage-location erc7201:makina.storage.Caliber
    struct CaliberStorage { uint256 a; }
    bytes32 private constant CaliberStorageLocation =
        0x32461bf02c7aa4aa351cd04411b6c7b9348073fbccf471c7b347bdaada044b00;
}
'''


class TestErc7201Slot:
    """Exercises the module's one canonical ``erc7201_slot``.

    These previously called a second, private reimplementation whose keccak came
    from an optional pycryptodome/eth-hash import. On any machine with neither
    installed it returned "", so the whole ERC-7201 baseline degraded to empty
    strings — green locally, red on every CI runner. ``audit_core.keccak`` is
    pure Python and always present.
    """

    def test_matches_the_canonical_formula(self):
        """keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(0xff),
        checked against a real deployed constant."""
        assert f"0x{erc7201_slot('makina.storage.Caliber'):064x}" == (
            "0x32461bf02c7aa4aa351cd04411b6c7b9348073fbccf471c7b347bdaada044b00")

    def test_slot_is_256_byte_aligned(self):
        assert erc7201_slot("openzeppelin.storage.Initializable") & 0xFF == 0


class TestNamespaceInventory:
    def test_extracts_namespace_and_verifies_the_pinned_constant(self, tmp_path):
        f = tmp_path / "Caliber.sol"
        f.write_text(_NS_SRC)
        out = erc7201_namespaces(tmp_path, [f])
        assert len(out) == 1
        assert out[0]["namespace"] == "makina.storage.Caliber"
        assert out[0]["expectedSlot"] == out[0]["declaredSlot"]
        assert "mismatch" not in out[0]

    def test_reports_a_wrong_constant_rather_than_correcting_it(self, tmp_path):
        """A hand-written constant that is not the ERC-7201 slot puts the struct
        somewhere other than the annotation claims — a collision risk."""
        f = tmp_path / "Bad.sol"
        f.write_text(_NS_SRC.replace("0x32461bf0", "0xdeadbeef"))
        out = erc7201_namespaces(tmp_path, [f])
        assert "mismatch" in out[0]

    def test_file_without_a_namespace_yields_nothing(self, tmp_path):
        f = tmp_path / "Plain.sol"
        f.write_text("pragma solidity 0.8.0;\ncontract P { uint256 x; }\n")
        assert erc7201_namespaces(tmp_path, [f]) == []


class TestVacuousDiagramSuppression:
    def test_header_only_svg_is_empty(self, tmp_path):
        svg = tmp_path / "s.svg"
        svg.write_text("<svg><text>StorageDiagram</text><text>slot</text></svg>")
        assert _looks_empty(svg)

    def test_diagram_with_slot_rows_is_not_empty(self, tmp_path):
        svg = tmp_path / "s.svg"
        svg.write_text("<svg>" + "<text>slot</text>" * 40 + "x" * 5000 + "</svg>")
        assert not _looks_empty(svg)

    def test_missing_file_counts_as_empty(self, tmp_path):
        assert _looks_empty(tmp_path / "nope.svg")


# ── #3712: a struct that grows is invisible to a top-level-only diff ───────


def _struct_layout(members: list[dict], ast_id: int, *, container: str) -> dict:
    """One variable of *container* kind over a struct with *members*.

    ``container`` is ``mapping`` (``mapping(address => Item)``), ``array``
    (``Item[]``) or ``inline`` (``Item item``).
    """
    st = f"t_struct(Item){ast_id}_storage"
    if container == "mapping":
        top = f"t_mapping(t_address,{st})"
        top_info = {
            "encoding": "mapping", "key": "t_address", "value": st,
            "label": "mapping(address => struct C.Item)", "numberOfBytes": "32",
        }
    elif container == "array":
        top = f"t_array({st})dyn_storage"
        top_info = {
            "encoding": "dynamic_array", "base": st,
            "label": "struct C.Item[]", "numberOfBytes": "32",
        }
    else:
        top = st
        top_info = None
    return {
        "storage": [{
            "contract": "src/C.sol:C", "label": "items", "offset": 0,
            "slot": "0", "type": top,
        }],
        "types": {
            k: v for k, v in {
                "t_address": {
                    "encoding": "inplace", "label": "address",
                    "numberOfBytes": "20",
                },
                "t_uint256": {
                    "encoding": "inplace", "label": "uint256",
                    "numberOfBytes": "32",
                },
                top: top_info,
                st: {
                    "encoding": "inplace", "label": "struct C.Item",
                    "members": members,
                    "numberOfBytes": str(32 * len(members)),
                },
            }.items() if v is not None
        },
    }


_ITEM_MEMBERS = [
    {"label": "a", "offset": 0, "slot": "0", "type": "t_uint256"},
    {"label": "b", "offset": 0, "slot": "1", "type": "t_address"},
]


def test_struct_growth_behind_a_mapping_is_reported_and_still_safe() -> None:
    # The defect: `deployments` (mapping(address => DeploymentInfo)) kept its
    # slot, its label and — after the AST id is normalised away — its type
    # identifier, while the struct behind that identifier went from 160 to 192
    # bytes. The diff compared only the `storage` entries, so it returned
    # `diffs: []`, `safe: true`, "no changes detected" for an upgrade that
    # changed the shape of every stored value. The growth IS safe here (each
    # mapping value sits at its own keccak base with nothing after it), but the
    # tool did not determine that, it never looked. (#3712)
    grown = [*_ITEM_MEMBERS, {
        "label": "c", "offset": 0, "slot": "2", "type": "t_uint256",
    }]
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="mapping"),
        _struct_layout(grown, 200, container="mapping"),
    )
    assert [d.change for d in report.diffs] == ["nested-grown"]
    assert report.diffs[0].risk == "low"
    assert "member(s) appended: c" in report.diffs[0].detail
    assert report.newSlotCollisions == []
    assert report.safe is True
    assert report.notes != "no changes detected"


def test_struct_growth_in_an_array_element_is_a_collision() -> None:
    # Same source diff, different container, opposite verdict: array elements
    # are contiguous from keccak256(base), so a wider element reinterprets every
    # element after the first. This is the case that makes the false negative
    # matter, and it read as `safe: true` too. (#3712)
    grown = [*_ITEM_MEMBERS, {
        "label": "c", "offset": 0, "slot": "2", "type": "t_uint256",
    }]
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="array"),
        _struct_layout(grown, 200, container="array"),
    )
    assert [d.change for d in report.diffs] == ["nested-type-changed"]
    assert report.diffs[0].risk == "critical"
    assert report.newSlotCollisions
    assert report.safe is False


def test_struct_growth_inline_is_a_collision() -> None:
    # An inline struct is the layout: growing it shifts everything declared
    # after it, and in an inheriting contract that is invisible from this
    # contract's own layout. (#3712)
    grown = [*_ITEM_MEMBERS, {
        "label": "c", "offset": 0, "slot": "2", "type": "t_uint256",
    }]
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="inline"),
        _struct_layout(grown, 200, container="inline"),
    )
    assert [d.change for d in report.diffs] == ["nested-type-changed"]
    assert report.safe is False


def test_array_inside_a_mapping_value_is_an_array_context() -> None:
    # mapping(address => Item[]): a mapping was crossed, but the struct sits in
    # an array, so growth is NOT safe. Membership of "mapping" in the path is
    # the wrong question; the last container is the right one. (#3712)
    st_base, st_head = "t_struct(Item)100_storage", "t_struct(Item)200_storage"

    def _layout_mapping_of_array(members: list[dict], st: str) -> dict:
        arr = f"t_array({st})dyn_storage"
        top = f"t_mapping(t_address,{arr})"
        return {
            "storage": [{
                "contract": "src/C.sol:C", "label": "items", "offset": 0,
                "slot": "0", "type": top,
            }],
            "types": {
                "t_address": {
                    "encoding": "inplace", "label": "address",
                    "numberOfBytes": "20",
                },
                "t_uint256": {
                    "encoding": "inplace", "label": "uint256",
                    "numberOfBytes": "32",
                },
                top: {
                    "encoding": "mapping", "key": "t_address", "value": arr,
                    "label": "mapping(address => struct C.Item[])",
                    "numberOfBytes": "32",
                },
                arr: {
                    "encoding": "dynamic_array", "base": st,
                    "label": "struct C.Item[]", "numberOfBytes": "32",
                },
                st: {
                    "encoding": "inplace", "label": "struct C.Item",
                    "members": members, "numberOfBytes": str(32 * len(members)),
                },
            },
        }

    grown = [*_ITEM_MEMBERS, {
        "label": "c", "offset": 0, "slot": "2", "type": "t_uint256",
    }]
    report = diff_storage_layouts(
        _layout_mapping_of_array(_ITEM_MEMBERS, st_base),
        _layout_mapping_of_array(grown, st_head),
    )
    assert [d.change for d in report.diffs] == ["nested-type-changed"]
    assert report.safe is False


def test_a_retyped_struct_member_behind_a_mapping_is_a_collision() -> None:
    # Not growth: an existing member changes width at a slot that already holds
    # data. The keccak base does not help, the old value is reinterpreted. (#3712)
    retyped = [
        _ITEM_MEMBERS[0],
        {"label": "b", "offset": 0, "slot": "1", "type": "t_uint256"},
    ]
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="mapping"),
        _struct_layout(retyped, 200, container="mapping"),
    )
    assert [d.change for d in report.diffs] == ["nested-type-changed"]
    assert "member type" in report.diffs[0].detail
    assert report.safe is False


def test_a_renamed_struct_member_is_layout_preserving() -> None:
    # A member rename at an unchanged slot/offset/type does not move storage.
    # It gets the same `low` grading pass 2 already gives a renamed top-level
    # variable, so it never flips `safe`. (#3712)
    renamed = [
        _ITEM_MEMBERS[0],
        {"label": "owner", "offset": 0, "slot": "1", "type": "t_address"},
    ]
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="mapping"),
        _struct_layout(renamed, 200, container="mapping"),
    )
    assert [d.change for d in report.diffs] == ["nested-renamed"]
    assert report.safe is True
    assert report.newSlotCollisions == []


def test_recompiling_the_same_struct_is_not_a_diff() -> None:
    # The precision guard the nested walk must not break: every user-defined
    # type identifier carries an AST id that moves on any recompile, and the
    # types table is keyed by those identifiers. An unchanged struct compared
    # across two builds must still be zero diffs. (#3712, guarding #2910)
    report = diff_storage_layouts(
        _struct_layout(_ITEM_MEMBERS, 100, container="mapping"),
        _struct_layout(_ITEM_MEMBERS, 998877, container="mapping"),
    )
    assert report.diffs == []
    assert report.safe is True
    assert report.notes == "no changes detected"


def test_a_self_referential_struct_terminates() -> None:
    # solc allows a struct to reach itself through a mapping. The walk needs a
    # cycle guard or it recurses until the interpreter stops it. (#3712)
    st = "t_struct(Node)100_storage"
    inner = f"t_mapping(t_address,{st})"
    layout = {
        "storage": [{
            "contract": "src/C.sol:C", "label": "root", "offset": 0,
            "slot": "0", "type": st,
        }],
        "types": {
            "t_address": {
                "encoding": "inplace", "label": "address",
                "numberOfBytes": "20",
            },
            inner: {
                "encoding": "mapping", "key": "t_address", "value": st,
                "label": "mapping(address => struct C.Node)",
                "numberOfBytes": "32",
            },
            st: {
                "encoding": "inplace", "label": "struct C.Node",
                "members": [
                    {"label": "owner", "offset": 0, "slot": "0",
                     "type": "t_address"},
                    {"label": "children", "offset": 0, "slot": "1",
                     "type": inner},
                ],
                "numberOfBytes": "64",
            },
        },
    }
    report = diff_storage_layouts(layout, layout)
    assert report.diffs == []
    assert report.safe is True


def test_no_types_table_reports_nothing_nested() -> None:
    # Some tools emit only the storage array. With no table to resolve against,
    # inventing a shape difference would be a false positive. (#3712)
    base = {"storage": [{
        "contract": "src/C.sol:C", "label": "items", "offset": 0,
        "slot": "0", "type": "t_struct(Item)100_storage",
    }]}
    head = {"storage": [{
        "contract": "src/C.sol:C", "label": "items", "offset": 0,
        "slot": "0", "type": "t_struct(Item)200_storage",
    }]}
    report = diff_storage_layouts(base, head)
    assert report.diffs == []
    assert report.safe is True


# ── #3713: the layout argument is a path OR the JSON itself ───────────────


def test_layout_argument_accepts_a_path_and_inline_json(tmp_path) -> None:
    # The CLI read a file and the MCP tool json.loads-ed the same argument, so
    # each rejected what the other accepted and the CLI help described the MCP
    # behaviour. Both forms now decode through one loader. (#3713)
    layout = {"storage": [{
        "contract": "src/C.sol:C", "label": "owner", "offset": 0,
        "slot": "0", "type": "t_address",
    }]}
    path = tmp_path / "layout.json"
    path.write_text(json.dumps(layout), encoding="utf-8")
    assert load_layout_argument(str(path)) == layout
    assert load_layout_argument(path) == layout
    assert load_layout_argument(json.dumps(layout)) == layout
    assert load_layout_argument("  " + json.dumps(layout) + "\n") == layout


def test_layout_argument_names_the_failure_the_caller_made(tmp_path) -> None:
    # An unreadable path and unparseable JSON are different mistakes and must
    # not be reported as each other. (#3713)
    import pytest

    with pytest.raises(ValueError, match="cannot read storage layout"):
        load_layout_argument(str(tmp_path / "absent.json"))
    with pytest.raises(ValueError, match="cannot parse storage layout JSON"):
        load_layout_argument('{"storage": [')
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot parse storage layout in"):
        load_layout_argument(str(bad))
    with pytest.raises(ValueError, match="cannot read slot map"):
        load_layout_argument(str(tmp_path / "absent.json"), what="slot map")


def test_the_cli_captures_the_upgrade_baseline_too(tmp_path, monkeypatch) -> None:
    """`storage-layout-viz` must write BOTH of its artefacts on either surface.

    The MCP tool has called `capture_layout_baseline` since #3312 and the CLI
    handler never did, so `storage-layout-baseline.json` was reachable from one
    entry point only. The mid-run repair protocol re-runs a fixed tool through
    the CLI — the MCP server holds pre-fix modules — so the documented way to
    regenerate this artefact was the one way that could not write it: the run
    exited 0, rewrote visualizations.json, left a stale baseline in place, and
    read as "re-run, unchanged". Name parity between the two surfaces is pinned
    by test_cli_mcp_parity; this pins the artefacts. (#3697)
    """
    import sys

    from audit_core.cli import main
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        BASELINE_FILENAME,
    )

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Impl.sol").write_text(
        "pragma solidity ^0.8.20;\ncontract Impl { uint256 public a; }\n",
    )
    out = tmp_path / "out"
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p0_scoping" / "scope.json").write_text(json.dumps({
        "inScope": ["src/Impl.sol"],
        "upgradeModel": "Beacon, InitializerBased",
        "upgradeSurface": "detected",
    }))
    baseline = out / "p1_fingerprinting" / BASELINE_FILENAME
    baseline.parent.mkdir(parents=True)
    baseline.write_text('{"status": "stale"}')

    monkeypatch.setenv("AUDIT_CORE_DIAGNOSTIC", "1")
    monkeypatch.setattr(sys, "argv", [
        "audit-core", "storage-layout-viz", str(repo),
        "--output-dir", str(out), "--skip-tools",
    ])
    main()

    written = json.loads(baseline.read_text())
    assert written["status"] != "stale", "the CLI left the stale baseline in place"


# ── the baseline is taken per project root, not at the repo root (#3697) ────


def _monorepo(tmp_path: Path, *, framework: str = "hardhat") -> Path:
    """A workspace with NO build config at the repo root and one per package.

    The shape that reported this: an Nx + pnpm monorepo whose eleven Hardhat
    packages each carry their own config, none at the top.
    """
    repo = tmp_path / "repo"
    config = "foundry.toml" if framework == "foundry" else "hardhat.config.ts"
    for pkg in ("pkg-a", "pkg-b"):
        (repo / pkg / "contracts").mkdir(parents=True)
        (repo / pkg / config).write_text("")
    (repo / "pkg-a" / "contracts" / "Vault.sol").write_text(
        "pragma solidity 0.8.26;\n"
        "contract Vault { address owner; uint256[50] private __gap; }\n",
    )
    return repo


_UPGRADEABLE = {"upgradeModel": "Beacon, InitializerBased",
                "upgradeSurface": "detected",
                "inScope": ["pkg-a/contracts/Vault.sol"]}


def test_the_baseline_runs_forge_in_each_project_root_not_the_repo_root(
    tmp_path: Path,
) -> None:
    """`forge inspect` ran once with ``cwd=repo``, where there is no project.

    On a workspace with no build config at the top that directory holds nothing
    to compile, so every contract "failed to inspect" and the baseline came back
    empty for a target whose layouts a plain compile produces. (#3697)
    """
    from audit_core.phases.p1_fingerprinting import storage_layout_viz as mod

    repo = _monorepo(tmp_path, framework="foundry")
    seen: list[Path] = []

    def fake_run(cmd, cwd, timeout=0, **kw):  # noqa: ANN001, ANN003
        seen.append(Path(cwd))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"storage": [{"slot": "0", "label": "owner", "type": "t_address",
                          "offset": 0}], "types": {}}), "")

    with patch.object(mod, "which", lambda _b: "/usr/bin/forge"), \
            patch.object(mod, "run", fake_run), \
            patch.object(mod, "_git_commit", lambda _r: "deadbeef"):
        out = mod.capture_layout_baseline(repo, dict(_UPGRADEABLE), {})

    assert out["status"] == "captured", out["reason"]
    assert "Vault" in out["layouts"]
    assert repo not in seen, "still inspecting at the repo root, which has no project"
    assert (repo / "pkg-a") in seen
    assert out["roots"] == ["pkg-a", "pkg-b"]


def _build_info(root: Path, *, via_ir: bool = True) -> None:
    """A Hardhat build-info record: the exact standard-json the package built."""
    directory = root / "artifacts" / "build-info"
    directory.mkdir(parents=True)
    (directory / "solc-0_8_26-abc.json").write_text(json.dumps({
        "solcVersion": "0.8.26",
        "input": {
            "language": "Solidity",
            "sources": {"contracts/Vault.sol": {"content": "contract Vault {}"}},
            "settings": {
                "evmVersion": "cancun",
                "viaIR": via_ir,
                "optimizer": {"enabled": True, "runs": 200},
                "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
            },
        },
    }))
    (directory / "solc-0_8_26-abc.output.json").write_text("{}")


_VAULT_LAYOUT = {
    "storage": [
        {"slot": "0", "label": "owner", "type": "t_address", "offset": 0},
        {"slot": "1", "label": "__gap", "type": "t_array(t_uint256)50_storage",
         "offset": 0},
    ],
    "types": {"t_array(t_uint256)50_storage": {"numberOfBytes": "1600"}},
}


def test_a_hardhat_package_is_baselined_from_its_own_build_info(
    tmp_path: Path,
) -> None:
    """forge is the wrong instrument for a Hardhat target and was the only one.

    The package's build-info is the standard-json it really compiled, so
    re-running solc over it with ``outputSelection`` narrowed to
    ``storageLayout`` reproduces the deployed layout with THAT package's
    settings — no remapping to reconstruct and no `forge inspect` name
    ambiguity from the workspace's symlinked ``node_modules``. (#3697)
    """
    from audit_core.phases.p1_fingerprinting import storage_layout_viz as mod

    repo = _monorepo(tmp_path)
    _build_info(repo / "pkg-a", via_ir=True)
    payloads: list[dict] = []

    def fake_solc(_solc, payload, _cwd):  # noqa: ANN001
        payloads.append(payload)
        return {"contracts": {
            "contracts/Vault.sol": {"Vault": {"storageLayout": _VAULT_LAYOUT}},
        }}

    with patch.object(mod, "which", lambda _b: None), \
            patch.object(mod, "_solc_standard_json", fake_solc), \
            patch.object(mod, "_git_commit", lambda _r: "deadbeef"), \
            patch("audit_core.runner.local_solc_binary",
                  lambda _v: Path("/solc")):
        out = mod.capture_layout_baseline(repo, dict(_UPGRADEABLE), {})

    assert out["status"] == "captured", out["reason"]
    assert out["layouts"]["Vault"] == _VAULT_LAYOUT
    assert out["layoutSources"]["Vault"] == "pkg-a::contracts/Vault.sol"
    assert not out["coverageLimitations"]
    # The package's OWN settings survive; only the output selection is narrowed.
    settings = payloads[0]["settings"]
    assert settings["outputSelection"] == {"*": {"*": ["storageLayout"]}}
    assert settings["viaIR"] is True
    assert settings["optimizer"] == {"enabled": True, "runs": 200}
    assert settings["evmVersion"] == "cancun"


def test_an_uncovered_in_scope_contract_is_named_not_silently_dropped(
    tmp_path: Path,
) -> None:
    """p9 reads a contract absent from `layouts` as "nothing to compare". (#3697)"""
    from audit_core.phases.p1_fingerprinting import storage_layout_viz as mod

    repo = _monorepo(tmp_path)
    _build_info(repo / "pkg-a")
    scope = dict(_UPGRADEABLE)
    scope["inScope"] = ["pkg-a/contracts/Vault.sol", "Missing"]

    with patch.object(mod, "which", lambda _b: None), \
            patch.object(mod, "_solc_standard_json", lambda _s, _p, _c: {
                "contracts": {"contracts/Vault.sol": {
                    "Vault": {"storageLayout": _VAULT_LAYOUT}}}}), \
            patch.object(mod, "_git_commit", lambda _r: "deadbeef"), \
            patch("audit_core.runner.local_solc_binary", lambda _v: Path("/solc")):
        out = mod.capture_layout_baseline(repo, scope, {})

    assert out["status"] == "captured"
    assert any("Missing" in limit for limit in out["coverageLimitations"])
    assert "NOT covered" in out["reason"]


def test_an_absent_compiler_is_reported_rather_than_read_as_no_layout(
    tmp_path: Path,
) -> None:
    """"solc 0.8.26 is not installed" and "this contract has no storage" are
    the same empty baseline unless the first one says so. (#3697)"""
    from audit_core.phases.p1_fingerprinting import storage_layout_viz as mod

    repo = _monorepo(tmp_path)
    _build_info(repo / "pkg-a")

    with patch.object(mod, "which", lambda _b: None), \
            patch.object(mod, "_git_commit", lambda _r: ""), \
            patch("audit_core.runner.local_solc_binary", lambda _v: None):
        out = mod.capture_layout_baseline(repo, dict(_UPGRADEABLE), {})

    assert out["status"] == "skipped"
    assert any("solc 0.8.26 is not installed" in limit
               for limit in out["coverageLimitations"])


def test_a_single_project_repo_still_resolves_to_the_repo_root(
    tmp_path: Path,
) -> None:
    """The narrow fix must not move a target that already worked. (#3697)"""
    from audit_core.phases.p1_fingerprinting import storage_layout_viz as mod

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "foundry.toml").write_text("")
    (repo / "src" / "Vault.sol").write_text("contract Vault { address a; }")
    seen: list[Path] = []

    with patch.object(mod, "which", lambda _b: "/usr/bin/forge"), \
            patch.object(mod, "run", lambda cmd, cwd, timeout=0, **kw: (
                seen.append(Path(cwd)),
                subprocess.CompletedProcess(cmd, 1, "", "no such contract"),
            )[1]), \
            patch.object(mod, "_git_commit", lambda _r: ""):
        out = mod.capture_layout_baseline(
            repo, {"upgradeModel": "uups", "inScope": ["src/Vault.sol"]}, {},
        )

    assert seen == [repo]
    assert out["roots"] == ["."]
    assert out["status"] == "skipped"
