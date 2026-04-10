"""Tests for Phase 2.1.4 — Threat Modeling Tooling."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import RiskCluster, ThreatModel
from audit_core.phases.p2_threat_modeling.threat_tooling import (
    _find_source_root,
    build_attack_trees,
    _collect_sources,
    _detect_protocol_types,
    _annotate_defenses,
    _build_boundary_tree,
    generate_hypotheses_llm,
    run_certora_check,
    run_echidna_config,
    run_foundry_invariant_check,
    run_halmos,
    run_horus,
    run_ityfuzz_check,
    run_kontrol,
    run_medusa_check,
    run_pytm,
    run_scribble,
    run_stride_gpt,
    run_threat_tooling,
    run_threatspec,
    run_threagile,
)

MOD = "audit_core.phases.p2_threat_modeling.threat_tooling"


def _ok(stdout="", stderr=""):
    return subprocess.CompletedProcess([], 0, stdout=stdout, stderr=stderr)


# ── _find_source_root ──────────────────────────────────────────────────────


class TestFindSourceRoot:
    def test_src_dir(self, tmp_path):
        d = tmp_path / "src"
        d.mkdir()
        (d / "Vault.sol").write_text("// sol")
        assert _find_source_root(tmp_path) == d

    def test_contracts_dir(self, tmp_path):
        d = tmp_path / "contracts"
        d.mkdir()
        (d / "Token.sol").write_text("// sol")
        assert _find_source_root(tmp_path) == d

    def test_fallback_to_repo(self, tmp_path):
        assert _find_source_root(tmp_path) == tmp_path


# ── run_threagile ──────────────────────────────────────────────────────────


class TestRunThreagile:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = run_threagile(tmp_path, tmp_path)
        assert result == []

    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_no_model_file(self, mock_which, tmp_path):
        result = run_threagile(tmp_path, tmp_path)
        assert result == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_with_model_no_risks(self, mock_which, mock_run, tmp_path):
        (tmp_path / "threagile-model.yaml").write_text("title: test")
        result = run_threagile(tmp_path, tmp_path)
        assert result == []
        mock_run.assert_called_once()

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_with_model_and_risks(self, mock_which, mock_run, tmp_path):
        (tmp_path / "threagile-model.yaml").write_text("title: test")
        out_dir = tmp_path / "threagile-output"
        out_dir.mkdir(parents=True, exist_ok=True)
        risks = [{"title": "SQLi", "description": "SQL injection", "severity": "high",
                  "most_relevant_technical_asset": "api"}]
        (out_dir / "risks.json").write_text(json.dumps(risks))
        result = run_threagile(tmp_path, tmp_path)
        assert len(result) == 1
        assert result[0].name == "SQLi"

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_yml_extension(self, mock_which, mock_run, tmp_path):
        (tmp_path / "threagile-model.yml").write_text("title: test")
        run_threagile(tmp_path, tmp_path)
        mock_run.assert_called_once()


# ── run_pytm ───────────────────────────────────────────────────────────────


class TestRunPytm:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_pytm(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/python3")
    def test_no_model_script(self, mock_which, tmp_path):
        assert run_pytm(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run", return_value=_ok("digraph {}"))
    @patch(f"{MOD}.which", return_value="/usr/bin/python3")
    def test_with_model_script(self, mock_which, mock_run, tmp_path):
        (tmp_path / "threat_model.py").write_text("from pytm import *")
        result = run_pytm(tmp_path, tmp_path)
        assert result is not None
        assert (tmp_path / "pytm-dfd.dot").exists()

    @patch(f"{MOD}.run", return_value=_ok(""))
    @patch(f"{MOD}.which", return_value="/usr/bin/python3")
    def test_no_output(self, mock_which, mock_run, tmp_path):
        (tmp_path / "tm.py").write_text("from pytm import *")
        assert run_pytm(tmp_path, tmp_path) is None


# ── run_threatspec ─────────────────────────────────────────────────────────


class TestRunThreatspec:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_threatspec(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run", return_value=_ok("# Threats\n- T1"))
    @patch(f"{MOD}.which", return_value="/usr/bin/threatspec")
    def test_with_output(self, mock_which, mock_run, tmp_path):
        result = run_threatspec(tmp_path, tmp_path)
        assert result is not None
        assert (tmp_path / "threatspec-report.md").exists()

    @patch(f"{MOD}.run", return_value=_ok(""))
    @patch(f"{MOD}.which", return_value="/usr/bin/threatspec")
    def test_no_output(self, mock_which, mock_run, tmp_path):
        assert run_threatspec(tmp_path, tmp_path) is None


# ── run_scribble ───────────────────────────────────────────────────────────


class TestRunScribble:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_scribble(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_no_annotated_files(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        assert run_scribble(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run", return_value=_ok("instrumented"))
    @patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_with_annotated_files(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("/// #invariant totalSupply > 0\ncontract Vault {}")
        result = run_scribble(tmp_path, tmp_path)
        assert result is not None


# ── run_echidna_config ─────────────────────────────────────────────────────


class TestRunEchidnaConfig:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_echidna_config(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/echidna")
    def test_no_config_or_properties(self, mock_which, tmp_path):
        assert run_echidna_config(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/echidna")
    def test_with_config_file(self, mock_which, tmp_path):
        (tmp_path / "echidna.yaml").write_text("testLimit: 50000")
        result = run_echidna_config(tmp_path, tmp_path)
        assert result == "echidna-config"

    @patch(f"{MOD}.which", return_value="/usr/bin/echidna")
    def test_with_property_functions(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Test.sol").write_text("function echidna_test() public returns (bool) {}")
        result = run_echidna_config(tmp_path, tmp_path)
        assert result == "echidna-config"


# ── run_certora_check ──────────────────────────────────────────────────────


class TestRunCertoraCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_certora_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_no_specs(self, mock_which, tmp_path):
        assert run_certora_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_with_spec_files(self, mock_which, tmp_path):
        spec_dir = tmp_path / "certora" / "specs"
        spec_dir.mkdir(parents=True)
        (spec_dir / "vault.spec").write_text("rule transferIntegrity {\n  assert true;\n}")
        result = run_certora_check(tmp_path, tmp_path)
        assert result == "certora-specs"

    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_with_cvl_files(self, mock_which, tmp_path):
        spec_dir = tmp_path / "specs"
        spec_dir.mkdir()
        (spec_dir / "erc20.cvl").write_text("invariant totalSupplyInvariant()\n  true;")
        result = run_certora_check(tmp_path, tmp_path)
        assert result == "certora-specs"

    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_node_modules_excluded(self, mock_which, tmp_path):
        nm = tmp_path / "node_modules" / "dep" / "specs"
        nm.mkdir(parents=True)
        (nm / "dep.spec").write_text("rule x {}")
        assert run_certora_check(tmp_path, tmp_path) is None


# ── run_foundry_invariant_check ────────────────────────────────────────────


class TestRunFoundryInvariantCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_foundry_invariant_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/forge")
    def test_no_invariant_tests(self, mock_which, tmp_path):
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "Test.sol").write_text("function test_deposit() public {}")
        assert run_foundry_invariant_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/forge")
    def test_with_invariant_tests(self, mock_which, tmp_path):
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "Invariants.sol").write_text("function invariant_totalSupply() public {}")
        result = run_foundry_invariant_check(tmp_path, tmp_path)
        assert result == "foundry-invariants"


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunThreatTooling:
    def test_skip_tools(self, tmp_path):
        result = run_threat_tooling(tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True)
        assert isinstance(result, ThreatModel)

    @patch(f"{MOD}.run_foundry_invariant_check", return_value=None)
    @patch(f"{MOD}.run_certora_check", return_value=None)
    @patch(f"{MOD}.run_echidna_config", return_value=None)
    @patch(f"{MOD}.run_scribble", return_value=None)
    @patch(f"{MOD}.run_threatspec", return_value=None)
    @patch(f"{MOD}.run_pytm", return_value=None)
    @patch(f"{MOD}.run_threagile", return_value=[])
    def test_all_tools_unavailable(self, *mocks, tmp_path=None):
        # Use tmp_path from a manual call
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            result = run_threat_tooling(tmp, {}, {}, output_dir=tmp, skip_tools=False)
            assert isinstance(result, ThreatModel)

    def test_preserves_existing_fields(self, tmp_path):
        existing = {"protocol": "X", "trustBoundaries": [{"name": "a"}]}
        result = run_threat_tooling(tmp_path, {}, existing, output_dir=tmp_path, skip_tools=True)
        assert result.protocol == "X"

    def test_saves_raw(self, tmp_path):
        run_threat_tooling(tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()

    def test_to_dict_roundtrip(self, tmp_path):
        result = run_threat_tooling(tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert "riskClusters" in loaded


# ── run_stride_gpt ─────────────────────────────────────────────────────────


class TestRunStrideGpt:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = run_stride_gpt(tmp_path, tmp_path)
        assert result == []

    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_no_architecture_file(self, mock_which, tmp_path):
        result = run_stride_gpt(tmp_path, tmp_path)
        assert result == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_with_architecture_no_output(self, mock_which, mock_run, tmp_path):
        (tmp_path / "architecture.md").write_text("# Architecture")
        result = run_stride_gpt(tmp_path, tmp_path)
        assert result == []
        mock_run.assert_called_once()

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_with_threats_output(self, mock_which, mock_run, tmp_path):
        (tmp_path / "architecture.md").write_text("# Architecture")
        threats = [{"title": "Spoofing", "description": "User impersonation",
                    "category": "Spoofing", "component": "auth"}]
        (tmp_path / "stride-gpt-threats.json").write_text(json.dumps(threats))
        result = run_stride_gpt(tmp_path, tmp_path)
        assert len(result) == 1
        assert result[0].name == "Spoofing"

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_readme_fallback(self, mock_which, mock_run, tmp_path):
        (tmp_path / "README.md").write_text("# Protocol docs")
        run_stride_gpt(tmp_path, tmp_path)
        mock_run.assert_called_once()


# ── run_horus ──────────────────────────────────────────────────────────────


class TestRunHorus:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_horus(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/horus")
    def test_no_sol_files(self, mock_which, tmp_path):
        assert run_horus(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run", return_value=_ok("Violation found"))
    @patch(f"{MOD}.which", return_value="/usr/bin/horus")
    def test_with_sol_files(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        result = run_horus(tmp_path, tmp_path)
        assert result == "horus"

    @patch(f"{MOD}.run", return_value=_ok(""))
    @patch(f"{MOD}.which", return_value="/usr/bin/horus")
    def test_no_output(self, mock_which, mock_run, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        assert run_horus(tmp_path, tmp_path) is None


# ── run_halmos ─────────────────────────────────────────────────────────────


class TestRunHalmos:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_halmos(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/halmos")
    def test_no_symbolic_tests(self, mock_which, tmp_path):
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "Test.sol").write_text("function test_x() public {}")
        assert run_halmos(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/halmos")
    def test_with_symbolic_tests(self, mock_which, tmp_path):
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "Symbolic.sol").write_text("function check_solvency(uint256 x) public {}")
        result = run_halmos(tmp_path, tmp_path)
        assert result == "halmos"

    @patch(f"{MOD}.which", return_value="/usr/bin/halmos")
    def test_extracts_function_names(self, mock_which, tmp_path):
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "S.sol").write_text("function check_a() public {}\nfunction check_b() public {}")
        result = run_halmos(tmp_path, tmp_path)
        assert result == "halmos"


# ── run_kontrol ────────────────────────────────────────────────────────────


class TestRunKontrol:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_kontrol(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/kontrol")
    def test_no_specs(self, mock_which, tmp_path):
        assert run_kontrol(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/kontrol")
    def test_with_k_files(self, mock_which, tmp_path):
        spec_dir = tmp_path / "specs"
        spec_dir.mkdir()
        (spec_dir / "vault.k").write_text("module VAULT-SPEC")
        result = run_kontrol(tmp_path, tmp_path)
        assert result == "kontrol"

    @patch(f"{MOD}.which", return_value="/usr/bin/kontrol")
    def test_with_kontrol_toml(self, mock_which, tmp_path):
        (tmp_path / "kontrol.toml").write_text("[kontrol]\n")
        result = run_kontrol(tmp_path, tmp_path)
        assert result == "kontrol"

    @patch(f"{MOD}.which", return_value="/usr/bin/kontrol")
    def test_node_modules_excluded(self, mock_which, tmp_path):
        nm = tmp_path / "node_modules" / "dep"
        nm.mkdir(parents=True)
        (nm / "x.k").write_text("module X")
        assert run_kontrol(tmp_path, tmp_path) is None


# ── run_medusa_check ───────────────────────────────────────────────────────


class TestRunMedusaCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_medusa_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/medusa")
    def test_no_config_or_properties(self, mock_which, tmp_path):
        assert run_medusa_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/medusa")
    def test_with_config_file(self, mock_which, tmp_path):
        (tmp_path / "medusa.json").write_text('{"testLimit": 50000}')
        result = run_medusa_check(tmp_path, tmp_path)
        assert result == "medusa"

    @patch(f"{MOD}.which", return_value="/usr/bin/medusa")
    def test_with_fuzz_functions(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Fuzz.sol").write_text("function fuzz_test() public {}")
        result = run_medusa_check(tmp_path, tmp_path)
        assert result == "medusa"

    @patch(f"{MOD}.which", return_value="/usr/bin/medusa")
    def test_with_invariant_functions(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Inv.sol").write_text("function invariant_x() public {}")
        result = run_medusa_check(tmp_path, tmp_path)
        assert result == "medusa"


# ── run_ityfuzz_check ──────────────────────────────────────────────────────


class TestRunItyfuzzCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        assert run_ityfuzz_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/ityfuzz")
    def test_no_sol_files_or_config(self, mock_which, tmp_path):
        assert run_ityfuzz_check(tmp_path, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/ityfuzz")
    def test_with_config(self, mock_which, tmp_path):
        (tmp_path / "ityfuzz.toml").write_text("[ityfuzz]\n")
        result = run_ityfuzz_check(tmp_path, tmp_path)
        assert result == "ityfuzz"

    @patch(f"{MOD}.which", return_value="/usr/bin/ityfuzz")
    def test_with_sol_source(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        result = run_ityfuzz_check(tmp_path, tmp_path)
        assert result == "ityfuzz"


# ── orchestrator with new tools ────────────────────────────────────────────


class TestRunThreatToolingNewTools:
    @patch(f"{MOD}.run_ityfuzz_check", return_value=None)
    @patch(f"{MOD}.run_medusa_check", return_value=None)
    @patch(f"{MOD}.run_kontrol", return_value=None)
    @patch(f"{MOD}.run_halmos", return_value="halmos")
    @patch(f"{MOD}.run_horus", return_value=None)
    @patch(f"{MOD}.run_foundry_invariant_check", return_value=None)
    @patch(f"{MOD}.run_certora_check", return_value=None)
    @patch(f"{MOD}.run_echidna_config", return_value=None)
    @patch(f"{MOD}.run_scribble", return_value=None)
    @patch(f"{MOD}.run_threatspec", return_value=None)
    @patch(f"{MOD}.run_pytm", return_value=None)
    @patch(f"{MOD}.run_stride_gpt", return_value=[])
    @patch(f"{MOD}.run_threagile", return_value=[])
    def test_new_tools_called(self, *mocks, tmp_path=None):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            result = run_threat_tooling(tmp, {}, {}, output_dir=tmp, skip_tools=False)
            assert isinstance(result, ThreatModel)


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_tt_subcommand_exists(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "tt", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_threat_tooling_alias(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "threat-tooling", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0


# ── _detect_protocol_types ─────────────────────────────────────────────────


class TestDetectProtocolTypes:
    def test_empty(self):
        assert _detect_protocol_types({}, [], []) == []

    def test_vault_from_category(self):
        types = _detect_protocol_types({"category": "Vault"}, [], [])
        assert "vault" in types

    def test_erc4626_from_ercs(self):
        types = _detect_protocol_types({"ercsDetected": ["ERC-4626"]}, [], [])
        assert "vault" in types

    def test_bridge_from_category(self):
        types = _detect_protocol_types({"category": "bridge"}, [], [])
        assert "bridge" in types

    def test_lending_from_category(self):
        types = _detect_protocol_types({"category": "lending"}, [], [])
        assert "lending" in types

    def test_dex_from_category(self):
        types = _detect_protocol_types({"category": "AMM"}, [], [])
        assert "dex" in types

    def test_governance_from_category(self):
        types = _detect_protocol_types({"category": "governance"}, [], [])
        assert "governance" in types

    def test_zk_from_category(self):
        types = _detect_protocol_types({"category": "zk"}, [], [])
        assert "zk" in types

    def test_upgradeable_from_upgrade_model(self):
        types = _detect_protocol_types({"upgradeModel": "UUPS"}, [], [])
        assert "upgradeable" in types

    def test_no_upgrade_when_none(self):
        types = _detect_protocol_types({"upgradeModel": "none"}, [], [])
        assert "upgradeable" not in types

    def test_from_specialist_module(self):
        types = _detect_protocol_types({"specialistModule": "vault"}, [], [])
        assert "vault" in types

    def test_governance_from_boundaries(self):
        types = _detect_protocol_types({}, [{"name": "governance boundary"}], [])
        assert "governance" in types

    def test_bridge_from_risk_clusters(self):
        types = _detect_protocol_types({}, [], [{"name": "bridge relay risk"}])
        assert "bridge" in types

    def test_multiple_types(self):
        fp = {"category": "lending", "upgradeModel": "UUPS", "ercsDetected": ["ERC-4626"]}
        types = _detect_protocol_types(fp, [], [])
        assert "lending" in types
        assert "upgradeable" in types
        assert "vault" in types

    def test_sorted_output(self):
        fp = {"category": "lending", "upgradeModel": "UUPS"}
        types = _detect_protocol_types(fp, [], [])
        assert types == sorted(types)


# ── _annotate_defenses ─────────────────────────────────────────────────────


class TestAnnotateDefenses:
    def test_no_defenses(self):
        from audit_core.models import AttackTreeNode
        root = AttackTreeNode(goal="root", type="OR", children=[
            AttackTreeNode(goal="leaf attack", type="LEAF"),
        ])
        _annotate_defenses(root, [], [])
        assert not root.children[0].mitigated

    def test_matching_defense(self):
        from audit_core.models import AttackTreeNode
        root = AttackTreeNode(goal="root", type="OR", children=[
            AttackTreeNode(goal="Initialize implementation directly", type="LEAF"),
        ])
        boundaries = [{"name": "implementation proxy", "validation": "initialize check"}]
        _annotate_defenses(root, boundaries, [])
        assert root.children[0].mitigated

    def test_no_match_insufficient_words(self):
        from audit_core.models import AttackTreeNode
        root = AttackTreeNode(goal="root", type="OR", children=[
            AttackTreeNode(goal="Flash loan voting power", type="LEAF"),
        ])
        boundaries = [{"name": "unrelated boundary", "validation": "check"}]
        _annotate_defenses(root, boundaries, [])
        assert not root.children[0].mitigated


# ── _build_boundary_tree ───────────────────────────────────────────────────


class TestBuildBoundaryTree:
    def test_empty(self):
        assert _build_boundary_tree([]) is None

    def test_single_boundary(self):
        tree = _build_boundary_tree([{"name": "oracle", "riskLevel": "high"}])
        assert tree is not None
        assert tree.id == "boundary-derived"
        assert tree.protocolType == "cross-cutting"
        assert len(tree.root.children) == 1
        assert tree.root.children[0].feasibility == "high"

    def test_multiple_boundaries(self):
        boundaries = [
            {"name": "oracle", "riskLevel": "critical"},
            {"name": "proxy", "riskLevel": "medium"},
            {"name": "callback", "riskLevel": "low"},
        ]
        tree = _build_boundary_tree(boundaries)
        assert len(tree.root.children) == 3
        assert tree.root.children[0].feasibility == "high"
        assert tree.root.children[1].feasibility == "medium"
        assert tree.root.children[2].feasibility == "low"

    def test_empty_name_skipped(self):
        tree = _build_boundary_tree([{"name": "", "riskLevel": "high"}])
        assert tree is None


# ── build_attack_trees ─────────────────────────────────────────────────────


class TestBuildAttackTrees:
    def test_empty(self, tmp_path):
        trees = build_attack_trees({}, {})
        # Only boundary-derived tree skipped (no boundaries), so empty
        assert trees == []

    def test_vault_from_fingerprint(self, tmp_path):
        fp = {"category": "Vault", "ercsDetected": ["ERC-4626"]}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "vault-exploit" in ids

    def test_upgradeable_tree(self):
        fp = {"upgradeModel": "UUPS"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "upgrade-exploit" in ids

    def test_lending_tree(self):
        fp = {"category": "lending"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "lending-exploit" in ids

    def test_dex_tree(self):
        fp = {"category": "AMM"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "dex-exploit" in ids

    def test_bridge_tree(self):
        fp = {"category": "bridge"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "bridge-exploit" in ids

    def test_governance_tree(self):
        fp = {"category": "governance"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "governance-takeover" in ids

    def test_zk_tree(self):
        fp = {"category": "zk"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "zk-exploit" in ids

    def test_multiple_protocol_types(self):
        fp = {"category": "lending", "upgradeModel": "UUPS"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "lending-exploit" in ids
        assert "upgrade-exploit" in ids

    def test_boundary_derived_tree(self):
        tm = {"trustBoundaries": [{"name": "oracle", "riskLevel": "high"}]}
        trees = build_attack_trees({}, tm)
        ids = [t.id for t in trees]
        assert "boundary-derived" in ids

    def test_tree_has_children(self):
        fp = {"category": "Vault"}
        trees = build_attack_trees(fp, {})
        vault_tree = [t for t in trees if t.id == "vault-exploit"][0]
        assert len(vault_tree.root.children) >= 5
        assert vault_tree.root.type == "OR"

    def test_leaves_have_feasibility(self):
        fp = {"category": "Vault"}
        trees = build_attack_trees(fp, {})
        vault_tree = [t for t in trees if t.id == "vault-exploit"][0]
        for child in vault_tree.root.children:
            assert child.feasibility in ("high", "medium", "low")

    def test_serializable(self):
        fp = {"category": "lending", "upgradeModel": "UUPS"}
        tm = {"trustBoundaries": [{"name": "oracle", "riskLevel": "high"}]}
        trees = build_attack_trees(fp, tm)
        from dataclasses import asdict
        for tree in trees:
            d = asdict(tree)
            j = json.dumps(d)
            loaded = json.loads(j)
            assert "root" in loaded
            assert "children" in loaded["root"]

    def test_defense_annotation(self):
        fp = {"category": "Vault"}
        tm = {"trustBoundaries": [
            {"name": "first depositor inflation", "validation": "first depositor inflation attack protection"},
        ]}
        trees = build_attack_trees(fp, tm)
        vault_tree = [t for t in trees if t.id == "vault-exploit"][0]
        first_leaf = vault_tree.root.children[0]
        # The first leaf is "First depositor inflation attack" — should be mitigated
        assert first_leaf.mitigated


# ── orchestrator attack tree integration ───────────────────────────────────


class TestOrchestratorAttackTrees:
    def test_attack_trees_in_result(self, tmp_path):
        fp = {"category": "Vault"}
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        assert len(result.attackTrees) >= 1
        ids = [t.id for t in result.attackTrees]
        assert "vault-exploit" in ids

    def test_attack_trees_serialized(self, tmp_path):
        fp = {"category": "lending"}
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        d = result.to_dict()
        assert "attackTrees" in d
        assert len(d["attackTrees"]) >= 1

    def test_no_fingerprint(self, tmp_path):
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True,
        )
        # No fingerprint → no protocol types → only boundary-derived (if any)
        assert isinstance(result.attackTrees, list)


# ── _collect_sources ───────────────────────────────────────────────────────


class TestCollectSources:
    def test_collects_sol_files(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        result = _collect_sources(tmp_path)
        assert "contract Vault" in result

    def test_skips_node_modules(self, tmp_path):
        nm = tmp_path / "node_modules" / "dep"
        nm.mkdir(parents=True)
        (nm / "Lib.sol").write_text("library Lib {}")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Main.sol").write_text("contract Main {}")
        result = _collect_sources(tmp_path)
        assert "Lib" not in result
        assert "Main" in result

    def test_skips_lib_dir(self, tmp_path):
        lib = tmp_path / "lib" / "forge-std"
        lib.mkdir(parents=True)
        (lib / "Test.sol").write_text("contract Test {}")
        result = _collect_sources(tmp_path)
        assert "Test" not in result

    def test_empty_repo(self, tmp_path):
        result = _collect_sources(tmp_path)
        assert result == ""

    def test_respects_max_chars(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        # Create a large file that exceeds limit
        (src / "Big.sol").write_text("x" * 200)
        result = _collect_sources(tmp_path, max_chars=100)
        # Should be truncated — only include files up to limit
        assert len(result) <= 300  # header + some content


# ── generate_hypotheses_llm ────────────────────────────────────────────────

LLM_MOD = "audit_core.phases.p2_threat_modeling.threat_tooling"


class TestGenerateHypothesesLLM:
    @patch(f"{LLM_MOD}.generate_hypotheses_llm.__module__", create=True)
    @patch("audit_core.llm.available", return_value=False)
    def test_not_available(self, mock_avail, tmp_path):
        result = generate_hypotheses_llm(tmp_path, {}, [], [])
        assert result == []

    @patch("audit_core.llm.available", return_value=True)
    def test_no_sources(self, mock_avail, tmp_path):
        result = generate_hypotheses_llm(tmp_path, {}, [], [])
        assert result == []

    @patch("audit_core.llm.complete_json", return_value=[
        {"hypothesis": "First depositor can steal funds via inflation attack",
         "riskCluster": "share-price-integrity",
         "testStrategy": "fuzz"},
        {"hypothesis": "Missing slippage check in withdraw",
         "riskCluster": "value-extraction",
         "testStrategy": "unit-test"},
    ])
    @patch("audit_core.llm.available", return_value=True)
    def test_generates_hypotheses(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault { function deposit() external {} }")
        result = generate_hypotheses_llm(
            tmp_path, {"category": "vault"}, [], [], output_dir=tmp_path,
        )
        assert len(result) == 2
        assert result[0].hypothesis == "First depositor can steal funds via inflation attack"
        assert result[0].riskCluster == "share-price-integrity"
        assert result[0].testStrategy == "fuzz"

    @patch("audit_core.llm.complete_json", return_value=[
        {"hypothesis": "Existing hypothesis", "riskCluster": "a", "testStrategy": "fuzz"},
        {"hypothesis": "New hypothesis", "riskCluster": "b", "testStrategy": "manual-review"},
    ])
    @patch("audit_core.llm.available", return_value=True)
    def test_deduplicates_against_existing(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        existing = [{"hypothesis": "Existing hypothesis"}]
        result = generate_hypotheses_llm(
            tmp_path, {}, [], existing, output_dir=tmp_path,
        )
        assert len(result) == 1
        assert result[0].hypothesis == "New hypothesis"

    @patch("audit_core.llm.complete_json", return_value={
        "hypotheses": [
            {"hypothesis": "Wrapped response", "riskCluster": "a", "testStrategy": "fuzz"},
        ]
    })
    @patch("audit_core.llm.available", return_value=True)
    def test_handles_wrapped_response(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = generate_hypotheses_llm(tmp_path, {}, [], [], output_dir=tmp_path)
        assert len(result) == 1

    @patch("audit_core.llm.complete_json", side_effect=RuntimeError("LLM down"))
    @patch("audit_core.llm.available", return_value=True)
    def test_graceful_failure(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = generate_hypotheses_llm(tmp_path, {}, [], [], output_dir=tmp_path)
        assert result == []

    @patch("audit_core.llm.complete_json", return_value=[
        {"hypothesis": "H1", "riskCluster": "a", "testStrategy": "fuzz"},
    ])
    @patch("audit_core.llm.available", return_value=True)
    def test_saves_raw_output(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        generate_hypotheses_llm(tmp_path, {}, [], [], output_dir=tmp_path)
        raw_file = tmp_path / "raw" / "llm-hypotheses.txt"
        assert raw_file.exists()

    @patch("audit_core.llm.complete_json", return_value=[
        "not a dict",
        {"hypothesis": "Valid", "riskCluster": "a", "testStrategy": "fuzz"},
        {"no_hypothesis_key": True},
    ])
    @patch("audit_core.llm.available", return_value=True)
    def test_skips_invalid_items(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = generate_hypotheses_llm(tmp_path, {}, [], [], output_dir=tmp_path)
        assert len(result) == 1
        assert result[0].hypothesis == "Valid"


# ── orchestrator with --llm ────────────────────────────────────────────────


class TestRunThreatToolingLLM:
    @patch(f"{LLM_MOD}.generate_hypotheses_llm", return_value=[])
    def test_llm_flag_calls_generator(self, mock_gen, tmp_path):
        run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, llm=True,
        )
        mock_gen.assert_called_once()

    def test_llm_false_skips_generator(self, tmp_path):
        with patch(f"{LLM_MOD}.generate_hypotheses_llm") as mock_gen:
            run_threat_tooling(
                tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, llm=False,
            )
            mock_gen.assert_not_called()

    @patch(f"{LLM_MOD}.generate_hypotheses_llm")
    def test_llm_hypotheses_merged(self, mock_gen, tmp_path):
        from audit_core.models import Hypothesis
        mock_gen.return_value = [
            Hypothesis(hypothesis="LLM finding", riskCluster="test", testStrategy="fuzz"),
        ]
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, llm=True,
        )
        hyps = result.hypotheses
        assert any(
            (h.hypothesis if hasattr(h, "hypothesis") else h.get("hypothesis")) == "LLM finding"
            for h in hyps
        )

    @patch(f"{LLM_MOD}.generate_hypotheses_llm")
    def test_llm_preserves_existing_hypotheses(self, mock_gen, tmp_path):
        from audit_core.models import Hypothesis
        mock_gen.return_value = [
            Hypothesis(hypothesis="New", riskCluster="a", testStrategy="fuzz"),
        ]
        existing_tm = {
            "hypotheses": [
                {"hypothesis": "Existing", "riskCluster": "b", "testStrategy": "manual-review"},
            ],
        }
        result = run_threat_tooling(
            tmp_path, {}, existing_tm, output_dir=tmp_path, skip_tools=True, llm=True,
        )
        hyps = result.hypotheses
        assert len(hyps) == 2

    @patch(f"{LLM_MOD}.generate_hypotheses_llm")
    def test_llm_receives_fingerprint(self, mock_gen, tmp_path):
        mock_gen.return_value = []
        fp = {"category": "vault"}
        run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, llm=True, fingerprint=fp,
        )
        call_args = mock_gen.call_args
        assert call_args[0][1] == fp  # second positional arg is fingerprint
