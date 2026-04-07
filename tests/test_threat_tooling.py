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
