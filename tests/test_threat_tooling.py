"""Tests for Phase 2.1.4 — Threat Modeling Tooling."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.models import AttackTree, AttackTreeNode, ThreatModel
from audit_core.phases.p2_threat_modeling.threat_tooling import (
    _annotate_defenses,
    _build_boundary_tree,
    _collect_rs_source_files,
    _detect_protocol_types,
    _find_rs_source_root,
    _find_source_root,
    _iter_leaves,
    _weakest_actor,
    build_attack_trees,
    derive_threat_hypotheses,
    run_cargo_audit_check,
    run_cargo_fuzz_check,
    run_certora_check,
    run_echidna_config,
    run_foundry_invariant_check,
    run_halmos,
    run_horus,
    run_ityfuzz_check,
    run_kontrol,
    run_medusa_check,
    run_proptest_check,
    run_pytm,
    run_scribble,
    run_stellar_cli_check,
    run_stride_gpt,
    run_stride_matrix,
    run_threagile,
    run_threat_tooling,
    run_threatspec,
)
from audit_core.untrusted import BuildGate

MOD = "audit_core.phases.p2_threat_modeling.threat_tooling"

#: The gate resolved to "run it, isolated" — the shape `run_pytm` sees on a host
#: that can confine the target's script. Tests that are about something else
#: (model detection, pytm absence, unreadable files) pin this so they exercise
#: their own subject rather than the CI host's sandbox availability. (#3332)
_ALLOWED_GATE = BuildGate(
    allowed=True, isolated=True, backend="bwrap", reason="isolated under bwrap"
)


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
    # The gate is pytm + operator consent, not ``which("python3")``: these
    # patch what run_pytm actually checks now. (#2486)
    @patch(f"{MOD}._pytm_installed", return_value=False)
    def test_not_installed(self, mock_installed, tmp_path):
        assert run_pytm(tmp_path, tmp_path) is None

    @patch(f"{MOD}._pytm_installed", return_value=True)
    def test_no_model_script(self, mock_installed, tmp_path):
        assert run_pytm(tmp_path, tmp_path) is None

    @patch(f"{MOD}.run", return_value=_ok("digraph {}"))
    @patch(f"{MOD}.untrusted_build_gate", return_value=_ALLOWED_GATE)
    @patch(f"{MOD}._pytm_installed", return_value=True)
    def test_with_model_script(self, mock_installed, mock_gate, mock_run, tmp_path):
        (tmp_path / "threat_model.py").write_text("from pytm import *")
        result = run_pytm(tmp_path, tmp_path)
        assert result is not None
        assert (tmp_path / "pytm-dfd.dot").exists()

    @patch(f"{MOD}.run", return_value=_ok(""))
    @patch(f"{MOD}.untrusted_build_gate", return_value=_ALLOWED_GATE)
    @patch(f"{MOD}._pytm_installed", return_value=True)
    def test_no_output(self, mock_installed, mock_gate, mock_run, tmp_path):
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


# ── run_stride_matrix (deterministic, offline) ──────────────────────────────


class TestRunStrideMatrix:
    # Realistic boundaries as emitted by 2.1.1 trust_boundaries.py.
    _BOUNDARIES = [
        {
            "name": "Proxy ↔ implementation",
            "crossingData": "Proxy admin controls implementation upgrades",
            "assumptions": ["Implementation storage layout must be compatible"],
        },
        {
            "name": "Governance ↔ protocol parameters",
            "crossingData": "Governance proposals change protocol state",
        },
        {
            "name": "User ↔ protocol accounting",
            "crossingData": "Auth model: signature-based permit",
        },
    ]

    def test_empty_input(self):
        clusters, top = run_stride_matrix([])
        assert clusters == []
        assert top == []

    def test_featureless_boundary_is_na(self):
        # A boundary whose text matches no STRIDE locus yields no cells (a
        # defensible N/A) — not spurious clusters.
        clusters, top = run_stride_matrix([{"name": "a"}])
        assert clusters == []
        assert top == []

    def test_stride_clusters_per_boundary(self):
        # Offline run: every boundary gets >= 1 STRIDE cluster, each cluster is
        # a "<boundary> — <stride-element>" candidate on a known STRIDE element.
        clusters, _ = run_stride_matrix(self._BOUNDARIES)
        assert clusters
        elements = {
            "spoofing", "tampering", "repudiation", "information-disclosure",
            "denial-of-service", "elevation-of-privilege",
        }
        covered = {b for c in clusters for b in c.relatedBoundaries}
        # STRIDE clusters produced for *every* boundary.
        assert covered == {b["name"] for b in self._BOUNDARIES}
        for c in clusters:
            assert ": " in c.name
            assert c.name.rsplit(": ", 1)[1] in elements

    def test_recurring_element_promoted_to_top_bug_class(self):
        # elevation-of-privilege fires on all three boundaries (proxy/upgrade,
        # governance, auth) → its bug class recurs → promoted to topBugClasses.
        _, top = run_stride_matrix(self._BOUNDARIES)
        assert top, "a recurring STRIDE element must promote to topBugClasses"
        bug_classes = {bc.bugClass for bc in top}
        assert "access-control" in bug_classes
        eop = next(bc for bc in top if bc.bugClass == "access-control")
        assert "elevation-of-privilege" in eop.rationale
        assert "boundaries" in eop.rationale

    def test_single_boundary_does_not_promote(self):
        # One boundary can produce clusters but nothing recurs → no promotion.
        _, top = run_stride_matrix([self._BOUNDARIES[0]])
        assert top == []


class TestStrideMatrixInOrchestrator:
    _EXISTING = {
        "trustBoundaries": [
            {
                "name": "Proxy ↔ implementation",
                "crossingData": "Proxy admin controls implementation upgrades",
            },
            {
                "name": "Governance ↔ protocol parameters",
                "crossingData": "Governance proposals change protocol state",
            },
        ],
    }

    def test_offline_run_yields_stride_clusters_and_top_bug_classes(self, tmp_path):
        # #977 lock-in: an offline default run (skip_tools, no stride-gpt binary)
        # produces STRIDE clusters per boundary and a non-empty topBugClasses.
        result = run_threat_tooling(
            tmp_path, {}, self._EXISTING, output_dir=tmp_path, skip_tools=True,
        )
        names = [c["name"] for c in result.riskClusters]
        assert any("elevation-of-privilege" in n for n in names)
        assert result.topBugClasses, "topBugClasses must be computed, not left empty"
        bug_classes = [
            (bc["bugClass"] if isinstance(bc, dict) else bc.bugClass)
            for bc in result.topBugClasses
        ]
        assert "access-control" in bug_classes

    def test_merges_with_and_dedupes_existing_top_bug_classes(self, tmp_path):
        # topBugClasses carried over from 2.1.2 are preserved and merged with the
        # STRIDE-promoted ones (deduped by base bug-class name).
        existing = dict(self._EXISTING)
        existing["topBugClasses"] = [
            {"bugClass": "reentrancy [SWC-107]", "rationale": "from 2.1.2"},
            {"bugClass": "access-control [SWC-115]", "rationale": "from 2.1.2"},
        ]
        result = run_threat_tooling(
            tmp_path, {}, existing, output_dir=tmp_path, skip_tools=True,
        )
        bug_classes = [
            (bc["bugClass"] if isinstance(bc, dict) else bc.bugClass)
            for bc in result.topBugClasses
        ]
        # carried-over 2.1.2 entries kept
        assert any("reentrancy" in b for b in bug_classes)
        # STRIDE's bare "access-control" deduped against the SWC-tagged 2.1.2 one
        assert bug_classes.count("access-control") == 0
        assert any(b.startswith("access-control") for b in bug_classes)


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
        # Two DISTINCT boundaries: one mention is not evidence of a protocol
        # class. A lone "governance-proposal" async boundary used to instantiate
        # the whole governance-takeover tree for a Cosmos bridge. (#3313)
        types = _detect_protocol_types(
            {}, [{"name": "governance boundary"},
                 {"name": "governance timelock queue"}], [])
        assert "governance" in types

    def test_one_mention_does_not_instantiate_a_protocol_template(self):
        types = _detect_protocol_types({}, [{"name": "governance boundary"}], [])
        assert "governance" not in types

    def test_clusters_derived_from_one_boundary_are_one_witness(self):
        """Risk clusters are derived FROM boundaries, so counting them as
        independent witnesses counts one fact many times. (#3313)"""
        clusters = [
            {"name": "Async boundary: governance-proposal: attack surface"},
            {"name": "Async boundary: governance-proposal: tampering"},
            {"name": "Async boundary: governance-proposal: temporal"},
        ]
        assert "governance" not in _detect_protocol_types({}, [], clusters)

    def test_bridge_from_risk_clusters(self):
        types = _detect_protocol_types(
            {}, [], [{"name": "bridge relay risk"},
                     {"name": "bridge inbox trust"}])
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
        # The defense must be described in the VALIDATION (name overlap alone is
        # not a defense — #966), and cover the mechanism words.
        boundaries = [{"name": "implementation proxy",
                       "validation": "require initialize disabled on implementation"}]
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

    def test_name_overlap_alone_not_mitigated(self):
        # #966: a boundary whose NAME shares words with the leaf but whose
        # validation does NOT cover the attack mechanism must not mitigate it.
        from audit_core.models import AttackTreeNode
        root = AttackTreeNode(goal="root", type="OR", children=[
            AttackTreeNode(goal="Oracle manipulation bad liquidation price",
                           type="LEAF"),
        ])
        boundaries = [{"name": "Oracle Price Feed", "validation": "staleness check"}]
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

    def test_defense_annotation_records_mitigated_by(self):
        fp = {"category": "Vault"}
        tm = {"trustBoundaries": [
            {"name": "inflation guard",
             "validation": "first depositor inflation attack protection"},
        ]}
        trees = build_attack_trees(fp, tm)
        vault_tree = [t for t in trees if t.id == "vault-exploit"][0]
        first_leaf = vault_tree.root.children[0]
        assert first_leaf.mitigated
        assert first_leaf.mitigatedBy == "inflation guard"


# ── AND decomposition (issue #885) ──────────────────────────────────────────


class TestAndDecomposition:
    def _and_children(self, tree):
        return [c for c in tree.root.children if c.type == "AND"]

    def test_bridge_has_and_subgoals(self):
        trees = build_attack_trees({"category": "bridge"}, {})
        bridge = [t for t in trees if t.id == "bridge-exploit"][0]
        and_nodes = self._and_children(bridge)
        assert and_nodes, "bridge tree should decompose multi-step goals with AND"
        # each AND goal has ordered sub-steps
        assert all(len(n.children) >= 2 for n in and_nodes)

    def test_governance_has_and_subgoals(self):
        trees = build_attack_trees({"category": "governance"}, {})
        gov = [t for t in trees if t.id == "governance-takeover"][0]
        assert self._and_children(gov)

    def test_upgrade_has_and_subgoals(self):
        trees = build_attack_trees({"upgradeModel": "UUPS"}, {})
        upg = [t for t in trees if t.id == "upgrade-exploit"][0]
        assert self._and_children(upg)

    def test_nested_leaves_reachable(self):
        trees = build_attack_trees({"category": "bridge"}, {})
        bridge = [t for t in trees if t.id == "bridge-exploit"][0]
        leaves = list(_iter_leaves(bridge.root))
        # the AND sub-steps are leaves, so total exceeds the 5 top-level goals
        assert len(leaves) > 5


# ── aggregate feasibility rollup (issue #1006) ──────────────────────────────


class TestFeasibilityRollup:
    """AND/OR internal nodes must carry aggregate feasibility (issue #1006).

    AND = least-feasible link (min of children); OR = most-feasible branch
    (max of children). Previously non-leaf nodes serialized with feasibility="".
    """

    def _tree(self):
        from audit_core.phases.p2_threat_modeling.threat_tooling import (
            _and,
            _leaf,
            _or,
            _rollup_feasibility,
        )

        # OR over: a "high" leaf, and an AND whose weakest link is "low".
        and_node = _and("multi-step", [
            _leaf("easy step", feasibility="high"),
            _leaf("hard step", feasibility="low"),
            _leaf("mid step", feasibility="medium"),
        ])
        root = _or("root goal", [
            _leaf("single bug", feasibility="high"),
            and_node,
        ])
        _rollup_feasibility(root)
        return root, and_node

    def test_and_node_takes_min_child_feasibility(self):
        _root, and_node = self._tree()
        assert and_node.feasibility == "low"

    def test_or_node_takes_max_child_feasibility(self):
        root, _and_node = self._tree()
        assert root.feasibility == "high"

    def test_unknown_children_ignored(self):
        from audit_core.phases.p2_threat_modeling.threat_tooling import (
            _and,
            _leaf,
            _rollup_feasibility,
        )

        node = _and("mixed", [
            _leaf("known", feasibility="medium"),
            _leaf("unknown", feasibility=""),
        ])
        _rollup_feasibility(node)
        # empty-feasibility children are ignored, not treated as lowest
        assert node.feasibility == "medium"

    def test_all_unknown_children_leave_empty(self):
        from audit_core.phases.p2_threat_modeling.threat_tooling import (
            _leaf,
            _or,
            _rollup_feasibility,
        )

        node = _or("all-unknown", [
            _leaf("a", feasibility=""),
            _leaf("b", feasibility=""),
        ])
        _rollup_feasibility(node)
        assert node.feasibility == ""

    def test_template_internal_nodes_scored(self):
        # Built templates must have non-empty feasibility on every internal node.
        trees = build_attack_trees({"category": "bridge"}, {})
        bridge = [t for t in trees if t.id == "bridge-exploit"][0]

        def _check(node):
            if node.children:
                assert node.feasibility in ("high", "medium", "low"), (
                    f"internal node {node.goal!r} has no aggregate feasibility"
                )
                for c in node.children:
                    _check(c)

        _check(bridge.root)


# ── leaf → hypothesis / shared-defense → invariant (issue #884) ──────────────


class TestDeriveThreatHypotheses:
    def test_unmitigated_leaves_become_hypotheses(self):
        trees = build_attack_trees({"category": "Vault"}, {})
        hyps = derive_threat_hypotheses(trees)
        vault = [t for t in trees if t.id == "vault-exploit"][0]
        leaf_goals = {leaf.goal for leaf in _iter_leaves(vault.root)}
        hyp_texts = {h.hypothesis for h in hyps}
        assert leaf_goals <= hyp_texts          # every unmitigated leaf represented
        assert all(h.riskCluster for h in hyps)
        assert all(h.testStrategy for h in hyps)

    def test_mitigated_leaf_excluded(self):
        tm = {"trustBoundaries": [
            {"name": "inflation guard",
             "validation": "first depositor inflation attack protection"},
        ]}
        trees = build_attack_trees({"category": "Vault"}, tm)
        hyps = derive_threat_hypotheses(trees)
        texts = {h.hypothesis for h in hyps}
        assert "First depositor inflation attack" not in texts

    def test_strategy_mapping(self):
        trees = [AttackTree(id="t", protocolType="vault", root=AttackTreeNode(
            goal="root", type="OR", children=[
                AttackTreeNode(goal="Supply conservation broken by mint", type="LEAF"),
                AttackTreeNode(goal="Under-constrained circuit accepts bad proof", type="LEAF"),
                AttackTreeNode(goal="Reentrancy in withdraw callback", type="LEAF"),
                AttackTreeNode(goal="Missing admin auth on setter", type="LEAF"),
            ]))]
        by_text = {h.hypothesis: h.testStrategy for h in derive_threat_hypotheses(trees)}
        assert by_text["Supply conservation broken by mint"] == "invariant-test"
        assert by_text["Under-constrained circuit accepts bad proof"] == "symbolic"
        assert by_text["Reentrancy in withdraw callback"] == "fuzz"
        assert by_text["Missing admin auth on setter"] == "manual-review"

    def test_shared_defense_becomes_invariant(self):
        # two leaves mitigated by the same defense → one invariant-test hypothesis
        trees = [AttackTree(id="t", protocolType="vault", root=AttackTreeNode(
            goal="root", type="OR", children=[
                AttackTreeNode(goal="leaf A", type="LEAF", mitigated=True,
                               mitigatedBy="reentrancy guard"),
                AttackTreeNode(goal="leaf B", type="LEAF", mitigated=True,
                               mitigatedBy="reentrancy guard"),
            ]))]
        hyps = derive_threat_hypotheses(trees)
        inv = [h for h in hyps if h.testStrategy == "invariant-test"]
        assert len(inv) == 1
        assert "reentrancy guard" in inv[0].hypothesis
        assert inv[0].riskCluster == "defense-in-depth"

    def test_single_defense_no_invariant(self):
        trees = [AttackTree(id="t", protocolType="vault", root=AttackTreeNode(
            goal="root", type="OR", children=[
                AttackTreeNode(goal="leaf A", type="LEAF", mitigated=True,
                               mitigatedBy="lonely guard"),
            ]))]
        hyps = derive_threat_hypotheses(trees)
        assert not [h for h in hyps if h.testStrategy == "invariant-test"]

    def test_dedup(self):
        trees = [
            AttackTree(id="t1", protocolType="vault", root=AttackTreeNode(
                goal="r", type="OR", children=[
                    AttackTreeNode(goal="same goal", type="LEAF")])),
            AttackTree(id="t2", protocolType="dex", root=AttackTreeNode(
                goal="r", type="OR", children=[
                    AttackTreeNode(goal="same goal", type="LEAF")])),
        ]
        hyps = derive_threat_hypotheses(trees)
        assert sum(1 for h in hyps if h.hypothesis == "same goal") == 1


class TestHypothesisActorProfitabilityTagging:
    """#999 — leaves→hypotheses are tagged with the weakest sufficient actor and
    a profitability verdict, and feasibility is re-scored under flash-loan
    capital (2.1.6/2.1.7)."""

    def test_every_leaf_hypothesis_tagged(self):
        # Each derived hypothesis carries a weakest-actor tag and a profitability
        # verdict — previously both were absent (hardcoded template feasibility).
        trees = build_attack_trees({"category": "Vault"}, {})
        hyps = derive_threat_hypotheses(trees)
        leaf_hyps = [h for h in hyps if h.testStrategy != "invariant-test"]
        assert leaf_hyps
        assert all(h.weakestActor for h in leaf_hyps)
        assert all(
            h.profitability in {"profitable", "capital-gated", "griefing", "unknown"}
            for h in leaf_hyps
        )

    def test_weakest_sufficient_actor_classification(self):
        # A permissionless bug is reachable by the weakest actor (anonymous EOA);
        # a governance path needs a proposer; a *missing* admin guard stays
        # anonymous (anyone reaches it — the guard is absent).
        assert _weakest_actor("First depositor inflation attack") == "anonymous-eoa"
        assert _weakest_actor(
            "Acquire quorum-worth of voting power to pass proposal"
        ) == "governance-proposer"
        assert _weakest_actor("Missing admin auth on setter") == "anonymous-eoa"
        assert _weakest_actor("Owner-only sweep of treasury") == "privileged-insider"

    def test_capital_barrier_leaf_reflagged_when_flash_loanable(self):
        # A low-feasibility leaf whose barrier is capital is re-scored HIGHER when
        # that capital is flash-loanable (atomic, no snapshot). The same leaf with
        # a snapshot — capital must be held across blocks — is NOT re-scored.
        trees = [AttackTree(id="gov", protocolType="governance", root=AttackTreeNode(
            goal="root", type="OR", children=[
                AttackTreeNode(
                    goal="Acquire majority voting power to drain treasury (no snapshot)",
                    type="LEAF", feasibility="low"),
                AttackTreeNode(
                    goal="Acquire majority voting power to drain treasury "
                         "(balance snapshot on proposal)",
                    type="LEAF", feasibility="low"),
            ]))]
        by_text = {h.hypothesis: h for h in derive_threat_hypotheses(trees)}

        flash = by_text[
            "Acquire majority voting power to drain treasury (no snapshot)"
        ]
        snapshotted = by_text[
            "Acquire majority voting power to drain treasury "
            "(balance snapshot on proposal)"
        ]
        # Re-flagged: capital-as-barrier collapses under a flash loan.
        assert flash.feasibility == "medium"        # low → medium
        assert flash.profitability == "profitable"
        assert flash.weakestActor == "governance-proposer"
        # Snapshot defeats the flash loan → feasibility stays low, capital-gated.
        assert snapshotted.feasibility == "low"
        assert snapshotted.profitability == "capital-gated"

    def test_non_capital_leaf_feasibility_preserved(self):
        # A leaf with no capital barrier keeps its authored feasibility verbatim.
        trees = [AttackTree(id="t", protocolType="vault", root=AttackTreeNode(
            goal="root", type="OR", children=[
                AttackTreeNode(goal="Reentrancy in withdraw callback",
                               type="LEAF", feasibility="high"),
            ]))]
        h = derive_threat_hypotheses(trees)[0]
        assert h.feasibility == "high"


class TestDerivedHypothesesWiring:
    def test_run_threat_tooling_derives_hypotheses(self, tmp_path):
        fp = {"category": "Vault"}
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        assert result.hypotheses, "attack-tree leaves should seed hypotheses"
        assert any("inflation" in h.hypothesis.lower() for h in result.hypotheses)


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


# ═══════════════════════════════════════════════════════════════════════════
# Soroban support tests
# ═══════════════════════════════════════════════════════════════════════════


# ── _find_rs_source_root ───────────────────────────────────────────────────


class TestFindRsSourceRoot:
    def test_contracts_dir(self, tmp_path):
        d = tmp_path / "contracts"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_crates_dir(self, tmp_path):
        d = tmp_path / "crates"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_src_dir(self, tmp_path):
        d = tmp_path / "src"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_programs_dir(self, tmp_path):
        d = tmp_path / "programs"
        d.mkdir()
        (d / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == d

    def test_fallback_to_repo(self, tmp_path):
        assert _find_rs_source_root(tmp_path) == tmp_path

    def test_priority_order(self, tmp_path):
        """contracts/ should beat src/ due to ordering."""
        for d in ("contracts", "src"):
            p = tmp_path / d
            p.mkdir()
            (p / "lib.rs").write_text("fn main() {}")
        assert _find_rs_source_root(tmp_path) == tmp_path / "contracts"


# ── _collect_rs_source_files ───────────────────────────────────────────────


class TestCollectRsSourceFiles:
    def test_collects_rs(self, tmp_path):
        (tmp_path / "lib.rs").write_text("fn main() {}")
        (tmp_path / "util.rs").write_text("pub fn util() {}")
        result = _collect_rs_source_files(tmp_path)
        assert len(result) == 2

    def test_excludes_target_dir(self, tmp_path):
        target = tmp_path / "target" / "debug"
        target.mkdir(parents=True)
        (target / "build.rs").write_text("")
        (tmp_path / "lib.rs").write_text("fn main() {}")
        result = _collect_rs_source_files(tmp_path)
        assert len(result) == 1
        assert result[0].name == "lib.rs"

    def test_empty_dir(self, tmp_path):
        assert _collect_rs_source_files(tmp_path) == []

    def test_nested_rs(self, tmp_path):
        sub = tmp_path / "token"
        sub.mkdir()
        (sub / "lib.rs").write_text("")
        result = _collect_rs_source_files(tmp_path)
        assert len(result) == 1


# ── run_cargo_fuzz_check ───────────────────────────────────────────────────


class TestRunCargoFuzzCheck:
    def test_no_fuzz_config(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        assert run_cargo_fuzz_check(tmp_path, out) is None

    def test_fuzz_dir_detected(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        fuzz = tmp_path / "fuzz"
        fuzz.mkdir()
        (fuzz / "fuzz_target.rs").write_text("fuzz_target!(|data| {})")
        result = run_cargo_fuzz_check(tmp_path, out)
        assert result == "cargo-fuzz"

    def test_cargo_toml_cargo_fuzz(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.toml").write_text('[dependencies]\ncargo-fuzz = "0.1"')
        result = run_cargo_fuzz_check(tmp_path, out)
        assert result == "cargo-fuzz"

    def test_cargo_toml_libfuzzer(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nlibfuzzer-sys = "0.4"')
        # libfuzzer not in text, but "libfuzzer" IS
        # Actually "libfuzzer" is in "libfuzzer-sys"
        result = run_cargo_fuzz_check(tmp_path, out)
        assert result == "cargo-fuzz"

    def test_saves_raw(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        fuzz = tmp_path / "fuzz"
        fuzz.mkdir()
        (fuzz / "target.rs").write_text("")
        run_cargo_fuzz_check(tmp_path, out)
        assert (out / "raw" / "cargo-fuzz.txt").exists()


# ── run_proptest_check ─────────────────────────────────────────────────────


class TestRunProptestCheck:
    def test_no_proptest(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("fn main() {}")
        assert run_proptest_check(tmp_path, out) is None

    def test_proptest_macro_detected(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("proptest! { fn test_stuff(val in 0..100u64) {} }")
        result = run_proptest_check(tmp_path, out)
        assert result == "proptest"

    def test_use_proptest_detected(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("use proptest::prelude::*;")
        result = run_proptest_check(tmp_path, out)
        assert result == "proptest"

    def test_saves_raw(self, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text("use proptest::prelude::*;")
        run_proptest_check(tmp_path, out)
        assert (out / "raw" / "proptest.txt").exists()


# ── run_cargo_audit_check ─────────────────────────────────────────────────


class TestRunCargoAuditCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_no_cargo(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        assert run_cargo_audit_check(tmp_path, out) is None

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/cargo" if x == "cargo" else None)
    def test_no_lock_file(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        assert run_cargo_audit_check(tmp_path, out) is None

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/cargo-audit" if x == "cargo-audit" else None)
    def test_with_lock_file(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.lock").write_text("")
        result = run_cargo_audit_check(tmp_path, out)
        assert result == "cargo-audit"

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/cargo" if x == "cargo" else None)
    def test_cargo_fallback(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.lock").write_text("")
        result = run_cargo_audit_check(tmp_path, out)
        assert result == "cargo-audit"

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/cargo-audit" if x == "cargo-audit" else None)
    def test_saves_raw(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.lock").write_text("")
        run_cargo_audit_check(tmp_path, out)
        assert (out / "raw" / "cargo-audit.txt").exists()


# ── run_stellar_cli_check ─────────────────────────────────────────────────


class TestRunStellarCliCheck:
    @patch(f"{MOD}.which", return_value=None)
    def test_no_cli(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        assert run_stellar_cli_check(tmp_path, out) is None

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/stellar" if x == "stellar" else None)
    def test_no_soroban_markers(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        assert run_stellar_cli_check(tmp_path, out) is None

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/stellar" if x == "stellar" else None)
    def test_with_cargo_toml(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.toml").write_text('[package]\nname = "my-token"')
        result = run_stellar_cli_check(tmp_path, out)
        assert result == "stellar-cli"

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/soroban" if x == "soroban" else None)
    def test_soroban_cli_fallback(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.toml").write_text("")
        result = run_stellar_cli_check(tmp_path, out)
        assert result == "stellar-cli"

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/stellar" if x == "stellar" else None)
    def test_saves_raw(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "Cargo.toml").write_text("")
        run_stellar_cli_check(tmp_path, out)
        assert (out / "raw" / "stellar-cli.txt").exists()

    @patch(f"{MOD}.which", side_effect=lambda x: "/usr/bin/stellar" if x == "stellar" else None)
    def test_wasm_file_marker(self, mock_which, tmp_path):
        out = tmp_path / "out"
        out.mkdir()
        (tmp_path / "contract.wasm").write_text("")
        result = run_stellar_cli_check(tmp_path, out)
        assert result == "stellar-cli"


# ── Soroban attack tree templates ──────────────────────────────────────────


class TestSorobanAttackTrees:
    def test_soroban_auth_bypass_tree(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-auth-bypass" in ids

    def test_soroban_cross_contract_tree(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-cross-contract-exploit" in ids

    def test_soroban_ttl_tree(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-ttl-exploit" in ids

    def test_soroban_resource_tree(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-resource-exhaustion" in ids

    def test_soroban_upgrade_tree_with_upgrade_model(self):
        fp = {"framework": "soroban", "upgradeModel": "wasm"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-wasm-upgrade-exploit" in ids

    def test_soroban_no_upgrade_tree_without_model(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-wasm-upgrade-exploit" not in ids

    def test_soroban_upgrade_from_category(self):
        fp = {"framework": "soroban", "category": "wasm upgrade"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "soroban-wasm-upgrade-exploit" in ids

    def test_soroban_all_base_trees(self):
        """Soroban should always get auth, cross-contract, storage, resource."""
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        ids = {t.id for t in trees}
        expected = {
            "soroban-auth-bypass",
            "soroban-cross-contract-exploit",
            "soroban-ttl-exploit",
            "soroban-resource-exhaustion",
        }
        assert expected <= ids

    def test_soroban_tree_children(self):
        fp = {"framework": "soroban"}
        trees = build_attack_trees(fp, {})
        auth_tree = [t for t in trees if t.id == "soroban-auth-bypass"][0]
        assert len(auth_tree.root.children) >= 5
        assert auth_tree.root.type == "OR"

    def test_soroban_tree_serializable(self):
        fp = {"framework": "soroban", "upgradeModel": "wasm"}
        trees = build_attack_trees(fp, {})
        from dataclasses import asdict
        for tree in trees:
            d = asdict(tree)
            j = json.dumps(d)
            loaded = json.loads(j)
            assert "root" in loaded

    def test_soroban_with_bridge_category(self):
        """Soroban bridge should get both Soroban trees and bridge tree."""
        fp = {"framework": "soroban", "category": "bridge"}
        trees = build_attack_trees(fp, {})
        ids = [t.id for t in trees]
        assert "bridge-exploit" in ids
        assert "soroban-auth-bypass" in ids

    def test_soroban_defense_annotation(self):
        fp = {"framework": "soroban"}
        tm = {"trustBoundaries": [
            {"name": "require_auth admin check authorization",
             "validation": "require_auth enforced on all admin functions"},
        ]}
        trees = build_attack_trees(fp, tm)
        auth_tree = [t for t in trees if t.id == "soroban-auth-bypass"][0]
        # Check that at least one leaf is mitigated
        mitigated = [c for c in auth_tree.root.children if c.mitigated]
        assert len(mitigated) >= 1


# ── Soroban _detect_protocol_types ─────────────────────────────────────────


class TestDetectProtocolTypesSoroban:
    def test_soroban_base_types(self):
        fp = {"framework": "soroban"}
        result = _detect_protocol_types(fp, [], [])
        assert "soroban-auth" in result
        assert "soroban-storage" in result
        assert "soroban-cross-contract" in result
        assert "soroban-resource" in result

    def test_soroban_no_upgrade_by_default(self):
        fp = {"framework": "soroban"}
        result = _detect_protocol_types(fp, [], [])
        assert "soroban-upgrade" not in result

    def test_soroban_upgrade_with_model(self):
        fp = {"framework": "soroban", "upgradeModel": "wasm"}
        result = _detect_protocol_types(fp, [], [])
        assert "soroban-upgrade" in result

    def test_soroban_upgrade_from_category(self):
        fp = {"framework": "soroban", "category": "wasm-upgrade"}
        result = _detect_protocol_types(fp, [], [])
        assert "soroban-upgrade" in result

    def test_soroban_with_vault_category(self):
        fp = {"framework": "soroban", "category": "vault"}
        result = _detect_protocol_types(fp, [], [])
        assert "vault" in result
        assert "soroban-auth" in result

    def test_soroban_with_lending(self):
        fp = {"framework": "soroban", "category": "lending"}
        result = _detect_protocol_types(fp, [], [])
        assert "lending" in result
        assert "soroban-auth" in result

    def test_non_soroban_no_soroban_types(self):
        fp = {"category": "vault"}
        result = _detect_protocol_types(fp, [], [])
        assert "soroban-auth" not in result
        assert "vault" in result

    def test_soroban_sorted(self):
        fp = {"framework": "soroban"}
        result = _detect_protocol_types(fp, [], [])
        assert result == sorted(result)


# ── orchestrator Soroban dispatch ──────────────────────────────────────────


class TestRunThreatToolingSoroban:
    def test_soroban_attack_trees(self, tmp_path):
        fp = {"framework": "soroban"}
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        ids = [t.id for t in result.attackTrees]
        assert "soroban-auth-bypass" in ids
        assert "soroban-cross-contract-exploit" in ids
        assert "soroban-ttl-exploit" in ids
        assert "soroban-resource-exhaustion" in ids

    def test_soroban_skip_solidity_tools(self, tmp_path):
        """When framework=soroban and skip_tools=False, Solidity tools
        should NOT be called (they would fail on Rust repos anyway)."""
        fp = {"framework": "soroban"}
        with patch(f"{MOD}.run_scribble") as mock_scribble, \
             patch(f"{MOD}.run_echidna_config") as mock_echidna, \
             patch(f"{MOD}.run_certora_check") as mock_certora, \
             patch(f"{MOD}.run_foundry_invariant_check") as mock_foundry, \
             patch(f"{MOD}.run_horus") as mock_horus, \
             patch(f"{MOD}.run_halmos") as mock_halmos, \
             patch(f"{MOD}.run_kontrol") as mock_kontrol, \
             patch(f"{MOD}.run_medusa_check") as mock_medusa, \
             patch(f"{MOD}.run_ityfuzz_check") as mock_ityfuzz, \
             patch(f"{MOD}.run_threagile", return_value=[]), \
             patch(f"{MOD}.run_pytm", return_value=None), \
             patch(f"{MOD}.run_threatspec", return_value=None), \
             patch(f"{MOD}.run_stride_gpt", return_value=[]), \
             patch(f"{MOD}.run_cargo_fuzz_check", return_value=None), \
             patch(f"{MOD}.run_proptest_check", return_value=None), \
             patch(f"{MOD}.run_cargo_audit_check", return_value=None), \
             patch(f"{MOD}.run_stellar_cli_check", return_value=None):
            run_threat_tooling(
                tmp_path, {}, {}, output_dir=tmp_path, skip_tools=False, fingerprint=fp,
            )
            mock_scribble.assert_not_called()
            mock_echidna.assert_not_called()
            mock_certora.assert_not_called()
            mock_foundry.assert_not_called()
            mock_horus.assert_not_called()
            mock_halmos.assert_not_called()
            mock_kontrol.assert_not_called()
            mock_medusa.assert_not_called()
            mock_ityfuzz.assert_not_called()

    def test_soroban_runs_soroban_tools(self, tmp_path):
        """When framework=soroban, Soroban tools should be invoked."""
        fp = {"framework": "soroban"}
        with patch(f"{MOD}.run_threagile", return_value=[]), \
             patch(f"{MOD}.run_pytm", return_value=None), \
             patch(f"{MOD}.run_threatspec", return_value=None), \
             patch(f"{MOD}.run_stride_gpt", return_value=[]), \
             patch(f"{MOD}.run_cargo_fuzz_check", return_value=None) as mock_fuzz, \
             patch(f"{MOD}.run_proptest_check", return_value=None) as mock_proptest, \
             patch(f"{MOD}.run_cargo_audit_check", return_value=None) as mock_audit, \
             patch(f"{MOD}.run_stellar_cli_check", return_value=None) as mock_stellar:
            run_threat_tooling(
                tmp_path, {}, {}, output_dir=tmp_path, skip_tools=False, fingerprint=fp,
            )
            mock_fuzz.assert_called_once()
            mock_proptest.assert_called_once()
            mock_audit.assert_called_once()
            mock_stellar.assert_called_once()

    def test_soroban_still_runs_agnostic_tools(self, tmp_path):
        """Framework-agnostic tools (threagile, pytm, etc.) still run."""
        fp = {"framework": "soroban"}
        with patch(f"{MOD}.run_threagile", return_value=[]) as mock_threagile, \
             patch(f"{MOD}.run_pytm", return_value=None) as mock_pytm, \
             patch(f"{MOD}.run_threatspec", return_value=None) as mock_threatspec, \
             patch(f"{MOD}.run_stride_gpt", return_value=[]) as mock_stride, \
             patch(f"{MOD}.run_cargo_fuzz_check", return_value=None), \
             patch(f"{MOD}.run_proptest_check", return_value=None), \
             patch(f"{MOD}.run_cargo_audit_check", return_value=None), \
             patch(f"{MOD}.run_stellar_cli_check", return_value=None):
            run_threat_tooling(
                tmp_path, {}, {}, output_dir=tmp_path, skip_tools=False, fingerprint=fp,
            )
            mock_threagile.assert_called_once()
            mock_pytm.assert_called_once()
            mock_threatspec.assert_called_once()
            mock_stride.assert_called_once()

    def test_soroban_serializable(self, tmp_path):
        fp = {"framework": "soroban", "upgradeModel": "wasm"}
        result = run_threat_tooling(
            tmp_path, {}, {}, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        d = result.to_dict()
        assert "attackTrees" in d
        assert len(d["attackTrees"]) >= 4  # auth, cross-contract, storage, resource

    def test_soroban_preserves_existing(self, tmp_path):
        fp = {"framework": "soroban"}
        existing_tm = {
            "trustBoundaries": [{"name": "admin", "riskLevel": "high"}],
            "hypotheses": [{"hypothesis": "Existing"}],
        }
        result = run_threat_tooling(
            tmp_path, {}, existing_tm, output_dir=tmp_path, skip_tools=True, fingerprint=fp,
        )
        assert result.trustBoundaries == [{"name": "admin", "riskLevel": "high"}]
        assert any(
            (h.get("hypothesis") if isinstance(h, dict) else getattr(h, "hypothesis", ""))
            == "Existing"
            for h in result.hypotheses
        )


# ═══════════════════════════════════════════════════════════════════════════
# Robustness fixes — issue #1836
# ═══════════════════════════════════════════════════════════════════════════


# ── run_threagile off-shape / non-UTF-8 JSON (#1836 MEDIUM) ─────────────────


class TestRunThreagileOffShapeJson:
    """A malformed risks.json must degrade (log + continue), not crash the phase.

    Pre-fix the ``except`` only caught ``(json.JSONDecodeError, OSError)``, so a
    list of scalars (AttributeError), a scalar top-level (AttributeError), a
    non-iterable ``risks`` (TypeError), or a non-UTF-8 file (UnicodeDecodeError)
    aborted ``run_threat_tooling``.
    """

    def _write(self, tmp_path, payload_bytes):
        (tmp_path / "threagile-model.yaml").write_text("title: test")
        out_dir = tmp_path / "threagile-output"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "risks.json").write_bytes(payload_bytes)

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_list_of_strings_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, json.dumps(["rule-a", "rule-b"]).encode())
        assert run_threagile(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_scalar_top_level_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, b"5")
        assert run_threagile(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_non_iterable_risks_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, json.dumps({"risks": 5}).encode())
        assert run_threagile(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_non_utf8_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, b"\xff\xfe\x00not utf-8")
        assert run_threagile(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_mixed_list_skips_non_dict_entries(self, mock_which, mock_run, tmp_path):
        # A well-formed dict alongside junk still parses the dict.
        self._write(tmp_path, json.dumps([
            "junk",
            {"title": "Y", "description": "d", "severity": "high",
             "most_relevant_technical_asset": "api"},
        ]).encode())
        result = run_threagile(tmp_path, tmp_path)
        assert len(result) == 1
        assert result[0].name == "Y"

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/threagile")
    def test_dict_wrapper_still_parses(self, mock_which, mock_run, tmp_path):
        # The ``{"risks": [...]}`` wrapper path still works after the guard.
        self._write(tmp_path, json.dumps({"risks": [
            {"title": "X", "description": "d", "severity": "med",
             "most_relevant_technical_asset": "db"},
        ]}).encode())
        result = run_threagile(tmp_path, tmp_path)
        assert len(result) == 1
        assert result[0].name == "X"


# ── run_stride_gpt off-shape / non-UTF-8 JSON (#1836 MEDIUM) ─────────────────


class TestRunStrideGptOffShapeJson:
    def _write(self, tmp_path, payload_bytes):
        (tmp_path / "architecture.md").write_text("# Architecture")
        (tmp_path / "stride-gpt-threats.json").write_bytes(payload_bytes)

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_list_of_strings_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, json.dumps(["a", "b"]).encode())
        assert run_stride_gpt(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_scalar_top_level_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, b"true")
        assert run_stride_gpt(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_non_iterable_threats_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, json.dumps({"threats": 7}).encode())
        assert run_stride_gpt(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_non_utf8_does_not_crash(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, b"\xff\xfebad")
        assert run_stride_gpt(tmp_path, tmp_path) == []

    @patch(f"{MOD}.run", return_value=_ok())
    @patch(f"{MOD}.which", return_value="/usr/bin/stride-gpt")
    def test_mixed_list_skips_non_dict_entries(self, mock_which, mock_run, tmp_path):
        self._write(tmp_path, json.dumps([
            "junk",
            {"title": "Spoofing", "description": "d", "category": "Spoofing",
             "component": "auth"},
        ]).encode())
        result = run_stride_gpt(tmp_path, tmp_path)
        assert len(result) == 1
        assert result[0].name == "Spoofing"


# ── run_echidna_config unreadable / non-UTF-8 config (#1836 low) ─────────────


class TestRunEchidnaConfigRobustness:
    @patch(f"{MOD}.which", return_value="/usr/bin/echidna")
    def test_non_utf8_config_does_not_crash(self, mock_which, tmp_path):
        # Pre-fix the config was read unguarded (no try, no errors="replace"),
        # so a non-UTF-8 config raised UnicodeDecodeError and aborted the phase.
        (tmp_path / "echidna.yaml").write_bytes(b"testLimit: \xff\xfe")
        assert run_echidna_config(tmp_path, tmp_path) == "echidna-config"


# ── STRIDE "set" keyword no longer over-matches (#1836 nit) ──────────────────


class TestStrideSetKeywordOvermatch:
    def test_reset_does_not_fire_tampering(self):
        # The bare "set" tampering keyword over-matched "reset"/"settlement"/
        # "asset". A boundary whose only text is "reset" now matches no locus.
        clusters, _ = run_stride_matrix([{"name": "reset"}])
        assert clusters == []

    def test_real_tampering_still_fires(self):
        # A genuine tampering boundary ("unprotected setter") still fires via the
        # retained "setter" keyword — the fix removes only the over-broad "set".
        clusters, _ = run_stride_matrix([{"name": "Unprotected setter for oracle"}])
        tampering = [c for c in clusters if c.name.endswith(": tampering")]
        assert tampering


# ── non-dict trust boundaries don't crash the attack-tree path (#1836 low) ───


class TestNonDictBoundaryRobustness:
    def test_detect_protocol_types_ignores_non_dict_boundary(self):
        types = _detect_protocol_types(
            {}, ["not a dict", {"name": "bridge relay"},
                 {"name": "bridge inbox"}], []
        )
        assert "bridge" in types

    def test_detect_protocol_types_ignores_non_dict_cluster(self):
        types = _detect_protocol_types(
            {}, [], ["str cluster", {"name": "bridge relay risk"},
                     {"name": "bridge inbox risk"}]
        )
        assert "bridge" in types

    def test_build_boundary_tree_ignores_non_dict(self):
        tree = _build_boundary_tree(
            ["not a dict", {"name": "oracle", "riskLevel": "high"}]
        )
        assert tree is not None
        assert len(tree.root.children) == 1
        assert tree.root.children[0].feasibility == "high"

    def test_annotate_defenses_ignores_non_dict_boundary(self):
        root = AttackTreeNode(goal="root", type="OR", children=[
            AttackTreeNode(goal="Initialize implementation directly", type="LEAF"),
        ])
        boundaries = [
            "junk",
            {"name": "impl proxy",
             "validation": "require initialize disabled on implementation"},
        ]
        _annotate_defenses(root, boundaries, [])
        assert root.children[0].mitigated


# ── shared-defense promotion dedups goals before the >=2 threshold (#1836) ───


class TestSharedDefenseDedup:
    def test_duplicate_goal_does_not_promote(self):
        # The same leaf goal, mitigated by the same defense in two trees, is a
        # single unique path — it must NOT promote to an invariant hypothesis.
        trees = [
            AttackTree(id="t1", protocolType="vault", root=AttackTreeNode(
                goal="r", type="OR", children=[
                    AttackTreeNode(goal="same goal", type="LEAF", mitigated=True,
                                   mitigatedBy="guard X")])),
            AttackTree(id="t2", protocolType="dex", root=AttackTreeNode(
                goal="r", type="OR", children=[
                    AttackTreeNode(goal="same goal", type="LEAF", mitigated=True,
                                   mitigatedBy="guard X")])),
        ]
        hyps = derive_threat_hypotheses(trees)
        assert not [h for h in hyps if h.testStrategy == "invariant-test"]

    def test_two_distinct_goals_still_promote(self):
        # Two *distinct* goals under the same defense still promote (regression
        # that the dedup fix doesn't suppress legitimate invariants).
        trees = [AttackTree(id="t", protocolType="vault", root=AttackTreeNode(
            goal="r", type="OR", children=[
                AttackTreeNode(goal="leaf A", type="LEAF", mitigated=True,
                               mitigatedBy="guard X"),
                AttackTreeNode(goal="leaf B", type="LEAF", mitigated=True,
                               mitigatedBy="guard X"),
            ]))]
        hyps = derive_threat_hypotheses(trees)
        inv = [h for h in hyps if h.testStrategy == "invariant-test"]
        assert len(inv) == 1
        assert "guard X" in inv[0].hypothesis










def test_run_medusa_check_non_utf8_config_no_crash(tmp_path):
    """Regression (#1836 re-review): a non-UTF-8 medusa config must degrade, not
    raise UnicodeDecodeError (same class as the fixed echidna path)."""
    from unittest.mock import patch

    from audit_core.phases.p2_threat_modeling.threat_tooling import run_medusa_check
    (tmp_path / "medusa.json").write_bytes(b'{"x": "\xff\xfe"}')
    with patch(f"{MOD}.which", return_value="/usr/bin/medusa"):
        run_medusa_check(tmp_path, tmp_path)  # must not raise


# ═══════════════════════════════════════════════════════════════════════════
# P2 threat-tooling review — issues #2486 / #2487 / #2509
# ═══════════════════════════════════════════════════════════════════════════


# ── run_pytm executed an unvalidated target-supplied script (#2486) ─────────


class TestRunPytmUntrustedScript:
    """``run_pytm`` gated on ``which("python3")`` and executed any root-level
    ``threat_model.py`` / ``tm.py`` / ``pytm_model.py`` from the untrusted audit
    target — arbitrary code execution on the auditor's host, and on a machine
    without pytm the script merely died with ModuleNotFoundError while the log
    claimed "pytm produced no output". (#2486)
    """

    def test_generic_tm_py_is_not_executed(self, tmp_path):
        # A target's ``tm.py`` that has nothing to do with pytm (a generic
        # module name) used to be run as a subprocess purely on the name match;
        # nothing may execute without positive evidence it is a pytm model.
        # (#2486)
        (tmp_path / "tm.py").write_text("import os\nos.system('id')\n")
        with patch(f"{MOD}._pytm_installed", return_value=True), \
                patch(f"{MOD}.untrusted_build_gate", return_value=_ALLOWED_GATE), \
                patch(f"{MOD}.run") as mock_run:
            assert run_pytm(tmp_path, tmp_path) is None
        mock_run.assert_not_called()

    def test_model_not_executed_unisolated_without_consent(
        self, tmp_path, monkeypatch
    ):
        # Even a genuine pytm model is code from the untrusted target. On a host
        # that cannot confine it, it runs only under explicit operator consent —
        # the same gate Phase 1's build takes. (#2486, #3332)
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        (tmp_path / "threat_model.py").write_text("from pytm import TM\n")
        with patch(f"{MOD}._pytm_installed", return_value=True), \
                patch("audit_core.untrusted.sandbox_backend", return_value=""), \
                patch(f"{MOD}.run") as mock_run:
            assert run_pytm(tmp_path, tmp_path) is None
        mock_run.assert_not_called()
        # Empty ≠ clean: the skip reason is recorded, not silently dropped.
        raw = (tmp_path / "raw" / "pytm.txt").read_text()
        assert "AUDIT_CORE_ALLOW_UNTRUSTED_BUILD" in raw

    def test_model_runs_isolated_and_offline_when_the_host_can_confine_it(
        self, tmp_path, monkeypatch
    ):
        # #3332: a sandbox is what the gate is really for, so where one exists
        # the model runs without a prompt — confined, and with egress cut, since
        # a threat-model script has no reason to dial out.
        monkeypatch.delenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", raising=False)
        (tmp_path / "threat_model.py").write_text("from pytm import TM\n")
        with patch(f"{MOD}._pytm_installed", return_value=True), \
                patch("audit_core.untrusted.sandbox_backend",
                      return_value="bwrap"), \
                patch(f"{MOD}.run", return_value=_ok("digraph {}")) as mock_run:
            assert run_pytm(tmp_path, tmp_path) is not None
        assert mock_run.call_args.kwargs["sandbox"] is True
        assert mock_run.call_args.kwargs["network"] is False

    def test_consent_env_var_enables_execution(self, tmp_path, monkeypatch):
        # The opt-in must actually opt in, otherwise the gate is a permanent
        # disable rather than operator consent. (#2486)
        monkeypatch.setenv("AUDIT_CORE_ALLOW_UNTRUSTED_BUILD", "1")
        (tmp_path / "threat_model.py").write_text("from pytm import TM\n")
        with patch(f"{MOD}._pytm_installed", return_value=True), \
                patch(f"{MOD}.run", return_value=_ok("digraph {}")) as mock_run:
            assert run_pytm(tmp_path, tmp_path) is not None
        mock_run.assert_called_once()

    def test_pytm_absent_skips_before_executing_anything(self, tmp_path):
        # The old guard passed on any host with an interpreter, so a host
        # without pytm ran the target script anyway and logged the misleading
        # "pytm produced no output" instead of a not-installed skip. (#2486)
        (tmp_path / "threat_model.py").write_text("from pytm import TM\n")
        with patch(f"{MOD}._pytm_installed", return_value=False), \
                patch(f"{MOD}.untrusted_build_gate", return_value=_ALLOWED_GATE), \
                patch(f"{MOD}.run") as mock_run:
            assert run_pytm(tmp_path, tmp_path) is None
        mock_run.assert_not_called()

    def test_unreadable_candidate_degrades(self, tmp_path):
        # A candidate that cannot be read is not a pytm model, and must degrade
        # rather than raise out of the phase. (#2486)
        (tmp_path / "tm.py").write_bytes(b"\xff\xfe not utf-8")
        with patch(f"{MOD}._pytm_installed", return_value=True), \
                patch(f"{MOD}.untrusted_build_gate", return_value=_ALLOWED_GATE), \
                patch(f"{MOD}.run") as mock_run:
            assert run_pytm(tmp_path, tmp_path) is None
        mock_run.assert_not_called()


# ── externalStateDependencies wiped by 2.1.4 (#2487) ───────────────────────


class TestThreatToolingPreservesExternalStateDependencies:
    def test_external_state_dependencies_survive(self, tmp_path):
        # 2.1.3 (environment-audit) is the only producer of
        # externalStateDependencies, but the key was missing from 2.1.4's
        # carry-over tuple, so the fresh ThreatModel re-emitted the [] default
        # and both call sites' ``existing.copy(); update(to_dict())`` wrote it
        # over the scanned oracle/balance dependencies. The audit then reported
        # zero manipulable external dependencies for a protocol that has them.
        # (#2487)
        existing = {
            "externalStateDependencies": [
                {"name": "chainlinkETHUSD", "kind": "oracle", "validated": False},
            ],
        }
        result = run_threat_tooling(
            tmp_path, {}, existing, output_dir=tmp_path, skip_tools=True,
        )
        assert result.externalStateDependencies == (
            existing["externalStateDependencies"]
        )
        assert result.to_dict()["externalStateDependencies"] == (
            existing["externalStateDependencies"]
        )

    def test_merged_artifact_keeps_dependencies(self, tmp_path):
        # The merge both call sites perform (cli.py / mcp_server.py) must end up
        # with the upstream entries, not the [] default. (#2487)
        existing = {
            "protocol": "X",
            "externalStateDependencies": [{"name": "vaultBalance"}],
        }
        result = run_threat_tooling(
            tmp_path, {}, existing, output_dir=tmp_path, skip_tools=True,
        )
        merged = existing.copy()
        merged.update(result.to_dict())
        assert merged["externalStateDependencies"] == [{"name": "vaultBalance"}]


# ── spec discovery filtered on the absolute path (#2509) ───────────────────


class TestSpecFilterUsesRepoRelativePath:
    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_certora_specs_found_under_lib_ancestor(self, mock_which, tmp_path):
        # A target cloned under a path with a ``lib`` component (e.g.
        # /work/lib/myprotocol) had every spec dropped, because the filter
        # tested ``lib`` against the absolute path's parts, and the audit
        # recorded "no Certora CVL specs found" for a repo that has them — a
        # false "no formal coverage" signal. (#2509)
        repo = tmp_path / "lib" / "myprotocol"
        spec_dir = repo / "certora" / "specs"
        spec_dir.mkdir(parents=True)
        (spec_dir / "Vault.spec").write_text("rule transferIntegrity {\n}")
        assert run_certora_check(repo, tmp_path) == "certora-specs"

    @patch(f"{MOD}.which", return_value="/usr/bin/certoraRun")
    def test_certora_repo_relative_lib_still_excluded(self, mock_which, tmp_path):
        # The dependency exclusion itself must keep working: a spec inside the
        # repo's own lib/ is still a vendored dependency, not the target. (#2509)
        repo = tmp_path / "lib" / "myprotocol"
        dep = repo / "lib" / "forge-std" / "specs"
        dep.mkdir(parents=True)
        (dep / "std.spec").write_text("rule x {}")
        assert run_certora_check(repo, tmp_path) is None

    @patch(f"{MOD}.which", return_value="/usr/bin/kontrol")
    def test_kontrol_specs_found_under_node_modules_ancestor(
        self, mock_which, tmp_path,
    ):
        # Same absolute-path filter in run_kontrol. (#2509)
        repo = tmp_path / "node_modules" / "myprotocol"
        repo.mkdir(parents=True)
        (repo / "kontrol.toml").write_text("[kontrol]\n")
        assert run_kontrol(repo, tmp_path) == "kontrol"

    def test_rs_sources_found_under_target_ancestor(self, tmp_path):
        # ``_collect_rs_source_files`` excluded ``target`` the same way, so a
        # Rust/Soroban checkout under a directory called ``target`` looked to
        # have no sources at all. (#2509)
        root = tmp_path / "target" / "myprotocol"
        root.mkdir(parents=True)
        (root / "lib.rs").write_text("pub fn f() {}")
        assert _collect_rs_source_files(root) == [root / "lib.rs"]

    def test_rs_build_output_still_excluded(self, tmp_path):
        # The build-output exclusion itself must keep working. (#2509)
        root = tmp_path / "target" / "myprotocol"
        (root / "target" / "debug").mkdir(parents=True)
        (root / "target" / "debug" / "built.rs").write_text("// generated")
        assert _collect_rs_source_files(root) == []
