"""Tests for Phase 2.3 — Spec Reconstruction."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch as mock_patch

import pytest

from audit_core.models import (
    FlowSpec,
    Invariants,
    InvariantEntry,
    SpecDriftFinding,
    ThreatModel,
)
from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
    _check_bulloak_spec_coverage,
    _check_scribble_spec_coverage,
    _collect_sources,
    _detect_spec_drift,
    _extract_invariants,
    _match_flow_specs,
    _run_bulloak_check,
    _run_scribble_docgen,
    extract_invariants_llm,
    run_spec_reconstruction,
)


# ── _match_flow_specs ──────────────────────────────────────────────────────


class TestMatchFlowSpecs:
    def test_empty(self):
        assert _match_flow_specs([], "") == []

    def test_deposit_match(self):
        result = _match_flow_specs(["deposit"], "")
        assert len(result) == 1
        assert result[0].flow == "deposit"

    def test_withdraw_match(self):
        result = _match_flow_specs(["withdraw"], "")
        assert len(result) == 1
        assert result[0].flow == "withdraw"

    def test_redeem_match(self):
        result = _match_flow_specs(["redeem"], "")
        assert len(result) == 1
        assert result[0].flow == "redeem"

    def test_borrow_match(self):
        result = _match_flow_specs(["borrow"], "")
        assert len(result) == 1

    def test_repay_match(self):
        result = _match_flow_specs(["repay"], "")
        assert len(result) == 1

    def test_liquidation_match(self):
        result = _match_flow_specs(["liquidation"], "")
        assert len(result) == 1
        assert result[0].flow == "liquidation"

    def test_upgrade_match(self):
        result = _match_flow_specs(["upgradeTo"], "")
        assert len(result) == 1
        assert result[0].flow == "upgrade"

    def test_bridge_receive_match(self):
        result = _match_flow_specs(["bridge_receive"], "")
        assert len(result) == 1

    def test_emergency_pause_match(self):
        result = _match_flow_specs(["emergencyPause"], "")
        assert len(result) == 1

    def test_no_duplicate_flows(self):
        result = _match_flow_specs(["deposit", "depositETH"], "")
        assert len(result) == 1

    def test_category_vault_adds_defaults(self):
        result = _match_flow_specs([], "ERC-4626 vault")
        flows = [r.flow for r in result]
        assert "deposit" in flows
        assert "withdraw" in flows
        assert "redeem" in flows

    def test_category_lending_adds_defaults(self):
        result = _match_flow_specs([], "lending pool")
        flows = [r.flow for r in result]
        assert "borrow" in flows
        assert "repay" in flows
        assert "liquidation" in flows

    def test_category_bridge_adds_defaults(self):
        result = _match_flow_specs([], "bridge protocol")
        flows = [r.flow for r in result]
        assert "bridge receive" in flows

    def test_multiple_entry_points(self):
        result = _match_flow_specs(["deposit", "withdraw", "borrow", "repay"], "")
        assert len(result) == 4

    def test_reward_claim_match(self):
        result = _match_flow_specs(["reward_claim"], "")
        assert len(result) == 1

    def test_governance_execute_match(self):
        result = _match_flow_specs(["governance_execute"], "")
        assert len(result) == 1


# ── _detect_spec_drift ────────────────────────────────────────────────────


class TestDetectSpecDrift:
    def test_empty(self):
        assert _detect_spec_drift({}, {}, {}, {}) == []

    def test_upgrade_without_admin_actor(self):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "user", "powers": []}]}
        result = _detect_spec_drift({}, fp, actors, {})
        assert any("upgrade" in f.expected.lower() or "admin" in f.expected.lower() for f in result)
        assert any(f.severity == "high" for f in result)

    def test_upgrade_with_admin_actor_no_drift(self):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "proxy_admin", "powers": ["upgrade"]}]}
        result = _detect_spec_drift({}, fp, actors, {})
        # No upgrade/admin drift finding
        assert not any("upgrade" in f.expected.lower() and f.severity == "high" for f in result)

    def test_fee_without_fee_actor(self):
        vf = {"feeExtractionPoints": ["collectFee()"]}
        actors = {"actors": [{"name": "owner", "powers": ["pause"]}]}
        result = _detect_spec_drift({}, {}, actors, vf)
        assert any("fee" in f.expected.lower() or "fee" in f.actual.lower() for f in result)

    def test_external_only_custody(self):
        vf = {"valueCustody": {"external": ["Aave"], "direct": []}}
        result = _detect_spec_drift({}, {}, {}, vf)
        assert any("custody" in f.expected.lower() or "external" in f.actual.lower() for f in result)

    def test_unenforced_assumptions(self):
        tm = {"environmentAssumptions": [
            {"assumption": "tokens behave normally", "enforcedInCode": False}
        ]}
        result = _detect_spec_drift(tm, {}, {}, {})
        assert any("enforced" in f.actual.lower() for f in result)


# ── _extract_invariants ───────────────────────────────────────────────────


class TestExtractInvariants:
    def test_empty(self):
        result = _extract_invariants({}, {}, {}, {})
        assert isinstance(result, Invariants)
        assert result.accounting == []
        assert result.authorization == []

    def test_vault_accounting(self):
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        result = _extract_invariants(fp, {}, {}, {})
        assert len(result.accounting) >= 3
        assert any("totalAssets" in i.description for i in result.accounting)

    def test_lending_accounting(self):
        fp = {"category": "lending"}
        result = _extract_invariants(fp, {}, {}, {})
        assert len(result.accounting) >= 2
        assert any("totalBorrow" in i.description or "totalDebt" in i.description for i in result.accounting)

    def test_authorization_from_actors(self):
        actors = {"actors": [
            {"name": "Admin", "powers": ["setFee", "pause"]},
        ]}
        result = _extract_invariants({}, {}, actors, {})
        assert len(result.authorization) >= 2

    def test_upgrade_auth(self):
        fp = {"upgradeModel": "UUPS"}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("upgrade" in i.description.lower() for i in result.authorization)

    def test_custody_invariant(self):
        vf = {"valueCustody": {"direct": ["token"]}}
        result = _extract_invariants({}, vf, {}, {})
        assert any("claim" in i.description.lower() or "balance" in i.description.lower() for i in result.accounting)

    def test_lifecycle_bridge(self):
        fp = {"category": "bridge"}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("bridge" in i.description.lower() or "replay" in i.description.lower() for i in result.lifecycle)

    def test_economic_share_price(self):
        fp = {"ercsDetected": ["ERC-4626"]}
        result = _extract_invariants(fp, {}, {}, {})
        assert any("share price" in i.description.lower() for i in result.economic)

    def test_economic_fee_bound(self):
        vf = {"feeExtractionPoints": ["collectFee"]}
        result = _extract_invariants({}, vf, {}, {})
        assert any("fee" in i.description.lower() for i in result.economic)

    def test_economic_slippage(self):
        vf = {"mevExposure": {"slippageProtection": "deadline"}}
        result = _extract_invariants({}, vf, {}, {})
        assert any("slippage" in i.description.lower() for i in result.economic)

    def test_lifecycle_from_boundaries(self):
        tm = {"trustBoundaries": [{"name": "epoch settlement queue"}]}
        result = _extract_invariants({}, {}, {}, tm)
        assert len(result.lifecycle) >= 1


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunSpecReconstruction:
    def test_empty_inputs(self, tmp_path):
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path
        )
        assert isinstance(tm_result, ThreatModel)
        assert isinstance(inv_result, Invariants)

    def test_vault_category(self, tmp_path):
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        surface = {"attackSurface": [{"target": "deposit"}]}
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, fp, {}, {}, surface, {}, output_dir=tmp_path
        )
        assert len(tm_result.flowSpecs) >= 1
        assert len(inv_result.accounting) >= 3
        assert any("share price" in i.description.lower() for i in inv_result.economic)

    def test_drift_detected(self, tmp_path):
        fp = {"upgradeModel": "UUPS"}
        actors = {"actors": [{"name": "user"}]}
        existing = {"environmentAssumptions": [
            {"assumption": "x", "enforcedInCode": False}
        ]}
        tm_result, _ = run_spec_reconstruction(
            tmp_path, fp, {}, actors, {}, existing, output_dir=tmp_path
        )
        assert len(tm_result.specDriftFindings) >= 1

    def test_preserves_existing(self, tmp_path):
        existing = {"protocol": "TestFoo", "notes": "bar"}
        tm_result, _ = run_spec_reconstruction(tmp_path, {}, {}, {}, {}, existing, output_dir=tmp_path)
        assert tm_result.protocol == "TestFoo"
        assert tm_result.notes == "bar"

    def test_saves_raw(self, tmp_path):
        run_spec_reconstruction(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*spec-reconstruction*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        fp = {"category": "vault", "ercsDetected": ["ERC-4626"]}
        tm_result, inv_result = run_spec_reconstruction(
            tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path
        )
        tm_dict = tm_result.to_dict()
        inv_dict = inv_result.to_dict()
        j1 = json.dumps(tm_dict)
        j2 = json.dumps(inv_dict)
        loaded_tm = json.loads(j1)
        loaded_inv = json.loads(j2)
        assert "flowSpecs" in loaded_tm
        assert "accounting" in loaded_inv

    def test_invariants_to_dict(self, tmp_path):
        fp = {"ercsDetected": ["ERC-4626"], "category": "vault"}
        _, inv = run_spec_reconstruction(tmp_path, fp, {}, {}, {}, {}, output_dir=tmp_path)
        d = inv.to_dict()
        assert isinstance(d["accounting"], list)
        assert isinstance(d["authorization"], list)
        assert isinstance(d["lifecycle"], list)
        assert isinstance(d["economic"], list)


MOD = "audit_core.phases.p2_threat_modeling.spec_reconstruction"


# ── _run_scribble_docgen ──────────────────────────────────────────────────


class TestRunScribbleDocgen:
    @mock_patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_no_annotations(self, mock_which, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/scribble")
    def test_with_annotations(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("/// #invariant totalSupply > 0\ncontract Vault {}")
        result = _run_scribble_docgen(tmp_path, tmp_path)
        assert len(result) >= 1
        assert any("#invariant" in r for r in result)


# ── _check_scribble_spec_coverage ─────────────────────────────────────────


class TestCheckScribbleSpecCoverage:
    def test_empty(self):
        assert _check_scribble_spec_coverage([], []) == []

    def test_no_flow_specs(self):
        assert _check_scribble_spec_coverage(["Vault.sol: #invariant x"], []) == []

    def test_matching_annotations(self):
        annotations = ["Vault.sol: #invariant deposit > 0"]
        specs = [FlowSpec(flow="deposit")]
        result = _check_scribble_spec_coverage(annotations, specs)
        assert len(result) == 0  # deposit is in annotations

    def test_missing_annotations(self):
        annotations = ["Vault.sol: #invariant something"]
        specs = [FlowSpec(flow="deposit"), FlowSpec(flow="withdraw")]
        result = _check_scribble_spec_coverage(annotations, specs)
        # Both deposit and withdraw missing from annotations
        assert len(result) >= 1
        assert all(f.layer == "scribble annotations vs flow specs" for f in result)

    def test_severity_is_low(self):
        specs = [FlowSpec(flow="deposit")]
        result = _check_scribble_spec_coverage([], specs)
        assert all(f.severity == "low" for f in result)


# ── _run_bulloak_check ────────────────────────────────────────────────────


class TestRunBulloakCheck:
    @mock_patch(f"{MOD}.which", return_value=None)
    def test_not_installed(self, mock_which, tmp_path):
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_no_tree_files(self, mock_which, tmp_path):
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_with_tree_files(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout="missing: test_deposit_reverts_when_paused",
            stderr="",
        )
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "deposit.tree").write_text("├── when paused\n│   └── it should revert")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert len(result) >= 1

    @mock_patch(f"{MOD}.run")
    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_no_missing_branches(self, mock_which, mock_run, tmp_path):
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="all good", stderr="")
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "deposit.tree").write_text("├── ok")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []

    @mock_patch(f"{MOD}.which", return_value="/usr/bin/bulloak")
    def test_node_modules_excluded(self, mock_which, tmp_path):
        nm = tmp_path / "node_modules" / "dep"
        nm.mkdir(parents=True)
        (nm / "test.tree").write_text("├── branch")
        result = _run_bulloak_check(tmp_path, tmp_path)
        assert result == []


# ── _check_bulloak_spec_coverage ──────────────────────────────────────────


class TestCheckBulloakSpecCoverage:
    def test_empty(self):
        assert _check_bulloak_spec_coverage([], []) == []

    def test_with_missing_branches(self):
        missing = ["missing: test_deposit_reverts", "missing: test_withdraw"]
        specs = [FlowSpec(flow="deposit")]
        result = _check_bulloak_spec_coverage(missing, specs)
        assert len(result) == 2
        assert all(f.severity == "medium" for f in result)
        assert all("missing" in f.actual.lower() for f in result)


# ── orchestrator with skip_tools ──────────────────────────────────────────


class TestSpecReconstructionNewFeatures:
    def test_skip_tools(self, tmp_path):
        tm, inv = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(tm, ThreatModel)
        assert isinstance(inv, Invariants)

    @mock_patch(f"{MOD}._run_bulloak_check", return_value=[])
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=[])
    def test_tools_called_when_not_skipped(self, mock_scribble, mock_bulloak, tmp_path):
        run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        mock_scribble.assert_called_once()
        mock_bulloak.assert_called_once()

    @mock_patch(f"{MOD}._run_bulloak_check", return_value=["missing: test_x"])
    @mock_patch(f"{MOD}._run_scribble_docgen", return_value=[])
    def test_bulloak_findings_added(self, mock_scribble, mock_bulloak, tmp_path):
        tm, _ = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=False,
        )
        assert any("bulloak" in f.layer.lower() for f in tm.specDriftFindings)


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_sr_subcommand_exists(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "sr", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_spec_reconstruction_alias(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "spec-reconstruction", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0


# ── _collect_sources (spec_reconstruction) ─────────────────────────────────

MOD = "audit_core.phases.p2_threat_modeling.spec_reconstruction"


class TestCollectSourcesSpec:
    def test_collects_sol_files(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        result = _collect_sources(tmp_path)
        assert "contract Token" in result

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
        (src / "Big.sol").write_text("x" * 200)
        result = _collect_sources(tmp_path, max_chars=100)
        assert len(result) <= 300


# ── extract_invariants_llm ─────────────────────────────────────────────────


class TestExtractInvariantsLLM:
    @mock_patch("audit_core.llm.available", return_value=False)
    def test_not_available(self, mock_avail, tmp_path):
        result = extract_invariants_llm(tmp_path, {}, Invariants())
        assert result == Invariants()

    @mock_patch("audit_core.llm.available", return_value=True)
    def test_no_sources(self, mock_avail, tmp_path):
        result = extract_invariants_llm(tmp_path, {}, Invariants())
        assert result == Invariants()

    @mock_patch("audit_core.llm.complete_json", return_value={
        "accounting": [
            {"id": "acc-total", "description": "Total supply == sum of balances",
             "category": "accounting", "related": ["totalSupply", "balanceOf"]},
        ],
        "authorization": [
            {"id": "auth-owner", "description": "Only owner can pause",
             "category": "authorization", "related": ["pause"]},
        ],
        "lifecycle": [],
        "economic": [],
    })
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_generates_invariants(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token { function mint() external {} }")
        result = extract_invariants_llm(
            tmp_path, {"category": "ERC20"}, Invariants(), output_dir=tmp_path,
        )
        assert len(result.accounting) == 1
        assert result.accounting[0].id == "acc-total"
        assert result.accounting[0].description == "Total supply == sum of balances"
        assert len(result.authorization) == 1
        assert result.lifecycle == []
        assert result.economic == []

    @mock_patch("audit_core.llm.complete_json", return_value={
        "accounting": [
            {"id": "acc-dup", "description": "Duplicate invariant",
             "category": "accounting", "related": []},
            {"id": "acc-new", "description": "New invariant",
             "category": "accounting", "related": []},
        ],
        "authorization": [],
        "lifecycle": [],
        "economic": [],
    })
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_deduplicates_against_existing(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        existing = Invariants(
            accounting=[InvariantEntry(
                id="acc-dup", description="Duplicate invariant",
                category="accounting", related=[],
            )],
        )
        result = extract_invariants_llm(
            tmp_path, {}, existing, output_dir=tmp_path,
        )
        assert len(result.accounting) == 1
        assert result.accounting[0].id == "acc-new"

    @mock_patch("audit_core.llm.complete_json", return_value=[
        {"id": "a1", "description": "Flat accounting", "category": "accounting", "related": []},
        {"id": "e1", "description": "Flat economic", "category": "economic", "related": []},
    ])
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_handles_flat_list_response(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = extract_invariants_llm(tmp_path, {}, Invariants(), output_dir=tmp_path)
        assert len(result.accounting) == 1
        assert len(result.economic) == 1

    @mock_patch("audit_core.llm.complete_json", side_effect=RuntimeError("LLM down"))
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_graceful_failure(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = extract_invariants_llm(tmp_path, {}, Invariants(), output_dir=tmp_path)
        assert result == Invariants()

    @mock_patch("audit_core.llm.complete_json", return_value={
        "accounting": [
            {"id": "a1", "description": "Test inv", "category": "accounting", "related": []},
        ],
        "authorization": [], "lifecycle": [], "economic": [],
    })
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_saves_raw_output(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        extract_invariants_llm(tmp_path, {}, Invariants(), output_dir=tmp_path)
        raw_file = tmp_path / "raw" / "llm-invariants.txt"
        assert raw_file.exists()

    @mock_patch("audit_core.llm.complete_json", return_value={
        "accounting": [
            "not a dict",
            {"id": "a1", "description": "Valid", "category": "accounting", "related": []},
            {"no_description": True},
        ],
        "authorization": [], "lifecycle": [], "economic": [],
    })
    @mock_patch("audit_core.llm.available", return_value=True)
    def test_skips_invalid_items(self, mock_avail, mock_complete, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "X.sol").write_text("contract X {}")
        result = extract_invariants_llm(tmp_path, {}, Invariants(), output_dir=tmp_path)
        assert len(result.accounting) == 1
        assert result.accounting[0].description == "Valid"


# ── orchestrator with --llm ────────────────────────────────────────────────


class TestRunSpecReconstructionLLM:
    @mock_patch(f"{MOD}.extract_invariants_llm", return_value=Invariants())
    def test_llm_flag_calls_extractor(self, mock_ext, tmp_path):
        run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True, llm=True,
        )
        mock_ext.assert_called_once()

    def test_llm_false_skips_extractor(self, tmp_path):
        with mock_patch(f"{MOD}.extract_invariants_llm") as mock_ext:
            run_spec_reconstruction(
                tmp_path, {}, {}, {}, {}, {},
                output_dir=tmp_path, skip_tools=True, llm=False,
            )
            mock_ext.assert_not_called()

    @mock_patch(f"{MOD}.extract_invariants_llm")
    def test_llm_invariants_merged(self, mock_ext, tmp_path):
        mock_ext.return_value = Invariants(
            accounting=[InvariantEntry(
                id="llm-acc-1", description="LLM invariant",
                category="accounting", related=[],
            )],
        )
        _, inv = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True, llm=True,
        )
        assert any(e.id == "llm-acc-1" for e in inv.accounting)

    @mock_patch(f"{MOD}.extract_invariants_llm")
    def test_llm_preserves_deterministic_invariants(self, mock_ext, tmp_path):
        mock_ext.return_value = Invariants(
            economic=[InvariantEntry(
                id="llm-eco-1", description="LLM economic",
                category="economic", related=[],
            )],
        )
        _, inv = run_spec_reconstruction(
            tmp_path, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True, llm=True,
        )
        # LLM invariants should be present
        assert any(e.id == "llm-eco-1" for e in inv.economic)
        # The deterministic extractor also ran (no crash, result is combined)
        mock_ext.assert_called_once()
