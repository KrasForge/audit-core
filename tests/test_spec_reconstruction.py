"""Tests for Phase 2.3 — Spec Reconstruction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    FlowSpec,
    Invariants,
    InvariantEntry,
    SpecDriftFinding,
    ThreatModel,
)
from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
    _detect_spec_drift,
    _extract_invariants,
    _match_flow_specs,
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
