"""Tests for Phase 2.1.3 — Environment and Assumption Audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import EnvironmentAssumption, ThreatModel
from audit_core.phases.p2_threat_modeling.environment_audit import (
    _assumptions_from_actors,
    _assumptions_from_attack_surface,
    _assumptions_from_fingerprint,
    _assumptions_from_scope,
    _assumptions_from_value_flow,
    _dedup_assumptions,
    run_environment_audit,
)


# ── _assumptions_from_fingerprint ──────────────────────────────────────────


class TestAssumptionsFromFingerprint:
    def test_empty(self):
        assert _assumptions_from_fingerprint({}) == []

    def test_erc20_detected(self):
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-20"]})
        assert any("fee-on-transfer" in a.assumption.lower() for a in result)

    def test_erc777_detected(self):
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-777"]})
        assert any("callback" in a.assumption.lower() or "re-enter" in a.assumption.lower() for a in result)

    def test_erc4626_detected(self):
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-4626"]})
        assert any("donation" in a.assumption.lower() or "inflation" in a.assumption.lower() for a in result)

    def test_optimizer_enabled(self):
        result = _assumptions_from_fingerprint({"compiler": {"optimizer": {"enabled": True}}})
        assert any("optim" in a.assumption.lower() for a in result)

    def test_via_ir(self):
        result = _assumptions_from_fingerprint({"viaIR": True})
        assert any("ir" in a.assumption.lower() for a in result)

    def test_upgrade_model(self):
        result = _assumptions_from_fingerprint({"upgradeModel": "UUPS"})
        assert any("storage" in a.assumption.lower() for a in result)
        assert any("initialiser" in a.assumption.lower() or "initializer" in a.assumption.lower() for a in result)

    def test_assembly_used(self):
        result = _assumptions_from_fingerprint({"assemblyUsed": True})
        assert any("assembly" in a.assumption.lower() for a in result)

    def test_no_upgrade_model_none(self):
        result = _assumptions_from_fingerprint({"upgradeModel": "none"})
        assert not any("storage" in a.assumption.lower() for a in result)

    def test_erc1363_callback(self):
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-1363"]})
        assert any("callback" in a.assumption.lower() for a in result)


# ── _assumptions_from_attack_surface ───────────────────────────────────────


class TestAssumptionsFromAttackSurface:
    def test_empty(self):
        assert _assumptions_from_attack_surface({}) == []

    def test_timestamp_dependency(self):
        result = _assumptions_from_attack_surface({"timingDeps": [{"pattern": "block.timestamp"}]})
        assert any("timestamp" in a.assumption.lower() for a in result)

    def test_block_number_dependency(self):
        result = _assumptions_from_attack_surface({"timingDeps": [{"pattern": "block.number"}]})
        assert any("block" in a.assumption.lower() for a in result)

    def test_encoding_risk(self):
        result = _assumptions_from_attack_surface({"encodingRisks": [{"pattern": "abi.decode"}]})
        assert any("calldata" in a.assumption.lower() or "abi" in a.assumption.lower() for a in result)

    def test_dependency(self):
        result = _assumptions_from_attack_surface({"dependencies": [{"name": "Chainlink"}]})
        assert any("Chainlink" in a.assumption for a in result)

    def test_async_boundary(self):
        result = _assumptions_from_attack_surface({"asyncBoundaries": [{"pattern": "epoch settlement"}]})
        assert any("epoch" in a.assumption.lower() or "async" in a.assumption.lower() for a in result)

    def test_empty_dependency_name_skipped(self):
        result = _assumptions_from_attack_surface({"dependencies": [{"name": ""}]})
        assert result == []


# ── _assumptions_from_value_flow ───────────────────────────────────────────


class TestAssumptionsFromValueFlow:
    def test_empty(self):
        assert _assumptions_from_value_flow({}) == []

    def test_fee_on_transfer(self):
        result = _assumptions_from_value_flow({"tokenSurface": {"feeOnTransfer": True}})
        assert any("fee" in a.assumption.lower() for a in result)

    def test_rebasing(self):
        result = _assumptions_from_value_flow({"tokenSurface": {"rebasing": True}})
        assert any("rebas" in a.assumption.lower() for a in result)

    def test_native_eth(self):
        result = _assumptions_from_value_flow({"tokenSurface": {"nativeEth": True}})
        assert any("eth" in a.assumption.lower() for a in result)

    def test_sequencer_risk(self):
        result = _assumptions_from_value_flow({"mevExposure": {"sequencerRisk": True}})
        assert any("sequencer" in a.assumption.lower() for a in result)

    def test_slippage_protection(self):
        result = _assumptions_from_value_flow({"mevExposure": {"slippageProtection": "deadline+minOut"}})
        assert any("slippage" in a.assumption.lower() for a in result)


# ── _assumptions_from_actors ───────────────────────────────────────────────


class TestAssumptionsFromActors:
    def test_empty(self):
        assert _assumptions_from_actors({}) == []

    def test_trusted_actor_with_powers(self):
        result = _assumptions_from_actors({"actors": [
            {"name": "Admin", "trustLevel": "admin", "powers": ["setFee", "pause"]}
        ]})
        assert any("Admin" in a.assumption for a in result)
        assert any("acts honestly" in a.assumption.lower() for a in result)

    def test_untrusted_actor_skipped(self):
        result = _assumptions_from_actors({"actors": [
            {"name": "User", "trustLevel": "untrusted", "powers": ["deposit"]}
        ]})
        assert result == []

    def test_signature_auth_model(self):
        result = _assumptions_from_actors({"authModel": "EIP-712 signature"})
        assert any("signature" in a.assumption.lower() for a in result)

    def test_permit_auth_model(self):
        result = _assumptions_from_actors({"authModel": "permit-based"})
        assert any("signature" in a.assumption.lower() or "replay" in a.assumption.lower() for a in result)


# ── _assumptions_from_scope ────────────────────────────────────────────────


class TestAssumptionsFromScope:
    def test_empty(self):
        assert _assumptions_from_scope({}) == []

    def test_multi_chain(self):
        result = _assumptions_from_scope({"chains": [
            {"name": "Ethereum", "chainId": 1},
            {"name": "Polygon", "chainId": 137},
        ]})
        assert any("cross-chain" in a.assumption.lower() for a in result)
        # Also per-chain assumptions
        assert any("Ethereum" in a.assumption or "Polygon" in a.assumption for a in result)

    def test_single_chain(self):
        result = _assumptions_from_scope({"chains": [{"name": "Ethereum", "chainId": 1}]})
        # No cross-chain assumption but still has per-chain
        assert not any("cross-chain" in a.assumption.lower() for a in result)
        assert any("Ethereum" in a.assumption for a in result)


# ── _dedup_assumptions ─────────────────────────────────────────────────────


class TestDedupAssumptions:
    def test_removes_dupes(self):
        a1 = EnvironmentAssumption(assumption="same", enforcedInCode=False, breakageConsequence="x")
        a2 = EnvironmentAssumption(assumption="same", enforcedInCode=True, breakageConsequence="y")
        result = _dedup_assumptions([a1, a2])
        assert len(result) == 1
        assert result[0].enforcedInCode is False  # Keeps first

    def test_empty(self):
        assert _dedup_assumptions([]) == []


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunEnvironmentAudit:
    def test_empty_inputs(self, tmp_path):
        result = run_environment_audit(tmp_path, {}, {}, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.environmentAssumptions == []

    def test_comprehensive(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20", "ERC-4626"], "upgradeModel": "UUPS"}
        surface = {"timingDeps": [{"pattern": "block.timestamp"}]}
        vf = {"tokenSurface": {"nativeEth": True}}
        actors = {"actors": [{"name": "Admin", "trustLevel": "admin", "powers": ["pause"]}]}
        scope = {"chains": [{"name": "Ethereum", "chainId": 1}, {"name": "Arbitrum", "chainId": 42161}]}

        result = run_environment_audit(tmp_path, fp, surface, vf, actors, scope, {}, output_dir=tmp_path)
        assert len(result.environmentAssumptions) >= 5

    def test_preserves_existing(self, tmp_path):
        existing = {"protocol": "TestVault", "notes": "test-note"}
        result = run_environment_audit(tmp_path, {}, {}, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "TestVault"
        assert result.notes == "test-note"

    def test_deduplicates(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path)
        assumptions = [a.assumption for a in result.environmentAssumptions]
        assert len(assumptions) == len(set(assumptions))

    def test_saves_raw(self, tmp_path):
        run_environment_audit(tmp_path, {"ercsDetected": ["ERC-20"]}, {}, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*environment-audit*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["environmentAssumptions"]) >= 1


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_ea_subcommand_exists(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "ea", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_environment_audit_alias(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "environment-audit", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
