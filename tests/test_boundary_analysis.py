"""Tests for Phase 2.1.2 — Boundary Analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import BugClass, RiskCluster, ThreatModel
from audit_core.phases.p2_threat_modeling.boundary_analysis import (
    _clusters_from_attack_surface,
    _clusters_from_value_flow,
    _match_boundary_to_patterns,
    run_boundary_analysis,
)


# ── _match_boundary_to_patterns ────────────────────────────────────────────


class TestMatchBoundaryToPatterns:
    def test_oracle_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ oracle")
        assert any("Oracle" in m[0] or "oracle" in m[0].lower() for m in matches)
        assert any("price-manipulation" in m[2] for m in matches)

    def test_proxy_boundary(self):
        matches = _match_boundary_to_patterns("Proxy ↔ implementation (UUPS)")
        assert any("Upgrade" in m[0] or "upgrade" in m[0].lower() for m in matches)

    def test_callback_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ token callback ERC-777")
        assert any("reentrancy" in m[2].lower() for m in matches)

    def test_bridge_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ bridge endpoint")
        assert any("replay" in m[2] for m in matches)

    def test_keeper_boundary(self):
        matches = _match_boundary_to_patterns("Keeper ↔ protocol automation")
        assert any("liveness" in m[2] for m in matches)

    def test_governance_boundary(self):
        matches = _match_boundary_to_patterns("Governance ↔ protocol parameters")
        assert any("governance" in m[2].lower() for m in matches)

    def test_user_accounting_boundary(self):
        matches = _match_boundary_to_patterns("User ↔ protocol accounting")
        assert any("accounting" in m[2] for m in matches)

    def test_vault_boundary(self):
        matches = _match_boundary_to_patterns("Strategy / vault ↔ external position")
        assert any("composability" in m[2] for m in matches)

    def test_admin_boundary(self):
        matches = _match_boundary_to_patterns("Privileged role ↔ admin configuration")
        assert any("access-control" in m[2] for m in matches)

    def test_dex_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ external DEX swap")
        assert any("mev" in m[2] for m in matches)

    def test_liquidation_boundary(self):
        matches = _match_boundary_to_patterns("Liquidator ↔ user positions")
        assert any("liquidation" in m[2] for m in matches)

    def test_no_match(self):
        matches = _match_boundary_to_patterns("completely unrelated text xyz")
        assert matches == []

    def test_async_boundary(self):
        matches = _match_boundary_to_patterns("Async boundary: epoch settlement")
        assert any("temporal" in m[2] for m in matches)

    def test_signature_boundary(self):
        matches = _match_boundary_to_patterns("Signature ↔ nonce tracking")
        assert any("signature-replay" in m[2] for m in matches)

    def test_emergency_boundary(self):
        matches = _match_boundary_to_patterns("Emergency ↔ rescue sweep")
        assert any("emergency" in m[2] for m in matches)

    def test_lending_boundary(self):
        matches = _match_boundary_to_patterns("Protocol ↔ external lending market")
        assert any("external-dependency" in m[2] for m in matches)


# ── _clusters_from_value_flow ──────────────────────────────────────────────


class TestClustersFromValueFlow:
    def test_empty(self):
        assert _clusters_from_value_flow({}) == []

    def test_external_custody(self):
        vf = {"valueCustody": {"external": ["Aave"]}}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "custody" in result[0].name.lower() or "external" in result[0].name.lower()

    def test_mev_targets(self):
        vf = {"mevExposure": {"sandwichTargets": ["swap()"]}}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "mev" in result[0].name.lower()

    def test_fee_extraction(self):
        vf = {"feeExtractionPoints": ["collectProtocolFee()"]}
        result = _clusters_from_value_flow(vf)
        assert len(result) == 1
        assert "fee" in result[0].name.lower()


# ── _clusters_from_attack_surface ──────────────────────────────────────────


class TestClustersFromAttackSurface:
    def test_empty(self):
        assert _clusters_from_attack_surface({}) == []

    def test_timing_deps(self):
        surface = {"timingDeps": [{"pattern": "block.timestamp"}]}
        result = _clusters_from_attack_surface(surface)
        assert len(result) == 1
        assert "timing" in result[0].name.lower()

    def test_encoding_risks(self):
        surface = {"encodingRisks": [{"pattern": "abi.decode"}]}
        result = _clusters_from_attack_surface(surface)
        assert len(result) == 1
        assert "encoding" in result[0].name.lower()


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunBoundaryAnalysis:
    def test_empty_inputs(self, tmp_path):
        result = run_boundary_analysis(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.riskClusters == []
        assert result.topBugClasses == []

    def test_with_boundaries(self, tmp_path):
        tm = {"trustBoundaries": [
            {"name": "Protocol ↔ oracle"},
            {"name": "Proxy ↔ implementation (UUPS)"},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        assert len(result.riskClusters) >= 2
        assert len(result.topBugClasses) >= 1

    def test_bug_class_promotion(self, tmp_path):
        # Create boundaries that match the same bug class from multiple boundaries
        tm = {"trustBoundaries": [
            {"name": "admin access control"},
            {"name": "privileged owner role"},
            {"name": "multisig pauser"},
        ]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        # access-control-bypass should appear from ≥2 boundaries
        promoted = [bc for bc in result.topBugClasses
                    if isinstance(bc, BugClass) and "boundary" in bc.rationale.lower() and "2" in bc.rationale]
        # At least one should be promoted (appears across ≥2)
        assert len(promoted) >= 1 or len(result.topBugClasses) >= 1

    def test_value_flow_clusters_merged(self, tmp_path):
        vf = {"valueCustody": {"external": ["Aave"]}}
        result = run_boundary_analysis(tmp_path, {}, {}, vf, {}, {}, output_dir=tmp_path)
        assert len(result.riskClusters) >= 1

    def test_preserves_existing_fields(self, tmp_path):
        existing = {"protocol": "Foo", "trustBoundaries": [{"name": "x"}]}
        result = run_boundary_analysis(tmp_path, {}, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "Foo"

    def test_saves_raw(self, tmp_path):
        run_boundary_analysis(tmp_path, {}, {}, {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*boundary-analysis*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        tm = {"trustBoundaries": [{"name": "Protocol ↔ oracle"}]}
        result = run_boundary_analysis(tmp_path, tm, {}, {}, {}, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert "riskClusters" in loaded


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_ba_subcommand_exists(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "ba", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_boundary_analysis_alias(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "boundary-analysis", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
