"""Tests for Phase 2.1.1 — Trust Boundary Identification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import ThreatModel, TrustBoundary
from audit_core.phases.p2_threat_modeling.trust_boundaries import (
    _boundaries_from_actors,
    _boundaries_from_attack_surface,
    _boundaries_from_fingerprint,
    _dedup_boundaries,
    run_trust_boundaries,
)


# ── helpers ─────────────────────────────────────────────────────────────────

def _actors(actors_list=None, trust_boundaries=None, auth_model=""):
    return {
        "actors": actors_list or [],
        "trustBoundaries": trust_boundaries or [],
        "authModel": auth_model,
    }


def _fingerprint(upgrade="", composition="", ercs=None):
    return {
        "upgradeModel": upgrade,
        "compositionModel": composition,
        "ercsDetected": ercs or [],
    }


def _attack_surface(deps=None, async_boundaries=None):
    return {
        "dependencies": deps or [],
        "asyncBoundaries": async_boundaries or [],
    }


# ── _boundaries_from_actors ────────────────────────────────────────────────


class TestBoundariesFromActors:
    def test_empty_actors(self):
        assert _boundaries_from_actors({}) == []

    def test_explicit_trust_boundaries(self):
        result = _boundaries_from_actors(_actors(trust_boundaries=["user↔vault", "admin↔config"]))
        assert len(result) == 2
        assert result[0].name == "user↔vault"
        assert result[0].riskLevel == "medium"

    def test_actor_with_owner_role(self):
        result = _boundaries_from_actors(_actors(actors_list=[
            {"name": "owner", "trustLevel": "admin", "powers": ["setFee"]}
        ]))
        assert any("role" in b.name.lower() or "config" in b.name.lower() for b in result)

    def test_actor_with_oracle_role(self):
        result = _boundaries_from_actors(_actors(actors_list=[
            {"name": "oracle", "trustLevel": "untrusted", "powers": ["updatePrice"]}
        ]))
        assert any("oracle" in b.name.lower() for b in result)
        # Untrusted → high risk
        oracle_b = [b for b in result if "oracle" in b.name.lower()][0]
        assert oracle_b.riskLevel == "high"

    def test_instant_actor_gets_high_risk(self):
        result = _boundaries_from_actors(_actors(actors_list=[
            {"name": "admin", "trustLevel": "trusted", "instant": True, "powers": []}
        ]))
        admin_b = [b for b in result if "role" in b.name.lower() or "config" in b.name.lower()]
        assert admin_b
        assert admin_b[0].riskLevel == "high"

    def test_auth_model_creates_boundary(self):
        result = _boundaries_from_actors(_actors(auth_model="msg.sender + allowance"))
        assert any("user" in b.name.lower() or "accounting" in b.name.lower() for b in result)

    def test_all_actor_keys_match(self):
        actors_list = [{"name": k, "trustLevel": "trusted", "powers": []} for k in
                       ("owner", "admin", "governance", "keeper", "relayer",
                        "oracle", "multisig", "timelock", "proxy_admin",
                        "pauser", "minter", "liquidator")]
        result = _boundaries_from_actors(_actors(actors_list=actors_list))
        assert len(result) >= 12  # One per actor

    def test_unknown_actor_no_boundary(self):
        result = _boundaries_from_actors(_actors(actors_list=[
            {"name": "randomUser", "trustLevel": "external", "powers": []}
        ]))
        # Only the auth model boundary if present, no actor-template match
        assert all("randomUser" not in b.validation for b in result if b.validation)


# ── _boundaries_from_fingerprint ───────────────────────────────────────────


class TestBoundariesFromFingerprint:
    def test_empty_fingerprint(self):
        assert _boundaries_from_fingerprint({}) == []

    def test_uups_upgrade(self):
        result = _boundaries_from_fingerprint(_fingerprint(upgrade="UUPS"))
        assert any("uups" in b.name.lower() for b in result)

    def test_transparent_upgrade(self):
        result = _boundaries_from_fingerprint(_fingerprint(upgrade="transparent proxy"))
        assert any("transparent" in b.name.lower() for b in result)

    def test_diamond_upgrade(self):
        result = _boundaries_from_fingerprint(_fingerprint(upgrade="diamond"))
        assert any("diamond" in b.name.lower() for b in result)

    def test_beacon_upgrade(self):
        result = _boundaries_from_fingerprint(_fingerprint(upgrade="beacon proxy"))
        assert any("beacon" in b.name.lower() for b in result)

    def test_vault_composition(self):
        result = _boundaries_from_fingerprint(_fingerprint(composition="vault strategy"))
        assert any("vault" in b.name.lower() or "strategy" in b.name.lower() for b in result)

    def test_router_composition(self):
        result = _boundaries_from_fingerprint(_fingerprint(composition="router"))
        assert any("router" in b.name.lower() for b in result)

    def test_bridge_composition(self):
        result = _boundaries_from_fingerprint(_fingerprint(composition="bridge endpoint"))
        assert any("bridge" in b.name.lower() for b in result)

    def test_erc4626(self):
        result = _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-4626"]))
        assert any("vault" in b.name.lower() or "asset" in b.name.lower() for b in result)

    def test_erc777_callback(self):
        result = _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-777"]))
        assert any("callback" in b.name.lower() for b in result)

    def test_erc1363_callback(self):
        result = _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-1363"]))
        assert any("callback" in b.name.lower() for b in result)

    def test_erc721_callback(self):
        result = _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-721"]))
        assert any("callback" in b.name.lower() for b in result)
        assert any("onERC721Received" in b.crossingData for b in result)

    def test_erc1155_callback(self):
        result = _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-1155"]))
        assert any("callback" in b.name.lower() for b in result)
        assert any("onERC1155Received" in b.crossingData for b in result)


# ── _boundaries_from_attack_surface ────────────────────────────────────────


class TestBoundariesFromAttackSurface:
    def test_empty(self):
        assert _boundaries_from_attack_surface({}) == []

    def test_dependency_creates_boundary(self):
        deps = [{"name": "Chainlink", "type": "oracle", "bugFamilies": ["stale price"]}]
        result = _boundaries_from_attack_surface(_attack_surface(deps=deps))
        assert len(result) == 1
        assert "Chainlink" in result[0].name

    def test_async_boundary(self):
        ab = [{"pattern": "epoch settlement"}]
        result = _boundaries_from_attack_surface(_attack_surface(async_boundaries=ab))
        assert len(result) == 1
        assert "epoch settlement" in result[0].name

    def test_multiple_dependencies(self):
        deps = [
            {"name": "Aave", "type": "lending", "bugFamilies": []},
            {"name": "Uniswap", "type": "dex", "bugFamilies": []},
        ]
        result = _boundaries_from_attack_surface(_attack_surface(deps=deps))
        assert len(result) == 2


# ── _dedup_boundaries ──────────────────────────────────────────────────────


class TestDedupBoundaries:
    def test_removes_duplicates(self):
        boundaries = [
            TrustBoundary(name="a", crossingData="x"),
            TrustBoundary(name="a", crossingData="y"),
            TrustBoundary(name="b", crossingData="z"),
        ]
        result = _dedup_boundaries(boundaries)
        assert len(result) == 2
        assert result[0].crossingData == "x"  # Keeps first

    def test_empty(self):
        assert _dedup_boundaries([]) == []


# ── orchestrator ────────────────────────────────────────────────────────────


class TestRunTrustBoundaries:
    def test_empty_inputs(self, tmp_path):
        result = run_trust_boundaries(tmp_path, {}, {}, {}, {}, output_dir=tmp_path)
        assert isinstance(result, ThreatModel)
        assert result.trustBoundaries == []

    def test_actors_and_fingerprint(self, tmp_path):
        actors = _actors(
            actors_list=[{"name": "owner", "trustLevel": "admin", "powers": ["setFee"]}],
            auth_model="msg.sender",
        )
        fp = _fingerprint(upgrade="UUPS", ercs=["ERC-4626"])
        result = run_trust_boundaries(tmp_path, actors, fp, {}, {}, output_dir=tmp_path)
        assert len(result.trustBoundaries) >= 3

    def test_preserves_existing_fields(self, tmp_path):
        existing = {"protocol": "TestProtocol", "notes": "some notes"}
        result = run_trust_boundaries(tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.protocol == "TestProtocol"
        assert result.notes == "some notes"

    def test_deduplicates(self, tmp_path):
        actors = _actors(
            actors_list=[
                {"name": "owner", "trustLevel": "admin", "powers": []},
                {"name": "owner_2", "trustLevel": "admin", "powers": []},
            ]
        )
        result = run_trust_boundaries(tmp_path, actors, {}, {}, {}, output_dir=tmp_path)
        names = [b.name for b in result.trustBoundaries]
        assert len(names) == len(set(names))

    def test_saves_raw(self, tmp_path):
        run_trust_boundaries(tmp_path, _actors(auth_model="x"), {}, {}, {}, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*trust-boundaries*"))
        assert len(files) == 1

    def test_to_dict_roundtrip(self, tmp_path):
        actors = _actors(actors_list=[{"name": "oracle", "trustLevel": "untrusted", "powers": []}])
        result = run_trust_boundaries(tmp_path, actors, {}, {}, {}, output_dir=tmp_path)
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["trustBoundaries"]) > 0


# ── CLI ────────────────────────────────────────────────────────────────────


class TestCLI:
    def test_tb_subcommand_exists(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "tb", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_trust_boundaries_alias(self):
        import sys
        from unittest.mock import patch
        from audit_core.cli import main

        with patch.object(sys, "argv", ["audit-core", "trust-boundaries", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
