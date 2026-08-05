"""Tests for Phase 2.1.1 — Trust Boundary Identification."""

from __future__ import annotations

import json

import pytest

from audit_core.models import ThreatModel, TrustBoundary
from audit_core.phases.p2_threat_modeling.trust_boundaries import (
    _boundaries_from_actors,
    _boundaries_from_attack_surface,
    _boundaries_from_chain_checks,
    _boundaries_from_fingerprint,
    _boundaries_from_soroban_patterns,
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


def _soroban_fingerprint(
    upgrade="",
    composition="",
    ercs=None,
    unusual=None,
    storage=None,
    panic=0,
    unwrap=0,
):
    # NB: no "framework" key — framework lives on Environment, not Fingerprint;
    # the Soroban path is driven by environment={"framework": "soroban"}. (#962)
    return {
        "upgradeModel": upgrade,
        "compositionModel": composition,
        "ercsDetected": ercs or [],
        "unusualPatterns": unusual or [],
        "storagePatterns": storage or {},
        "panicCount": panic,
        "unwrapCount": unwrap,
    }


_SOROBAN_ENV = {"framework": "soroban"}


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

    def test_proxy_admin_maps_to_proxy_boundary(self):
        # #1005: "ProxyAdmin" / "Proxy Admin" must map to the proxy boundary,
        # not the generic admin one (most-specific key wins).
        for nm in ("ProxyAdmin", "Proxy Admin", "proxy_admin"):
            result = _boundaries_from_actors({"actors": [{"name": nm}]})
            assert any("Proxy" in b.name for b in result), nm
            assert not any("configuration" in b.name.lower() for b in result), nm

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

    def test_erc721_and_erc1155_distinct_boundaries(self):
        # #1004: ERC-721 and ERC-1155 must not share a boundary name, else
        # dedup drops the 1155 crossingData/assumptions.
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _dedup_boundaries,
        )
        result = _dedup_boundaries(
            _boundaries_from_fingerprint(_fingerprint(ercs=["ERC-721", "ERC-1155"]))
        )
        cb = [b for b in result if "callback" in b.name.lower()]
        names = {b.name for b in cb}
        assert len(names) == 2
        assert any("onERC721Received" in b.crossingData for b in cb)
        assert any("onERC1155Received" in b.crossingData for b in cb)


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
    def test_collapses_duplicate_names(self):
        # Was "keeps first and discards the rest"; a collision now merges so the
        # later entry's crossingData survives instead of being thrown away. (#2533)
        boundaries = [
            TrustBoundary(name="a", crossingData="x"),
            TrustBoundary(name="a", crossingData="y"),
            TrustBoundary(name="b", crossingData="z"),
        ]
        result = _dedup_boundaries(boundaries)
        assert len(result) == 2
        assert result[0].name == "a"
        assert result[0].crossingData == "x; y"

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


# ── Soroban boundaries ─────────────────────────────────────────────────────


class TestBoundariesFromSorobanPatterns:
    def test_empty_inputs(self):
        result = _boundaries_from_soroban_patterns({}, {}, {})
        assert result == []

    def test_cross_contract_invoke_from_value_flows(self):
        attack_surface = {"valueFlows": [{"mechanism": "invoke_contract"}]}
        result = _boundaries_from_soroban_patterns({}, {}, attack_surface)
        assert any("cross-contract" in b.name.lower() for b in result)

    def test_cross_contract_invoke_from_unusual_patterns(self):
        fp = {"unusualPatterns": ["invoke_contract detected in 3 files"]}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        assert any("invoke" in b.name.lower() for b in result)

    def test_ledger_storage_temporary(self):
        fp = {"storagePatterns": {"temporary": 5}}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        ttl_b = [b for b in result if "ttl" in b.name.lower() or "storage" in b.name.lower()]
        assert ttl_b
        assert ttl_b[0].riskLevel == "high"

    def test_ledger_storage_persistent_no_ttl(self):
        fp = {"storagePatterns": {"persistent": 3}, "unusualPatterns": []}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        ttl_b = [b for b in result if "ttl" in b.name.lower() or "storage" in b.name.lower()]
        assert ttl_b
        assert any("not extended" in a for a in ttl_b[0].assumptions)

    def test_ledger_storage_persistent_with_ttl(self):
        fp = {"storagePatterns": {"persistent": 3}, "unusualPatterns": ["extend_ttl in 2 files"]}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        ttl_b = [b for b in result if "ttl" in b.name.lower() or "storage" in b.name.lower()]
        assert ttl_b
        assert ttl_b[0].riskLevel == "medium"

    def test_panic_unwrap_dos(self):
        fp = {"panicCount": 3, "unwrapCount": 4}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        panic_b = [b for b in result if "panic" in b.name.lower() or "dos" in b.name.lower()]
        assert panic_b
        assert "7" in panic_b[0].crossingData
        assert panic_b[0].riskLevel == "high"

    def test_panic_low_count(self):
        fp = {"panicCount": 1, "unwrapCount": 1}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        panic_b = [b for b in result if "panic" in b.name.lower()]
        assert panic_b
        assert panic_b[0].riskLevel == "medium"

    def test_missing_require_auth(self):
        actors = {
            "authModel": "require_auth",
            "missingAuthFunctions": ["deposit", "withdraw", "set_admin"],
        }
        result = _boundaries_from_soroban_patterns({}, actors, {})
        auth_b = [b for b in result if "require_auth" in b.name.lower() or "missing" in b.name.lower()]
        assert auth_b
        assert auth_b[0].riskLevel == "high"
        assert "3" in auth_b[0].crossingData

    def test_no_missing_auth_no_boundary(self):
        actors = {"authModel": "require_auth", "missingAuthFunctions": []}
        result = _boundaries_from_soroban_patterns({}, actors, {})
        auth_b = [b for b in result if "missing" in b.name.lower()]
        assert not auth_b

    def test_sep41_token_boundary(self):
        fp = {"ercsDetected": ["SEP-41"]}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        assert any("sep-41" in b.name.lower() for b in result)

    def test_sep10_auth_boundary(self):
        fp = {"ercsDetected": ["SEP-10"]}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        assert any("sep-10" in b.name.lower() for b in result)

    def test_resource_limits(self):
        fp = {"unusualPatterns": ["resource budget exceeded in test"]}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        assert any("resource" in b.name.lower() for b in result)


class TestSorobanOrchestrator:
    def test_soroban_skips_chain_checks(self, tmp_path):
        """Soroban path should not produce EVM-specific boundaries."""
        fp = _soroban_fingerprint(
            unusual=["invoke_contract in 2 files"],
            storage={"persistent": 3, "temporary": 1},
            panic=2,
        )
        actors = _actors(auth_model="require_auth")
        result = run_trust_boundaries(
            tmp_path, actors, fp, {}, {},
            environment=_SOROBAN_ENV, output_dir=tmp_path,
        )
        names = [b.name for b in result.trustBoundaries]
        # Should NOT contain EVM-specific boundaries
        assert not any("push0" in n.lower() for n in names)
        assert not any("eip-1153" in n.lower() or "transient" in n.lower() for n in names)
        assert not any("create2" in n.lower() or "metamorphic" in n.lower() for n in names)
        # Should contain Soroban boundaries
        assert any("invoke" in n.lower() or "cross-contract" in n.lower() for n in names)
        assert any("ttl" in n.lower() or "storage" in n.lower() for n in names)

    def test_soroban_wasm_upgrade_boundary(self, tmp_path):
        fp = _soroban_fingerprint(upgrade="wasm update_current_contract_wasm")
        result = run_trust_boundaries(
            tmp_path, {}, fp, {}, {},
            environment=_SOROBAN_ENV, output_dir=tmp_path,
        )
        assert any("wasm" in b.name.lower() for b in result.trustBoundaries)

    def test_solidity_still_uses_chain_checks(self, tmp_path):
        """Non-Soroban path should use EVM chain checks."""
        fp = {
            "upgradeModel": "UUPS",
            "chainChecks": {"push0Risk": True},
        }
        result = run_trust_boundaries(tmp_path, {}, fp, {}, {}, output_dir=tmp_path)
        names = [b.name for b in result.trustBoundaries]
        assert any("push0" in n.lower() or "evm" in n.lower() for n in names)

    def test_soroban_full_profile(self, tmp_path):
        fp = _soroban_fingerprint(
            upgrade="wasm",
            composition="bridge endpoint",
            ercs=["SEP-41"],
            unusual=["invoke_contract detected", "extend_ttl in 3 files"],
            storage={"persistent": 5, "temporary": 2, "instance": 1},
            panic=3,
            unwrap=8,
        )
        actors = _actors(
            actors_list=[{"name": "admin", "trustLevel": "trusted", "powers": ["upgrade"]}],
            auth_model="require_auth",
        )
        attack_surface = _attack_surface(
            deps=[{"name": "soroban-sdk", "type": "framework", "bugFamilies": []}],
        )
        result = run_trust_boundaries(
            tmp_path, actors, fp, attack_surface, {},
            environment=_SOROBAN_ENV, output_dir=tmp_path,
        )
        assert len(result.trustBoundaries) >= 5
        names = [b.name for b in result.trustBoundaries]
        assert any("wasm" in n.lower() for n in names)
        assert any("bridge" in n.lower() for n in names)
        assert any("sep-41" in n.lower() for n in names)
        assert any("invoke" in n.lower() or "cross-contract" in n.lower() for n in names)
        assert any("panic" in n.lower() or "dos" in n.lower() for n in names)

    def test_framework_read_from_environment(self, tmp_path):
        # #962: framework lives on Environment, not Fingerprint. A Soroban
        # fingerprint with NO framework key must still take the Soroban path
        # when environment supplies the framework.
        fp = _soroban_fingerprint(unusual=["invoke_contract in 2 files"], panic=2)
        result = run_trust_boundaries(
            tmp_path, {}, fp, {}, {},
            environment={"framework": "soroban"}, output_dir=tmp_path,
        )
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("invoke" in n or "cross-contract" in n for n in names)
        assert not any("push0" in n for n in names)

    def test_no_environment_no_framework_uses_chain_checks(self, tmp_path):
        # The production failure #962 fixes: without environment (and with no
        # framework on the fingerprint), a Rust fingerprint fell through to the
        # EVM chain-check path. Confirm that path is what runs when framework
        # is genuinely absent.
        fp = {"chainChecks": {"push0Risk": True}}
        result = run_trust_boundaries(tmp_path, {}, fp, {}, {}, output_dir=tmp_path)
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("push0" in n or "evm" in n for n in names)

    def test_environment_framework_case_insensitive(self, tmp_path):
        # Substring/lowercase match, consistent with the P1 tool dispatchers.
        fp = _soroban_fingerprint(unusual=["invoke_contract in 1 file"])
        result = run_trust_boundaries(
            tmp_path, {}, fp, {}, {},
            environment={"framework": "Soroban-SDK"}, output_dir=tmp_path,
        )
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("invoke" in n or "cross-contract" in n for n in names)

    def test_fingerprint_framework_fallback(self, tmp_path):
        # Back-compat: if environment is absent but a caller still put framework
        # on the fingerprint, it is honoured as a fallback.
        fp = {**_soroban_fingerprint(unusual=["invoke_contract"]),
              "framework": "soroban"}
        result = run_trust_boundaries(tmp_path, {}, fp, {}, {}, output_dir=tmp_path)
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("invoke" in n or "cross-contract" in n for n in names)

    def test_chain_checks_read_from_environment(self, tmp_path):
        # #1268: chainChecks lives on environment.json (Environment model), not
        # the Fingerprint. A fingerprint with NO chainChecks must still produce
        # the push0 boundary when environment supplies chainChecks — otherwise the
        # chain-check boundaries never fire in a real pipeline.
        fp: dict = {}  # fingerprint.json carries no chainChecks
        result = run_trust_boundaries(
            tmp_path, {}, fp, {}, {},
            environment={"chainChecks": {"push0Risk": True}}, output_dir=tmp_path,
        )
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("push0" in n or "evm" in n for n in names)


# ── #1842: null-handling on foreign / malformed JSON ────────────────────────


class TestNullHandling:
    """``.get(k, default)`` returns the default only when the key is *absent*;
    an explicit ``"key": null`` returns None. The Soroban / chain-check paths
    used present-but-null values directly (``.lower()``, ``> 0``, ``len()``),
    crashing where the actors path guards the same shape. Guard them. (#1842)
    """

    # authModel (:318) — mirrors the actors-path guard
    def test_soroban_authmodel_null_does_not_crash(self):
        result = _boundaries_from_soroban_patterns({}, {"authModel": None}, {})
        assert isinstance(result, list)

    def test_soroban_authmodel_null_skips_require_auth_branch(self):
        # A null authModel must be treated like an absent one: the require_auth
        # boundary does not fire even when missingAuthFunctions is populated.
        result = _boundaries_from_soroban_patterns(
            {}, {"authModel": None, "missingAuthFunctions": ["deposit"]}, {},
        )
        assert not any("require_auth" in b.name.lower() for b in result)

    # storagePatterns temporary / persistent (:288-289) and null container
    def test_soroban_storage_values_null_does_not_crash(self):
        fp = {"storagePatterns": {"temporary": None, "persistent": None}}
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        # null counts behave like zero → no TTL boundary, no `None > 0` crash
        assert not any(
            "ttl" in b.name.lower() or "storage" in b.name.lower() for b in result
        )

    def test_soroban_storage_container_null_does_not_crash(self):
        # The whole storagePatterns object is null.
        result = _boundaries_from_soroban_patterns({"storagePatterns": None}, {}, {})
        assert isinstance(result, list)

    def test_soroban_storage_temporary_null_persistent_real(self):
        # temporary null but persistent a real count → TTL boundary still fires.
        fp = {
            "storagePatterns": {"temporary": None, "persistent": 3},
            "unusualPatterns": [],
        }
        result = _boundaries_from_soroban_patterns(fp, {}, {})
        assert any(
            "ttl" in b.name.lower() or "storage" in b.name.lower() for b in result
        )

    # targetChains (:200) — len(None) guard
    def test_chain_checks_target_chains_null_does_not_crash(self):
        result = _boundaries_from_chain_checks(
            {}, {"chainChecks": {"push0Risk": True, "targetChains": None}},
        )
        # push0 boundary still fires, no multi-chain boundary, no len(None) crash
        assert any("push0" in b.crossingData.lower() for b in result)
        assert not any("multi-chain" in b.name.lower() for b in result)

    def test_chain_checks_target_chains_null_via_orchestrator(self, tmp_path):
        fp = {"chainChecks": {"push0Risk": True, "targetChains": None}}
        result = run_trust_boundaries(tmp_path, {}, fp, {}, {}, output_dir=tmp_path)
        names = [b.name.lower() for b in result.trustBoundaries]
        assert any("push0" in n or "evm" in n for n in names)
        assert not any("multi-chain" in n for n in names)

    def test_soroban_orchestrator_all_null_shapes(self, tmp_path):
        # End-to-end: a foreign Soroban artifact with every named field null must
        # not crash the orchestrator.
        fp = {
            "storagePatterns": None,
            "unusualPatterns": [],
            "panicCount": 0,
            "unwrapCount": 0,
        }
        actors = {"authModel": None, "missingAuthFunctions": None}
        result = run_trust_boundaries(
            tmp_path, actors, fp, {}, {},
            environment={"framework": "soroban"}, output_dir=tmp_path,
        )
        assert isinstance(result, ThreatModel)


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


# ── #1268: p1 producers → p2 boundaries (previously-dead Soroban path) ────────

class TestSorobanP1ToP2Integration:
    """The five p1 Soroban signals (storagePatterns / panicCount / unwrapCount /
    missingAuthFunctions / valueFlows) were never produced, so the Soroban trust
    boundaries could never fire. Drive the real p1 producers on a Soroban fixture
    and assert the corresponding boundaries now fire; an EVM target stays quiet.
    """

    _SOROBAN_LIB = (
        "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
        "#[contract]\n"
        "pub struct Vault;\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn init(env: Env, admin: Address) {\n"
        "        env.storage().instance().set(&admin, &0i128);\n"
        "    }\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        let bal: i128 = env.storage().persistent().get(&from).unwrap();\n"
        "        env.storage().persistent().set(&from, &(bal + amount));\n"
        "        env.storage().temporary().set(&from, &amount);\n"
        "    }\n"
        "    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {\n"
        "        from.require_auth();\n"
        "        let client = token::Client::new(&env, &to);\n"
        "        client.transfer(&from, &to, &amount);\n"
        "        if amount < 0 { panic!(\"neg\"); }\n"
        "    }\n"
        "}\n"
    )

    def _run_p1(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.control_plane_scan import (
            run_control_plane_scan,
        )
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            run_fingerprinting_questions,
        )
        from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

        src = tmp_path / "contracts" / "vault" / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(self._SOROBAN_LIB)

        env = {"framework": "soroban"}
        fp = run_surface_scan(tmp_path, {}, env, skip_tools=True).to_dict()
        fp["framework"] = "soroban"  # framework lives on environment.json
        actors = run_control_plane_scan(
            tmp_path, {}, fp, env, skip_tools=True,
        ).to_dict()
        attack = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint=fp, actors=actors, value_flow={},
        ).to_dict()
        return fp, actors, attack, env

    def test_soroban_boundaries_fire_from_real_p1(self, tmp_path):
        fp, actors, attack, env = self._run_p1(tmp_path)

        # p1 populated the previously-phantom fields
        assert fp["storagePatterns"].get("persistent", 0) > 0
        assert fp["panicCount"] + fp["unwrapCount"] > 0
        assert actors["missingAuthFunctions"]
        assert any(
            "invoke" in vf["mechanism"] for vf in attack["valueFlows"]
        )

        tm = run_trust_boundaries(tmp_path, actors, fp, attack, {}, environment=env)
        names = {b.name for b in tm.trustBoundaries}
        assert "Ledger storage to TTL expiry" in names
        assert "User input to panic/unwrap DoS" in names
        assert "Public function without require_auth" in names
        assert "Cross-contract invoke boundary" in names

    def test_evm_target_stays_quiet(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Vault { function f() external {} }\n"
        )
        from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan
        fp = run_surface_scan(tmp_path, {}, {"framework": "foundry"}, skip_tools=True).to_dict()
        assert fp["storagePatterns"] == {}
        assert fp["panicCount"] == 0 and fp["unwrapCount"] == 0

        tm = run_trust_boundaries(
            tmp_path, {"authModel": "onlyOwner"}, fp, {}, {},
            environment={"framework": "foundry"},
        )
        names = {b.name for b in tm.trustBoundaries}
        assert not any(
            n in names for n in (
                "Ledger storage to TTL expiry",
                "User input to panic/unwrap DoS",
                "Public function without require_auth",
                "Cross-contract invoke boundary",
            )
        )


# ── #2499 / #2533: preserve-tuple and name-collision merge ──────────────────


class TestPreservesExternalStateDependencies:
    """2.1.3 (environment-audit) is the only producer of
    ``externalStateDependencies``. 2.1.1's preserve tuple omitted the key, so a
    targeted re-run of trust-boundaries after environment-audit re-emitted the
    dataclass default [] and the call sites' ``existing.copy(); update(to_dict())``
    merge wiped the oracle-manipulation surface off threat-model.json. (#2499)
    """

    _EXT_DEPS = [
        {
            "contract": "PriceOracle",
            "dependency": "oracle.latestAnswer()",
            "manipulable": True,
            "validated": False,
        },
    ]

    def test_preserved_on_the_returned_model(self, tmp_path):
        existing = {"protocol": "MyProto", "externalStateDependencies": self._EXT_DEPS}
        result = run_trust_boundaries(
            tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        assert result.externalStateDependencies == self._EXT_DEPS

    def test_survives_the_call_site_merge(self, tmp_path):
        # The exact read-modify-write the CLI and MCP wrappers perform: an empty
        # default in to_dict() is what clobbered 2.1.3's array.
        existing = {"externalStateDependencies": self._EXT_DEPS}
        result = run_trust_boundaries(
            tmp_path, {}, {}, {}, existing, output_dir=tmp_path)
        out = existing.copy()
        out.update(result.to_dict())
        assert out["externalStateDependencies"] == self._EXT_DEPS

    def test_absent_stays_empty(self, tmp_path):
        # Nothing upstream produced it → still the honest empty default, not a guess.
        result = run_trust_boundaries(tmp_path, {}, {}, {}, {"protocol": "P"},
                                      output_dir=tmp_path)
        assert result.externalStateDependencies == []


class TestBoundaryNameCollisionMerge:
    """``_ACTOR_BOUNDARY_TEMPLATES`` maps owner and admin onto the same boundary
    name, and actors.json is emitted sorted by name — so first-wins dedup dropped
    a later instant ``owner`` (high) behind an earlier ``admin`` (medium),
    downgrading the risk and erasing the owner's actor attribution. (#2533)
    """

    def test_higher_risk_actor_survives_the_collision(self, tmp_path):
        actors = _actors(actors_list=[
            {"name": "admin", "trustLevel": "trusted", "instant": False},
            {"name": "owner", "trustLevel": "trusted", "instant": True},
        ])
        result = run_trust_boundaries(tmp_path, actors, {}, {}, {}, output_dir=tmp_path)
        priv = [b for b in result.trustBoundaries
                if b.name == "Privileged role to configuration"]
        assert len(priv) == 1
        assert priv[0].riskLevel == "high"
        assert "admin" in priv[0].validation
        assert "owner" in priv[0].validation

    def test_crossing_data_and_assumptions_union(self):
        merged = _dedup_boundaries([
            TrustBoundary(name="B", crossingData="admin controls state",
                          validation="Actor: admin", assumptions=["a1"],
                          riskLevel="medium"),
            TrustBoundary(name="B", crossingData="owner sets params",
                          validation="Actor: owner", assumptions=["a1", "a2"],
                          riskLevel="high"),
        ])
        assert len(merged) == 1
        assert merged[0].crossingData == "admin controls state; owner sets params"
        assert merged[0].assumptions == ["a1", "a2"]  # union, no repeats
        assert merged[0].riskLevel == "high"

    def test_lower_risk_does_not_downgrade(self):
        merged = _dedup_boundaries([
            TrustBoundary(name="B", riskLevel="high"),
            TrustBoundary(name="B", riskLevel="medium"),
        ])
        assert merged[0].riskLevel == "high"

    def test_inputs_are_not_mutated(self):
        first = TrustBoundary(name="B", crossingData="x", assumptions=["a1"],
                              riskLevel="medium")
        second = TrustBoundary(name="B", crossingData="y", assumptions=["a2"],
                               riskLevel="high")
        _dedup_boundaries([first, second])
        assert first.crossingData == "x"
        assert first.assumptions == ["a1"]
        assert first.riskLevel == "medium"


def test_explicit_null_list_fields_do_not_crash() -> None:
    # #1842 hardened scalar nulls; the list-valued fields were left bare and an
    # explicit JSON null (from a pack-bridge / foreign artifact) crashed the
    # whole phase. Each mapper must tolerate present-but-null lists.
    _boundaries_from_actors({"actors": None, "trustBoundaries": None})
    _boundaries_from_fingerprint(
        {"ercsDetected": None, "unusualPatterns": None,
         "structuralFingerprints": None})
    _boundaries_from_attack_surface(
        {"dependencies": None, "asyncBoundaries": None, "valueFlows": None})


# ── a devDependency is not a runtime trust boundary (#3313) ────────────────

class TestDependencyBoundariesNeedEvidence:
    def test_bare_npm_devdependencies_are_not_boundaries(self):
        """One boundary per package.json entry turned 8 real boundaries into 53,
        and every consumer inherited the noise: the attack-tree enumeration
        produced 45 scenarios named "Exploit boundary: Protocol to eslint"."""
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _boundaries_from_attack_surface,
        )
        asf = {"dependencies": [
            {"name": "eslint", "type": "npm", "files": [], "bugFamilies": []},
            {"name": "prettier", "type": "npm", "files": [], "bugFamilies": []},
        ]}
        assert _boundaries_from_attack_surface(asf) == []

    def test_a_dependency_with_evidence_of_use_is_kept(self):
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _boundaries_from_attack_surface,
        )
        asf = {"dependencies": [
            {"name": "OpenZeppelin ReentrancyGuard", "type": "security",
             "files": ["contracts/Gravity.sol"], "bugFamilies": ["reentrancy"]},
            {"name": "@openzeppelin/contracts", "type": "npm",
             "files": ["contracts/Gravity.sol"], "bugFamilies": []},
            {"name": "husky", "type": "npm", "files": [], "bugFamilies": []},
        ]}
        names = [b.name for b in _boundaries_from_attack_surface(asf)]
        assert "Protocol to OpenZeppelin ReentrancyGuard" in names
        assert "Protocol to @openzeppelin/contracts" in names
        assert "Protocol to husky" not in names

    def test_non_npm_dependencies_are_never_filtered(self):
        """A dependency discovered from the source itself already carries its
        evidence; only package.json rows are unevidenced."""
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _is_runtime_dependency,
        )
        assert _is_runtime_dependency({"name": "EIP-712", "type": "signature"})
        assert not _is_runtime_dependency({"name": "mocha", "type": "npm"})
