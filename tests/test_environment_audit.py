"""Tests for Phase 2.1.3 — Environment and Assumption Audit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import EnvironmentAssumption, Fingerprint, ThreatModel
from audit_core.phases.p2_threat_modeling.environment_audit import (
    _assumptions_from_actors,
    _assumptions_from_attack_surface,
    _assumptions_from_chain_checks,
    _assumptions_from_fingerprint,
    _assumptions_from_scope,
    _assumptions_from_soroban_fingerprint,
    _assumptions_from_soroban_token,
    _assumptions_from_value_flow,
    _assumptions_from_weird_erc20,
    _classify_risk,
    _collect_rs_source_files,
    _dedup_assumptions,
    _detect_enforcement,
    _extract_function_name,
    _extract_rs_function_name,
    _has_multiblock_protection,
    _has_rs_validation,
    _has_validation,
    _mentions_erc20,
    _run_erc20_verifier,
    _scan_external_state_dependencies,
    _scan_soroban_external_state_dependencies,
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

    def test_unmeasured_optimizer_raises_no_assumption_and_no_error(self):
        # `fingerprint.compiler.optimizer` is now `null` when no build setting
        # was read, and the two-arg `.get("optimizer", {})` here returned that
        # null and raised AttributeError, aborting the p2 assumption pass on
        # every build-system-less target. An unmeasured optimizer is also not
        # evidence the optimizer is on, so it states no assumption. (#3699)
        result = _assumptions_from_fingerprint(
            {"compiler": {"optimizer": None,
                          "optimizerSource": "not-measured-no-build-config"}})
        assert not any("optimis" in a.assumption.lower()
                       or "optimiz" in a.assumption.lower() for a in result)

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

    def test_erc1820_not_treated_as_erc20(self):
        # #1825 nit: ERC-1820 / ERC-820 contain the substring "20" but are not
        # ERC-20; they must not trigger the ERC-20 token-behaviour assumption.
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-1820"]})
        assert not any("fee-on-transfer" in a.assumption.lower() for a in result)
        result = _assumptions_from_fingerprint({"ercsDetected": ["ERC-820"]})
        assert not any("fee-on-transfer" in a.assumption.lower() for a in result)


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


# ── _assumptions_from_chain_checks ─────────────────────────────────────────


class TestAssumptionsFromChainChecks:
    def test_empty(self):
        assert _assumptions_from_chain_checks({}, None) == []

    def test_null_gas_model_and_target_chains_from_environment(self):
        # #1825: an explicit ``null`` (not a missing key) for gasModelRisks /
        # targetChains returns None from ``.get(k, [])`` and used to crash the
        # iteration / len(). It must degrade gracefully.
        env = {"chainChecks": {"push0Risk": True,
                               "gasModelRisks": None, "targetChains": None}}
        result = _assumptions_from_chain_checks({}, env)
        assert any("push0" in a.assumption.lower() for a in result)

    def test_null_fields_from_fingerprint(self):
        # Same, driven off the fingerprint fallback and no environment dict.
        fp = {"chainChecks": {"gasModelRisks": None, "targetChains": None}}
        result = _assumptions_from_chain_checks(fp, None)
        assert isinstance(result, list)

    def test_populated_gas_model_and_target_chains(self):
        env = {"chainChecks": {"gasModelRisks": ["op-stack gas"],
                               "targetChains": ["ethereum", "zksync"]}}
        result = _assumptions_from_chain_checks({}, env)
        assert any("gas model assumption" in a.assumption.lower() for a in result)
        assert any("identical evm opcode" in a.assumption.lower() for a in result)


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


# ── _assumptions_from_weird_erc20 ──────────────────────────────────────────


class TestAssumptionsFromWeirdErc20:
    def test_no_erc20(self):
        assert _assumptions_from_weird_erc20({}) == []
        assert _assumptions_from_weird_erc20({"ercsDetected": ["ERC-721"]}) == []

    def test_erc20_detected(self):
        result = _assumptions_from_weird_erc20({"ercsDetected": ["ERC-20"]})
        assert len(result) >= 10
        assumptions = [a.assumption.lower() for a in result]
        assert any("fee" in a for a in assumptions)
        assert any("rebasing" in a or "between transactions" in a for a in assumptions)
        assert any("missing return" in a or "return bool" in a for a in assumptions)
        assert any("pausable" in a or "paused" in a for a in assumptions)
        assert any("blocklist" in a for a in assumptions)
        assert any("spike" in a or "totalsupply" in a for a in assumptions)
        assert any(("decimals" in a and ("low" in a or "standard" in a)) or "0-6" in a for a in assumptions)

    def test_each_has_breakage(self):
        result = _assumptions_from_weird_erc20({"ercsDetected": ["ERC-20"]})
        for a in result:
            assert a.breakageConsequence
            assert not a.enforcedInCode

    def test_erc1820_not_treated_as_erc20(self):
        # #1825 nit: the checklist must not fire for ERC-1820 / ERC-820.
        assert _assumptions_from_weird_erc20({"ercsDetected": ["ERC-1820"]}) == []
        assert _assumptions_from_weird_erc20({"ercsDetected": ["ERC-820"]}) == []

    def test_ierc20_still_detected(self):
        assert len(_assumptions_from_weird_erc20({"ercsDetected": ["IERC20"]})) >= 10


class TestMentionsErc20:
    def test_erc20_forms_match(self):
        assert _mentions_erc20(["erc-20"])
        assert _mentions_erc20(["erc20"])
        assert _mentions_erc20(["ierc20"])
        assert _mentions_erc20(["erc-20 (weth)"])
        assert _mentions_erc20(["erc-721", "erc-20"])

    def test_similar_standards_do_not_match(self):
        # #1825 nit: "20" substring formerly matched ERC-1820 / ERC-820.
        assert not _mentions_erc20(["erc-1820"])
        assert not _mentions_erc20(["erc-820"])
        assert not _mentions_erc20(["erc-721"])
        assert not _mentions_erc20(["erc-4626"])
        assert not _mentions_erc20([])


# ── _run_erc20_verifier ───────────────────────────────────────────────────


class TestRunErc20Verifier:
    def test_no_erc20(self, tmp_path):
        result = _run_erc20_verifier(tmp_path, tmp_path, {})
        assert result == []

    def test_not_installed_adds_default(self, tmp_path):
        from unittest.mock import patch
        with patch("audit_core.phases.p2_threat_modeling.environment_audit.which", return_value=None):
            result = _run_erc20_verifier(tmp_path, tmp_path, {"ercsDetected": ["ERC-20"]})
        assert len(result) == 1
        assert "conform" in result[0].assumption.lower()

    def test_installed_no_token_files(self, tmp_path):
        from unittest.mock import patch
        with patch("audit_core.phases.p2_threat_modeling.environment_audit.which", return_value="/usr/bin/erc20-verifier"):
            src = tmp_path / "src"
            src.mkdir()
            (src / "Vault.sol").write_text("contract Vault {}")
            result = _run_erc20_verifier(tmp_path, tmp_path, {"ercsDetected": ["ERC-20"]})
        assert result == []

    def test_installed_with_token_files(self, tmp_path):
        # #1682: exercise the installed + token-files path by mocking the tool
        # binary presence (which) and the subprocess (run), so the non-conformant
        # branch is asserted without the real erc20-verifier binary.
        from unittest.mock import MagicMock, patch
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("contract Token {}")
        fake_result = MagicMock(stdout="Token.sol is non-conformant", stderr="")
        with patch(
            "audit_core.phases.p2_threat_modeling.environment_audit.which",
            return_value="/usr/bin/erc20-verifier",
        ), patch("audit_core.runner.run", return_value=fake_result) as mock_run:
            result = _run_erc20_verifier(tmp_path, tmp_path, {"ercsDetected": ["ERC-20"]})
        assert mock_run.called
        assert len(result) == 1
        assert "Token.sol" in result[0].assumption
        assert "conform" in result[0].assumption.lower()
        assert result[0].enforcedInCode is False
        assert result[0].breakageConsequence


# ── orchestrator with new features ─────────────────────────────────────────


class TestRunEnvironmentAuditNewFeatures:
    def test_weird_erc20_included(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        result = run_environment_audit(
            tmp_path, fp, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
        assert any("fee" in a for a in assumptions)
        assert any("blocklist" in a for a in assumptions)

    def test_skip_tools_skips_verifier(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        result = run_environment_audit(
            tmp_path, fp, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert isinstance(result, ThreatModel)

    def test_dedup_weird_erc20(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"]}
        result = run_environment_audit(
            tmp_path, fp, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assumptions = [a.assumption for a in result.environmentAssumptions]
        assert len(assumptions) == len(set(assumptions))


# ── _detect_enforcement (#978) ─────────────────────────────────────────────


class TestDetectEnforcement:
    def _write_sol(self, tmp_path: Path, name: str, content: str) -> None:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / name).write_text(content)

    def test_guarded_assumption_marked_enforced_with_location(self, tmp_path):
        # A permit() with a nonce + deadline check enforces the signature-replay
        # assumption; the fee-on-transfer assumption has no matching guard.
        self._write_sol(tmp_path, "Token.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Token {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        uint256 nonce = nonces[owner]++;
        address signer = ecrecover(keccak256(abi.encode(owner, nonce)), v, r, s);
        require(signer == owner, "bad sig");
    }
}
""")
        guarded = EnvironmentAssumption(
            assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
            enforcedInCode=False,
            breakageConsequence="Signature replay across chains or past expiry",
        )
        unguarded = EnvironmentAssumption(
            assumption="ERC-20 tokens do not charge fee on transfer",
            enforcedInCode=False,
            breakageConsequence="Accounting mismatch",
        )
        _detect_enforcement([guarded, unguarded], tmp_path, {}, is_soroban=False)

        assert guarded.enforcedInCode is True
        assert guarded.enforcementLocation
        assert guarded.enforcementLocation.startswith("src/Token.sol:")

        assert unguarded.enforcedInCode is False
        assert unguarded.enforcementLocation == ""

    def test_no_guard_stays_unenforced(self, tmp_path):
        # Same assumption, but the source has no permit/nonce/deadline guard.
        self._write_sol(tmp_path, "Plain.sol", """
contract Plain {
    function transfer(address to, uint256 amount) external { }
}
""")
        a = EnvironmentAssumption(
            assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
            enforcedInCode=False,
            breakageConsequence="Signature replay across chains or past expiry",
        )
        _detect_enforcement([a], tmp_path, {}, is_soroban=False)
        assert a.enforcedInCode is False
        assert a.enforcementLocation == ""

    def test_soroban_require_auth_enforcement(self, tmp_path):
        d = tmp_path / "contracts" / "token" / "src"
        d.mkdir(parents=True, exist_ok=True)
        (d / "lib.rs").write_text("""
impl Token {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        // move balances
    }
}
""")
        a = EnvironmentAssumption(
            assumption="All token mutation functions call require_auth on the appropriate Address",
            enforcedInCode=False,
            breakageConsequence="Unauthorized transfers",
        )
        _detect_enforcement([a], tmp_path, {}, is_soroban=True)
        assert a.enforcedInCode is True
        assert a.enforcementLocation.endswith("lib.rs:3")

    def test_orchestrator_sets_enforcement(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Token.sol").write_text("""
contract Token {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline);
        uint256 n = nonces[owner]++;
        ecrecover(bytes32(n), v, r, s);
    }
}
""")
        actors = {"authModel": "EIP-712 signature"}
        result = run_environment_audit(
            tmp_path, {"ercsDetected": ["ERC-20"]}, {}, {}, actors, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        sig = [a for a in result.environmentAssumptions
               if "domain separator" in a.assumption.lower()]
        assert sig and sig[0].enforcedInCode is True
        assert sig[0].enforcementLocation.startswith("src/Token.sol:")
        # Fee assumptions have no matching guard and stay unenforced.
        assert all(not a.enforcedInCode for a in result.environmentAssumptions
                   if "fee on transfer" in a.assumption.lower())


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


# ── helpers ────────────────────────────────────────────────────────────────


class TestExtractFunctionName:
    def test_finds_enclosing_function(self):
        lines = [
            "contract Vault {",
            "    function liquidate(address user) external {",
            "        uint256 price = oracle.latestAnswer();",
            "    }",
        ]
        assert "liquidate" in _extract_function_name(lines, 2)

    def test_unknown_when_no_function(self):
        lines = ["uint256 x = oracle.latestAnswer();"]
        assert _extract_function_name(lines, 0) == "<unknown>"

    def test_multiline_signature_extracts_name(self):
        # #1825: the old regex required the `(...)` param list on the same line
        # as `function`, so a multi-line signature never matched and the walk
        # fell back to `<unknown>`. Capture the name alone.
        lines = [
            "    function complexSwap(",
            "        address tokenIn,",
            "        address tokenOut",
            "    ) external returns (uint256) {",
            "        uint256 p = oracle.latestAnswer();",
        ]
        assert _extract_function_name(lines, 4) == "complexSwap"


class TestHasValidation:
    def test_staleness_check(self):
        lines = [
            "function getPrice() external view returns (uint256) {",
            "    (, int256 answer, , uint256 updatedAt, ) = oracle.latestRoundData();",
            "    require(block.timestamp - updatedAt < maxDelay);",
            "    return uint256(answer);",
            "}",
        ]
        assert _has_validation(lines, 1) is True

    def test_no_validation(self):
        lines = [
            "function getPrice() external view returns (uint256) {",
            "    return uint256(oracle.latestAnswer());",
            "}",
        ]
        assert _has_validation(lines, 1) is False

    def test_twap_validation(self):
        lines = [
            "function getPrice() external view returns (uint256) {",
            "    // uses TWAP aggregation",
            "    int56[] memory ticks = pool.observe(secondsAgos);",
            "    return computeTwap(ticks);",
            "}",
        ]
        assert _has_validation(lines, 2) is True


class TestClassifyRisk:
    def test_validated_is_low(self):
        assert _classify_risk("latestAnswer", validated=True) == "low"

    def test_high_risk_unvalidated_is_critical(self):
        assert _classify_risk("latestAnswer", validated=False) == "critical"
        assert _classify_risk("getReserves", validated=False) == "critical"
        assert _classify_risk("slot0", validated=False) == "critical"

    def test_non_high_risk_unvalidated_is_high(self):
        assert _classify_risk("balanceOf", validated=False) == "high"
        assert _classify_risk("getAddress", validated=False) == "high"


class TestMultiblockProtection:
    def test_block_number_alone_is_not_protection(self):
        # #1825: a bare block.number read near a spot oracle read is NOT a
        # multi-block guard and must not flag the read as protected.
        lines = [
            "function price() external view returns (uint256) {",
            "    lastSeenBlock = block.number;",
            "    return uint256(feed.latestAnswer());",
            "}",
        ]
        assert _has_multiblock_protection(lines, 2) is False

    def test_twap_is_still_protection(self):
        lines = [
            "function price() external view returns (uint256) {",
            "    int56[] memory t = pool.observe(secondsAgos);",
            "    return twap(t);",
            "}",
        ]
        assert _has_multiblock_protection(lines, 1) is True

    def test_staleness_bound_is_still_protection(self):
        lines = [
            "function price() external view returns (uint256) {",
            "    (, int256 a, , uint256 updatedAt, ) = feed.latestRoundData();",
            "    require(block.timestamp - updatedAt < heartbeat);",
            "}",
        ]
        assert _has_multiblock_protection(lines, 1) is True

    def test_block_number_read_stays_manipulable_in_scan(self, tmp_path):
        # #1825: block.number bookkeeping next to a spot feed read must not be
        # reported as validated / multi-block-protected while risk is critical.
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / "Oracle.sol").write_text("""
contract Oracle {
    uint256 public lastSeenBlock;
    function price() external returns (uint256) {
        lastSeenBlock = block.number;
        return uint256(feed.latestAnswer());
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        dep = deps[0]
        assert dep.multiBlockProtected is False
        assert dep.temporalWindow == "in-tx"
        assert dep.risk == "critical"


# ── _scan_external_state_dependencies ──────────────────────────────────────


class TestScanExternalStateDependencies:
    def _write_sol(self, tmp_path: Path, name: str, content: str) -> Path:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        f = src / name
        f.write_text(content)
        return f

    def test_price_feed_no_validation(self, tmp_path):
        self._write_sol(tmp_path, "Liquidator.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Liquidator {
    function liquidate(address user) external {
        uint256 price = oracle.latestAnswer();
        require(price > 0);
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        dep = deps[0]
        assert dep.dependencyType == "price-feed"
        assert dep.inTxManipulable is True
        assert dep.validationFound is False
        assert dep.risk == "critical"
        assert "oracle.latestAnswer()" in dep.externalCall
        assert "liquidate" in dep.function

    def test_price_feed_with_staleness_check(self, tmp_path):
        self._write_sol(tmp_path, "Oracle.sol", """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Oracle {
    function getPrice() external view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        require(block.timestamp - updatedAt < heartbeat);
        return uint256(answer);
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        dep = deps[0]
        assert dep.validationFound is True
        assert dep.risk == "low"
        assert "validation pattern found" in dep.note

    def test_reserve_query(self, tmp_path):
        self._write_sol(tmp_path, "Swap.sol", """
contract Swap {
    function getAmountOut(uint256 amount) external view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        return (amount * r1) / r0;
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        assert deps[0].dependencyType == "reserve-query"
        assert deps[0].risk == "critical"

    def test_interface_cast_external_read(self, tmp_path):
        # #981: inline interface casts IOracle(feed).method() / IERC20(t).m()
        # are the most common oracle/token read form and must be detected.
        self._write_sol(tmp_path, "Cast.sol", """
contract Cast {
    function price() external view returns (uint256) {
        (, int256 a, , uint256 u, ) = IOracle(feed).latestRoundData();
        uint256 b = IERC20(token).balanceOf(address(this));
        return uint256(a) + b;
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        calls = {d.externalCall for d in deps}
        types = {d.dependencyType for d in deps}
        assert any("latestRoundData" in c for c in calls)
        assert any("balanceOf" in c for c in calls)
        assert "price-feed" in types and "balance-check" in types

    def test_interface_cast_with_call_argument(self, tmp_path):
        # #3700: the cast argument is very often itself a call, and
        # `IERC20(asset()).balanceOf(address(this))` is the canonical ERC-4626
        # `totalAssets()` body. The flat `[^()]*` cast-argument class could not
        # cross the parens of `asset()`, so the donation-manipulable balance
        # read of every 4626 vault was invisible while the same contract's
        # plain-identifier reads (`IERC20(token).balanceOf(...)`) were found.
        self._write_sol(tmp_path, "Vault.sol", """
contract Vault {
    function totalAssets() public view returns (uint256) {
        return IERC20(asset()).balanceOf(address(this));
    }
    function nested() public view returns (uint256) {
        return IERC20(registry.tokenFor(id)).balanceOf(address(this));
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        by_func = {d.function: d for d in deps}
        assert "totalAssets" in by_func, [d.function for d in deps]
        assert by_func["totalAssets"].externalCall == "IERC20.balanceOf()"
        assert by_func["totalAssets"].dependencyType == "balance-check"
        assert by_func["totalAssets"].inTxManipulable is True
        assert "nested" in by_func, [d.function for d in deps]

    def test_vault_state(self, tmp_path):
        self._write_sol(tmp_path, "Strategy.sol", """
contract Strategy {
    function harvest() external {
        uint256 assets = vault.totalAssets();
        uint256 shares = vault.convertToShares(assets);
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 2
        types = {d.dependencyType for d in deps}
        assert types == {"vault-state"}

    def test_balance_check(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", """
contract Vault {
    function deposit(uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        token.transferFrom(msg.sender, address(this), amount);
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        assert deps[0].dependencyType == "balance-check"
        assert deps[0].inTxManipulable is True

    def test_registry_lookup(self, tmp_path):
        self._write_sol(tmp_path, "Router.sol", """
contract Router {
    function swap(address tokenA, address tokenB) external {
        address pool = factory.getPool(tokenA, tokenB);
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        assert deps[0].dependencyType == "registry-lookup"
        assert deps[0].inTxManipulable is False

    def test_skips_comments(self, tmp_path):
        # A // line comment and a /* */ block comment (javadoc-style, with
        # leading `*` continuation lines) must both be skipped.
        self._write_sol(tmp_path, "Commented.sol", """
contract Commented {
    function foo() external {
        // oracle.latestAnswer();
        /**
         * oracle.latestAnswer();
         */
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 0

    def test_skips_self_calls(self, tmp_path):
        self._write_sol(tmp_path, "Self.sol", """
contract Self {
    function foo() external {
        uint256 x = this.balanceOf(msg.sender);
        uint256 y = super.totalAssets();
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 0

    def test_deduplicates_same_call_in_function(self, tmp_path):
        self._write_sol(tmp_path, "Dedup.sol", """
contract Dedup {
    function foo() external {
        uint256 a = oracle.latestAnswer();
        uint256 b = oracle.latestAnswer();
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1

    def test_multiple_files(self, tmp_path):
        self._write_sol(tmp_path, "A.sol", """
contract A {
    function a() external {
        uint256 p = oracle.latestAnswer();
    }
}
""")
        self._write_sol(tmp_path, "B.sol", """
contract B {
    function b() external {
        (uint112 r0, uint112 r1,) = pair.getReserves();
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 2
        types = {d.dependencyType for d in deps}
        assert "price-feed" in types
        assert "reserve-query" in types

    def test_no_sol_files(self, tmp_path):
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert deps == []

    def test_scope_filter(self, tmp_path):
        self._write_sol(tmp_path, "A.sol", """
contract A {
    function a() external { oracle.latestAnswer(); }
}
""")
        self._write_sol(tmp_path, "B.sol", """
contract B {
    function b() external { pair.getReserves(); }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {"files": ["A.sol"]})
        assert len(deps) == 1
        assert deps[0].file.endswith("A.sol")

    def test_multiline_signatures_no_collision(self, tmp_path):
        # #1825: two multi-line functions doing the same external read used to
        # both resolve to `<unknown>`, colliding on the dedup key so the second
        # dependency vanished. They must now be attributed to distinct names.
        self._write_sol(tmp_path, "Multi.sol", """
contract Multi {
    function priceA(
        address a
    ) external view returns (uint256) {
        return oracle.latestAnswer();
    }
    function priceB(
        address b
    ) external view returns (uint256) {
        return oracle.latestAnswer();
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 2
        funcs = {d.function for d in deps}
        assert "priceA" in funcs and "priceB" in funcs

    def test_skips_single_line_block_comment_call(self, tmp_path):
        # #1825: the old skip (`//` / `*`-led) never stripped a real /* … */
        # block, so a commented-out call on a `/*`-led line was a false positive.
        self._write_sol(tmp_path, "Block.sol", """
contract Block {
    function foo() external {
        /* uint256 p = oracle.latestAnswer(); */
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert deps == []

    def test_skips_multiline_block_comment_call(self, tmp_path):
        # #1825: a call inside a multi-line /* … */ block (not on a `*`-led
        # line) must be stripped rather than detected.
        self._write_sol(tmp_path, "MultiBlock.sol", """
contract MultiBlock {
    function foo() external {
        /* disabled for now:
           uint256 p = oracle.latestAnswer();
        */
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert deps == []

    def test_star_led_code_line_not_dropped(self, tmp_path):
        # #1825: a real call on a `*`-led continuation line (a multiplication
        # split across lines) used to be dropped by the `startswith("*")` skip.
        self._write_sol(tmp_path, "Mult.sol", """
contract Mult {
    function value(uint256 base) external view returns (uint256) {
        uint256 x = base
            * oracle.latestAnswer();
        return x;
    }
}
""")
        deps = _scan_external_state_dependencies(tmp_path, {})
        assert len(deps) == 1
        assert deps[0].dependencyType == "price-feed"
        assert "oracle.latestAnswer()" in deps[0].externalCall


# ── orchestrator with external state dependencies ──────────────────────────


class TestRunEnvironmentAuditExternalDeps:
    def test_ext_deps_populated(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
contract Vault {
    function withdraw(uint256 amount) external {
        uint256 price = oracle.latestAnswer();
    }
}
""")
        result = run_environment_audit(
            tmp_path, {}, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.externalStateDependencies) == 1
        dep = result.externalStateDependencies[0]
        assert dep.dependencyType == "price-feed"

    def test_ext_deps_preserved_from_existing(self, tmp_path):
        existing = {
            "protocol": "TestVault",
            "externalStateDependencies": [
                {"file": "old.sol", "function": "old()", "externalCall": "x.y()",
                 "dependencyType": "price-feed", "inTxManipulable": True,
                 "validationFound": False, "risk": "critical", "note": "old"}
            ],
        }
        # No sol files → scanner produces nothing, but existing field is not
        # in the preservation loop (scanner replaces it each run), so we just
        # check the protocol is preserved
        result = run_environment_audit(
            tmp_path, {}, {}, {}, {}, {}, existing,
            output_dir=tmp_path, skip_tools=True,
        )
        assert result.protocol == "TestVault"

    def test_ext_deps_in_to_dict(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
contract Vault {
    function foo() external {
        uint256 x = token.balanceOf(address(this));
    }
}
""")
        result = run_environment_audit(
            tmp_path, {}, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        d = result.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["externalStateDependencies"]) == 1
        assert loaded["externalStateDependencies"][0]["dependencyType"] == "balance-check"

    def test_raw_output_includes_ext_deps(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("""
contract Vault {
    function foo() external {
        oracle.latestAnswer();
    }
}
""")
        run_environment_audit(
            tmp_path, {}, {}, {}, {}, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        raw_dir = tmp_path / "raw"
        files = list(raw_dir.glob("*environment-audit*"))
        assert len(files) == 1
        content = files[0].read_text()
        assert "External State Dependencies" in content
        assert "latestAnswer" in content


# ── Soroban assumptions ────────────────────────────────────────────────────


class TestAssumptionsFromSorobanFingerprint:
    def test_empty(self):
        assert len(_assumptions_from_soroban_fingerprint({})) >= 1  # resource limits always

    def test_persistent_storage(self):
        fp = {"storagePatterns": {"persistent": 5}}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("ttl" in a.assumption.lower() or "expiry" in a.assumption.lower() for a in result)

    def test_temporary_storage(self):
        fp = {"storagePatterns": {"temporary": 3}}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("temporary" in a.assumption.lower() for a in result)

    def test_instance_storage(self):
        fp = {"storagePatterns": {"instance": 2}}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("instance" in a.assumption.lower() for a in result)

    def test_panic_unwrap(self):
        fp = {"panicCount": 3, "unwrapCount": 4}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("7" in a.assumption and "panic" in a.assumption.lower() for a in result)

    def test_wasm_upgrade(self):
        fp = {"upgradeModel": "wasm update_current_contract_wasm"}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("wasm" in a.assumption.lower() and "auth" in a.assumption.lower() for a in result)
        assert any("storage" in a.assumption.lower() and "compatible" in a.assumption.lower() for a in result)

    def test_resource_limits_always(self):
        result = _assumptions_from_soroban_fingerprint({})
        assert any("resource" in a.assumption.lower() or "budget" in a.assumption.lower() for a in result)

    def test_cross_contract_invoke(self):
        fp = {"unusualPatterns": ["invoke_contract in 3 files"]}
        result = _assumptions_from_soroban_fingerprint(fp)
        assert any("invoke" in a.assumption.lower() or "cross-contract" in a.assumption.lower() for a in result)


class TestAssumptionsFromSorobanToken:
    def test_no_token(self):
        assert _assumptions_from_soroban_token({}) == []
        assert _assumptions_from_soroban_token({"ercsDetected": ["SEP-10"]}) == []

    def test_sep41_token(self):
        result = _assumptions_from_soroban_token({"ercsDetected": ["SEP-41"]})
        assert len(result) >= 6
        assumptions = [a.assumption.lower() for a in result]
        assert any("require_auth" in a for a in assumptions)
        assert any("ttl" in a for a in assumptions)
        assert any("panic" in a for a in assumptions)
        assert any("overflow" in a or "math" in a for a in assumptions)

    def test_token_in_unusual_patterns(self):
        result = _assumptions_from_soroban_token({"unusualPatterns": ["token::Client in 5 files"]})
        assert len(result) >= 6

    def test_each_has_breakage(self):
        result = _assumptions_from_soroban_token({"ercsDetected": ["SEP-41"]})
        for a in result:
            assert a.breakageConsequence
            assert not a.enforcedInCode


# ── Soroban Rust helpers ───────────────────────────────────────────────────


class TestExtractRsFunctionName:
    def test_finds_pub_fn(self):
        lines = [
            "impl Contract {",
            "    pub fn deposit(env: Env, from: Address, amount: i128) {",
            "        token::Client::new(&env, &token_id).transfer(&from, &to, &amount);",
            "    }",
        ]
        assert "deposit" in _extract_rs_function_name(lines, 2)

    def test_finds_private_fn(self):
        lines = [
            "fn helper(env: &Env) -> i128 {",
            "    env.storage().persistent().get(&key).unwrap()",
            "}",
        ]
        assert "helper" in _extract_rs_function_name(lines, 1)

    def test_unknown_when_no_fn(self):
        lines = ["let x = env.invoke_contract(&addr, &sym, &args);"]
        assert _extract_rs_function_name(lines, 0) == "<unknown>"


class TestHasRsValidation:
    def test_require_auth_nearby(self):
        lines = [
            "pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {",
            "    from.require_auth();",
            "    token::Client::new(&env, &token_id).transfer(&from, &to, &amount);",
            "}",
        ]
        assert _has_rs_validation(lines, 2) is True

    def test_question_mark_operator_is_not_validation(self):
        # #965: the `?` operator is error propagation, not a trust check — it
        # must NOT mark the call site validated (it sits near almost every call).
        lines = [
            "pub fn get_data(env: Env) -> Option<i128> {",
            "    let val = env.storage().persistent().get(&key)?;",
            "    Some(val)",
            "}",
        ]
        assert _has_rs_validation(lines, 1) is False

    def test_unwrap_or_is_not_validation(self):
        # #965: `.unwrap_or` supplies a default and swallows the error case — it
        # is the opposite of a trust check, so it must not count as validation.
        lines = [
            "pub fn read_bal(env: Env, user: Address) -> i128 {",
            "    let bal = env.storage().persistent().get(&user).unwrap_or(0);",
            "    token::Client::new(&env, &addr).transfer(&user, &to, &bal);",
            "}",
        ]
        assert _has_rs_validation(lines, 2) is False

    def test_no_validation(self):
        lines = [
            "pub fn read(env: Env) -> i128 {",
            "    token::Client::new(&env, &addr).balance(&user)",
            "}",
        ]
        assert _has_rs_validation(lines, 1) is False


# ── Soroban external state dependency scanning ─────────────────────────────


class TestScanSorobanExternalStateDependencies:
    def _write_rs(self, tmp_path: Path, crate_name: str, content: str) -> Path:
        d = tmp_path / "contracts" / crate_name / "src"
        d.mkdir(parents=True, exist_ok=True)
        f = d / "lib.rs"
        f.write_text(content)
        return f

    def test_token_client(self, tmp_path):
        self._write_rs(tmp_path, "vault", """
use soroban_sdk::token;
impl Vault {
    pub fn deposit(env: Env, from: Address, amount: i128) {
        let client = token::Client::new(&env, &token_id);
        client.transfer(&from, &contract_addr, &amount);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert len(deps) >= 1
        assert any(d.dependencyType == "token-client" for d in deps)

    def test_invoke_contract(self, tmp_path):
        self._write_rs(tmp_path, "bridge", """
impl Bridge {
    pub fn relay(env: Env, target: Address, data: Bytes) {
        env.invoke_contract(&target, &symbol!("receive"), data);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert any(d.dependencyType == "cross-contract-invoke" for d in deps)
        invoke_dep = [d for d in deps if d.dependencyType == "cross-contract-invoke"][0]
        assert invoke_dep.inTxManipulable is True

    def test_ledger_timestamp(self, tmp_path):
        self._write_rs(tmp_path, "timelock", """
impl Timelock {
    pub fn check_expiry(env: Env) -> bool {
        let now = env.ledger().timestamp();
        now > self.deadline
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert any(d.dependencyType == "ledger-timestamp" for d in deps)

    def test_temporary_storage_read(self, tmp_path):
        self._write_rs(tmp_path, "cache", """
impl Cache {
    pub fn get_cached(env: Env, key: DataKey) -> Option<i128> {
        env.storage().temporary().get(&key)
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert any(d.dependencyType == "temporary-storage-read" for d in deps)

    def test_skips_comments(self, tmp_path):
        self._write_rs(tmp_path, "commented", """
impl Foo {
    pub fn bar(env: Env) {
        // token::Client::new(&env, &addr);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert len(deps) == 0

    def test_skips_test_modules(self, tmp_path):
        self._write_rs(tmp_path, "tested", """
impl Foo {
    pub fn bar(env: Env) -> i128 {
        42
    }
}

#[cfg(test)]
mod tests {
    fn test_thing() {
        let client = token::Client::new(&env, &addr);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        assert len(deps) == 0

    def test_deduplicates(self, tmp_path):
        self._write_rs(tmp_path, "dedup", """
impl Dedup {
    pub fn foo(env: Env) {
        let c = token::Client::new(&env, &a);
        let d = token::Client::new(&env, &b);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        token_deps = [d for d in deps if d.dependencyType == "token-client"]
        assert len(token_deps) == 1

    def test_validation_lowers_risk(self, tmp_path):
        self._write_rs(tmp_path, "validated", """
impl Safe {
    pub fn safe_call(env: Env, from: Address, amount: i128) {
        from.require_auth();
        token::Client::new(&env, &token_id).transfer(&from, &to, &amount);
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        token_deps = [d for d in deps if d.dependencyType == "token-client"]
        assert token_deps
        assert token_deps[0].validationFound is True
        assert token_deps[0].risk == "low"

    def test_no_rs_files(self, tmp_path):
        assert _scan_soroban_external_state_dependencies(tmp_path, {}) == []

    def test_multiple_files(self, tmp_path):
        self._write_rs(tmp_path, "a", """
impl A {
    pub fn foo(env: Env) {
        let c = token::Client::new(&env, &addr);
    }
}
""")
        d = tmp_path / "contracts" / "b" / "src"
        d.mkdir(parents=True, exist_ok=True)
        (d / "lib.rs").write_text("""
impl B {
    pub fn bar(env: Env) {
        let ts = env.ledger().timestamp();
    }
}
""")
        deps = _scan_soroban_external_state_dependencies(tmp_path, {})
        types = {d.dependencyType for d in deps}
        assert "token-client" in types
        assert "ledger-timestamp" in types


# ── Soroban orchestrator integration ───────────────────────────────────────


class TestRunEnvironmentAuditSoroban:
    def _write_rs(self, tmp_path: Path, crate_name: str, content: str) -> Path:
        d = tmp_path / "contracts" / crate_name / "src"
        d.mkdir(parents=True, exist_ok=True)
        f = d / "lib.rs"
        f.write_text(content)
        return f

    def test_soroban_skips_evm_checks(self, tmp_path):
        fp = {
            "framework": "soroban",
            "ercsDetected": ["SEP-41"],
            "storagePatterns": {"persistent": 3},
        }
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True)
        assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
        assert not any("erc-20" in a for a in assumptions)
        assert not any("push0" in a for a in assumptions)
        assert not any("eip-1153" in a or "transient storage" in a for a in assumptions)
        assert any("ttl" in a or "expiry" in a for a in assumptions)
        assert any("resource" in a or "budget" in a for a in assumptions)

    def test_soroban_token_assumptions(self, tmp_path):
        fp = {"framework": "soroban", "ercsDetected": ["SEP-41"]}
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True)
        assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
        assert any("require_auth" in a for a in assumptions)

    def test_soroban_ext_deps_scanned(self, tmp_path):
        self._write_rs(tmp_path, "vault", """
impl Vault {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let client = token::Client::new(&env, &token_id);
        client.transfer(&contract, &user, &amount);
    }
}
""")
        fp = {"framework": "soroban"}
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True)
        assert len(result.externalStateDependencies) >= 1
        assert any(d.dependencyType == "token-client" for d in result.externalStateDependencies)

    def test_solidity_still_uses_evm_path(self, tmp_path):
        fp = {"ercsDetected": ["ERC-20"], "chainChecks": {"push0Risk": True}}
        result = run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True)
        assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
        assert any("push0" in a for a in assumptions)
        assert any("fee" in a for a in assumptions)

    def test_chain_checks_read_from_environment_artifact(self, tmp_path):
        # #913: chainChecks is a field of environment.json, not fingerprint.json.
        # With it absent from the fingerprint, the environment artifact must
        # still drive the PUSH0 / multi-chain assumptions.
        fp = {"ercsDetected": ["ERC-20"]}  # NO chainChecks here
        environment = {"chainChecks": {"push0Risk": True,
                                       "targetChains": ["ethereum", "zksync"]}}
        result = run_environment_audit(
            tmp_path, fp, {}, {}, {}, {}, {},
            environment=environment, output_dir=tmp_path, skip_tools=True,
        )
        assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
        assert any("push0" in a for a in assumptions)
        assert any("identical evm opcode" in a for a in assumptions)

    def test_soroban_saves_raw(self, tmp_path):
        fp = {"framework": "soroban", "storagePatterns": {"persistent": 1}}
        run_environment_audit(tmp_path, fp, {}, {}, {}, {}, {}, output_dir=tmp_path, skip_tools=True)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        files = list(raw_dir.glob("*environment-audit*"))
        assert len(files) == 1

    def test_soroban_full_profile(self, tmp_path):
        self._write_rs(tmp_path, "protocol", """
impl Protocol {
    pub fn process(env: Env, user: Address) {
        user.require_auth();
        let ts = env.ledger().timestamp();
        let client = token::Client::new(&env, &token_id);
        client.transfer(&user, &contract, &100);
    }
}
""")
        fp = {
            "framework": "soroban",
            "ercsDetected": ["SEP-41"],
            "upgradeModel": "wasm",
            "storagePatterns": {"persistent": 5, "temporary": 2, "instance": 1},
            "panicCount": 2,
            "unwrapCount": 3,
            "unusualPatterns": ["invoke_contract in 2 files"],
        }
        actors = {"actors": [{"name": "Admin", "trustLevel": "admin", "powers": ["upgrade"]}]}
        result = run_environment_audit(
            tmp_path, fp, {}, {}, actors, {}, {},
            output_dir=tmp_path, skip_tools=True,
        )
        assert len(result.environmentAssumptions) >= 8
        assert len(result.externalStateDependencies) >= 1


def test_deadline_without_nonce_is_not_replay_enforced(tmp_path: Path) -> None:
    # A deadline bounds the window but does NOT stop replay; only a nonce does.
    # Gating enforcement on `deadline` masked exactly the missing-nonce bug.
    src = tmp_path / "src"
    src.mkdir()
    (src / "Claim.sol").write_text("""
pragma solidity ^0.8.0;
contract Claim {
    function claim(uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        address signer = ecrecover(keccak256("x"), v, r, s);
        require(signer == owner, "bad sig");
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
        enforcedInCode=False,
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is False


def test_nonce_present_is_replay_enforced(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "Permit.sol").write_text("""
pragma solidity ^0.8.0;
contract Permit {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        uint256 n = nonces[owner]++;
        address signer = ecrecover(keccak256(abi.encode(owner, n)), v, r, s);
        require(signer == owner);
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
        enforcedInCode=False,
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is True


# ── #2490 framework provenance ─────────────────────────────────────────────


def test_soroban_detected_from_environment_artifact(tmp_path: Path) -> None:
    # `framework` travels on environment.json, not fingerprint.json — reading it
    # only off the fingerprint left `is_soroban` False on a Soroban engagement,
    # so the target got zero TTL / panic / require_auth assumptions and no Rust
    # dependency scan, running the EVM path against `*.sol` files that don't
    # exist. (#2490)
    d = tmp_path / "contracts" / "vault" / "src"
    d.mkdir(parents=True)
    (d / "lib.rs").write_text("""
impl Vault {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let client = token::Client::new(&env, &token_id);
        client.transfer(&contract, &user, &amount);
    }
}
""")
    fp = Fingerprint(
        ercsDetected=["SEP-41"],
        storagePatterns={"persistent": 3, "temporary": 1},
        panicCount=2,
        unwrapCount=5,
    ).to_dict()
    assert not fp.get("framework")  # the fingerprint carries no framework here

    result = run_environment_audit(
        tmp_path, fp, {}, {}, {}, {}, {},
        environment={"framework": "soroban"},
        output_dir=tmp_path, skip_tools=True,
    )
    assumptions = [a.assumption.lower() for a in result.environmentAssumptions]
    assert any("ttl" in a for a in assumptions)
    assert any("require_auth" in a for a in assumptions)
    assert any("panic" in a for a in assumptions)
    assert not any("erc-20" in a for a in assumptions)
    assert any(dep.dependencyType == "token-client"
               for dep in result.externalStateDependencies)


# ── #2491 enforcement guards must match a use, not a declaration ───────────


def test_unused_initialized_flag_is_not_enforcement(tmp_path: Path) -> None:
    # A `bool public initialized;` that is never read or written is not a guard:
    # the initialiser is genuinely re-callable, yet the bare identifier flipped
    # the assumption to enforced with a fabricated location — a false clean on
    # exactly the bug the assumption exists to catch. (#2491)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Proxy.sol").write_text("""
pragma solidity ^0.8.0;
contract Impl {
    bool public initialized;
    address public owner;
    function initialize(address _o) external {
        owner = _o;
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Initialiser cannot be re-called after upgrade",
        enforcedInCode=False,
        breakageConsequence="State re-initialisation resets critical variables",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is False
    assert a.enforcementLocation == ""


def test_initializer_modifier_is_enforcement(tmp_path: Path) -> None:
    # The tightened guard must still recognise a real gate — the OZ
    # `initializer` modifier on the signature. (#2491)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Impl.sol").write_text("""
pragma solidity ^0.8.0;
contract Impl is Initializable {
    address public owner;
    function initialize(address _o) external initializer {
        owner = _o;
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Initialiser cannot be re-called after upgrade",
        enforcedInCode=False,
        breakageConsequence="State re-initialisation resets critical variables",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is True
    assert a.enforcementLocation.startswith("src/Impl.sol:")


def test_reinitialized_flag_check_is_enforcement(tmp_path: Path) -> None:
    # A hand-rolled flag still enforces the assumption when it is actually
    # CHECKED, not merely declared. (#2491)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Manual.sol").write_text("""
pragma solidity ^0.8.0;
contract Manual {
    bool public initialized;
    function initialize(address _o) external {
        require(!initialized, "already init");
        initialized = true;
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Initialiser cannot be re-called after upgrade",
        enforcedInCode=False,
        breakageConsequence="State re-initialisation resets critical variables",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is True


def test_declared_nonce_without_mutation_is_not_replay_enforced(
    tmp_path: Path,
) -> None:
    # A `mapping(address => uint256) public nonces;` that is never incremented
    # does not stop replay — the signature is fully replayable, so the bare
    # identifier must not satisfy the replay-protection assumption. (#2491)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Claim.sol").write_text("""
pragma solidity ^0.8.0;
contract Claim {
    mapping(address => uint256) public nonces;
    function claim(address owner, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(keccak256(abi.encode(owner)), v, r, s);
        require(signer == owner, "bad sig");
    }
}
""")
    a = EnvironmentAssumption(
        assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
        enforcedInCode=False,
        breakageConsequence="Signature replay across chains or past expiry",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=False)
    assert a.enforcedInCode is False
    assert a.enforcementLocation == ""


# ── #2513 scope filters key on inScope / outOfScope ────────────────────────


def test_scope_filter_uses_in_scope_key(tmp_path: Path) -> None:
    # scope.json (ScopeArtefact) has no `files` key — it uses `inScope`. Keying
    # the filter on `files` meant it never fired, so a mock Phase 0 put out of
    # scope was reported as a critical unvalidated price-feed dependency. (#2513)
    src = tmp_path / "src"
    (src / "mocks").mkdir(parents=True)
    (src / "Vault.sol").write_text("""
contract Vault {
    function price() external view returns (uint256) { return oracle.latestAnswer(); }
}
""")
    (src / "mocks" / "MockOracle.sol").write_text("""
contract MockOracle {
    function spot() external view returns (uint256) { return feed.latestAnswer(); }
}
""")
    scope = {"inScope": ["src/Vault.sol"], "outOfScope": ["src/mocks/MockOracle.sol"]}
    deps = _scan_external_state_dependencies(tmp_path, scope)
    assert [d.file for d in deps] == ["src/Vault.sol"]


def test_out_of_scope_only_filter_drops_excluded_file(tmp_path: Path) -> None:
    # With no `inScope` narrowing, an explicit `outOfScope` entry must still
    # keep the excluded file out of the dependency scan. (#2513)
    src = tmp_path / "src"
    (src / "mocks").mkdir(parents=True)
    (src / "Vault.sol").write_text("""
contract Vault {
    function price() external view returns (uint256) { return oracle.latestAnswer(); }
}
""")
    (src / "mocks" / "MockOracle.sol").write_text("""
contract MockOracle {
    function spot() external view returns (uint256) { return feed.latestAnswer(); }
}
""")
    deps = _scan_external_state_dependencies(
        tmp_path, {"outOfScope": ["src/mocks/"]},
    )
    assert [d.file for d in deps] == ["src/Vault.sol"]


def test_enforcement_sources_honour_in_scope(tmp_path: Path) -> None:
    # The same dead filter let _detect_enforcement satisfy an assumption from a
    # guard living in an out-of-scope file. (#2513)
    src = tmp_path / "src"
    (src / "mocks").mkdir(parents=True)
    (src / "Vault.sol").write_text("""
contract Vault {
    function initialize(address _o) external { owner = _o; }
}
""")
    (src / "mocks" / "MockImpl.sol").write_text("""
contract MockImpl {
    function initialize(address _o) external initializer { owner = _o; }
}
""")
    a = EnvironmentAssumption(
        assumption="Initialiser cannot be re-called after upgrade",
        enforcedInCode=False,
        breakageConsequence="State re-initialisation resets critical variables",
    )
    _detect_enforcement([a], tmp_path, {"inScope": ["src/Vault.sol"]}, is_soroban=False)
    assert a.enforcedInCode is False


# ── #2514 Rust test code is not production code ────────────────────────────


def test_rs_test_files_are_not_collected(tmp_path: Path) -> None:
    # `_collect_rs_source_files` promised to exclude test directories but only
    # skipped `target/`, so test-only Rust was scanned like production code.
    # (#2514)
    crate = tmp_path / "contracts" / "vault"
    (crate / "src").mkdir(parents=True)
    (crate / "tests").mkdir()
    (crate / "src" / "lib.rs").write_text("pub fn a() {}\n")
    (crate / "src" / "test.rs").write_text("pub fn t() {}\n")
    (crate / "src" / "vault_test.rs").write_text("pub fn t() {}\n")
    (crate / "tests" / "integration.rs").write_text("pub fn t() {}\n")
    collected = {p.name for p in _collect_rs_source_files(tmp_path)}
    assert collected == {"lib.rs"}


def test_enforcement_not_located_in_rs_test_file(tmp_path: Path) -> None:
    # The production `transfer` has no require_auth (the real bug) while a
    # test helper calls it; enforcement reported from the test file is a
    # fabricated clean result. (#2514)
    d = tmp_path / "contracts" / "vault" / "src"
    d.mkdir(parents=True)
    (d / "lib.rs").write_text("""
impl Vault {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        // unauthenticated — anyone can move tokens
    }
}
""")
    (d / "test.rs").write_text("""
#[cfg(test)]
mod tests {
    pub fn transfer(env: Env, from: Address) {
        from.require_auth();
    }
}
""")
    a = EnvironmentAssumption(
        assumption="All token mutation functions call require_auth on the appropriate Address",
        enforcedInCode=False,
        breakageConsequence="Unauthorized transfers",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=True)
    assert a.enforcedInCode is False
    assert a.enforcementLocation == ""


def test_enforcement_not_located_in_cfg_test_module(tmp_path: Path) -> None:
    # Same for a `#[cfg(test)]` module inside the production file — the
    # dependency scan already stripped it, the enforcement reader did not.
    # (#2514)
    d = tmp_path / "contracts" / "vault" / "src"
    d.mkdir(parents=True)
    (d / "lib.rs").write_text("""
impl Vault {
    pub fn mint(env: Env, to: Address, amount: i128) {
        // unauthenticated mint
    }
}

#[cfg(test)]
mod tests {
    pub fn mint(env: Env, admin: Address) {
        admin.require_auth();
    }
}
""")
    a = EnvironmentAssumption(
        assumption="All token mutation functions call require_auth on the appropriate Address",
        enforcedInCode=False,
        breakageConsequence="Unauthorized transfers",
    )
    _detect_enforcement([a], tmp_path, {}, is_soroban=True)
    assert a.enforcedInCode is False


# ── #2515 EIP-1153 revert semantics ────────────────────────────────────────


def test_transient_storage_assumption_states_revert_semantics() -> None:
    # The old pair claimed a reverted sub-call leaves stale transient data
    # observable by the caller — the inverse of EIP-1153, so the p4 lane it
    # drove could only ever close as a non-finding. The real hazard is the
    # silent discard of a lock/cache set in a frame that reverts. (#2515)
    result = _assumptions_from_chain_checks({"unusualPatterns": ["tstore in Vault.sol"]})
    texts = [a.assumption.lower() for a in result]
    assert not any("do not clear transient storage" in t for t in texts)
    reverted = [a for a in result
                if "reverted with the frame" in a.assumption.lower()]
    assert len(reverted) == 1
    consequence = reverted[0].breakageConsequence.lower()
    assert "silently discarded" in consequence
    assert "stale transient data observable" not in consequence


# ── #2546 token::Client::new is one dependency, not two ────────────────────


def test_token_client_new_not_double_reported(tmp_path: Path) -> None:
    # `token::Client::new(&env, &addr)` matched both the `token::Client` and the
    # generic `Client::new` probe, so one call site was emitted twice with
    # contradictory inTxManipulable/risk fields. (#2546)
    d = tmp_path / "contracts" / "vault" / "src"
    d.mkdir(parents=True)
    (d / "lib.rs").write_text("""
impl Vault {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let c = token::Client::new(&env, &token_id);
        c.transfer(&contract, &user, &amount);
    }
}
""")
    deps = _scan_soroban_external_state_dependencies(tmp_path, {})
    withdraw = [d for d in deps if d.function == "withdraw"]
    assert len(withdraw) == 1
    assert withdraw[0].dependencyType == "token-client"
    assert withdraw[0].inTxManipulable is True


def test_generic_client_new_still_reported(tmp_path: Path) -> None:
    # A non-token client instantiation must keep its own dependency type — the
    # de-overlap must not swallow it. (#2546)
    d = tmp_path / "contracts" / "pool" / "src"
    d.mkdir(parents=True)
    (d / "lib.rs").write_text("""
impl Pool {
    pub fn quote(env: Env, other: Address) -> i128 {
        let c = pool::Client::new(&env, &other);
        c.price()
    }
}
""")
    deps = _scan_soroban_external_state_dependencies(tmp_path, {})
    assert [d.dependencyType for d in deps] == ["client-instantiation"]


# ── validation window must not read across a function boundary (#3702) ──────

_CROSS_BOUNDARY_SRC = """\
contract Vault {
    function asset() public view returns (address) { return _asset; }

    function previewCancelExit(address user, uint256 exitId) external view returns (uint256) {
        PendingExit memory pendingExit = pendingExits[user][exitId];
        require(pendingExit.assets > 0, "xCTR: Invalid exit");
        require(block.timestamp < pendingExit.startTime + pendingExit.minExitDuration, "matured");
        return pendingExit.assets;
    }

    /// @notice Returns the total assets available to shareholders
    function totalAssets() public view virtual override returns (uint256) {
        uint256 balance = IERC20(asset()).balanceOf(address(this));
        return balance - totalPendingExitAssets;
    }
}
"""


def _balance_read_line(src: str) -> tuple[list[str], int]:
    lines = src.splitlines()
    idx = next(i for i, ln in enumerate(lines) if "balanceOf(address(this))" in ln)
    return lines, idx


def test_neighbouring_functions_guard_does_not_validate_this_call() -> None:
    """A guard in the *previous* function must not grade this call ``low``.

    On xCitreaToken the unvalidated ``IERC20(asset()).balanceOf(address(this))``
    in ``totalAssets`` sits 12 lines below the ``require(block.timestamp < ...)``
    closing the unrelated ``previewCancelExit``. The raw +/-15 window found that
    require and reported ``validationFound: true`` / ``risk: low`` /
    ``temporalWindow: validated`` on a donation-manipulable balance read with no
    validation whatsoever.
    """
    lines, idx = _balance_read_line(_CROSS_BOUNDARY_SRC)
    assert _extract_function_name(lines, idx) == "totalAssets"
    assert _has_validation(lines, idx) is False
    assert _classify_risk("balanceOf", _has_validation(lines, idx)) != "low"


def test_own_functions_guard_still_validates_the_call() -> None:
    """The clamp must not throw away a guard the call's own function carries.

    Uses ``require(block.timestamp ...)`` because that is what
    ``_VALIDATION_PATTERNS`` actually recognises — the list is a narrow
    oracle-staleness vocabulary, not a general guard detector.
    """
    src = _CROSS_BOUNDARY_SRC.replace(
        "        uint256 balance = IERC20(asset()).balanceOf(address(this));",
        '        require(block.timestamp >= lastSettlement, "not settled");\n'
        "        uint256 balance = IERC20(asset()).balanceOf(address(this));",
    )
    lines, idx = _balance_read_line(src)
    assert _extract_function_name(lines, idx) == "totalAssets"
    assert _has_validation(lines, idx) is True


def test_header_line_is_inside_the_clamped_window() -> None:
    """The start bound is the ``function`` header line *inclusive*.

    A validation token can sit on the signature itself — here a staleness bound
    passed to a modifier. Clamping to the line *after* the header would drop it.
    """
    src = _CROSS_BOUNDARY_SRC.replace(
        "    function totalAssets() public view virtual override returns (uint256) {",
        "    function totalAssets() public view freshOracle(maxAge) returns (uint256) {",
    )
    lines, idx = _balance_read_line(src)
    assert _has_validation(lines, idx) is True


def test_multiblock_window_is_clamped_too() -> None:
    """``_has_multiblock_protection`` shares the window and the defect (#3702).

    It feeds the same ``temporalWindow`` field, so leaving it unclamped would
    keep reporting ``validated`` on the very row the clamp was added to fix.
    """
    src = _CROSS_BOUNDARY_SRC.replace(
        '        require(block.timestamp < pendingExit.startTime + pendingExit.minExitDuration, "matured");',
        "        uint256 twap = oracle.consult(token, 1800);",
    )
    lines, idx = _balance_read_line(src)
    assert _has_multiblock_protection(lines, idx) is False
