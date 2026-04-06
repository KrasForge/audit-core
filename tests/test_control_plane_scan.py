"""Tests for Phase 1.2.2 — Control-Plane Scan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.control_plane_scan import (
    EMERGENCY_PATTERN,
    FUNC_WITH_MOD_PATTERN,
    INIT_PATTERN,
    MODIFIER_PATTERN,
    ROLE_DEF_PATTERN,
    SETTER_PATTERN,
    TIMELOCK_PATTERN,
    _build_actors,
    _detect_auth_model,
    _detect_trust_boundaries,
    _scan_file,
    run_control_plane_scan,
)
from audit_core.models import Actors


# ── regex tests ─────────────────────────────────────────────────────────────


def test_modifier_pattern_matches():
    text = "modifier onlyOwner() { _; }"
    assert MODIFIER_PATTERN.search(text)
    text2 = "function foo() external onlyRole(DEFAULT_ADMIN_ROLE) {"
    assert MODIFIER_PATTERN.search(text2)


def test_modifier_pattern_no_false_positive():
    text = "function foobar() external pure returns (uint) {"
    assert not MODIFIER_PATTERN.search(text)


def test_setter_pattern():
    assert SETTER_PATTERN.search("function setFeeRate(uint rate) external {")
    assert SETTER_PATTERN.search("function updateOracle(address a) public {")
    assert SETTER_PATTERN.search("function changeAdmin(address a) internal {")
    assert not SETTER_PATTERN.search("function deposit(uint amount) external {")


def test_init_pattern():
    assert INIT_PATTERN.search("function initialize(uint x) external {")
    assert INIT_PATTERN.search("function __MyContract_init() internal {")
    assert INIT_PATTERN.search(
        "function __MyContract_init_unchained() internal {"
    )
    assert not INIT_PATTERN.search("function setup() external {")


def test_emergency_pattern():
    assert EMERGENCY_PATTERN.search("function pause() external onlyOwner {")
    assert EMERGENCY_PATTERN.search("function emergencyWithdraw() external {")
    assert EMERGENCY_PATTERN.search("function rescueTokens() external {")


def test_timelock_pattern():
    assert TIMELOCK_PATTERN.search("TimelockController controller;")
    assert TIMELOCK_PATTERN.search("uint256 public MINIMUM_DELAY;")
    assert TIMELOCK_PATTERN.search("function queueTransaction() external {")


def test_role_def_pattern():
    m = ROLE_DEF_PATTERN.search(
        "bytes32 public constant KEEPER_ROLE = keccak256(...);"
    )
    assert m and m.group(1) == "KEEPER_ROLE"

    m2 = ROLE_DEF_PATTERN.search(
        "bytes32 constant ADMIN_ROLE = 0x00;"
    )
    assert m2 and m2.group(1) == "ADMIN_ROLE"


# ── per-file scan tests ────────────────────────────────────────────────────


def test_scan_file_ownable(tmp_path):
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/access/Ownable.sol";

contract Vault is Ownable {
    uint256 public feeRate;

    function setFeeRate(uint256 rate) external onlyOwner {
        feeRate = rate;
    }

    function pause() external onlyOwner {
        // pause logic
    }

    function deposit(uint256 amount) external {
        // deposit logic
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "onlyOwner" in result.modifiers_found
    assert "setFeeRate" in result.setters
    assert "pause" in result.emergency_functions
    assert ("setFeeRate", "onlyOwner") in result.guarded_functions
    assert ("pause", "onlyOwner") in result.guarded_functions


def test_scan_file_access_control(tmp_path):
    sol = tmp_path / "Bridge.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Bridge {
    bytes32 public constant RELAYER_ROLE = keccak256("RELAYER_ROLE");
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    function relayMessage(bytes calldata data) external onlyRole(RELAYER_ROLE) {
    }

    function emergencyPause() external onlyGuardian {
    }

    function initialize(address admin) external {
    }
}
"""
    )
    result = _scan_file(sol, "Bridge.sol")
    assert "RELAYER_ROLE" in result.roles_defined
    assert "GUARDIAN_ROLE" in result.roles_defined
    assert "onlyRole" in result.modifiers_found
    assert "onlyGuardian" in result.modifiers_found
    assert "initialize" in result.initializers


def test_scan_file_timelock(tmp_path):
    sol = tmp_path / "Governance.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Governance {
    TimelockController public timelock;
    uint256 public MINIMUM_DELAY = 2 days;

    function queueTransaction(address target) external onlyGovernor {
    }

    function executeTransaction(address target) external onlyGovernor {
    }
}
"""
    )
    result = _scan_file(sol, "Governance.sol")
    assert result.timelock_present
    assert "onlyGovernor" in result.modifiers_found


# ── actor building tests ────────────────────────────────────────────────────


def test_build_actors_from_modifiers(tmp_path):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            path="Vault.sol",
            modifiers_found=["onlyOwner"],
            setters=["setFeeRate"],
            guarded_functions=[("setFeeRate", "onlyOwner")],
        ),
    ]
    actors = _build_actors(results, [])
    names = [a.name for a in actors]
    assert "owner" in names
    owner = next(a for a in actors if a.name == "owner")
    assert any("setFeeRate" in p for p in owner.powers)


def test_build_actors_from_roles(tmp_path):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            path="Bridge.sol",
            modifiers_found=["onlyGuardian"],
            roles_defined=["KEEPER_ROLE", "MINTER_ROLE"],
            role_mgmt_present=True,
        ),
    ]
    actors = _build_actors(results, [])
    names = [a.name for a in actors]
    assert "guardian" in names
    assert "keeper" in names
    assert "minter" in names


def test_build_actors_merges_scope_seed():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    scope_actors = [
        {"name": "owner", "trustLevel": "high", "powers": ["upgradeProxy"]},
    ]
    results = [
        _FileScanResult(
            path="Vault.sol",
            modifiers_found=["onlyOwner"],
            guarded_functions=[("setFeeRate", "onlyOwner")],
        ),
    ]
    actors = _build_actors(results, scope_actors)
    owner = next(a for a in actors if a.name == "owner")
    assert "upgradeProxy" in owner.powers
    assert any("setFeeRate" in p for p in owner.powers)
    assert owner.trustLevel == "high"
    assert owner.type == "scope-defined"


# ── auth model tests ────────────────────────────────────────────────────────


def test_detect_auth_model_ownable():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [_FileScanResult(modifiers_found=["onlyOwner"])]
    assert "Ownable" in _detect_auth_model(results)


def test_detect_auth_model_access_control():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(roles_defined=["ADMIN_ROLE"], role_mgmt_present=True)
    ]
    model = _detect_auth_model(results)
    assert "AccessControl" in model


def test_detect_auth_model_combined():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            modifiers_found=["onlyOwner"],
            roles_defined=["KEEPER_ROLE"],
            timelock_present=True,
        )
    ]
    model = _detect_auth_model(results)
    assert "Ownable" in model
    assert "AccessControl" in model
    assert "Timelocked" in model


# ── trust boundary tests ───────────────────────────────────────────────────


def test_detect_trust_boundaries():
    from audit_core.models import Actor
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            modifiers_found=["onlyOwner"],
            emergency_functions=["pause"],
            initializers=["initialize"],
            timelock_present=True,
        )
    ]
    actors = [Actor(name="owner"), Actor(name="keeper")]
    boundaries = _detect_trust_boundaries(results, actors)
    assert any("admin" in b for b in boundaries)
    assert any("keeper" in b for b in boundaries)
    assert any("emergency" in b for b in boundaries)
    assert any("initialization" in b for b in boundaries)
    assert any("timelock" in b for b in boundaries)


# ── full orchestration test ─────────────────────────────────────────────────


def test_run_control_plane_scan_basic(tmp_path):
    """End-to-end test with a minimal repo."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        """
pragma solidity ^0.8.0;

contract Vault {
    uint256 public fee;

    function setFee(uint256 f) external onlyOwner {
        fee = f;
    }

    function pause() external onlyOwner {}
    function unpause() external onlyOwner {}

    function deposit(uint256 amount) external whenNotPaused {}

    function initialize(address admin) external {}
}
"""
    )

    result = run_control_plane_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        skip_tools=True,
    )

    assert isinstance(result, Actors)
    assert result.authModel
    names = [a.name for a in result.actors]
    assert "owner" in names
    assert result.trustBoundaries

    # Verify serialization
    d = result.to_dict()
    assert "actors" in d
    assert "authModel" in d
    assert "trustBoundaries" in d


def test_run_control_plane_scan_role_based(tmp_path):
    """Test with AccessControl-style roles."""
    src = tmp_path / "contracts"
    src.mkdir()
    (src / "Protocol.sol").write_text(
        """
pragma solidity ^0.8.0;

contract Protocol {
    bytes32 public constant KEEPER_ROLE = keccak256("KEEPER_ROLE");
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");

    function harvest() external onlyRole(KEEPER_ROLE) {}
    function updateStrategy(address s) external onlyRole(ADMIN_ROLE) {}
    function grantRole(bytes32 role, address account) external {}
}
"""
    )

    result = run_control_plane_scan(
        tmp_path,
        scope={},
        fingerprint={},
        environment={},
        skip_tools=True,
    )

    names = [a.name for a in result.actors]
    assert "keeper" in names or "admin" in names
    assert "AccessControl" in result.authModel
