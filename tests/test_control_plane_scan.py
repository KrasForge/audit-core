"""Tests for Phase 1.2.2 — Control-Plane Scan."""

from __future__ import annotations

from audit_core.models import Actors
from audit_core.phases.p1_fingerprinting.control_plane_scan import (
    EMERGENCY_PATTERN,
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
    # setFeeRate is guarded → not an unprotected setter
    assert "setFeeRate" not in result.unprotected_setters


def test_unprotected_setter_not_attributed_to_owner(tmp_path):
    # #899: a permissionless setter in a file that also has onlyOwner functions
    # must NOT be attributed to owner, and must surface as an unprotected setter.
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    function setAdmin(address a) external onlyOwner { admin = a; }
    function setFee(uint256 f) external { fee = f; }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "setFee" in result.unprotected_setters
    assert "setAdmin" not in result.unprotected_setters
    actors = _build_actors([result], [])
    owner = next((a for a in actors if a.name == "owner"), None)
    assert owner is not None
    assert not any("setFee" in p for p in owner.powers)   # not an owner power
    assert any("setAdmin" in p for p in owner.powers)     # guarded → owner power


def test_unprotected_setter_boundary_emitted(tmp_path):
    # #899: unprotected setters surface as a trust boundary for Phase 2/4.
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    function setFee(uint256 f) external { fee = f; }
    function adminThing() external onlyOwner {}
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    boundaries = _detect_trust_boundaries([result], _build_actors([result], []))
    assert any("unprotected setter" in b and "setFee" in b for b in boundaries)


def test_setter_with_inline_auth_not_flagged(tmp_path):
    # #899: an inline require(msg.sender == owner) guard counts — not unprotected.
    sol = tmp_path / "Vault.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vault {
    function setFee(uint256 f) external {
        require(msg.sender == owner, "not owner");
        fee = f;
    }
}
"""
    )
    result = _scan_file(sol, "Vault.sol")
    assert "setFee" not in result.unprotected_setters


def test_only_role_attributed_to_specific_role(tmp_path):
    # #941: onlyRole(MINTER_ROLE) attributes to the minter actor, not a generic
    # "role-based" bucket.
    sol = tmp_path / "Token.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Token {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    function mint(address to, uint256 a) external onlyRole(MINTER_ROLE) {}
    function burn(address f, uint256 a) external onlyRole(BURNER_ROLE) {}
}
"""
    )
    result = _scan_file(sol, "Token.sol")
    assert ("mint", "MINTER_ROLE") in result.role_guarded_functions
    actors = _build_actors([result], [])
    minter = next((a for a in actors if a.name == "minter"), None)
    assert minter is not None
    assert any("mint" in p for p in minter.powers)
    burner = next((a for a in actors if a.name == "burner"), None)
    assert burner is not None and any("burn" in p for p in burner.powers)
    # the generic role-based bucket must NOT carry these specific powers
    role_based = next((a for a in actors if a.name == "role-based"), None)
    if role_based is not None:
        assert not any("mint" in p or "burn" in p for p in role_based.powers)


def test_evm_upgrade_authority_detected(tmp_path):
    # #942: a UUPS _authorizeUpgrade onlyOwner → owner gains an upgrade power and
    # an upgrade trust boundary is emitted.
    sol = tmp_path / "Proxy.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Impl is UUPSUpgradeable {
    function _authorizeUpgrade(address newImpl) internal override onlyOwner {}
}
"""
    )
    result = _scan_file(sol, "Proxy.sol")
    assert result.upgrade_present is True
    actors = _build_actors([result], [])
    owner = next((a for a in actors if a.name == "owner"), None)
    assert owner is not None
    assert any("upgrade" in p for p in owner.powers)
    boundaries = _detect_trust_boundaries([result], actors)
    assert any("upgrade" in b for b in boundaries)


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


# ── 2.6 role misconfiguration tests ────────────────────────────────────────


def test_scan_file_role_setup_in_init(tmp_path):
    sol = tmp_path / "Token.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Token {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    function initialize(address admin) external {
        _grantRole(MINTER_ROLE, admin);
    }
}
"""
    )
    result = _scan_file(sol, "Token.sol")
    assert result.role_setup_in_init is True
    assert result.default_admin_role_assigned is False


def test_scan_file_default_admin_assigned(tmp_path):
    sol = tmp_path / "Token.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Token {
    function initialize(address admin) external {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }
}
"""
    )
    result = _scan_file(sol, "Token.sol")
    assert result.role_setup_in_init is True
    assert result.default_admin_role_assigned is True


def test_trust_boundary_role_misconfig():
    from audit_core.models import Actor
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            role_mgmt_present=True,
            role_setup_in_init=True,
            default_admin_role_assigned=False,
        )
    ]
    actors = [Actor(name="admin")]
    boundaries = _detect_trust_boundaries(results, actors)
    assert any("role misconfiguration" in b for b in boundaries)


def test_trust_boundary_no_role_misconfig_when_assigned():
    from audit_core.models import Actor
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            role_mgmt_present=True,
            role_setup_in_init=True,
            default_admin_role_assigned=True,
        )
    ]
    actors = [Actor(name="admin")]
    boundaries = _detect_trust_boundaries(results, actors)
    assert not any("role misconfiguration" in b for b in boundaries)


# ── 2.7 timelock bypass tests ──────────────────────────────────────────────


def test_scan_file_timelock_zero_delay(tmp_path):
    sol = tmp_path / "Governance.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Governance {
    uint256 public MINIMUM_DELAY = 0;
    TimelockController public timelock;

    function setDelay(uint256 d) external onlyOwner {}
}
"""
    )
    result = _scan_file(sol, "Governance.sol")
    assert result.timelock_present is True
    assert len(result.timelock_bypass_risks) > 0


def test_trust_boundary_timelock_bypass():
    from audit_core.models import Actor
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            timelock_present=True,
            timelock_bypass_risks=["MINIMUM_DELAY = 0"],
        )
    ]
    actors = [Actor(name="governor")]
    boundaries = _detect_trust_boundaries(results, actors)
    assert any("timelock bypass" in b for b in boundaries)


# ── 2.8 ecrecover zero-address tests ──────────────────────────────────────


def test_scan_file_ecrecover_no_zero_check(tmp_path):
    sol = tmp_path / "Auth.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        address recovered = ecrecover(hash, v, r, s);
        return recovered;
    }
}
"""
    )
    result = _scan_file(sol, "Auth.sol")
    assert result.ecrecover_used is True
    assert result.ecrecover_zero_checked is False


def test_scan_file_ecrecover_with_zero_check(tmp_path):
    sol = tmp_path / "Auth.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;

contract Auth {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        address recovered = ecrecover(hash, v, r, s);
        require(recovered != address(0), "invalid sig");
        return recovered;
    }
}
"""
    )
    result = _scan_file(sol, "Auth.sol")
    assert result.ecrecover_used is True
    assert result.ecrecover_zero_checked is True


def test_scan_file_ecrecover_with_ecdsa_library(tmp_path):
    sol = tmp_path / "Auth.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract Auth {
    function verify(bytes32 hash, bytes memory sig) external view returns (address) {
        address signer = ECDSA.recover(hash, sig);
        return signer;
    }
}
"""
    )
    result = _scan_file(sol, "Auth.sol")
    # ECDSA.recover is a safe wrapper — no raw ecrecover used, no flag raised
    assert result.ecrecover_used is False


def test_trust_boundary_ecrecover_no_zero_check():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    # #901: the boundary now keys off the per-call-scoped ecrecover_unchecked
    # flag (a call whose own function lacks an address(0) guard).
    results = [
        _FileScanResult(
            ecrecover_used=True,
            ecrecover_unchecked=True,
        )
    ]
    actors = []
    boundaries = _detect_trust_boundaries(results, actors)
    assert any("ecrecover" in b for b in boundaries)


def test_trust_boundary_ecrecover_with_zero_check():
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _FileScanResult

    results = [
        _FileScanResult(
            ecrecover_used=True,
            ecrecover_zero_checked=True,
            ecrecover_unchecked=False,
        )
    ]
    actors = []
    boundaries = _detect_trust_boundaries(results, actors)
    assert not any("ecrecover" in b for b in boundaries)


def test_ecrecover_zero_check_scoped_to_function(tmp_path):
    # #901: an unrelated `!= address(0)` in another function must not suppress an
    # unchecked ecrecover; a check in the SAME function must.
    from audit_core.phases.p1_fingerprinting.control_plane_scan import _scan_file

    unchecked = tmp_path / "Unchecked.sol"
    unchecked.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function setOwner(address o) external { require(o != address(0)); owner = o; }
    function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(h, v, r, s);
        balances[signer] += 1;
    }
}
"""
    )
    res = _scan_file(unchecked, "Unchecked.sol")
    assert res.ecrecover_unchecked is True

    checked = tmp_path / "Checked.sol"
    checked.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(h, v, r, s);
        require(signer != address(0), "bad sig");
    }
}
"""
    )
    res2 = _scan_file(checked, "Checked.sol")
    assert res2.ecrecover_unchecked is False


def test_strip_cfg_test_modules_preserves_trailing_code():
    # #943: code after an inline #[cfg(test)] module must survive (the greedy
    # DOTALL `.*` deleted everything to EOF).
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        _strip_cfg_test_modules,
    )

    text = (
        "fn before() {}\n"
        "#[cfg(test)]\nmod tests {\n    fn t() { let x = 1; }\n}\n"
        "pub fn after_admin() { admin.require_auth(); }\n"
    )
    out = _strip_cfg_test_modules(text)
    assert "before" in out
    assert "after_admin" in out
    assert "require_auth" in out
    assert "fn t()" not in out


def test_run_control_plane_scan_soroban_missing_auth(tmp_path):
    """#1268: Soroban control-plane scan reports #[contractimpl] functions that
    mutate state without require_auth, so the Phase 2 missing-require_auth trust
    boundary can fire."""
    src = tmp_path / "contracts" / "vault" / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(
        "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
        "#[contract]\n"
        "pub struct Vault;\n"
        "#[contractimpl]\n"
        "impl Vault {\n"
        "    pub fn deposit(env: Env, from: Address, amount: i128) {\n"
        "        env.storage().persistent().set(&from, &amount);\n"
        "    }\n"
        "    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {\n"
        "        from.require_auth();\n"
        "        let c = token::Client::new(&env, &to);\n"
        "        c.transfer(&from, &to, &amount);\n"
        "    }\n"
        "    pub fn balance(env: Env, id: Address) -> i128 {\n"
        "        env.storage().persistent().get(&id).unwrap_or(0)\n"
        "    }\n"
        "}\n"
    )
    result = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={},
        environment={"framework": "soroban"}, skip_tools=True,
    )
    assert isinstance(result, Actors)
    assert "require_auth" in result.authModel.lower()
    assert "deposit" in result.missingAuthFunctions
    # gated + read-only functions must not be flagged
    assert "withdraw" not in result.missingAuthFunctions
    assert "balance" not in result.missingAuthFunctions


def test_run_control_plane_scan_evm_no_missing_auth(tmp_path):
    """EVM targets leave missingAuthFunctions empty (Soroban-only signal)."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vault { function setFee(uint256 f) external onlyOwner {} }\n"
    )
    result = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={}, environment={}, skip_tools=True,
    )
    assert result.missingAuthFunctions == []


# ── #1778: whenNotPaused-only / project-specific-modifier setters ───────────


def test_whennotpaused_only_setter_is_unprotected(tmp_path):
    # #1778 HIGH: a setter guarded ONLY by whenNotPaused has NO access control —
    # whenNotPaused is a pause-state gate, not authorization. It must surface as
    # an unprotected setter, not be silently dropped.
    sol = tmp_path / "Fee.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Fee {
    uint256 public fee;
    function setFee(uint256 x) external whenNotPaused { fee = x; }
}
"""
    )
    result = _scan_file(sol, "Fee.sol")
    assert "setFee" in result.unprotected_setters
    actors = _build_actors([result], [])
    # setFee must not be attributed to any privileged actor.
    assert not any(any("setFee" in p for p in a.powers) for a in actors)
    boundaries = _detect_trust_boundaries([result], actors)
    assert any("unprotected setter" in b and "setFee" in b for b in boundaries)


def test_whennotpaused_plus_real_modifier_not_flagged(tmp_path):
    # #1778: whenNotPaused combined with a real access-control modifier (in either
    # order) is protected — must NOT be a false positive.
    sol = tmp_path / "Fee.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Fee {
    function setA(uint256 x) external whenNotPaused onlyOwner { a = x; }
    function setB(uint256 x) external onlyOwner whenNotPaused { b = x; }
}
"""
    )
    result = _scan_file(sol, "Fee.sol")
    assert "setA" not in result.unprotected_setters
    assert "setB" not in result.unprotected_setters


def test_project_specific_only_modifier_not_unprotected(tmp_path):
    # #1778 MEDIUM: a setter guarded by a project-specific onlyX modifier that
    # isn't in MODIFIER_ACTORS must not be falsely reported "unprotected".
    sol = tmp_path / "V.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function setOracle(address o) external onlyController { oracle = o; }
    function setGuard(address g) external onlyManager2 { guard = g; }
}
"""
    )
    result = _scan_file(sol, "V.sol")
    assert "setOracle" not in result.unprotected_setters
    assert "setGuard" not in result.unprotected_setters
    boundaries = _detect_trust_boundaries([result], _build_actors([result], []))
    assert not any("setOracle" in b or "setGuard" in b for b in boundaries)


def test_only_named_parameter_does_not_suppress_unprotected(tmp_path):
    # #1778: an onlyX token must be a *modifier* (after the parameter list), not a
    # parameter merely named onlyX — otherwise a genuine bug is hidden.
    sol = tmp_path / "V.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function setThing(address onlyOwner) external { thing = onlyOwner; }
}
"""
    )
    result = _scan_file(sol, "V.sol")
    assert "setThing" in result.unprotected_setters


# ── #1778: null / malformed scope actors ───────────────────────────────────


def test_build_actors_null_and_malformed_scope_actor():
    # #1778: a present-but-null name (and a non-dict entry) must not crash.
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        _build_soroban_actors,
    )

    scope_actors = [
        {"name": None, "trustLevel": "high"},
        "bogus-not-a-dict",
        {"name": "owner", "trustLevel": "high"},
    ]
    actors = _build_actors([], scope_actors)
    names = [a.name for a in actors]
    assert "owner" in names
    assert None not in names
    # the Soroban actor builder shares the same seeding code path.
    s_actors = _build_soroban_actors([], scope_actors)
    assert "owner" in [a.name for a in s_actors]


# ── #1778: ROLE_DEF_PATTERN visibility / ordering ──────────────────────────


def test_role_def_pattern_visibility_and_ordering():
    assert (
        ROLE_DEF_PATTERN.search(
            'bytes32 private constant MINTER_ROLE = keccak256("M");'
        ).group(1)
        == "MINTER_ROLE"
    )
    assert (
        ROLE_DEF_PATTERN.search("bytes32 internal constant BURNER_ROLE = 0x00;").group(1)
        == "BURNER_ROLE"
    )
    # `constant` before visibility must also match.
    assert (
        ROLE_DEF_PATTERN.search(
            'bytes32 constant public PAUSER_ROLE = keccak256("P");'
        ).group(1)
        == "PAUSER_ROLE"
    )


def test_private_constant_role_discovered_as_actor(tmp_path):
    # #1778: a `private constant *_ROLE` was previously missed, under-attributing
    # the actor and its powers.
    sol = tmp_path / "Token.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Token {
    bytes32 private constant MINTER_ROLE = keccak256("MINTER_ROLE");
}
"""
    )
    result = _scan_file(sol, "Token.sol")
    assert "MINTER_ROLE" in result.roles_defined
    assert "minter" in [a.name for a in _build_actors([result], [])]


# ── #1778: pause detection by prefix/substring ─────────────────────────────


def test_pause_detection_prefixed_names(tmp_path):
    # #1778: pauseAll / pauseVault / setPaused must all register pause presence.
    for src in (
        "function pauseAll() external {}",
        "function pauseVault() external {}",
        "function setPaused(bool p) external {}",
    ):
        sol = tmp_path / "P.sol"
        sol.write_text(
            "pragma solidity ^0.8.0;\ncontract P {\n" + src + "\n}\n"
        )
        result = _scan_file(sol, "P.sol")
        assert any("pause" in fn for fn in result.emergency_functions), src
        boundaries = _detect_trust_boundaries([result], _build_actors([result], []))
        assert any("emergency" in b for b in boundaries), src


# ── #1778: unused signals surfaced as boundaries; dead CREATE2 block ────────


def test_unused_scan_signals_surface_as_boundaries(tmp_path):
    # #1778: selfdestruct / transient-storage / reentrancy-guard / immutable
    # signals were collected but never reported. selfdestruct detection must also
    # survive removal of the dead CREATE2 pre-scan block.
    sol = tmp_path / "V.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    address public immutable factory;
    function kill() external { selfdestruct(payable(msg.sender)); }
    function guarded() external nonReentrant {}
    function poke() external { assembly { tstore(0, 1) } }
}
"""
    )
    result = _scan_file(sol, "V.sol")
    assert result.selfdestruct_present is True
    assert result.transient_storage is True
    assert result.reentrancy_guards
    assert result.immutables
    boundaries = _detect_trust_boundaries([result], _build_actors([result], []))
    assert any("selfdestruct" in b for b in boundaries)
    assert any("transient storage" in b for b in boundaries)
    assert any("reentrancy guard" in b for b in boundaries)
    assert any("immutable" in b for b in boundaries)


# ── #1778: collectors prune excluded dirs / don't follow symlink cycles ─────


def test_collect_source_files_prunes_and_survives_symlink_cycle(tmp_path):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        _collect_source_files,
        _find_source_root,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "A.sol").write_text("contract A {}")
    for dep in ("lib", "node_modules"):
        (tmp_path / dep).mkdir()
        (tmp_path / dep / "Dep.sol").write_text("contract Dep {}")
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "T.sol").write_text("contract T {}")
    # A symlink cycle must not make the walk hang / recurse unboundedly.
    try:
        (src / "self").symlink_to(src, target_is_directory=True)
    except (OSError, NotImplementedError):
        pass

    files = _collect_source_files(tmp_path, _find_source_root(tmp_path))
    names = {f.name for f in files}
    assert "A.sol" in names
    assert "Dep.sol" not in names   # lib / node_modules pruned
    assert "T.sol" not in names     # test dir pruned


def test_collect_rs_source_files_prunes_target(tmp_path):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        _collect_rs_source_files,
    )

    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text("pub fn f() {}")
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "build.rs").write_text("fn main() {}")

    names = {f.name for f in _collect_rs_source_files(tmp_path)}
    assert "lib.rs" in names
    assert "build.rs" not in names  # target pruned


# ── #1778: Soroban routing by substring + shared source field ──────────────


def test_soroban_routing_substring_and_source_fields(tmp_path):
    # #1778: framework detection must match dependency_scan — substring test and
    # scope.target.framework / fingerprint.framework sourcing (environment kept as
    # a fallback). A "soroban-sdk" framework must not fall through to the EVM path.
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn admin_set(env: Env, admin: Address) { admin.require_auth(); }\n"
    )

    # substring on environment.framework
    r1 = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={},
        environment={"framework": "soroban-sdk"}, skip_tools=True,
    )
    assert "require_auth" in r1.authModel.lower()

    # scope.target.framework (matches dependency_scan's primary source)
    r2 = run_control_plane_scan(
        tmp_path, scope={"target": {"framework": "Soroban"}}, fingerprint={},
        environment={}, skip_tools=True,
    )
    assert "require_auth" in r2.authModel.lower()

    # fingerprint.framework fallback
    r3 = run_control_plane_scan(
        tmp_path, scope={}, fingerprint={"framework": "soroban"},
        environment={}, skip_tools=True,
    )
    assert "require_auth" in r3.authModel.lower()


def test_real_modifier_captured_after_whennotpaused(tmp_path):
    # `whenNotPaused onlyOwner` must still credit onlyOwner — the old single-
    # capture regex stopped at whenNotPaused (the skipped _pauser) and dropped
    # the real access modifier, hiding the privileged function. (#917)
    sol = tmp_path / "C.sol"
    sol.write_text(
        "pragma solidity ^0.8.0;\n"
        "contract C {\n"
        "  function setFeeRate(uint256 x) external whenNotPaused onlyOwner "
        "{ fee = x; }\n"
        "}\n"
    )
    result = _scan_file(sol, "C.sol")
    assert ("setFeeRate", "onlyOwner") in result.guarded_functions


def test_scan_accumulators_carry_mutable_builder_marker():
    # AGENTS.md requires a genuinely-mutable accumulator to carry a
    # `# mutable builder: <why>` marker so a reader can tell an intentional
    # builder from a value object that was never migrated to frozen/slots —
    # neither per-file control-plane accumulator had one, so a contributor
    # could freeze them and break the accumulate-in-place scan. (#3226)
    import inspect

    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        _FileScanResult,
        _RsFileScanResult,
    )

    for cls in (_FileScanResult, _RsFileScanResult):
        decorator_line = inspect.getsource(cls).splitlines()[0]
        assert "# mutable builder:" in decorator_line, cls.__name__
        # Still a plain (mutable) dataclass — the marker documents that choice.
        assert not cls.__dataclass_params__.frozen


def test_bespoke_only_modifier_becomes_actor(tmp_path):
    # A hand-rolled `modifier onlyDAO()` (not in the generic MODIFIER_ACTORS
    # allowlist) is a real access role: the THORChain/Vader family uses onlyDAO
    # / onlyPOOLS / onlyFACTORY. Without recognising declared onlyX modifiers,
    # such a protocol reported actors:[] / authModel "none detected", which
    # starved the downstream privilege matrix and adversary-hypothesis lens.
    sol = tmp_path / "Vader.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract Vader {
    address public DAO;
    modifier onlyDAO() { require(msg.sender == DAO, "!DAO"); _; }
    function setParams(uint256 e, uint256 c) external onlyDAO { }
    function changeUTILS(address u) external onlyDAO { }
}
"""
    )
    result = _scan_file(sol, "Vader.sol")
    assert "onlyDAO" in result.custom_modifiers
    assert ("setParams", "onlyDAO") in result.custom_guarded_functions

    actors = _build_actors([result], [])
    dao = next((a for a in actors if a.name == "dao"), None)
    assert dao is not None, "onlyDAO modifier should yield a `dao` actor"
    assert any("setParams" in p for p in dao.powers)
    assert any("changeUTILS" in p for p in dao.powers)

    # auth model must NOT be "none detected" for a role-gated protocol
    model = _detect_auth_model([result])
    assert model != "none detected"
    assert "onlyDAO" in model


def test_bespoke_modifier_needs_declaration(tmp_path):
    # A parameter or token merely spelled `onlyFoo`, with no `modifier onlyFoo`
    # declaration, must NOT fabricate an actor.
    sol = tmp_path / "C.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract C {
    function f(address onlyFoo) external { }
}
"""
    )
    result = _scan_file(sol, "C.sol")
    assert result.custom_modifiers == []
    actors = _build_actors([result], [])
    assert not any(a.name == "foo" for a in actors)


# ── #3698: actors.json must not assert a complete actor model ───────────────


_ENTRYPOINT_LIKE = """
// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.28;

contract EntryPointLike {
    function handleOps(bytes[] calldata ops, address payable beneficiary)
        external
    {
        this.innerHandleOp(ops[0]);
        (bool ok, ) = beneficiary.call{value: 1}("");
        require(ok, "AA91 failed send to beneficiary");
    }

    function innerHandleOp(bytes calldata op) external returns (uint256) {
        require(msg.sender == address(this), "AA92 internal call only");
        return op.length;
    }
}
"""

_BASE_PAYMASTER_LIKE = """
pragma solidity ^0.8.28;

abstract contract BasePaymasterLike is Ownable {
    function withdrawTo(address payable to, uint256 a) public onlyOwner {}
    function addStake(uint32 d) external payable onlyOwner {}
}
"""


def _entrypoint_like_repo(tmp_path):
    src = tmp_path / "contracts" / "core"
    src.mkdir(parents=True)
    (src / "EntryPointLike.sol").write_text(_ENTRYPOINT_LIKE)
    (src / "BasePaymasterLike.sol").write_text(_BASE_PAYMASTER_LIKE)
    return tmp_path


def test_sender_compare_functions_found(tmp_path):
    """A `require(msg.sender == …)` guard with no modifier is a real privilege
    boundary the name-driven extractor cannot represent. (#3698)"""
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        evm_sender_compare_functions,
    )

    fns = evm_sender_compare_functions(_ENTRYPOINT_LIKE)
    assert "innerHandleOp" in fns
    assert "handleOps" not in fns


def test_sender_compare_ignores_modifier_guarded(tmp_path):
    """A function whose header already carries a modifier is discovered as an
    actor power, so it must not be counted as unmodelled. (#3698)"""
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        evm_sender_compare_functions,
    )

    text = """
contract C {
    function f() external onlyOwner { require(msg.sender != address(0)); }
}
"""
    assert evm_sender_compare_functions(text) == []


def test_actors_disclose_the_discovery_mechanism(tmp_path):
    """`coverageLimitation: ""` on an ERC-4337-shaped target read downstream as
    "the actor model is complete".

    The audited EntryPoint is ownerless and adminless: its roles are set by an
    in-body `msg.sender` comparison and by calldata field position, and the one
    actor the scan reports (`owner`) comes from the `BasePaymaster` reference
    base class. The scan is right to find no more — it discovers actors by name
    — but it must say so instead of shipping an empty limitation. (#3698)
    """
    repo = _entrypoint_like_repo(tmp_path)
    result = run_control_plane_scan(repo, {}, {}, {}, skip_tools=True)

    assert isinstance(result, Actors)
    lim = result.coverageLimitation
    assert lim, "an empty coverageLimitation asserts a complete actor model"
    assert "msg.sender" in lim
    assert "calldata field position" in lim
    assert "UNKNOWN" in lim
    # quantified, so a reader can go and look at the functions it names
    assert "innerHandleOp" in lim


def test_actors_disclose_no_scope_defined_actor(tmp_path):
    """Every actor inferred from source, none declared in scope.json, is worth
    saying: the one found here lives in a base class the target ships for
    integrators to inherit. (#3698)"""
    repo = _entrypoint_like_repo(tmp_path)
    result = run_control_plane_scan(repo, {}, {}, {}, skip_tools=True)
    assert [a.name for a in result.actors] == ["owner"]
    assert "No actor came from scope.json" in result.coverageLimitation


def test_actor_limitation_keeps_the_no_sources_clause(tmp_path):
    """The #3561 clause must survive: no source file read is still UNKNOWN."""
    empty = tmp_path / "empty"
    (empty / "contracts").mkdir(parents=True)
    result = run_control_plane_scan(empty, {}, {}, {}, skip_tools=True)
    assert "missingAuthFunctions was not computed" in result.coverageLimitation
    assert "Empty is UNKNOWN, not clean" in result.coverageLimitation


def test_soroban_actors_also_disclose(tmp_path):
    """Same defect, second copy: the Soroban path set `coverageLimitation`
    nowhere at all. (#3698)"""
    src = tmp_path / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(
        """
#[contractimpl]
impl Token {
    pub fn set_admin(env: Env, new_admin: Address) {
        new_admin.require_auth();
    }
}
"""
    )
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "t"\n')
    result = run_control_plane_scan(
        tmp_path, {}, {"framework": "soroban-sdk"}, {}, skip_tools=True,
    )
    assert "UNKNOWN" in result.coverageLimitation
    assert "require_auth" in result.coverageLimitation


# ── #3777: an access check called as an internal helper, not a modifier ──────


_GMX_FORK_VAULT = """
pragma solidity 0.6.12;
contract Vault {
    address public gov;
    address public priceFeed;
    bool public isSwapEnabled;
    mapping (address => bool) public isLiquidator;

    function setIsSwapEnabled(bool v) external { _onlyGov(); isSwapEnabled = v; }

    function setLiquidator(address l, bool a) external {
        _onlyGov();
        isLiquidator[l] = a;
    }

    function setPriceFeed(address p) external {
        _onlyGov();
        _validate(p != address(0), 1);
        priceFeed = p;
    }

    function setAnyoneCanCall(address p) external { priceFeed = p; }

    // we have this validation as a function instead of a modifier to reduce
    // contract size
    function _onlyGov() private view { _validate(msg.sender == gov, 53); }

    function _validate(bool cond, uint256 code) private view {
        require(cond, "Vault: forbidden");
    }
}
"""


def test_inbody_auth_helper_call_is_not_an_unprotected_setter(tmp_path):
    # #3777: GMX-v1 and its forks write the gov check as `_onlyGov();` in the
    # body ("we have this validation as a function instead of a modifier to
    # reduce contract size"), so the setter carries no modifier and no inline
    # msg.sender comparison of its own. Every configuration setter on the fork
    # was reported as "anyone to setX — unprotected setter", and Phase 2 budgeted
    # whole review lanes to those false boundaries.
    sol = tmp_path / "Vault.sol"
    sol.write_text(_GMX_FORK_VAULT)
    result = _scan_file(sol, "Vault.sol")
    assert "setIsSwapEnabled" not in result.unprotected_setters
    assert "setLiquidator" not in result.unprotected_setters
    assert "setPriceFeed" not in result.unprotected_setters
    boundaries = _detect_trust_boundaries([result], _build_actors([result], []))
    assert not any("setPriceFeed" in b and "unprotected setter" in b
                   for b in boundaries)


def test_inbody_auth_helper_fix_keeps_the_real_unprotected_setter(tmp_path):
    # #3777 (guard): the whole value of the pass is the setter that really is
    # permissionless. `setAnyoneCanCall` calls no helper and must survive.
    sol = tmp_path / "Vault.sol"
    sol.write_text(_GMX_FORK_VAULT)
    result = _scan_file(sol, "Vault.sol")
    assert "setAnyoneCanCall" in result.unprotected_setters


def test_auth_helper_resolved_by_body_not_by_name(tmp_path):
    # #3777 (guard): a callee qualifies by what its BODY does, never by its
    # name. `_onlyRecent` never reads msg.sender, so a setter calling it is
    # still unprotected — guessing from the `_onlyX` spelling would have
    # silenced a real finding.
    sol = tmp_path / "V.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function setFee(uint256 f) external { _onlyRecent(); fee = f; }
    function _onlyRecent() private view { require(block.timestamp > start); }
}
"""
    )
    result = _scan_file(sol, "V.sol")
    assert "setFee" in result.unprotected_setters


def test_auth_helper_must_be_called_as_a_statement(tmp_path):
    # #3777 (guard): a `view` helper whose result is DISCARDED can only revert,
    # which is what makes the pair sound. The same helper used as a value
    # (`if (_isGov()) {...}`) decides nothing on its own and must not suppress.
    sol = tmp_path / "V.sol"
    sol.write_text(
        """
pragma solidity ^0.8.0;
contract V {
    function setFee(uint256 f) external { if (_isGov()) { emit Noted(); } fee = f; }
    function _isGov() private view returns (bool) { return msg.sender == gov; }
}
"""
    )
    result = _scan_file(sol, "V.sol")
    assert "setFee" in result.unprotected_setters
