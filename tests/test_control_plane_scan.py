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
