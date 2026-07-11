"""Golden fixtures and wiring tests for the ERC-6900/7579 modular-account pass (#751)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.modular_account_scan import (
    find_modular_account_issues,
)

# Bad account: installModule is reachable with no gate and never checks the
# module type; validateUserOp routes by selector to a module with no guard.
BAD_ACCOUNT = """
contract BadModularAccount {
    mapping(bytes4 => address) public validators;
    address public owner;

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
    {
        IModule(module).onInstall(initData);
        validators[bytes4(initData)] = module;
    }

    function validateUserOp(bytes32 userOpHash, bytes calldata sig)
        external
        returns (uint256)
    {
        address validator = validators[msg.sig];
        return IValidator(validator).validateUserOp(userOpHash, sig);
    }
}
"""

# Bad module: fixed (non-namespaced) storage slots shared with the account.
BAD_MODULE = """
contract BadValidatorModule is IValidator {
    uint256 public counter;
    mapping(address => bool) public enabled;

    function onInstall(bytes calldata data) external {
        counter = 0;
        enabled[msg.sender] = true;
    }

    function onUninstall(bytes calldata data) external {
        enabled[msg.sender] = false;
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function validateUserOp(bytes32 h, bytes calldata s) external view returns (uint256) {
        return enabled[msg.sender] ? 0 : 1;
    }
}
"""

# Good account: gated install with a module-type check, and selector routing
# that verifies the routed validator is registered.
GOOD_ACCOUNT = """
contract GoodModularAccount {
    mapping(bytes4 => address) private _validators;
    address public owner;

    modifier onlyEntryPointOrSelf() {
        require(msg.sender == owner || msg.sender == address(this), "not authorized");
        _;
    }

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
        onlyEntryPointOrSelf
    {
        require(moduleTypeId == MODULE_TYPE_VALIDATOR, "type mismatch");
        require(IERC165(module).supportsInterface(type(IValidator).interfaceId), "wrong type");
        _validators[bytes4(initData)] = module;
        IModule(module).onInstall(initData);
    }

    function validateUserOp(bytes32 userOpHash, bytes calldata sig)
        external
        returns (uint256)
    {
        address validator = _validators[msg.sig];
        require(validator != address(0), "no validator for selector");
        return IValidator(validator).validateUserOp(userOpHash, sig);
    }
}
"""

# Good module: ERC-7201 namespaced storage, no fixed-slot collisions.
GOOD_MODULE = """
contract GoodValidatorModule is IValidator {
    /// @custom:storage-location erc7201:my.module.storage
    struct ModuleStorage {
        mapping(address => bool) enabled;
    }

    bytes32 private constant STORAGE_SLOT = keccak256("erc7201:my.module.storage");

    function _s() private pure returns (ModuleStorage storage s) {
        bytes32 slot = STORAGE_SLOT;
        assembly {
            s.slot := slot
        }
    }

    function onInstall(bytes calldata data) external {
        _s().enabled[msg.sender] = true;
    }

    function onUninstall(bytes calldata data) external {
        _s().enabled[msg.sender] = false;
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }
}
"""

# Bad module: fixed-slot state vars plus a role keccak (keccak256("ADMIN")). A
# bare keccak is not ERC-7201 namespaced storage, so `unnamespaced-module-storage`
# must still fire — the role hash must not be mistaken for a namespace. (#1069)
ROLE_KECCAK_MODULE = """
contract RoleKeccakModule is IValidator {
    uint256 public counter;
    mapping(address => bool) public enabled;
    bytes32 constant ADMIN_ROLE = keccak256("ADMIN");

    function onInstall(bytes calldata data) external {
        enabled[msg.sender] = true;
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }
}
"""

NOT_MODULAR = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_modular_account_issues([("M.sol", src)])}


def test_unguarded_module_install_flagged():
    assert "unguarded-module-install" in _shapes(BAD_ACCOUNT)


def test_missing_module_type_check_flagged():
    assert "missing-module-type-check" in _shapes(BAD_ACCOUNT)


def test_validator_selector_bypass_flagged():
    assert "validator-selector-bypass" in _shapes(BAD_ACCOUNT)


def test_unnamespaced_module_storage_flagged():
    assert "unnamespaced-module-storage" in _shapes(BAD_MODULE)


def test_role_keccak_module_not_namespaced():
    # A bare keccak256("ADMIN") role hash must not be mistaken for ERC-7201
    # namespaced storage; the fixed-slot collision must still fire. (#1069)
    assert "unnamespaced-module-storage" in _shapes(ROLE_KECCAK_MODULE)


def test_good_account_quiet():
    assert _shapes(GOOD_ACCOUNT) == set()


def test_good_module_quiet():
    assert _shapes(GOOD_MODULE) == set()


def test_non_modular_ignored():
    assert _shapes(NOT_MODULAR) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Account.sol").write_text(BAD_ACCOUNT)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "modular-account-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "modular-account-scan")
    assert any(f["detector"] == "unguarded-module-install" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import modular_account_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(modular_account_scan(str(repo), str(out)))
    assert any(r["tool"] == "modular-account-scan" for r in payload["runs"])
