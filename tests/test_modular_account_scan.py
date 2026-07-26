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

# Comment-parked guard: the ONLY `msg.sender ==` is inside a comment, so
# _INSTALL_GUARD_RE must not treat it as a real gate — `unguarded-module-install`
# must still fire. A real moduleTypeId check keeps `missing-module-type-check`
# quiet, so the guard is the only variable. (#1884)
COMMENT_GUARD_ACCOUNT = """
contract CommentGuardAccount {
    mapping(bytes4 => address) public validators;

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
    {
        // caller must be owner: require(msg.sender == owner)
        require(moduleTypeId == 1, "wrong type");
        validators[bytes4(initData)] = module;
    }
}
"""

# Comment-parked type check: `supportsInterface` / `moduleTypeId` appear only in a
# comment, so `missing-module-type-check` must still fire. A real owner gate keeps
# `unguarded-module-install` quiet. (#1884)
COMMENT_TYPE_ACCOUNT = """
contract CommentTypeAccount {
    mapping(bytes4 => address) public validators;
    address public owner;

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
    {
        require(msg.sender == owner, "not owner");
        // validate type: check moduleTypeId and call supportsInterface
        validators[bytes4(initData)] = module;
    }
}
"""

# A `}` inside a string literal in the install body must not truncate the
# brace-matched function body: the real owner gate and moduleTypeId check that
# follow the string must still be seen, so the account stays quiet. Before
# stripping, the string `}` closes the body early and both guards are lost,
# producing two false positives. (#1884)
STRING_BRACE_ACCOUNT = """
contract StringBraceAccount {
    mapping(bytes4 => address) public validators;
    address public owner;

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
    {
        require(bytes(initData).length > 0, "bad } brace in message");
        require(msg.sender == owner, "not owner");
        require(moduleTypeId == 1, "wrong type");
        validators[bytes4(initData)] = module;
    }
}
"""

# Comment-parked route guard: the `require(validator != address(0))` lives only in
# a comment, so `validator-selector-bypass` must still fire. The install is fully
# gated + type-checked so it contributes nothing. (#1884)
COMMENT_ROUTE_ACCOUNT = """
contract CommentRouteAccount {
    mapping(bytes4 => address) public validators;

    function installModule(uint256 moduleTypeId, address module, bytes calldata initData)
        external
        onlyOwner
    {
        require(moduleTypeId == 1, "wrong type");
        validators[bytes4(initData)] = module;
    }

    function validateUserOp(bytes32 userOpHash, bytes calldata sig)
        external
        returns (uint256)
    {
        // TODO: require(validator != address(0))
        address validator = validators[msg.sig];
        return IValidator(validator).validateUserOp(userOpHash, sig);
    }
}
"""

# Comment-parked namespace markers: `erc7201` / `StorageSlot` appear only in a
# comment while the module actually writes fixed low slots, so
# `unnamespaced-module-storage` must still fire. (#1884)
COMMENT_NAMESPACE_MODULE = """
contract CommentNamespaceModule is IValidator {
    // uses erc7201 namespaced storage via StorageSlot (aspirational, not real)
    uint256 public counter;
    mapping(address => bool) public enabled;

    function onInstall(bytes calldata data) external {
        enabled[msg.sender] = true;
    }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }
}
"""


# Stateless ERC-7579 validator: every `<type> <name>;` is a member of `struct Sig`
# or a local in a function body — the module declares no storage at all, so
# `unnamespaced-module-storage` must stay quiet. (#2614)
STATELESS_MODULE = """
contract StatelessValidator is IValidator {
    struct Sig {
        uint256 v;
        address signer;
        bytes32 r;
    }

    function onInstall(bytes calldata data) external {}

    function onUninstall(bytes calldata data) external {}

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }

    function validateUserOp(bytes32 h, bytes calldata s) external pure returns (uint256) {
        address signer = ecrecover(h, 27, bytes32(0), bytes32(0));
        uint256 ok = 1;
        return signer == address(0) ? ok : 0;
    }
}
"""

# Stateless module whose only `<type> <name>;` lines are a modifier local and a
# constructor local — neither is storage. (#2614)
LOCALS_ONLY_MODULE = """
contract LocalsOnlyValidator is IValidator {
    modifier onlyFresh() {
        uint256 stamp = block.timestamp;
        require(stamp > 0, "stale");
        _;
    }

    constructor() {
        address deployer = msg.sender;
        require(deployer != address(0), "bad deployer");
    }

    function onInstall(bytes calldata data) external onlyFresh {}

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }
}
"""

# Real storage declared *after* a function body: blanking the nested blocks must
# not blank the contract-body top level, so the fixed-slot finding still fires
# and still points at the state variable's own line. (#2614)
STORAGE_AFTER_FUNCTION_MODULE = """
contract LateStorageValidator is IValidator {
    struct Sig {
        uint256 v;
    }

    function onInstall(bytes calldata data) external {
        uint256 local = 1;
    }

    mapping(address => bool) public enabled;

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == 1;
    }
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


def test_comment_guard_does_not_suppress_unguarded_install():
    # `msg.sender ==` only in a comment must not count as a real gate. (#1884)
    assert _shapes(COMMENT_GUARD_ACCOUNT) == {"unguarded-module-install"}


def test_comment_type_check_does_not_suppress_missing_type():
    # `supportsInterface` / `moduleTypeId` only in a comment must not count. (#1884)
    assert _shapes(COMMENT_TYPE_ACCOUNT) == {"missing-module-type-check"}


def test_string_brace_does_not_truncate_body():
    # A `}` inside a string literal must not truncate the function body and hide
    # the real owner gate + moduleTypeId check that follow it. (#1884)
    assert _shapes(STRING_BRACE_ACCOUNT) == set()


def test_comment_route_guard_does_not_suppress_selector_bypass():
    # A route guard parked in a comment must not suppress the bypass finding. (#1884)
    assert _shapes(COMMENT_ROUTE_ACCOUNT) == {"validator-selector-bypass"}


def test_comment_namespace_marker_does_not_suppress_storage():
    # `erc7201` / `StorageSlot` only in a comment must not mark a fixed-slot module
    # as namespaced; `unnamespaced-module-storage` must still fire. (#1884)
    assert "unnamespaced-module-storage" in _shapes(COMMENT_NAMESPACE_MODULE)


def test_struct_members_are_not_module_storage():
    # `_STATE_VAR_RE` is `^\s*`-anchored over the whole file, so struct members
    # and function locals read as state variables and `unnamespaced-module-storage`
    # fired on a stateless ERC-7579 validator that declares no storage — a High-
    # traffic false alarm on exactly the modules that got namespacing right by
    # holding no state. (#2614)
    assert _shapes(STATELESS_MODULE) == set()


def test_modifier_and_constructor_locals_are_not_module_storage():
    # Locals in a modifier / constructor body are not storage either; a module
    # whose only declarations are those must not be flagged. (#2614)
    assert _shapes(LOCALS_ONLY_MODULE) == set()


def test_real_storage_after_function_still_flagged():
    # Blanking nested blocks must not swallow the contract-body top level: a real
    # fixed-slot mapping declared after a function body still fires, anchored to
    # its own line. (#2614)
    issues = [i for i in find_modular_account_issues(
        [("M.sol", STORAGE_AFTER_FUNCTION_MODULE)])
        if i.shape == "unnamespaced-module-storage"]
    assert len(issues) == 1
    line = STORAGE_AFTER_FUNCTION_MODULE.splitlines()[issues[0].line - 1]
    assert "mapping(address => bool) public enabled;" in line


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
