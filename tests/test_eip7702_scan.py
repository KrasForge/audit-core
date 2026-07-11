"""Golden fixtures and wiring tests for the EIP-7702 scan pass (#543)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.eip7702_scan import find_eip7702_issues

# Bad: broken is-EOA check, unprotected delegation init, non-namespaced storage.
BAD = """
contract Delegate7702 {
    address owner;
    uint256 balance;
    function initialize(address _owner) external { owner = _owner; }
    function onlyHuman() external {
        require(tx.origin == msg.sender, "no contracts");
    }
    function guard(address a) internal view returns (bool) { return !isContract(a); }
}
"""

# Good: guarded init, namespaced storage, real caller check. The initialiser is
# gated by a real caller check (msg.sender == address(this)) — an OZ
# `initializer` modifier alone is NOT enough, it only blocks re-init. (#1025)
GOOD = """
contract Delegate7702Safe {
    /// @dev delegation target with ERC-7201 namespaced storage
    /// @custom:storage-location erc7201:my.delegate.storage
    bytes32 private constant SLOT = keccak256("erc7201:my.delegate.storage");
    function initialize(address _owner) external initializer {
        require(msg.sender == address(this), "only self");
    }
    function auth() external { require(msg.sender == owner); }
}
"""

# Bad: `initialize` is guarded ONLY by the OZ `initializer` modifier, which
# blocks a second init but not the first attacker call — front-runnable after a
# 7702 delegation. Must still fire `unprotected-delegation-init`. (#1025)
INITIALIZER_ONLY = """
contract Delegate7702InitOnly {
    address owner;
    function initialize(address _owner) external initializer { owner = _owner; }
    function delegateThing() external {}
}
"""

# Bad: fixed-slot state vars plus a role keccak (keccak256("ADMIN")) — a bare
# keccak is not ERC-7201 namespaced storage, so `redelegation-storage-collision`
# must still fire. (#1069)
ROLE_KECCAK = """
contract Delegate7702Roles {
    address owner;
    uint256 balance;
    bytes32 constant ADMIN_ROLE = keccak256("ADMIN");
    function delegateThing() external {}
    function initialize(address o) external {
        require(msg.sender == address(this));
        owner = o;
    }
}
"""

# The extcodesize idiom, still a broken EOA check.
EXTCODESIZE = """
contract C {
    function isEOA(address a) internal view returns (bool) {
        uint256 size;
        assembly { size := extcodesize(a) }
        return size == 0;
    }
    function delegateThing() external {}
}
"""

# Not delegation-related and no EOA idiom.
CLEAN = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""

# Bad: ERC-7914 transferFromNative pulls native ETH without decrementing a
# per-spender allowance — a standing/unbounded native allowance.
BAD_7914 = """
contract Native7914 {
    mapping(address => mapping(address => uint256)) public nativeAllowance;
    function transferFromNative(address from, address to, uint256 amount)
        external returns (bool)
    {
        (bool ok, ) = to.call{value: amount}("");
        return ok;
    }
}
"""

# Good: transferFromNative decrements the per-spender native allowance.
GOOD_7914 = """
contract Native7914Safe {
    mapping(address => mapping(address => uint256)) public nativeAllowance;
    function transferFromNative(address from, address to, uint256 amount)
        external returns (bool)
    {
        nativeAllowance[from][msg.sender] -= amount;
        (bool ok, ) = to.call{value: amount}("");
        return ok;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_eip7702_issues([("D.sol", src)])}


def test_broken_eoa_check_txorigin_flagged():
    assert "broken-eoa-check" in _shapes(BAD)


def test_broken_eoa_check_extcodesize_flagged():
    assert "broken-eoa-check" in _shapes(EXTCODESIZE)


def test_unprotected_delegation_init_flagged():
    assert "unprotected-delegation-init" in _shapes(BAD)


def test_redelegation_storage_collision_flagged():
    assert "redelegation-storage-collision" in _shapes(BAD)


def test_good_delegate_quiet():
    assert _shapes(GOOD) == set()


def test_initializer_only_init_flagged():
    # OZ `initializer` alone is not a caller check — the first call is still
    # front-runnable after delegation. (#1025)
    assert "unprotected-delegation-init" in _shapes(INITIALIZER_ONLY)


def test_role_keccak_not_namespaced_storage():
    # A bare keccak256("ADMIN") role hash must not be mistaken for ERC-7201
    # namespaced storage; the fixed-slot collision must still fire. (#1069)
    assert "redelegation-storage-collision" in _shapes(ROLE_KECCAK)


def test_clean_contract_quiet():
    assert _shapes(CLEAN) == set()


def test_erc7914_standing_native_allowance_flagged():
    assert "erc7914-standing-native-allowance" in _shapes(BAD_7914)


def test_erc7914_bounded_allowance_quiet():
    assert "erc7914-standing-native-allowance" not in _shapes(GOOD_7914)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Delegate.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "eip7702-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "eip7702-scan")
    assert any(f["detector"] == "broken-eoa-check" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import eip7702_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(eip7702_scan(str(repo), str(out)))
    assert any(r["tool"] == "eip7702-scan" for r in payload["runs"])
