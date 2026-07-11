"""Golden fixtures and wiring tests for the ERC-4337 aa-scan pass (#544)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.aa_scan import find_aa_issues

# Bad: paymaster sponsors unconditionally, no EntryPoint check, banned env read.
BAD = """
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
contract BadPaymaster is IPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        external returns (bytes memory context, uint256 validationData) {
        return ("", 0);
    }
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256) {
        uint256 t = block.timestamp;
        return 0;
    }
    function execute(address to, uint256 v, bytes calldata d) external {
        (bool s, ) = to.call{value: v}(d);
    }
}
"""

# Bad factory: CREATE2 salt not bound to a signature.
FACTORY = """
import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
contract Factory {
    function createAccount(address owner, uint256 salt) external returns (address) {
        return address(new Account{salt: bytes32(salt)}(owner));
    }
}
"""

# Good: EntryPoint-gated, spend-limited, no banned env reads.
GOOD = """
import {IPaymaster} from "account-abstraction/interfaces/IPaymaster.sol";
contract GoodPaymaster is IPaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 maxCost)
        external returns (bytes memory context, uint256 validationData) {
        _requireFromEntryPoint();
        require(allowlist[userOp.sender], "not sponsored");
        require(maxCost <= budget);
        return ("", 0);
    }
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 h, uint256 m)
        external returns (uint256) {
        _requireFromEntryPoint();
        return 0;
    }
    function execute(address to, uint256 v, bytes calldata d) external {
        _requireFromEntryPoint();
    }
}
"""

NOT_AA = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_aa_issues([("A.sol", src)])}


def test_missing_entrypoint_check_flagged():
    assert "missing-entrypoint-check" in _shapes(BAD)


def test_paymaster_drain_flagged():
    assert "paymaster-drain" in _shapes(BAD)


def test_validation_storage_access_flagged():
    assert "validation-storage-access" in _shapes(BAD)


def test_initcode_frontrun_flagged():
    assert "initcode-frontrun" in _shapes(FACTORY)


def test_good_paymaster_quiet():
    assert _shapes(GOOD) == set()


def test_non_aa_ignored():
    assert _shapes(NOT_AA) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Paymaster.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "aa-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "aa-scan")
    assert any(f["detector"] == "missing-entrypoint-check" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import aa_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(aa_scan(str(repo), str(out)))
    assert any(r["tool"] == "aa-scan" for r in payload["runs"])


def test_verifying_paymaster_without_budget_flagged():
    # #1024: a VerifyingPaymaster that recovers a signer via require(sig) but
    # enforces no per-user budget must be flagged — a bare require( no longer
    # counts as a spend gate.
    vp = """contract VP {
        function validatePaymasterUserOp(bytes calldata op, bytes32 h, uint256 maxCost)
            external returns (bytes memory, uint256) {
            address signer = ECDSA.recover(h, sig);
            require(signer == verifyingSigner, "bad sig");
            return ("", 0);
        }
    }"""
    assert "paymaster-drain" in _shapes(vp)


def test_owner_gate_is_not_entrypoint_check():
    # #1072: a validateUserOp gated by require(msg.sender == owner) — not the
    # EntryPoint — must still be flagged missing-entrypoint-check.
    a = """contract A {
        function validateUserOp(bytes calldata op, bytes32 h, uint256 m)
            external returns (uint256) {
            require(msg.sender == owner, "not owner");
            return 0;
        }
    }"""
    assert "missing-entrypoint-check" in _shapes(a)
