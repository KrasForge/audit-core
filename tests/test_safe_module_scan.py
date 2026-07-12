"""Golden fixtures and wiring tests for the safe-module-scan pass (2.12-2.13)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.safe_module_scan import (
    find_safe_module_issues,
)

# Bad (2.12a): a module routes a value-moving execTransactionFromModule for
# whoever calls it, with no owner / self / role gate — a universal spend key.
BAD_MODULE = """
contract SpendModule {
    ISafe public safe;
    function pay(address to, uint256 value) external {
        safe.execTransactionFromModule(to, value, "", Enum.Operation.Call);
    }
}
"""

# Bad (2.12b): an enableModule reachable from a non-owner / non-self path.
BAD_ENABLE = """
contract ModuleManager {
    mapping(address => address) internal modules;
    function enableModule(address module) public {
        modules[module] = SENTINEL;
    }
}
"""

# Bad (2.13a): a checkTransaction guard that never inspects the operation kind —
# a MultiSend delegatecall batch slips past it.
BAD_GUARD_DELEGATECALL = """
contract OnlyToGuard is BaseGuard {
    address public allowedTo;
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        require(to == allowedTo, "bad target");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""

# Bad (2.13b): a guard whose checkTransaction reverts unconditionally — no
# removal path, so the Safe is bricked.
BAD_GUARD_BRICK = """
contract BrickGuard is BaseGuard {
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        if (operation == Enum.Operation.DelegateCall) revert("no delegate");
        revert("frozen");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""

# Good module: the value-moving path is gated to the module's owner.
GOOD_MODULE = """
contract SpendModuleSafe {
    ISafe public safe;
    address public owner;
    function pay(address to, uint256 value) external onlyOwner {
        safe.execTransactionFromModule(to, value, "", Enum.Operation.Call);
    }
}
"""

# Good enableModule: the Safe's canonical `authorized` self-gate
# (msg.sender == address(this)) — only reachable via the Safe's own execTransaction.
GOOD_ENABLE = """
contract ModuleManagerSafe {
    mapping(address => address) internal modules;
    function enableModule(address module) public authorized {
        modules[module] = SENTINEL;
    }
}
"""

# Good guard: inspects the operation (rejects DelegateCall) and only ever reverts
# conditionally, so it neither is bypassed nor bricks the Safe.
GOOD_GUARD = """
contract StrictGuard is BaseGuard {
    address public allowedTo;
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        require(operation != Enum.Operation.DelegateCall, "no delegatecall");
        require(to == allowedTo, "bad target");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""

# Not a Safe module / guard file at all — must stay silent.
NOT_SAFE = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_safe_module_issues([("C.sol", src)])}


def test_unguarded_module_flagged():
    assert "safe-module-unguarded" in _shapes(BAD_MODULE)


def test_unguarded_enablemodule_flagged():
    assert "safe-enablemodule-unguarded" in _shapes(BAD_ENABLE)


def test_guard_delegatecall_bypass_flagged():
    assert "safe-guard-delegatecall-bypass" in _shapes(BAD_GUARD_DELEGATECALL)


def test_guard_brick_flagged():
    assert "safe-guard-brick" in _shapes(BAD_GUARD_BRICK)


def test_guard_brick_not_confused_with_conditional_revert():
    # The delegatecall-aware BAD_GUARD_BRICK still bricks (its second revert is
    # unconditional) but must NOT raise the delegatecall-bypass shape, since it
    # does inspect the operation.
    assert "safe-guard-delegatecall-bypass" not in _shapes(BAD_GUARD_BRICK)


def test_good_module_quiet():
    assert _shapes(GOOD_MODULE) == set()


def test_good_enablemodule_quiet():
    assert _shapes(GOOD_ENABLE) == set()


def test_good_guard_quiet():
    assert _shapes(GOOD_GUARD) == set()


def test_non_safe_ignored():
    assert _shapes(NOT_SAFE) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "SpendModule.sol").write_text(BAD_MODULE)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "safe-module-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "safe-module-scan")
    assert any(
        f["detector"] == "safe-module-unguarded" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import safe_module_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(safe_module_scan(str(repo), str(out)))
    assert any(r["tool"] == "safe-module-scan" for r in payload["runs"])
