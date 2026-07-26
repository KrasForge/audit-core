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


def _issues(src: str, shape: str | None = None):
    out = find_safe_module_issues([("C.sol", src)])
    return [i for i in out if shape is None or i.shape == shape]


# -- comment / string stripping (Medium FN) ----------------------------------

# A comment mentioning `onlyOwner` / `msg.sender ==` inside an *ungated* module
# body must not register a phantom caller gate that suppresses the finding.
COMMENT_GATED_MODULE = """
contract SpendModule {
    ISafe public safe;
    function pay(address to, uint256 value) external {
        // gate note: only onlyOwner should call, i.e. msg.sender == owner (TODO)
        safe.execTransactionFromModule(to, value, "", Enum.Operation.Call);
    }
}
"""

# A `}` inside a string literal must not desync the brace-matched function walk
# and truncate the body before the value-moving call.
STRING_BRACE_MODULE = """
contract SpendModule {
    function pay(address to, uint256 value) external {
        bytes memory data = "}";
        safe.execTransactionFromModule(to, value, data, Enum.Operation.Call);
    }
}
"""

# A *real* in-body gate (live code, not a comment) must still suppress — the
# stripper blanks comments/strings only, never live source.
INBODY_GATED_MODULE = """
contract SpendModuleGated {
    ISafe public safe;
    address public owner;
    function pay(address to, uint256 value) external {
        require(msg.sender == owner, "not owner");
        safe.execTransactionFromModule(to, value, "", Enum.Operation.Call);
    }
}
"""


def test_comment_mentioning_gate_does_not_suppress_module():
    # Before the strip: `_AUTH_GUARD_RE` matches `onlyOwner` / `msg.sender ==`
    # inside the comment and marks the function gated → false negative.
    assert "safe-module-unguarded" in _shapes(COMMENT_GATED_MODULE)


def test_string_brace_does_not_desync_function_walk():
    # Before the strip: the `}` in "}" prematurely closes the body brace-match,
    # dropping the execTransactionFromModule call → false negative.
    assert "safe-module-unguarded" in _shapes(STRING_BRACE_MODULE)


def test_real_inbody_gate_still_quiet():
    # The stripper must not blank live `msg.sender == owner` code.
    assert _shapes(INBODY_GATED_MODULE) == set()


# -- multi-line-signature line accuracy (Low) --------------------------------

# The value-moving call sits on line 9; a naive `f.line + body.count("\n", ...)`
# under-counts by the 4-line signature span and reports line 5.
MULTILINE_MODULE = """
contract SpendModule {
    ISafe public safe;
    function pay(
        address to,
        uint256 value,
        bytes calldata data
    ) external {
        safe.execTransactionFromModule(to, value, data, Enum.Operation.Call);
    }
}
"""

# The `.enableModule(...)` wrapper call sits on line 7.
MULTILINE_ENABLE_WRAPPER = """
contract Installer {
    ISafe public safe;
    function install(
        address module
    ) external {
        safe.enableModule(module);
    }
}
"""


def test_module_finding_line_survives_multiline_signature():
    (issue,) = _issues(MULTILINE_MODULE, "safe-module-unguarded")
    assert issue.line == 9


def test_enablemodule_wrapper_line_survives_multiline_signature():
    (issue,) = _issues(MULTILINE_ENABLE_WRAPPER, "safe-enablemodule-unguarded")
    assert issue.line == 7


def test_guard_brick_line_points_at_unconditional_revert():
    # `revert("frozen")` is on line 10 of BAD_GUARD_BRICK; the signature spans
    # lines 3-8, which a keyword-relative body newline count would drop.
    (issue,) = _issues(BAD_GUARD_BRICK, "safe-guard-brick")
    assert issue.line == 10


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


# -- guard-brick: an early `return` is a passing path (#2610) ----------------

# Good guard, allowlist idiom: an inline early `return` on the allowed path, then
# a trailing `revert(...)` for everything else. A passing path exists, so the
# Safe keeps its guard-removal route and is not bricked.
GOOD_GUARD_EARLY_RETURN = """
contract AllowlistGuard is BaseGuard {
    mapping(address => bool) public allowed;
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        require(operation != Enum.Operation.DelegateCall, "no delegatecall");
        if (allowed[to]) return;
        revert("target not allowlisted");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""

# Same idiom with the early exit inside a block and a `require(false, ...)` as
# the deny arm — the closing `}` also resets the statement scan.
GOOD_GUARD_BLOCK_RETURN = """
contract AllowlistBlockGuard is BaseGuard {
    mapping(address => bool) public allowed;
    event Checked(address to);
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        require(operation != Enum.Operation.DelegateCall, "no delegatecall");
        if (allowed[to]) {
            emit Checked(to);
            return;
        }
        require(false, "target not allowlisted");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""

# A real brick whose body happens to declare a `returnData` local: the exit
# search is word-bounded, so an identifier merely starting with `return` must not
# excuse the unconditional revert.
BRICK_GUARD_RETURNDATA = """
contract BrickGuardReturnData is BaseGuard {
    function checkTransaction(
        address to, uint256 value, bytes memory data,
        Enum.Operation operation, uint256 safeTxGas, uint256 baseGas,
        uint256 gasPrice, address gasToken, address payable refundReceiver,
        bytes memory signatures, address msgSender
    ) external override {
        bytes memory returnData = abi.encode(to, operation);
        revert("frozen");
    }
    function checkAfterExecution(bytes32 hash, bool success) external override {}
}
"""


def test_guard_early_return_before_revert_is_not_a_brick():
    # The `if (allowed[to]) return; revert(...)` allowlist idiom has a passing
    # path, so the Safe can still route the transaction that removes the guard.
    # The walk reset its statement scan at the `;` after `return`, so the
    # trailing revert read as statement-initial and unconditional — a
    # safe-guard-brick false alarm on the most common guard shape there is.
    # (#2610)
    assert _shapes(GOOD_GUARD_EARLY_RETURN) == set()


def test_guard_block_return_before_require_false_is_not_a_brick():
    # Same passing path, with the early `return` inside an `if` block and
    # `require(false, ...)` as the deny arm: the closing `}` reset the statement
    # scan just as the `;` did, so this too was mis-reported as a brick. (#2610)
    assert _shapes(GOOD_GUARD_BLOCK_RETURN) == set()


def test_guard_brick_still_flagged_with_returndata_local():
    # The passing-exit search must be word-bounded: a `returnData` local (or a
    # `returns` clause) is not an exit, so a guard that really does revert on
    # every path stays flagged. (#2610)
    assert "safe-guard-brick" in _shapes(BRICK_GUARD_RETURNDATA)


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
