"""Golden fixtures and wiring tests for the Uniswap V4 hook-scan pass (#542)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.hook_scan import find_hook_issues

# Bad: callback with no manager check, unsettled delta, reentrancy into the
# manager, and a return-delta hook with no access control.
BAD = """
import {IHooks} from "v4-core/interfaces/IHooks.sol";
contract BadHook is BaseHook {
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        poolManager.swap(key, params, "");
        return "";
    }
    function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
        external returns (bytes4, BeforeSwapDelta, uint24) {
        poolManager.swap(key, p, "");
        return (this.beforeSwap.selector, toBeforeSwapDelta(1, 2), 0);
    }
}
"""

# Good: manager-gated callback that settles, and an access-controlled hook.
GOOD = """
import {IHooks} from "v4-core/interfaces/IHooks.sol";
contract GoodHook is BaseHook {
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(poolManager), "not manager");
        poolManager.swap(key, params, "");
        poolManager.settle();
        poolManager.take(c, r, a);
        return "";
    }
    function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
        external returns (bytes4) {
        require(msg.sender == address(poolManager));
        return this.beforeSwap.selector;
    }
}
"""

# A getHookPermissions declaring a flag with no matching hook function.
PERMISSION_MISMATCH = """
contract H is BaseHook {
    function unlockCallback(bytes calldata d) external returns (bytes memory) {
        require(msg.sender == address(poolManager));
        return "";
    }
    function getHookPermissions() public pure returns (Hooks.Permissions memory) {
        return Hooks.Permissions({beforeSwap: true, afterSwap: true});
    }
}
"""

# Modern v4-periphery hook: BaseHook finalizes beforeSwap and the hook overrides
# `_beforeSwap`; the beforeSwap permission bit must map to the `_` override. (#1073)
MODERN_HOOK = """
contract ModernHook is BaseHook {
    function _beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
        internal override returns (bytes4, BeforeSwapDelta, uint24) {
        require(msg.sender == address(poolManager));
        return (BaseHook._beforeSwap.selector, toBeforeSwapDelta(0, 0), 0);
    }
    function getHookPermissions() public pure returns (Hooks.Permissions memory) {
        return Hooks.Permissions({beforeSwap: true});
    }
}
"""

NOT_A_HOOK = """
contract Token {
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_hook_issues([("H.sol", src)])}


def test_callback_auth_flagged():
    assert "callback-auth" in _shapes(BAD)


def test_unsettled_delta_flagged():
    assert "unsettled-delta" in _shapes(BAD)


def test_return_delta_unchecked_flagged():
    assert "return-delta-unchecked" in _shapes(BAD)


def test_hook_reentrancy_flagged():
    assert "hook-reentrancy" in _shapes(BAD)


def test_permission_mismatch_flagged():
    assert "permission-mismatch" in _shapes(PERMISSION_MISMATCH)


def test_underscore_override_no_permission_mismatch():
    # #1073: a `_beforeSwap` override satisfies the beforeSwap permission bit.
    assert "permission-mismatch" not in _shapes(MODERN_HOOK)


def test_good_hook_quiet():
    assert _shapes(GOOD) == set()


def test_non_hook_ignored():
    assert _shapes(NOT_A_HOOK) == set()


# A commented-out delta op: the only `poolManager.swap(...)` in the callback sits
# behind `//`, so nothing is actually left unsettled. (#2561)
COMMENTED_DELTA = """
contract Router is BaseHook {
    function unlockCallback(bytes calldata data)
        external onlyPoolManager returns (bytes memory) {
        // poolManager.swap(key, params, "");  // moved to the periphery router
        return abi.encode(0);
    }
}
"""

# A prose block comment that merely *mentions* the manager check; the callback
# itself is wide open. (#2561)
COMMENT_FAKE_GUARD = """
contract Bad is BaseHook {
    function unlockCallback(bytes calldata data) external override returns (bytes memory) {
        /* only the PoolManager reaches this: require(msg.sender == poolManager)
           is enforced by the manager's own unlock() lock. */
        return "";
    }
}
"""

# A permission flag that is commented out, next to a live one that is honoured.
COMMENTED_PERMISSION = """
contract P is BaseHook {
    function getHookPermissions() public pure returns (Hooks.Permissions memory) {
        return Hooks.Permissions({
            // beforeSwap: true,  // re-enable once the router lands
            afterSwap: true
        });
    }
    function afterSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata,
        BalanceDelta, bytes calldata) external returns (bytes4, int128) {
        require(msg.sender == address(poolManager));
        return (this.afterSwap.selector, 0);
    }
}
"""


def test_commented_delta_op_not_flagged():
    # The callback's only swap() is commented out, so no delta is ever opened;
    # matching raw source reported a phantom unsettled-delta an auditor would
    # have to chase into a dead comment. (#2561)
    assert "unsettled-delta" not in _shapes(COMMENTED_DELTA)


def test_comment_cannot_fake_manager_guard():
    # A block comment quoting `require(msg.sender == poolManager)` satisfied the
    # guard regex on raw source, hiding a completely unauthenticated
    # unlockCallback — a missed high-severity bug. (#2561)
    assert "callback-auth" in _shapes(COMMENT_FAKE_GUARD)


def test_commented_permission_flag_not_flagged():
    # A commented-out `beforeSwap: true` in getHookPermissions is not a declared
    # permission bit, so it must not raise permission-mismatch. (#2561)
    assert _shapes(COMMENTED_PERMISSION) == set()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Hook.sol").write_text(BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "hook-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "hook-scan")
    assert any(f["detector"] == "callback-auth" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import hook_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(hook_scan(str(repo), str(out)))
    assert any(r["tool"] == "hook-scan" for r in payload["runs"])
