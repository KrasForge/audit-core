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
