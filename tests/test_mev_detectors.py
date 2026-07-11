"""Golden fixtures for the MEV / ordering detectors (#346)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.mev_scan import find_mev_issues

ZERO_MINOUT_V2 = """
contract Trader {
    IRouter router;
    function go(uint256 amountIn, address[] calldata path) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);
    }
}
"""

V3_STRUCT = """
contract Trader3 {
    function go() external {
        ISwapRouter.ExactInputSingleParams memory p = ISwapRouter.ExactInputSingleParams({
            tokenIn: a, tokenOut: b, fee: 3000, recipient: msg.sender,
            deadline: block.timestamp, amountIn: 1e18, amountOutMinimum: 0, sqrtPriceLimitX96: 0
        });
        router.exactInputSingle(p);
    }
}
"""

SAFE = """
contract SafeTrader {
    IRouter router;
    function go(uint256 amountIn, uint256 minOut, address[] calldata path, uint256 dl) external {
        require(dl > block.timestamp, "expired");
        router.swapExactTokensForTokens(amountIn, minOut, path, msg.sender, dl);
    }
}
"""

# A function *named* swap must not be flagged as a call.
DEFINITION_ONLY = """
contract Pool {
    function swap(uint256 amount, uint256 minOut) external returns (uint256) {
        return amount + minOut;
    }
}
"""

# Uniswap V3-core: pool.swap(recipient, zeroForOne, amountSpecified,
# sqrtPriceLimitX96, data) — the 0 is the price limit, not a min-out. (#1067)
V3_CORE_SWAP = """
contract Trader {
    IUniswapV3Pool pool;
    function go(address recipient, int256 amount) external {
        pool.swap(recipient, true, amount, 0, "");
    }
}
"""

# addLiquidity with 0 for both amountMin bounds — a real slippage hole.
ADD_LIQ_ZERO = """
contract LP {
    IRouter router;
    function go(address a, address b, uint256 da, uint256 db) external {
        router.addLiquidity(a, b, da, db, 0, 0, msg.sender, block.timestamp);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_mev_issues([("C.sol", src)])}


def test_zero_minout_v2_flagged():
    shapes = _shapes(ZERO_MINOUT_V2)
    assert "missing-slippage" in shapes
    assert "unprotected-deadline" in shapes


def test_v3_struct_flagged():
    shapes = _shapes(V3_STRUCT)
    assert "missing-slippage" in shapes
    assert "unprotected-deadline" in shapes


def test_safe_swap_clean():
    assert _shapes(SAFE) == set()


def test_function_definition_not_flagged():
    assert _shapes(DEFINITION_ONLY) == set()


def test_v3_core_swap_price_limit_not_slippage():
    # #1067: pool.swap's trailing 0 is sqrtPriceLimitX96, not a minimum-out.
    assert "missing-slippage" not in _shapes(V3_CORE_SWAP)


def test_add_liquidity_zero_min_flagged():
    # The positional amountMin bounds are still checked for known signatures.
    assert "missing-slippage" in _shapes(ADD_LIQ_ZERO)


def test_line_reported():
    issues = find_mev_issues([("C.sol", ZERO_MINOUT_V2)])
    hit = next(i for i in issues if i.shape == "missing-slippage")
    assert hit.line == 5
