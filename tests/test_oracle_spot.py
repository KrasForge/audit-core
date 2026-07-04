"""Tests for the spot-price manipulation detector (#315)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_scan import (
    find_oracle_issues,
    find_spot_price,
)

RESERVES_BAD = """
contract Pricer {
    function getPrice() public view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        return uint256(r1) * 1e18 / uint256(r0);
    }
}
"""

TWAP_GOOD = """
contract Pricer {
    function getPrice() public view returns (uint256) {
        return twapOracle.consult(token, 1e18);
    }
}
"""

CUMULATIVE_GOOD = """
contract Pricer {
    function getPrice() public view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        uint256 p = pair.price0CumulativeLast();
        return p;
    }
}
"""

BALANCE_BAD = """
contract Pricer {
    function getPrice() public view returns (uint256) {
        return a.balanceOf(pool) * 1e18 / b.balanceOf(pool);
    }
}
"""

BALANCE_NON_PRICE = """
contract Vault {
    function totalHeld() public view returns (uint256) {
        return a.balanceOf(pool) + b.balanceOf(pool);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_spot_price([("P.sol", src)])}


def test_reserves_price_flags():
    assert "spot-price" in _shapes(RESERVES_BAD)


def test_twap_consult_is_quiet():
    assert _shapes(TWAP_GOOD) == set()


def test_cumulative_guard_is_quiet():
    assert _shapes(CUMULATIVE_GOOD) == set()


def test_balance_ratio_price_flags():
    assert "spot-price" in _shapes(BALANCE_BAD)


def test_balance_non_price_is_quiet():
    assert _shapes(BALANCE_NON_PRICE) == set()


def test_combined_includes_both_detectors():
    stale = """
    contract C {
        function p() public view returns (uint256) {
            (, int256 x, , , ) = feed.latestRoundData();
            return uint256(x);
        }
    }
    """
    shapes = {i.shape for i in find_oracle_issues([("a.sol", RESERVES_BAD), ("b.sol", stale)])}
    assert {"spot-price", "stale-oracle"} <= shapes
