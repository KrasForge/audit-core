"""Tests for the stale-Chainlink detector (#314)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_scan import find_stale_oracle

BAD = """
contract Consumer {
    function getPrice() public view returns (uint256) {
        (, int256 price, , , ) = feed.latestRoundData();
        return uint256(price);
    }
}
"""

GOOD = """
contract Consumer {
    function getPrice() public view returns (uint256) {
        (uint80 roundId, int256 price, , uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(price > 0, "bad price");
        require(block.timestamp - updatedAt <= HEARTBEAT, "stale");
        require(answeredInRound >= roundId, "stale round");
        return uint256(price);
    }
}
"""

NO_ORACLE = """
contract Consumer {
    function getPrice() public view returns (uint256) { return 1e18; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_stale_oracle([("C.sol", src)])}


def test_unchecked_latest_round_flags():
    issues = find_stale_oracle([("C.sol", BAD)])
    assert issues
    assert issues[0].shape == "stale-oracle"
    assert "getPrice" in issues[0].snippet


def test_guarded_read_is_quiet():
    assert _shapes(GOOD) == set()


def test_no_oracle_quiet():
    assert _shapes(NO_ORACLE) == set()


def test_positive_check_without_staleness_still_flags():
    src = """
    contract C {
        function p() public view returns (uint256) {
            (, int256 price, , , ) = feed.latestRoundData();
            require(price > 0);
            return uint256(price);
        }
    }
    """
    # positive answer alone is not enough; staleness fields are still missing
    assert "stale-oracle" in _shapes(src)


def test_to_dict_shape():
    d = find_stale_oracle([("C.sol", BAD)])[0].to_dict()
    assert set(d) == {"shape", "file", "line", "snippet", "rationale"}
