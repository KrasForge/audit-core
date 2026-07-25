"""Regression tests for the oracle-scan fix batch (#1863).

Covers: the custom-error / IGNORECASE positive-answer guard no longer firing a
false ``stale-oracle``; comment / string stripping; read-site line anchoring;
the deprecated ``latestAnswer()`` staleness catch; the tightened spot-price
"used as a price" gate; and the optimistic-oracle file-scoped settlement.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_scan import (
    find_optimistic_oracle,
    find_oracle_issues,
    find_spot_price,
    find_stale_oracle,
)


def _stale(src: str) -> list:
    return find_stale_oracle([("C.sol", src)])


def _stale_shapes(src: str) -> set[str]:
    return {i.shape for i in _stale(src)}


def _spot_shapes(src: str) -> set[str]:
    return {i.shape for i in find_spot_price([("P.sol", src)])}


def _oo_shapes(src: str) -> set[str]:
    return {i.shape for i in find_optimistic_oracle([("M.sol", src)])}


# -- #1863 custom-error / IGNORECASE positive-answer guard (Medium FP) --------

CUSTOM_ERROR_GUARDED = """
contract C {
    function getPrice() external view returns (int256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        if (block.timestamp - updatedAt > HEARTBEAT) revert StalePrice();
        if (answer <= 0) revert BadPrice();
        return answer;
    }
}
"""

BASEPRICE_GUARDED = """
contract C {
    function getPrice() external view returns (int256) {
        (, int256 basePrice, , uint256 updatedAt, ) = feed.latestRoundData();
        require(block.timestamp - updatedAt <= HEARTBEAT, "stale");
        require(basePrice > 0, "bad");
        return basePrice;
    }
}
"""


def test_custom_error_positive_guard_is_quiet():
    # A valid staleness check plus `if (answer <= 0) revert BadPrice();` is fully
    # guarded and must NOT fire stale-oracle (before the fix the custom-error form
    # was unrecognised and the feed fired a false High).
    assert _stale(CUSTOM_ERROR_GUARDED) == []


def test_baseprice_positive_guard_is_quiet():
    # IGNORECASE + broadened name: `require(basePrice > 0)` is a positive check,
    # so with a real staleness guard the read is quiet (was flagged pre-fix).
    assert _stale(BASEPRICE_GUARDED) == []


def test_custom_error_guard_without_staleness_still_flags():
    # The positive check alone is not enough; a missing staleness guard still
    # fires (guarded requires BOTH), so the broadened regex does not over-suppress.
    src = """
    contract C {
        function p() external view returns (int256) {
            (, int256 answer, , , ) = feed.latestRoundData();
            if (answer <= 0) revert BadPrice();
            return answer;
        }
    }
    """
    assert "stale-oracle" in _stale_shapes(src)


# -- #1863 comment / string stripping (Medium FP) ----------------------------

COMMENT_ONLY_READ = """
contract C {
    function getPrice() external view returns (uint256) {
        // we used to call latestRoundData() here but removed it
        return storedPrice;
    }
}
"""

STRING_ONLY_READ = """
contract C {
    function label() external pure returns (string memory) {
        return "call latestRoundData() to refresh the feed";
    }
}
"""


def test_latest_round_in_comment_is_not_flagged():
    assert _stale(COMMENT_ONLY_READ) == []


def test_latest_round_in_string_is_not_flagged():
    assert _stale(STRING_ONLY_READ) == []


def test_spot_reserves_in_comment_is_not_flagged():
    src = """
    contract Pricer {
        function getPrice() external view returns (uint256) {
            // pair.getReserves() / whatever — legacy note
            return oracle.price();
        }
    }
    """
    assert _spot_shapes(src) == set()


# -- #1863 read-site line anchoring (Low) ------------------------------------


def test_stale_finding_anchors_to_read_line_not_header():
    src = (
        "contract C {\n"                                              # 1
        "    function getPrice() external view returns (int256) {\n"  # 2 header
        "        uint256 x = 1;\n"                                    # 3
        "        (, int256 a, , , ) = feed.latestRoundData();\n"      # 4 read
        "        return a;\n"                                         # 5
        "    }\n"
        "}\n"
    )
    issues = _stale(src)
    assert len(issues) == 1
    assert issues[0].line == 4  # the read, not the function header (line 2)


def test_spot_finding_anchors_to_read_line_not_header():
    src = (
        "contract Pricer {\n"                                         # 1
        "    function getPrice() external view returns (uint256) {\n"  # 2 header
        "        uint256 scale = 1e18;\n"                             # 3
        "        (uint112 r0, uint112 r1,) = pair.getReserves();\n"   # 4 read
        "        return uint256(r1) * scale / uint256(r0);\n"         # 5
        "    }\n"
        "}\n"
    )
    issues = find_spot_price([("P.sol", src)])
    assert len(issues) == 1
    assert issues[0].line == 4


# -- #1863 deprecated latestAnswer() staleness catch (Low FN) ----------------


def test_bare_latest_answer_is_flagged_stale():
    src = """
    contract C {
        function getPrice() external view returns (int256) {
            return feed.latestAnswer();
        }
    }
    """
    assert "stale-oracle" in _stale_shapes(src)


# -- #1863 spot-price "used as a price" gate (Low FP) ------------------------


def test_reserves_non_price_use_is_quiet():
    # getReserves consumed for a liquidity check (non-price name, no division)
    # must no longer fire — pre-fix any getReserves tripped it.
    src = """
    contract Pool {
        function checkLiquidity() external view returns (bool) {
            (uint112 r0, uint112 r1,) = pair.getReserves();
            return r0 > 0 && r1 > 0;
        }
    }
    """
    assert _spot_shapes(src) == set()


def test_balance_unrelated_division_is_quiet():
    # A price-named function with two balanceOf reads but a division unrelated to
    # the balances (totalSupply / 2) must not fire — pre-fix a bare `/` tripped it.
    src = """
    contract C {
        function priceCheck() external view returns (uint256) {
            uint256 x = a.balanceOf(pool);
            uint256 y = b.balanceOf(pool);
            uint256 half = totalSupply / 2;
            return x + y + half;
        }
    }
    """
    assert _spot_shapes(src) == set()


def test_balance_ratio_still_flags():
    # A genuine balance ratio (balances actually divided) stays a true positive.
    src = """
    contract C {
        function getPrice() external view returns (uint256) {
            return a.balanceOf(pool) * 1e18 / b.balanceOf(pool);
        }
    }
    """
    assert "spot-price" in _spot_shapes(src)


def test_reserves_price_still_flags():
    src = """
    contract Pricer {
        function getPrice() external view returns (uint256) {
            (uint112 r0, uint112 r1,) = pair.getReserves();
            return uint256(r1) * 1e18 / uint256(r0);
        }
    }
    """
    assert "spot-price" in _spot_shapes(src)


# -- #1863 optimistic-oracle file-scoped settlement (nit / behavior) ---------


def test_optimistic_unsettled_read_flags():
    src = """
    contract Market {
        OptimisticOracleV3Interface oo;
        bytes32 assertionId;
        function resolve() external view returns (bool) {
            return oo.getAssertionResult(assertionId);
        }
    }
    """
    assert "optimistic-oracle-unsettled-read" in _oo_shapes(src)


def test_optimistic_settlement_in_other_function_is_quiet():
    # Settlement lives in a different function; file_settles suppresses the read.
    # Confirms the simplified condition preserves the file-scoped behavior.
    src = """
    contract Market {
        OptimisticOracleV3Interface oo;
        bytes32 assertionId;
        function finalize() external { oo.settleAssertion(assertionId); }
        function resolve() external view returns (bool) {
            return oo.getAssertionResult(assertionId);
        }
    }
    """
    assert _oo_shapes(src) == set()


# -- combined ----------------------------------------------------------------


def test_find_oracle_issues_runs_all_detectors():
    stale = """
    contract A {
        function p() external view returns (int256) {
            (, int256 x, , , ) = feed.latestRoundData();
            return x;
        }
    }
    """
    spot = """
    contract B {
        function price() external view returns (uint256) {
            (uint112 r0, uint112 r1,) = pair.getReserves();
            return uint256(r1) * 1e18 / uint256(r0);
        }
    }
    """
    shapes = {i.shape for i in find_oracle_issues([("a.sol", stale), ("b.sol", spot)])}
    assert {"stale-oracle", "spot-price"} <= shapes


# -- review-defect regressions (#2637, #2640) --------------------------------


def _pull(src):
    from audit_core.phases.p3_automated_triage.oracle_scan import find_pull_oracle
    return [(i.shape, i.line) for i in find_pull_oracle([("O.sol", src)])]


def _trust(src):
    from audit_core.phases.p3_automated_triage.oracle_scan import (
        find_pull_oracle_publisher_trust,
    )
    return [(i.shape, i.line) for i in find_pull_oracle_publisher_trust(
        [("O.sol", src)])]


# `_PYTH_READ_RE` had no receiver anchor, so a bare `getPrice(` matched a call to
# the contract's *own* already-safe helper: a correct Pyth adapter was reported
# twice — confidence-ignored and nonatomic-update — for reading its own guarded
# wrapper. (#2637)
PYTH_ADAPTER_OWN_HELPER = """
contract PythAdapter {
    IPyth public pyth;
    function getPrice(bytes32 id) public view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceNoOlderThan(id, 60);
        require(p.conf * 100 < uint64(p.price), "conf too wide");
        return uint256(uint64(p.price));
    }
    function quoteCollateral(bytes32 id, uint256 amount)
        external view returns (uint256)
    {
        return getPrice(id) * amount;
    }
}
"""

PYTH_DIRECT_UNGUARDED_READ = """
contract Consumer {
    IPyth public pyth;
    function quote(bytes32 id) external view returns (int64) {
        PythStructs.Price memory p = pyth.getPrice(id);
        return p.price;
    }
}
"""


def test_call_to_own_safe_helper_is_not_a_pyth_read():
    assert _pull(PYTH_ADAPTER_OWN_HELPER) == []


def test_direct_pyth_read_is_still_reported():
    """The control: a real unguarded read on the Pyth contract must still fire."""
    assert {s for s, _ in _pull(PYTH_DIRECT_UNGUARDED_READ)}


# `_TRUST_ASSIGN_RE`'s unanchored `dataFeedId =` / `dapiName =` / `proxy =`
# alternatives matched an ordinary local-variable declaration, and the loop never
# filtered `view`/`pure`, so read-only API3 readers were reported as unguarded
# publisher-trust setters. (#2640)
API3_VIEW_READER_LOCAL_ID = """
contract Reader {
    address public api3ServerV1;
    function readPrice(bytes32 id) external view returns (int224 value, uint32 ts) {
        bytes32 dataFeedId = id;
        (value, ts) = IApi3ServerV1(api3ServerV1).readDataFeedWithId(dataFeedId);
    }
}
"""

API3_VIEW_PROXY_LOOKUP = """
contract Reader {
    mapping(bytes32 => address) public proxies;
    function read(bytes32 dapi) external view returns (int224 v, uint32 t) {
        address proxy = proxies[dapi];
        require(proxy != address(0), "no proxy");
        (v, t) = IProxy(proxy).read();
    }
}
"""

API3_REAL_UNGUARDED_SETTER = """
contract Feeds {
    mapping(bytes32 => bytes32) public dapiNameToDataFeedId;
    function setDapi(bytes32 name, bytes32 id) external {
        dapiNameToDataFeedId[name] = id;
    }
}
"""


def test_view_reader_with_a_local_data_feed_id_is_not_a_trust_setter():
    assert _trust(API3_VIEW_READER_LOCAL_ID) == []


def test_view_proxy_lookup_is_not_a_trust_setter():
    assert _trust(API3_VIEW_PROXY_LOOKUP) == []


def test_real_unguarded_trust_setter_is_still_reported():
    """The control: an unguarded dAPI remap must still fire. (#2640)"""
    assert [s for s, _ in _trust(API3_REAL_UNGUARDED_SETTER)] == [
        "pull-oracle-publisher-trust-unbounded"]


def test_guarded_trust_setter_stays_quiet():
    guarded = API3_REAL_UNGUARDED_SETTER.replace(
        "external {", "external onlyOwner {")
    assert _trust(guarded) == []
