"""Golden fixtures for the pull-oracle (Pyth, 4.11-4.12) and optimistic-oracle
(UMA, 4.15) detectors on oracle-scan."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_scan import (
    find_optimistic_oracle,
    find_pull_oracle,
)

# Pyth read via getPriceUnsafe — skips staleness (and no atomic update).
UNSAFE = """
contract PythConsumer {
    IPyth pyth;
    function value(bytes32 id) external view returns (int64) {
        PythStructs.Price memory p = pyth.getPriceUnsafe(id);
        return p.price;
    }
}
"""

# Pyth getPrice with the confidence band ignored (and no atomic update).
CONF_IGNORED = """
contract PythConsumer {
    IPyth pyth;
    function value(bytes32 id) external view returns (int64) {
        PythStructs.Price memory p = pyth.getPrice(id);
        return p.price;
    }
}
"""

# Good: an atomic update, a bounded read, and the confidence band checked.
GOOD_PYTH = """
contract PythConsumer {
    IPyth pyth;
    function refresh(bytes[] calldata upd) external payable {
        pyth.updatePriceFeeds{value: msg.value}(upd);
    }
    function value(bytes32 id) external view returns (int64) {
        PythStructs.Price memory p = pyth.getPriceNoOlderThan(id, 60);
        require(p.conf < 100, "band too wide");
        return p.price;
    }
}
"""

# Not a pull oracle at all — a Chainlink read must not trip the Pyth shapes.
NON_PULL = """
contract C {
    function p() external view returns (int256) {
        (, int256 a, , uint256 u, ) = feed.latestRoundData();
        require(u > 0);
        return a;
    }
}
"""

# UMA optimistic-oracle result read with no settlement anywhere.
OO_UNSETTLED = """
contract Market {
    OptimisticOracleV3Interface oo;
    bytes32 assertionId;
    function resolve() external view returns (bool) {
        return oo.getAssertionResult(assertionId);
    }
}
"""

# Good: settles (waits for liveness) before trusting the assertion.
OO_SETTLED = """
contract Market {
    OptimisticOracleV3Interface oo;
    bytes32 assertionId;
    function resolve() external returns (bool) {
        return oo.settleAndGetAssertionResult(assertionId);
    }
}
"""


def _pull(src: str) -> set[str]:
    return {i.shape for i in find_pull_oracle([("P.sol", src)])}


def _oo(src: str) -> set[str]:
    return {i.shape for i in find_optimistic_oracle([("M.sol", src)])}


def test_pyth_unsafe_read_flagged():
    assert "pull-oracle-unsafe-read" in _pull(UNSAFE)


def test_pyth_confidence_ignored_flagged():
    assert "pull-oracle-confidence-ignored" in _pull(CONF_IGNORED)


def test_pyth_nonatomic_update_flagged():
    assert "pull-oracle-nonatomic-update" in _pull(UNSAFE)


def test_good_pyth_quiet():
    assert _pull(GOOD_PYTH) == set()


def test_non_pull_oracle_quiet():
    assert _pull(NON_PULL) == set()


def test_optimistic_unsettled_read_flagged():
    assert "optimistic-oracle-unsettled-read" in _oo(OO_UNSETTLED)


def test_optimistic_settled_quiet():
    assert _oo(OO_SETTLED) == set()


def test_nonatomic_update_is_per_flow():
    # #1022: a keeper updatePriceFeeds in one function must not silence an
    # unrelated getPriceUnsafe consumer in another function.
    src = """contract P {
        function keep(bytes[] calldata d) external { pyth.updatePriceFeeds(d); }
        function read() external view returns (int64) {
            return pyth.getPriceUnsafe(id).price;
        }
    }"""
    assert "pull-oracle-nonatomic-update" in {
        i.shape for i in find_pull_oracle([("P.sol", src)])
    }


def test_uma_callback_is_not_a_settle_signal():
    # #1021: assertionResolvedCallback is UMA's mandatory callback — a contract
    # that implements it but never settles must still fire the unsettled-read.
    src = """contract U {
        function assertionResolvedCallback(bytes32 id, bool v) external {}
        function read(bytes32 id) external view returns (bool) {
            return oo.getAssertionResult(id);
        }
    }"""
    assert "optimistic-oracle-unsettled-read" in {
        i.shape for i in find_optimistic_oracle([("U.sol", src)])
    }
