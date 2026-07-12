"""Golden fixtures for the pull-oracle (Pyth, 4.11-4.14) and optimistic-oracle
(UMA, 4.15) detectors on oracle-scan."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.oracle_scan import (
    find_optimistic_oracle,
    find_pull_oracle,
    find_pull_oracle_expo,
    find_pull_oracle_fee,
    find_pull_oracle_publisher_trust,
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

# Good: an atomic update whose fee is quoted and excess refunded, a bounded read,
# and the confidence band checked.
GOOD_PYTH = """
contract PythConsumer {
    IPyth pyth;
    function refresh(bytes[] calldata upd) external payable {
        uint256 fee = pyth.getUpdateFee(upd);
        require(msg.value >= fee, "insufficient fee");
        pyth.updatePriceFeeds{value: fee}(upd);
        if (msg.value > fee) {
            (bool ok, ) = msg.sender.call{value: msg.value - fee}("");
            require(ok, "refund failed");
        }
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

# 4.13 bad — updatePriceFeeds with no getUpdateFee: the fee is never quoted, so a
# wrong msg.value griefs the update (revert → stale read) and excess is stranded.
FEE_NO_QUOTE = """
contract PythKeeper {
    IPyth pyth;
    function refresh(bytes[] calldata upd) external payable {
        pyth.updatePriceFeeds{value: msg.value}(upd);
    }
}
"""

# 4.13 bad — the fee is quoted but the full msg.value is forwarded with no refund
# of the excess (over-payment stranded, sponsored path can revert with no fallback).
FEE_NO_REFUND = """
contract PythKeeper {
    IPyth pyth;
    function refresh(bytes[] calldata upd) external payable {
        uint256 fee = pyth.getUpdateFee(upd);
        require(msg.value >= fee, "fee");
        pyth.updatePriceFeeds{value: msg.value}(upd);
    }
}
"""

# 4.14 bad — Pyth signed expo cast to unsigned and applied in a 10** scale with no
# sign branch; the exponent sign is dropped and the price is mis-scaled.
EXPO_UNSIGNED = """
contract PythConsumer {
    IPyth pyth;
    function scaled(bytes32 id) external view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceNoOlderThan(id, 60);
        require(p.conf < 100, "band too wide");
        return uint256(uint64(p.price)) * (10 ** uint32(p.expo));
    }
}
"""

# 4.14 good — the exponent's sign is branched on before scaling.
EXPO_SIGNED_OK = """
contract PythConsumer {
    IPyth pyth;
    function scaled(bytes32 id) external view returns (uint256) {
        PythStructs.Price memory p = pyth.getPriceNoOlderThan(id, 60);
        require(p.conf < 100, "band too wide");
        int32 expo = p.expo;
        uint256 price = uint256(uint64(p.price));
        if (expo < 0) {
            return price / (10 ** uint32(-expo));
        }
        return price * (10 ** uint32(expo));
    }
}
"""

# 4.14 bad — RedStone authorised-signer set / threshold assigned with no access
# control or bound: anyone can point the feed at an attacker-controlled signer set.
REDSTONE_TRUST_OPEN = """
contract RedStoneConsumer {
    mapping(address => bool) public authorisedSigners;
    uint256 public uniqueSignersThreshold;
    function configureSigners(address[] calldata signers, uint256 threshold)
        external
    {
        for (uint256 i = 0; i < signers.length; i++) {
            authorisedSigners[signers[i]] = true;
        }
        uniqueSignersThreshold = threshold;
    }
}
"""

# 4.14 good — the RedStone signer set is restricted (onlyOwner) and bounded.
REDSTONE_TRUST_GUARDED = """
contract RedStoneConsumer {
    mapping(address => bool) public authorisedSigners;
    uint256 public uniqueSignersThreshold;
    function configureSigners(address[] calldata signers, uint256 threshold)
        external onlyOwner
    {
        require(threshold >= 3, "min signers");
        for (uint256 i = 0; i < signers.length; i++) {
            authorisedSigners[signers[i]] = true;
        }
        uniqueSignersThreshold = threshold;
    }
}
"""

# 4.14 bad — API3 dAPI / proxy mapping set with no access control.
API3_TRUST_OPEN = """
contract Api3Consumer {
    bytes32 public dataFeedId;
    address public proxy;
    function setFeed(address _proxy, bytes32 _id) external {
        proxy = _proxy;
        dataFeedId = _id;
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


def _fee(src: str) -> set[str]:
    return {i.shape for i in find_pull_oracle_fee([("P.sol", src)])}


def _expo(src: str) -> set[str]:
    return {i.shape for i in find_pull_oracle_expo([("P.sol", src)])}


def _trust(src: str) -> set[str]:
    return {i.shape for i in find_pull_oracle_publisher_trust([("P.sol", src)])}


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


# -- 4.13 update-fee griefing ------------------------------------------------


def test_fee_not_quoted_flagged():
    assert "pull-oracle-update-fee-griefing" in _fee(FEE_NO_QUOTE)


def test_fee_excess_not_refunded_flagged():
    assert "pull-oracle-update-fee-griefing" in _fee(FEE_NO_REFUND)


def test_good_pyth_fee_quiet():
    # The fully-safe fixture quotes the fee, forwards exactly it, and refunds.
    assert _fee(GOOD_PYTH) == set()


def test_fee_detector_scope_gated():
    # A non-pull contract never trips the fee shape.
    assert _fee(NON_PULL) == set()


# -- 4.14 signed exponent scaling --------------------------------------------


def test_expo_unsigned_cast_flagged():
    assert "pull-oracle-expo-mishandled" in _expo(EXPO_UNSIGNED)


def test_expo_sign_branch_quiet():
    assert _expo(EXPO_SIGNED_OK) == set()


# -- 4.14 publisher trust set ------------------------------------------------


def test_redstone_open_signer_set_flagged():
    assert "pull-oracle-publisher-trust-unbounded" in _trust(REDSTONE_TRUST_OPEN)


def test_api3_open_dapi_flagged():
    assert "pull-oracle-publisher-trust-unbounded" in _trust(API3_TRUST_OPEN)


def test_redstone_guarded_signer_set_quiet():
    # onlyOwner (a modifier before the body) plus a bound → quiet.
    assert _trust(REDSTONE_TRUST_GUARDED) == set()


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
