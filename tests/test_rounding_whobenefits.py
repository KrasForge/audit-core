"""Tests for the rounding beneficiary heuristic (#235)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.rounding_scan import (
    classify_function,
    classify_rounding,
)

# redeem credits the caller; rounding the payout up favours the caller.
CALLER_CEIL_BAD = """
contract V {
    function redeem(uint shares) public returns (uint) {
        return shares.mulDivUp(totalAssets, totalSupply);
    }
}
"""

# redeem rounding the payout down favours the protocol - safe.
CALLER_FLOOR_OK = """
contract V {
    function redeem(uint shares) public returns (uint) {
        return shares.mulDivDown(totalAssets, totalSupply);
    }
}
"""

# a fee is protocol income; rounding it down lets the caller underpay.
PROTOCOL_FLOOR_BAD = """
contract V {
    function fee(uint amount) public returns (uint) {
        return amount * rate / 10000;
    }
}
"""

# the fee rounded up favours the protocol - safe.
PROTOCOL_CEIL_OK = """
contract V {
    function fee(uint amount) public returns (uint) {
        return amount.mulDivUp(rate, 10000);
    }
}
"""

UNKNOWN_FN = """
contract V {
    function halve(uint a) public returns (uint) {
        return a / 2;
    }
}
"""


def test_classify_function_protocol_wins_over_caller():
    assert classify_function("withdrawFee") == "protocol"
    assert classify_function("redeem") == "caller"
    assert classify_function("previewMint") == "protocol"
    assert classify_function("convertToAssets") == "caller"
    assert classify_function("halve") == "unknown"


def test_caller_credit_rounding_up_flags():
    issues = classify_rounding(CALLER_CEIL_BAD, "V.sol")
    assert len(issues) == 1
    assert issues[0].credits == "caller"
    assert "caller" in issues[0].rationale


def test_caller_credit_rounding_down_is_quiet():
    assert classify_rounding(CALLER_FLOOR_OK) == []


def test_protocol_credit_rounding_down_flags():
    issues = classify_rounding(PROTOCOL_FLOOR_BAD, "V.sol")
    assert len(issues) == 1
    assert issues[0].credits == "protocol"


def test_protocol_credit_rounding_up_is_quiet():
    assert classify_rounding(PROTOCOL_CEIL_OK) == []


def test_unknown_function_is_quiet():
    assert classify_rounding(UNKNOWN_FN) == []


def test_issue_to_dict_shape():
    d = classify_rounding(CALLER_CEIL_BAD, "V.sol")[0].to_dict()
    assert {"file", "line", "op", "direction", "function", "credits", "rationale"} <= set(d)
