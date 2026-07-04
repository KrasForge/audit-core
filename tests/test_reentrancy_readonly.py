"""Tests for the read-only reentrancy detector (#256)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    find_read_only_reentrancy,
)

# Curve-style: the getter exposes _reserve, which remove_liquidity writes AFTER
# an external call, so a mid-callback read is stale.
BAD = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) {
        return _reserve;
    }
    function remove_liquidity(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
    }
}
"""

# Safe: state is written BEFORE the external call (checks-effects-interactions).
GOOD = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) {
        return _reserve;
    }
    function remove_liquidity(uint256 amount) external {
        _reserve -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""

NO_EXTERNAL_CALL = """
contract Pool {
    uint256 private _reserve;
    function price() external view returns (uint256) { return _reserve; }
    function set(uint256 v) external { _reserve = v; }
}
"""


def _kinds(src: str):
    return find_read_only_reentrancy([("Pool.sol", src)])


def test_bad_getter_flags():
    findings = _kinds(BAD)
    assert findings
    f = findings[0]
    assert f.kind == "read-only"
    assert f.function == "get_virtual_price"
    assert f.state_var == "_reserve"
    assert f.sibling == "remove_liquidity"


def test_good_getter_quiet():
    assert _kinds(GOOD) == []


def test_no_external_call_quiet():
    assert _kinds(NO_EXTERNAL_CALL) == []


def test_finding_to_dict_shape():
    d = _kinds(BAD)[0].to_dict()
    assert set(d) == {"kind", "file", "line", "function", "stateVar", "sibling", "detail"}
    assert d["file"] == "Pool.sol"
