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

# #1026: the external call is an interface-cast method call (IVault(v).withdraw());
# the offline (no call-graph) path must still detect it.
IFACE_CAST = """
contract Pool {
    uint256 private _reserve;
    address vault;
    function get_virtual_price() external view returns (uint256) {
        return _reserve;
    }
    function remove_liquidity(uint256 amount) external {
        IVault(vault).withdraw(amount);
        _reserve -= amount;
    }
}
"""

# #1062: the writer's signature contains "view" as a substring (a return named
# `preview`) but it mutates state — it must not be treated as a view function.
SUBSTRING_VIEW = """
contract Pool {
    uint256 private _reserve;
    function get_virtual_price() external view returns (uint256) {
        return _reserve;
    }
    function remove_liquidity(uint256 amount) external returns (uint256 preview) {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        _reserve -= amount;
        preview = _reserve;
    }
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


def test_interface_cast_external_call_flags():
    # #1026: IVault(v).withdraw() is an external call on the offline path too.
    findings = _kinds(IFACE_CAST)
    assert findings and findings[0].state_var == "_reserve"
    assert findings[0].sibling == "remove_liquidity"


def test_returns_preview_not_treated_as_view():
    # #1062: a mutating function returning `preview` is not a view function.
    findings = _kinds(SUBSTRING_VIEW)
    assert findings and findings[0].sibling == "remove_liquidity"


def test_finding_to_dict_shape():
    d = _kinds(BAD)[0].to_dict()
    # A real (engine-derived) finding now also carries its Datalog why-provenance
    # (#2051); a finding built without the engine omits the key.
    assert set(d) == {
        "kind", "file", "line", "function", "stateVar", "sibling", "detail", "derivation",
    }
    assert d["file"] == "Pool.sol"
    assert d["derivation"], "engine-derived finding carries a proof"
