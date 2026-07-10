"""Golden fixtures for the low-level call-safety detectors (#364)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.lowlevel_scan import find_lowlevel_issues

UNCHECKED = """
contract C {
    function pay(address to) external {
        to.call{value: 1 ether}("");
    }
}
"""

CHECKED = """
contract C {
    function pay(address to) external {
        (bool ok, ) = to.call{value: 1 ether}("");
        require(ok, "call failed");
    }
}
"""

ARBITRARY = """
contract Forwarder {
    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""

ARBITRARY_WRAPPED = """
contract Forwarder {
    function execute(address target, bytes calldata data) external {
        (bool ok, bytes memory ret) = address(target).call(data);
        require(ok);
    }
}
"""

# Calls a fixed, immutable address stored in the contract, not a parameter.
FIXED_TARGET = """
contract C {
    address immutable router;
    function poke(bytes calldata data) external {
        (bool ok, ) = router.call(data);
        require(ok);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_lowlevel_issues([("C.sol", src)])}


def test_unchecked_call_flagged():
    assert "unchecked-call" in _shapes(UNCHECKED)


def test_checked_call_quiet_for_unchecked():
    assert "unchecked-call" not in _shapes(CHECKED)


def test_arbitrary_call_flagged():
    assert "arbitrary-call" in _shapes(ARBITRARY)


def test_arbitrary_wrapped_target_flagged():
    assert "arbitrary-call" in _shapes(ARBITRARY_WRAPPED)


def test_fixed_target_not_arbitrary():
    assert "arbitrary-call" not in _shapes(FIXED_TARGET)


def test_line_reported():
    issues = find_lowlevel_issues([("C.sol", UNCHECKED)])
    hit = next(i for i in issues if i.shape == "unchecked-call")
    assert hit.line == 4


# -- router / approval-exposure (class 31) -----------------------------------

# Bad: a router that pulls a user's approved funds (transferFrom) AND makes an
# arbitrary call to a caller-supplied target with no allow-list — crafted
# calldata can move a third party's approved balance (the aggregator-drainer).
ROUTER_DRAIN = """
contract Router {
    function swap(
        address token, address from, uint256 amt,
        address target, bytes calldata data
    ) external {
        IERC20(token).transferFrom(from, address(this), amt);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""

# Good: same shape, but the target is allow-listed — the router drain is closed
# (the generic arbitrary-call still stands as a lower-severity note).
ROUTER_ALLOWLISTED = """
contract RouterSafe {
    mapping(address => bool) public allowedTarget;
    function swap(
        address token, address from, uint256 amt,
        address target, bytes calldata data
    ) external {
        require(allowedTarget[target], "target");
        IERC20(token).transferFrom(from, address(this), amt);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""

# Bad: a permissionless sweep of the contract's own balance — anyone drains
# funds left on the router.
SWEEP_BAD = """
contract Router {
    function sweep(address token) external {
        IERC20(token).transfer(msg.sender, IERC20(token).balanceOf(address(this)));
    }
}
"""

# Good: the same sweep, owner-gated.
SWEEP_GUARDED = """
contract Router {
    function rescueTokens(address token) external onlyOwner {
        IERC20(token).transfer(msg.sender, IERC20(token).balanceOf(address(this)));
    }
}
"""


def test_router_approval_arbitrary_call_flagged():
    assert "router-approval-arbitrary-call" in _shapes(ROUTER_DRAIN)


def test_plain_forwarder_not_router_drain():
    # An arbitrary-call forwarder with no approval custody is not a router drain.
    shapes = _shapes(ARBITRARY)
    assert "arbitrary-call" in shapes
    assert "router-approval-arbitrary-call" not in shapes


def test_allowlisted_target_not_router_drain():
    shapes = _shapes(ROUTER_ALLOWLISTED)
    assert "router-approval-arbitrary-call" not in shapes
    assert "arbitrary-call" in shapes


def test_permissionless_sweep_flagged():
    assert "router-permissionless-sweep" in _shapes(SWEEP_BAD)


def test_owner_gated_sweep_quiet():
    assert "router-permissionless-sweep" not in _shapes(SWEEP_GUARDED)
