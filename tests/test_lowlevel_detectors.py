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


# #1066: the success bool is captured but never read — the classic unchecked
# low-level call that `any = counts as consumed` used to miss.
ASSIGNED_UNCHECKED = """
contract C {
    event Paid(address to);
    function pay(address to) external {
        (bool ok, ) = to.call{value: 1 ether}("");
        emit Paid(to);
    }
}
"""

# The success slot is explicitly discarded.
DISCARDED_SLOT = """
contract C {
    function pay(address to) external {
        (, bytes memory ret) = to.call("");
        ret;
    }
}
"""

# The success bool is returned to the caller — not swallowed.
RETURN_OK = """
contract C {
    function pay(address to) external returns (bool) {
        (bool ok, ) = to.call("");
        return ok;
    }
}
"""

# The success bool is checked with `if (!ok) revert`.
IF_REVERT = """
contract C {
    error Failed();
    function pay(address to) external {
        (bool ok, ) = to.call("");
        if (!ok) revert Failed();
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_lowlevel_issues([("C.sol", src)])}


def test_unchecked_call_flagged():
    assert "unchecked-call" in _shapes(UNCHECKED)


def test_checked_call_quiet_for_unchecked():
    assert "unchecked-call" not in _shapes(CHECKED)


def test_assigned_but_unread_success_flagged():
    # #1066: (bool ok,) = t.call(...) with no downstream read of ok is unchecked.
    assert "unchecked-call" in _shapes(ASSIGNED_UNCHECKED)


def test_discarded_success_slot_flagged():
    assert "unchecked-call" in _shapes(DISCARDED_SLOT)


def test_returned_success_quiet():
    assert "unchecked-call" not in _shapes(RETURN_OK)


def test_if_revert_success_quiet():
    assert "unchecked-call" not in _shapes(IF_REVERT)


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


# -- payable-multicall msg.value reuse (13.7) --------------------------------

# Bad: a payable multicall that delegatecalls address(this) in a loop. msg.value
# is constant across iterations, so every sub-call sees the full deposit and any
# per-call value accounting credits one deposit N times.
PAYABLE_MULTICALL_BAD = """
contract Router {
    function multicall(bytes[] calldata data) external payable returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory ret) = address(this).delegatecall(data[i]);
            require(ok);
            results[i] = ret;
        }
    }
}
"""

# Good: the same multicall, but non-payable — no native value to reuse.
MULTICALL_NONPAYABLE = """
contract Router {
    function multicall(bytes[] calldata data) external returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory ret) = address(this).delegatecall(data[i]);
            require(ok);
            results[i] = ret;
        }
    }
}
"""

# Good: a payable function with a single self-delegatecall and no loop — not the
# reuse shape (nothing iterates over msg.value).
PAYABLE_SINGLE_DELEGATECALL = """
contract Proxy {
    function forward(bytes calldata data) external payable {
        (bool ok, ) = address(this).delegatecall(data);
        require(ok);
    }
}
"""

# Good: a payable loop that delegatecalls an *external* target, not self — this
# is not the self-multicall value-reuse shape.
PAYABLE_LOOP_EXTERNAL = """
contract Batcher {
    function run(address target, bytes[] calldata data) external payable {
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, ) = target.delegatecall(data[i]);
            require(ok);
        }
    }
}
"""


def test_payable_multicall_value_reuse_flagged():
    assert "payable-multicall-value-reuse" in _shapes(PAYABLE_MULTICALL_BAD)


def test_nonpayable_multicall_quiet():
    assert "payable-multicall-value-reuse" not in _shapes(MULTICALL_NONPAYABLE)


def test_payable_single_delegatecall_quiet():
    assert "payable-multicall-value-reuse" not in _shapes(PAYABLE_SINGLE_DELEGATECALL)


def test_payable_loop_external_target_quiet():
    assert "payable-multicall-value-reuse" not in _shapes(PAYABLE_LOOP_EXTERNAL)


# -- comment / string stripping (#1680) --------------------------------------

# An unchecked low-level call that appears only inside a block comment.
COMMENT_ONLY = """
contract C {
    function pay(address to) external {
        /* to.call{value: 1 ether}(""); */
    }
}
"""

# The call appears only inside a string literal.
STRING_ONLY = """
contract C {
    function note() external pure returns (string memory) {
        return "to.call{value: 1 ether}()";
    }
}
"""


def test_block_comment_only_quiet():
    assert _shapes(COMMENT_ONLY) == set()


def test_string_literal_only_quiet():
    assert _shapes(STRING_ONLY) == set()


def test_live_unchecked_call_still_flagged():
    # over-stripping guard: real code is still detected.
    assert "unchecked-call" in _shapes(UNCHECKED)
