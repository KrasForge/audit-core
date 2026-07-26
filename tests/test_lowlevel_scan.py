"""Line-accuracy regression tests for the low-level call-safety detectors.

Focus: the `arbitrary-call` and `payable-multicall-value-reuse` findings must
report the line of the *actual call*, even when the enclosing function has a
multi-line signature. The reported line used to be computed as
``_line_of(text, f.start) + f.body.count("\\n", 0, m.start())`` — a base line at
the `function` keyword plus body-relative newlines — which silently dropped the
newlines between the declaration and the opening `{`, under-counting the line
for any multi-line signature (#1914).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.lowlevel_scan import find_lowlevel_issues


def _issue(src: str, shape: str):
    issues = find_lowlevel_issues([("C.sol", src)])
    return next(i for i in issues if i.shape == shape)


# -- arbitrary-call ----------------------------------------------------------

# The call sits on line 7; the `function` keyword is on line 3 and the opening
# `{` on line 6 (three-line signature). The pre-fix base-plus-body arithmetic
# reports line 4.
ARBITRARY_MULTILINE = """
contract Forwarder {
    function execute(
        address target,
        bytes calldata data
    ) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""

# Single-line signature control: the call is on line 4. This case reported the
# right line before the fix too — it guards against over-correction.
ARBITRARY_SINGLE = """
contract Forwarder {
    function execute(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
"""


def test_arbitrary_call_multiline_signature_line_accurate():
    hit = _issue(ARBITRARY_MULTILINE, "arbitrary-call")
    assert hit.line == 7


def test_arbitrary_call_single_line_signature_line_accurate():
    hit = _issue(ARBITRARY_SINGLE, "arbitrary-call")
    assert hit.line == 4


# -- payable-multicall-value-reuse -------------------------------------------

# The self-delegatecall sits on line 9; the `function` keyword is on line 3 and
# the opening `{` on line 6 (three-line signature). The pre-fix arithmetic
# reports line 6.
PAYABLE_MULTICALL_MULTILINE = """
contract Router {
    function multicall(
        bytes[] calldata data,
        uint256 deadline
    ) external payable returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory ret) = address(this).delegatecall(data[i]);
            require(ok);
            results[i] = ret;
        }
    }
}
"""

# Single-line signature control: the self-delegatecall is on line 6.
PAYABLE_MULTICALL_SINGLE = """
contract Router {
    function multicall(bytes[] calldata data) external payable returns (bytes[] memory results) {
        results = new bytes[](data.length);
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory ret) = address(this).delegatecall(data[i]);
            require(ok);
        }
    }
}
"""


def test_payable_multicall_multiline_signature_line_accurate():
    hit = _issue(PAYABLE_MULTICALL_MULTILINE, "payable-multicall-value-reuse")
    assert hit.line == 9


def test_payable_multicall_single_line_signature_line_accurate():
    hit = _issue(PAYABLE_MULTICALL_SINGLE, "payable-multicall-value-reuse")
    assert hit.line == 6


# -- review-defect regressions (#2623, #2627, #2630) -------------------------


def _shapes(src: str) -> list[tuple[str, int]]:
    return [(i.shape, i.line) for i in find_lowlevel_issues([("C.sol", src)])]


# `_receiver` resolved a member access to its tail identifier, so
# `payable(msg.sender).call` and `msg.sender.call` both came back as `sender`.
# Any function that also declared a parameter named `sender` — an escrow's
# `refundTo(address sender)` is the natural spelling — then matched the
# caller-controlled-target test and drew a spurious high-severity
# `arbitrary-call` at the refund line. (#2623)
ESCROW_SENDER_PARAM = """
contract Escrow {
    mapping(address => uint256) public deposits;
    function refundTo(address sender) external {
        uint256 amt = deposits[sender];
        deposits[sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amt}("");
        require(ok, "refund failed");
    }
}
"""

BARE_MSG_SENDER_CALL = """
contract Payout {
    function claim(address sender) external {
        (bool ok, ) = msg.sender.call{value: 1}("");
        require(ok, "failed");
    }
}
"""

# The control: a genuinely caller-controlled target must still be reported.
REAL_ARBITRARY_TARGET = """
contract Forwarder {
    function exec(address target, bytes calldata data) external {
        (bool ok, ) = target.call(data);
        require(ok, "failed");
    }
}
"""


def test_msg_sender_receiver_is_not_an_arbitrary_call():
    assert not [s for s, _ in _shapes(ESCROW_SENDER_PARAM) if s == "arbitrary-call"]


def test_bare_msg_sender_receiver_is_not_an_arbitrary_call():
    assert not [s for s, _ in _shapes(BARE_MSG_SENDER_CALL) if s == "arbitrary-call"]


def test_real_caller_controlled_target_still_reported():
    assert [s for s, _ in _shapes(REAL_ARBITRARY_TARGET) if s == "arbitrary-call"]


def test_cast_receiver_still_resolves_to_the_parameter():
    """`address(to).call` must still resolve to `to` — the member-access reject
    must not swallow a plain cast. (#2623)"""
    src = """
contract F {
    function exec(address to, bytes calldata d) external {
        (bool ok, ) = address(to).call(d);
        require(ok, "x");
    }
}
"""
    assert [s for s, _ in _shapes(src) if s == "arbitrary-call"]


# `_ACCESS_CTRL_BODY_RE` enumerated only `require(msg.sender ==` and
# `msg.sender == owner`, so the modern custom-error guard and the
# reversed-operand require both read as unguarded and produced a false
# `router-permissionless-sweep` on a properly owner-gated rescue. (#2627)
_SWEEP_TEMPLATE = """
contract Router {
    address public owner;
    function rescueTokens(address token) external {
        %s
        uint256 bal = IERC20(token).balanceOf(address(this));
        IERC20(token).transfer(owner, bal);
    }
    function pull(address t, uint256 a) external {
        IERC20(t).transferFrom(msg.sender, address(this), a);
    }
}
"""


def _sweeps(guard: str) -> list[str]:
    return [s for s, _ in _shapes(_SWEEP_TEMPLATE % guard)
            if s == "router-permissionless-sweep"]


def test_custom_error_owner_guard_is_recognised():
    assert _sweeps("if (msg.sender != owner) revert NotOwner();") == []


def test_reversed_operand_require_guard_is_recognised():
    assert _sweeps('require(owner == msg.sender, "not owner");') == []


def test_forward_require_guard_still_recognised():
    assert _sweeps('require(msg.sender == owner, "not owner");') == []


def test_unguarded_sweep_is_still_reported():
    """The control — widening the guard regex must not blind the detector."""
    assert _sweeps("") == ["router-permissionless-sweep"]


# The `unchecked-call` pass looked for the capturing assignment only on the
# call's physical line, so a tuple assignment wrapped onto the previous line —
# standard `forge fmt` output for a long call — was reported as unchecked even
# with `require(ok)` immediately after it. (#2630)
WRAPPED_ASSIGNMENT = """
contract M {
    function run(bytes calldata payload) external {
        (bool ok, bytes memory ret) =
            module.call(payload);
        require(ok, "module call failed");
        ret;
    }
}
"""

SAME_LINE_ASSIGNMENT = """
contract M {
    function run(bytes calldata payload) external {
        (bool ok, bytes memory ret) = module.call(payload);
        require(ok, "module call failed");
        ret;
    }
}
"""


def test_wrapped_tuple_assignment_is_not_unchecked():
    assert not [s for s, _ in _shapes(WRAPPED_ASSIGNMENT) if s == "unchecked-call"]


def test_same_line_assignment_still_not_unchecked():
    assert not [s for s, _ in _shapes(SAME_LINE_ASSIGNMENT) if s == "unchecked-call"]


def test_genuinely_discarded_success_still_reported():
    """The control: a discarded success bool must still be reported, wrapped or
    not. (#2630)"""
    src = """
contract M {
    function run(bytes calldata payload) external {
        module.call(
            payload);
    }
}
"""
    assert [s for s, _ in _shapes(src) if s == "unchecked-call"]


def test_wrapped_assignment_with_no_downstream_check_still_reported():
    """A wrapped assignment whose success var is never read is still an
    unchecked call — the statement-scoped lookup must not excuse it. (#2630)"""
    src = """
contract M {
    function run(bytes calldata payload) external {
        (bool ok, bytes memory ret) =
            module.call(payload);
        ret;
    }
}
"""
    assert [s for s, _ in _shapes(src) if s == "unchecked-call"]
