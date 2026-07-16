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
