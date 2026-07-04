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
