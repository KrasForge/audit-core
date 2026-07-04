"""Golden fixtures for the input-validation detectors (#413)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.validation_scan import (
    find_validation_issues,
)

UNCHECKED_SETTER = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner {
        feed = newFeed;
    }
}
"""

CHECKED_SETTER = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner {
        require(newFeed != address(0), "zero");
        feed = newFeed;
    }
}
"""

UNCHECKED_CONSTRUCTOR = """
contract C {
    address public owner;
    constructor(address _owner) {
        owner = _owner;
    }
}
"""

INFINITE_APPROVAL = """
contract C {
    function arm(address spender) external {
        token.approve(spender, type(uint256).max);
    }
}
"""

EXACT_APPROVAL = """
contract C {
    function arm(address spender, uint256 amount) external {
        require(spender != address(0));
        token.approve(spender, amount);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_validation_issues([("C.sol", src)])}


def test_unchecked_setter_flagged():
    assert "missing-zero-address-check" in _shapes(UNCHECKED_SETTER)


def test_checked_setter_quiet():
    assert "missing-zero-address-check" not in _shapes(CHECKED_SETTER)


def test_unchecked_constructor_flagged():
    assert "missing-zero-address-check" in _shapes(UNCHECKED_CONSTRUCTOR)


def test_infinite_approval_flagged():
    assert "unbounded-approval" in _shapes(INFINITE_APPROVAL)


def test_exact_approval_quiet():
    assert _shapes(EXACT_APPROVAL) == set()
