"""Golden fixtures for the ETH value-accounting detectors (#438)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.ethvalue_scan import (
    find_ethvalue_issues,
)

MSGVALUE_IN_LOOP = """
contract Batch {
    function deposit(address[] calldata tos) external payable {
        for (uint256 i; i < tos.length; i++) {
            credit[tos[i]] += msg.value;
        }
    }
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

MSGVALUE_ONCE = """
contract Vault {
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function withdraw(uint256 a) external { payable(msg.sender).transfer(a); }
}
"""

LOCKED_ETHER = """
contract Sink {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
}
"""

WITHDRAWABLE = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function withdraw(uint256 a) external {
        credit[msg.sender] -= a;
        (bool ok, ) = msg.sender.call{value: a}("");
        require(ok);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_ethvalue_issues([("E.sol", src)])}


def test_msgvalue_in_loop_flagged():
    assert "msgvalue-in-loop" in _shapes(MSGVALUE_IN_LOOP)


def test_msgvalue_outside_loop_quiet():
    assert "msgvalue-in-loop" not in _shapes(MSGVALUE_ONCE)


def test_locked_ether_flagged():
    assert "locked-ether" in _shapes(LOCKED_ETHER)


def test_withdrawable_quiet():
    assert "locked-ether" not in _shapes(WITHDRAWABLE)
