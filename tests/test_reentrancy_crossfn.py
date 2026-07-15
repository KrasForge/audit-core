"""Tests for the cross-function reentrancy detector (#257)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    find_cross_function_reentrancy,
)

BAD = """
contract Bank {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
"""

GOOD_SHARED_LOCK = """
contract Bank {
    mapping(address => uint256) public balance;
    modifier nonReentrant() { _; }
    function withdraw(uint256 amount) external nonReentrant {
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function transfer(address to, uint256 amount) external nonReentrant {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
"""

NO_SHARED_STATE = """
contract Bank {
    mapping(address => uint256) public balance;
    uint256 public other;
    function withdraw(uint256 amount) external {
        (bool ok,) = msg.sender.call{value: amount}("");
        balance[msg.sender] -= amount;
    }
    function bump() external { other += 1; }
}
"""

# withdraw applies its effect BEFORE the external call (checks-effects-
# interactions), so there is no dirty window — must NOT be flagged.
CEI_CORRECT = """
contract Bank {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        balance[msg.sender] -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
    }
    function transfer(address to, uint256 amount) external {
        balance[msg.sender] -= amount;
        balance[to] += amount;
    }
}
"""


def _find(src: str):
    return find_cross_function_reentrancy([("Bank.sol", src)])


def test_unguarded_pair_flags():
    findings = _find(BAD)
    assert findings
    f = findings[0]
    assert f.kind == "cross-function"
    assert f.function == "withdraw"
    assert f.sibling == "transfer"
    assert f.state_var == "balance"


def test_shared_lock_is_quiet():
    assert _find(GOOD_SHARED_LOCK) == []


def test_no_shared_state_is_quiet():
    assert _find(NO_SHARED_STATE) == []


def test_cei_correct_write_before_call_is_quiet():
    # The shared var is written before the external call → no reentrancy window.
    assert _find(CEI_CORRECT) == []


def test_pair_deduplicated():
    # withdraw/transfer share exactly one var; only one finding for the ordered pair
    findings = _find(BAD)
    keys = {(f.function, f.sibling, f.state_var) for f in findings}
    assert len(keys) == len(findings)
