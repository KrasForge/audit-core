"""Golden fixtures for the balance-assumption detectors (fourth wave AA)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.balance_scan import find_balance_issues

SELF_ACCT = """
contract C {
    uint256 public totalDeposits;
    function check() external view {
        require(address(this).balance >= totalDeposits, "shortfall");
    }
}
"""

BALANCE_ARITHMETIC = """
contract C {
    uint256 public totalDeposits;
    function profit() external view returns (uint256) {
        return address(this).balance - totalDeposits;
    }
}
"""

STRICT_EQ = """
contract C {
    function done(uint256 expected) external view {
        require(address(this).balance == expected, "mismatch");
    }
}
"""

BALANCEOF_EQ = """
contract C {
    IERC20 token;
    function empty() external view returns (bool) {
        return token.balanceOf(address(this)) == 0;
    }
}
"""

SWEEP = """
contract C {
    function sweep(address payable to) external {
        to.transfer(address(this).balance);
    }
}
"""

READ = """
contract C {
    function bal() external view returns (uint256) {
        return address(this).balance;
    }
}
"""

ASSIGN = """
contract C {
    function snapshot() external view returns (uint256) {
        uint256 b = address(this).balance;
        return b;
    }
}
"""


# The trigger appears only inside a block comment / string — not live code.
COMMENT_ONLY = """
contract C {
    /* require(address(this).balance == expected); */
    function ok() external pure {}
}
"""

STRING_ONLY = """
contract C {
    function note() external pure returns (string memory) {
        return "address(this).balance == expected";
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_balance_issues([("C.sol", src)])}


def test_self_balance_comparison_flagged():
    assert "self-balance-accounting" in _shapes(SELF_ACCT)


def test_self_balance_arithmetic_flagged():
    assert "self-balance-accounting" in _shapes(BALANCE_ARITHMETIC)


def test_strict_equality_flagged():
    assert "strict-balance-equality" in _shapes(STRICT_EQ)


def test_balanceof_strict_equality_flagged():
    assert "strict-balance-equality" in _shapes(BALANCEOF_EQ)


def test_sweep_quiet():
    assert _shapes(SWEEP) == set()


def test_bare_read_quiet():
    assert _shapes(READ) == set()


def test_assignment_quiet():
    assert _shapes(ASSIGN) == set()


def test_block_comment_only_quiet():
    assert _shapes(COMMENT_ONLY) == set()


def test_string_literal_only_quiet():
    assert _shapes(STRING_ONLY) == set()


def test_equality_beats_accounting_per_line():
    # A strict-equality line reports the equality shape, not the accounting one.
    issues = find_balance_issues([("C.sol", STRICT_EQ)])
    assert [i.shape for i in issues] == ["strict-balance-equality"]
