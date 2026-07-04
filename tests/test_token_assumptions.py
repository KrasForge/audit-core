"""Tests for the unsafe token-assumption detector (#263)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.token_assumptions import find_token_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_token_issues([("T.sol", src)])}


class TestUncheckedTransfer:
    def test_bare_transfer_flags(self):
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transfer(to, amount); }")

    def test_bare_transfer_from_flags(self):
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transferFrom(a, b, amount); }")

    def test_require_wrapped_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            'function f() external { require(IERC20(t).transfer(to, amount), "fail"); }')

    def test_safe_transfer_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { IERC20(t).safeTransfer(to, amount); }")

    def test_ether_send_not_flagged(self):
        # payable(x).transfer(amount) is a 1-arg ether send, not an ERC20 transfer
        assert "unchecked-transfer" not in _shapes(
            "function f() external { payable(to).transfer(amount); }")

    def test_assigned_return_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { bool ok = IERC20(t).transfer(to, amount); }")


class TestFeeOnTransfer:
    def test_credit_without_measure_flags(self):
        src = """
        function deposit(uint256 amount) external {
            require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
            balances[msg.sender] += amount;
        }
        """
        assert "fee-on-transfer" in _shapes(src)

    def test_balance_measured_is_quiet(self):
        src = """
        function deposit(uint256 amount) external {
            uint256 before = IERC20(t).balanceOf(address(this));
            require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
            uint256 received = IERC20(t).balanceOf(address(this)) - before;
            balances[msg.sender] += received;
        }
        """
        assert _shapes(src) == set()


def test_issue_to_dict_shape():
    issue = find_token_issues([("T.sol", "function f() external { IERC20(t).transfer(a, b); }")])[0]
    assert set(issue.to_dict()) == {"shape", "file", "line", "snippet", "rationale"}
