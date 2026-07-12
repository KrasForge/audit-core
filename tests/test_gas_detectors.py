"""Golden fixtures for the gas / griefing detectors (#407)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.gas_scan import find_gas_issues

STIPEND = """
contract Payout {
    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
        to.send(amount);
    }
}
"""

# Two-argument transfer is an ERC20 call, not an ETH stipend send.
ERC20_TRANSFER = """
contract Vault {
    function pay(address to, uint256 amount) external {
        token.transfer(to, amount);
        token.safeTransfer(to, amount);
    }
}
"""

CHECKED_CALL = """
contract Payout {
    function pay(address to, uint256 amount) external {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "send failed");
    }
}
"""

RETURNDATA = """
contract Caller {
    function run(address target, bytes calldata data) external {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
    }
}
"""


# #1680: a stipend send that appears only inside a block comment is not live.
COMMENT_ONLY = """
contract Payout {
    /* legacy: to.transfer(amount); */
    function pay() external pure {}
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_gas_issues([("C.sol", src)])}


def test_transfer_and_send_flagged():
    issues = find_gas_issues([("C.sol", STIPEND)])
    stipends = [i for i in issues if i.shape == "fixed-gas-stipend"]
    assert len(stipends) == 2


def test_erc20_transfer_not_flagged():
    assert "fixed-gas-stipend" not in _shapes(ERC20_TRANSFER)


def test_checked_call_not_stipend():
    assert "fixed-gas-stipend" not in _shapes(CHECKED_CALL)


def test_returndata_copy_flagged():
    assert "unbounded-returndata-copy" in _shapes(RETURNDATA)


def test_checked_call_no_returndata_quiet():
    # CHECKED_CALL captures no bytes memory, so no returndata copy
    assert "unbounded-returndata-copy" not in _shapes(CHECKED_CALL)


def test_block_comment_stipend_quiet():
    assert _shapes(COMMENT_ONLY) == set()
