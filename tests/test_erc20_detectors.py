"""Golden fixtures for the ERC20 return-value detectors (fourth wave Z)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.erc20_scan import find_erc20_issues

UNCHECKED_TRANSFER = """
contract C {
    IERC20 token;
    function pay(address to, uint256 amount) external {
        token.transfer(to, amount);
    }
}
"""

UNCHECKED_TRANSFERFROM = """
contract C {
    IERC20 token;
    function pull(address from, address to, uint256 amount) external {
        token.transferFrom(from, to, amount);
    }
}
"""

UNCHECKED_APPROVE = """
contract C {
    IERC20 token;
    function allow(address spender, uint256 amount) external {
        token.approve(spender, amount);
    }
}
"""

CHECKED_TRANSFER = """
contract C {
    IERC20 token;
    function pay(address to, uint256 amount) external {
        require(token.transfer(to, amount), "transfer failed");
    }
}
"""

ASSIGNED_TRANSFER = """
contract C {
    IERC20 token;
    function pay(address to, uint256 amount) external {
        bool ok = token.transfer(to, amount);
        require(ok);
    }
}
"""

SAFE_TRANSFER = """
contract C {
    using SafeERC20 for IERC20;
    IERC20 token;
    function pay(address to, uint256 amount) external {
        token.safeTransfer(to, amount);
    }
}
"""

ETH_SEND = """
contract C {
    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
        payable(msg.sender).transfer(amount);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_erc20_issues([("C.sol", src)])}


def test_unchecked_transfer_flagged():
    assert "unchecked-erc20-transfer" in _shapes(UNCHECKED_TRANSFER)


def test_unchecked_transferfrom_flagged():
    assert "unchecked-erc20-transfer" in _shapes(UNCHECKED_TRANSFERFROM)


def test_unchecked_approve_flagged():
    assert "unchecked-erc20-approve" in _shapes(UNCHECKED_APPROVE)


def test_required_transfer_quiet():
    assert _shapes(CHECKED_TRANSFER) == set()


def test_assigned_transfer_quiet():
    assert _shapes(ASSIGNED_TRANSFER) == set()


def test_safe_transfer_quiet():
    assert _shapes(SAFE_TRANSFER) == set()


def test_eth_send_quiet():
    # One-argument .transfer is an ETH send, not an ERC20 transfer.
    assert _shapes(ETH_SEND) == set()


NFT_TRANSFERFROM = """
contract C {
    function move(address to, uint256 tokenId) external {
        nft.transferFrom(msg.sender, to, tokenId);
    }
}
"""

NFT_APPROVE = """
contract C {
    function grant(address operator, uint256 tokenId) external {
        nft.approve(operator, tokenId);
    }
}
"""


def test_nft_transferfrom_quiet():
    # ERC721 transferFrom(from, to, tokenId) returns void: no boolean to check.
    assert _shapes(NFT_TRANSFERFROM) == set()


def test_nft_approve_quiet():
    # ERC721 approve(to, tokenId) returns void: not an ERC20 allowance.
    assert _shapes(NFT_APPROVE) == set()


def test_line_and_snippet_reported():
    issues = find_erc20_issues([("C.sol", UNCHECKED_TRANSFER)])
    assert len(issues) == 1
    assert issues[0].line == 5
    assert issues[0].snippet == "token.transfer(to, amount);"
