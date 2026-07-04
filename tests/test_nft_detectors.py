"""Golden fixtures for the NFT-safety detectors (#419)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.nft_scan import find_nft_issues

SAFEMINT_REENTRANCY = """
contract NFT {
    mapping(address => uint256) public minted;
    function mint(address to, uint256 id) external {
        _safeMint(to, id);
        minted[to] += 1;
    }
}
"""

CEI_ORDER = """
contract NFT {
    mapping(address => uint256) public minted;
    function mint(address to, uint256 id) external {
        minted[to] += 1;
        _safeMint(to, id);
    }
}
"""

GUARDED = """
contract NFT {
    mapping(address => uint256) public minted;
    function mint(address to, uint256 id) external nonReentrant {
        _safeMint(to, id);
        minted[to] += 1;
    }
}
"""

BATCH_UNCHECKED = """
contract Multi {
    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amounts) external {
        for (uint256 i; i < ids.length; i++) {
            balances[to][ids[i]] += amounts[i];
        }
    }
}
"""

BATCH_CHECKED = """
contract Multi {
    function mintBatch(address to, uint256[] calldata ids, uint256[] calldata amounts) external {
        require(ids.length == amounts.length, "len");
        for (uint256 i; i < ids.length; i++) {
            balances[to][ids[i]] += amounts[i];
        }
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_nft_issues([("N.sol", src)])}


def test_safemint_before_state_flagged():
    assert "erc721-safemint-reentrancy" in _shapes(SAFEMINT_REENTRANCY)


def test_cei_order_quiet():
    assert "erc721-safemint-reentrancy" not in _shapes(CEI_ORDER)


def test_nonreentrant_guard_quiet():
    assert "erc721-safemint-reentrancy" not in _shapes(GUARDED)


def test_batch_without_length_check_flagged():
    assert "erc1155-length-mismatch" in _shapes(BATCH_UNCHECKED)


def test_batch_with_length_check_quiet():
    assert "erc1155-length-mismatch" not in _shapes(BATCH_CHECKED)
