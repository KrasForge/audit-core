"""Golden fixtures for the account-compatibility detectors (sixth wave AE)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.account_compat_scan import (
    find_account_compat_issues,
)

CAST_TRANSFER = """
contract C {
    function move(address nft, address to, uint256 tokenId) external {
        IERC721(nft).transferFrom(msg.sender, to, tokenId);
    }
}
"""

TOKENID_TRANSFER = """
contract C {
    IERC721 nft;
    function move(address from, address to, uint256 tokenId) external {
        nft.transferFrom(from, to, tokenId);
    }
}
"""

SAFE_TRANSFER = """
contract C {
    function move(address nft, address to, uint256 tokenId) external {
        IERC721(nft).safeTransferFrom(msg.sender, to, tokenId);
    }
}
"""

ERC20_TRANSFERFROM = """
contract C {
    IERC20 token;
    function pull(address from, address to, uint256 amount) external {
        token.transferFrom(from, to, amount);
    }
}
"""

ECRECOVER_ONLY = """
contract C {
    function auth(bytes32 h, uint8 v, bytes32 r, bytes32 s, address owner) external {
        address signer = ecrecover(h, v, r, s);
        require(signer == owner, "bad sig");
    }
}
"""

ECRECOVER_WITH_1271 = """
contract C {
    function auth(bytes32 h, bytes memory sig, address owner) external view {
        address signer = ecrecover(h, uint8(sig[64]), bytes32(0), bytes32(0));
        if (signer != owner) {
            require(
                IERC1271(owner).isValidSignature(h, sig) == 0x1626ba7e,
                "bad sig");
        }
    }
}
"""

CLEAN = """
contract C {
    function f() external pure returns (uint256) {
        return 1;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_account_compat_issues([("C.sol", src)])}


def test_cast_transfer_flagged():
    assert "unsafe-erc721-transfer" in _shapes(CAST_TRANSFER)


def test_tokenid_transfer_flagged():
    assert "unsafe-erc721-transfer" in _shapes(TOKENID_TRANSFER)


def test_safe_transfer_quiet():
    assert "unsafe-erc721-transfer" not in _shapes(SAFE_TRANSFER)


def test_erc20_transferfrom_quiet():
    assert "unsafe-erc721-transfer" not in _shapes(ERC20_TRANSFERFROM)


def test_ecrecover_only_flagged():
    assert "missing-erc1271-support" in _shapes(ECRECOVER_ONLY)


def test_ecrecover_with_1271_quiet():
    assert "missing-erc1271-support" not in _shapes(ECRECOVER_WITH_1271)


def test_clean_quiet():
    assert _shapes(CLEAN) == set()


def test_single_finding_per_transfer_line():
    # A line matching both the cast and the token-id hint is reported once.
    issues = find_account_compat_issues([("C.sol", CAST_TRANSFER)])
    assert [i.shape for i in issues] == ["unsafe-erc721-transfer"]
    assert issues[0].line == 4
