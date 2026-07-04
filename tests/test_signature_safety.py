"""Golden fixtures for the signature-safety detectors beyond replay (#358)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)

UNCHECKED = """
contract Auth {
    function exec(bytes32 d, uint8 v, bytes32 r, bytes32 s, uint256 nonce, uint256 deadline)
        external {
        address signer = ecrecover(d, v, r, s);
        allowance[signer] += 1;
    }
}
"""

# Recovered signer compared to an expected value: validated.
COMPARED = """
contract Auth {
    function exec(bytes32 d, uint8 v, bytes32 r, bytes32 s, uint256 nonce, uint256 deadline)
        external {
        require(ecrecover(d, v, r, s) == owner, "bad sig");
    }
}
"""

# Explicit address(0) guard: validated.
ZERO_CHECKED = """
contract Auth {
    function exec(bytes32 d, uint8 v, bytes32 r, bytes32 s, uint256 nonce, uint256 deadline)
        external {
        address signer = ecrecover(d, v, r, s);
        require(signer != address(0), "zero");
    }
}
"""

CACHED_DS = """
contract Token {
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor() { DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid, address(this))); }
}
"""

REBUILT_DS = """
contract Token {
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID ? _CACHED_DOMAIN_SEPARATOR : _build();
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_signature_issues([("S.sol", src)])}


def test_unchecked_ecrecover_flagged():
    assert "unchecked-ecrecover" in _shapes(UNCHECKED)


def test_compared_signer_quiet():
    assert "unchecked-ecrecover" not in _shapes(COMPARED)


def test_zero_checked_signer_quiet():
    assert "unchecked-ecrecover" not in _shapes(ZERO_CHECKED)


def test_cached_domain_separator_flagged():
    assert "cached-domain-separator" in _shapes(CACHED_DS)


def test_rebuilt_domain_separator_quiet():
    assert "cached-domain-separator" not in _shapes(REBUILT_DS)
