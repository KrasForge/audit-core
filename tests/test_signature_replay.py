"""Tests for the signature-replay detector (#264)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.signature_replay import (
    find_signature_issues,
)

BAD = """
contract Token {
    bytes32 public DOMAIN_SEPARATOR;
    function permit(address owner, address spender, uint256 value, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value));
        address rec = ecrecover(digest, v, r, s);
        require(rec == owner);
        allowance[owner][spender] = value;
    }
}
"""

GOOD = """
contract Token {
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME_HASH, block.chainid, address(this)));
    mapping(address => uint256) public nonces;
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner]++, deadline));
        address rec = ecrecover(digest, v, r, s);
        require(rec == owner);
        allowance[owner][spender] = value;
    }
}
"""

NO_SIGNATURE = """
contract Token {
    function transfer(address to, uint256 amount) external { balance[to] += amount; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_signature_issues([("T.sol", src)])}


def test_bad_flags_all_three():
    shapes = _shapes(BAD)
    assert "missing-chainid" in shapes
    assert "missing-nonce" in shapes
    assert "missing-deadline" in shapes


def test_good_is_quiet():
    assert _shapes(GOOD) == set()


def test_no_signature_function_quiet():
    assert _shapes(NO_SIGNATURE) == set()


def test_partial_flags_only_missing():
    # has a nonce and deadline but no chainid anywhere; rec is also never
    # compared, so the unchecked-ecrecover safety shape fires too
    src = """
    contract T {
        mapping(address => uint256) public nonces;
        function claim(uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
            require(block.timestamp <= deadline);
            bytes32 d = keccak256(abi.encode(x, nonces[msg.sender]++, deadline));
            address rec = ecrecover(d, v, r, s);
        }
    }
    """
    assert _shapes(src) == {"missing-chainid", "unchecked-ecrecover"}


def test_issue_to_dict_shape():
    issue = find_signature_issues([("T.sol", BAD)])[0]
    assert set(issue.to_dict()) == {"shape", "file", "line", "snippet", "rationale"}
