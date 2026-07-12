"""Golden fixtures for the encoding / assembly detectors (#450)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.encoding_scan import (
    find_encoding_issues,
)

PACKED_COLLISION = """
contract C {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
"""

PACKED_SAFE_FIXED = """
contract C {
    function id(address a, uint256 n) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, n));
    }
}
"""

PACKED_SINGLE_DYNAMIC = """
contract C {
    function id(string calldata a, uint256 n) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, n));
    }
}
"""

ENCODE_INSTEAD = """
contract C {
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encode(a, b));
    }
}
"""

PACKED_FIXED_BYTES32 = """
contract C {
    function id(uint256 x, uint256 y) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32(x), bytes32(y)));
    }
}
"""

PACKED_DYNAMIC_BYTES_CAST = """
contract C {
    function id(uint256 x, uint256 y) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes(lib.enc(x)), bytes(lib.enc(y))));
    }
}
"""

CODESIZE_GATE = """
contract C {
    function only_eoa(address a) external view {
        require(a.code.length == 0, "no contracts");
    }
}
"""


# --- EIP-712 struct hashing (taxonomy 9.13–9.15) ---------------------------

# 9.13 bad: the TYPEHASH omits the `to` field the struct declares — a signature
# approved for one Mail is accepted for another.
EIP712_TYPEHASH_MISMATCH = """
contract Mailer {
    struct Mail { address from; address to; string contents; }
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(Mail memory m) internal pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, m.from, m.to,
            keccak256(bytes(m.contents))));
    }
}
"""

# 9.13 bad: the abi.encode passes one fewer value than the TYPEHASH declares.
EIP712_ENCODE_COUNT_MISMATCH = """
contract Order712 {
    bytes32 constant ORDER_TYPEHASH =
        keccak256("Order(address maker,address taker,uint256 amount)");
    function hash(address maker, uint256 amount) internal pure returns (bytes32) {
        return keccak256(abi.encode(ORDER_TYPEHASH, maker, amount));
    }
}
"""

# 9.13 good: TYPEHASH fields match the struct and the encoded values one-for-one.
EIP712_TYPEHASH_OK = """
contract MailerSafe {
    struct Mail { address from; address to; string contents; }
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,address to,string contents)");
    function hash(Mail memory m) internal pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, m.from, m.to,
            keccak256(bytes(m.contents))));
    }
}
"""

# 9.14 bad: the `string contents` member is encoded raw, not keccak256-hashed.
EIP712_UNHASHED_STRING = """
contract Mailer712 {
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(address from, string memory contents)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, from, contents));
    }
}
"""

# 9.14 bad: the `uint256[] amounts` array member is encoded raw.
EIP712_UNHASHED_ARRAY = """
contract Batch712 {
    bytes32 constant BATCH_TYPEHASH =
        keccak256("Batch(address owner,uint256[] amounts)");
    function hash(address owner, uint256[] memory amounts)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(BATCH_TYPEHASH, owner, amounts));
    }
}
"""

# 9.14 good: the dynamic member is keccak256-hashed before encoding.
EIP712_HASHED_MEMBER_OK = """
contract Mailer712Safe {
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(address from, string memory contents)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, from,
            keccak256(bytes(contents))));
    }
}
"""

# 9.14 good: an all-elementary struct needs no member hashing.
EIP712_ALL_ELEMENTARY_OK = """
contract Perm712 {
    bytes32 constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value)");
    function hash(address owner, address spender, uint256 value)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value));
    }
}
"""

# 9.15 bad: an immutable DOMAIN_SEPARATOR cached at construction, never rebuilt.
EIP712_CACHED_DOMAIN_BAD = """
contract Token712 {
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor() {
        DOMAIN_SEPARATOR = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
            keccak256("Token"), block.chainid, address(this)));
    }
}
"""

# 9.15 good: OZ-style cache that rebuilds when block.chainid != the cached id.
EIP712_CACHED_DOMAIN_OK = """
contract EIP712 {
    bytes32 private immutable _cachedDomainSeparator;
    uint256 private immutable _cachedChainId;
    constructor() {
        _cachedChainId = block.chainid;
        _cachedDomainSeparator = _buildDomainSeparator();
    }
    function _domainSeparatorV4() internal view returns (bytes32) {
        if (block.chainid == _cachedChainId) {
            return _cachedDomainSeparator;
        } else {
            return _buildDomainSeparator();
        }
    }
    function _buildDomainSeparator() private view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this)));
    }
}
"""

# 9.15 quiet: no domain separator at all — out of scope.
EIP712_NO_DOMAIN = """
contract Plain {
    bytes32 public immutable SALT = keccak256("salt");
}
"""


# #1680: a commented-out encodePacked / codesize example is not live code. The
# stripper blanks block comments but keeps string literals, so the EIP-712
# TYPEHASH detections above (which read type strings) still fire.
COMMENT_ONLY = """
contract C {
    /*
    function id(string calldata a, string calldata b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
    require(a.code.length == 0, "no contracts");
    */
    function ok() external pure {}
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_encoding_issues([("E.sol", src)])}


def test_two_dynamic_args_flagged():
    assert "encodepacked-collision" in _shapes(PACKED_COLLISION)


def test_fixed_args_quiet():
    assert "encodepacked-collision" not in _shapes(PACKED_SAFE_FIXED)


def test_fixed_bytes32_casts_quiet():
    # #1063: bytes32 is fixed-width, not dynamic — packing two bytes32 casts is
    # unambiguous and must not be flagged as a collision.
    assert "encodepacked-collision" not in _shapes(PACKED_FIXED_BYTES32)


def test_dynamic_bytes_casts_flagged():
    # A dynamic `bytes(...)` cast (no trailing width) is still collision-prone.
    assert "encodepacked-collision" in _shapes(PACKED_DYNAMIC_BYTES_CAST)


def test_single_dynamic_arg_quiet():
    assert "encodepacked-collision" not in _shapes(PACKED_SINGLE_DYNAMIC)


def test_abi_encode_quiet():
    assert "encodepacked-collision" not in _shapes(ENCODE_INSTEAD)


def test_codesize_gate_flagged():
    assert "extcodesize-eoa-check" in _shapes(CODESIZE_GATE)


def test_block_comment_only_quiet():
    assert _shapes(COMMENT_ONLY) == set()


# --- 9.13 typehash / struct-hash mismatch ----------------------------------

def test_typehash_struct_field_mismatch_flagged():
    assert "eip712-typehash-struct-mismatch" in _shapes(EIP712_TYPEHASH_MISMATCH)


def test_encode_arg_count_mismatch_flagged():
    assert "eip712-typehash-struct-mismatch" in _shapes(
        EIP712_ENCODE_COUNT_MISMATCH)


def test_matching_typehash_quiet():
    assert "eip712-typehash-struct-mismatch" not in _shapes(EIP712_TYPEHASH_OK)


# --- 9.14 nested / dynamic / array member encoding -------------------------

def test_unhashed_string_member_flagged():
    assert "eip712-dynamic-member-unhashed" in _shapes(EIP712_UNHASHED_STRING)


def test_unhashed_array_member_flagged():
    assert "eip712-dynamic-member-unhashed" in _shapes(EIP712_UNHASHED_ARRAY)


def test_hashed_dynamic_member_quiet():
    assert "eip712-dynamic-member-unhashed" not in _shapes(
        EIP712_HASHED_MEMBER_OK)


def test_all_elementary_members_quiet():
    assert _shapes(EIP712_ALL_ELEMENTARY_OK) == set()


# --- 9.15 cached domain separator not rebuilt on fork ----------------------

def test_cached_domain_not_rebuilt_flagged():
    assert "eip712-cached-domain-not-rebuilt" in _shapes(EIP712_CACHED_DOMAIN_BAD)


def test_fork_aware_domain_quiet():
    assert "eip712-cached-domain-not-rebuilt" not in _shapes(
        EIP712_CACHED_DOMAIN_OK)


def test_no_domain_separator_quiet():
    assert "eip712-cached-domain-not-rebuilt" not in _shapes(EIP712_NO_DOMAIN)
