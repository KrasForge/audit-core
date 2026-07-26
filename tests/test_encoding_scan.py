"""Regression tests for encoding_scan fixes (#1905).

Covers three findings against the raw-text encoding detectors:

* eip712-dynamic-member-unhashed no longer false-positives when a dynamic /
  nested member is pre-hashed through a named helper (`_hashAsset(...)`) or a
  `bytes32` local — the canonical OZ / Seaport struct-hash shape.
* encodepacked-collision reports the line of the `keccak256(abi.encodePacked`
  call itself, even under a multi-line function signature.
* the collision scan also visits `constructor` / `modifier` bodies and counts a
  function-call argument (`getName()`) of unknown, possibly-dynamic type.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.encoding_scan import (
    find_encoding_issues,
    scan_findings,
)


def _issues(src: str):
    return find_encoding_issues([("E.sol", src)])


def _shapes(src: str) -> set[str]:
    return {i.shape for i in _issues(src)}


# --- #1905 finding 1: named-hash-helper / bytes32-local FPs -----------------

EIP712_HELPER_HASHED = """
contract Market712 {
    bytes32 constant ORDER_TYPEHASH =
        keccak256("Order(Asset asset,uint256 amount)");
    function hash(Order memory order) internal pure returns (bytes32) {
        return keccak256(abi.encode(ORDER_TYPEHASH, _hashAsset(order.asset),
            order.amount));
    }
    function _hashAsset(Asset memory a) internal pure returns (bytes32) {}
}
"""

EIP712_BYTES32_LOCAL = """
contract Mailer712 {
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(address from, string memory name) internal pure returns (bytes32) {
        bytes32 c = keccak256(bytes(name));
        return keccak256(abi.encode(MAIL_TYPEHASH, from, c));
    }
}
"""

EIP712_RAW_MEMBER = """
contract Mailer712Bad {
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(address from, string memory contents)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(MAIL_TYPEHASH, from, contents));
    }
}
"""


def test_helper_hashed_member_not_flagged():
    # `_hashAsset(order.asset)` pre-hashes the nested member through a helper —
    # no inline keccak256, but still correct: must not fire (was a High FP).
    assert "eip712-dynamic-member-unhashed" not in _shapes(EIP712_HELPER_HASHED)


def test_bytes32_local_member_not_flagged():
    # A `bytes32` local (`c = keccak256(bytes(name))`) already holds the hash.
    assert "eip712-dynamic-member-unhashed" not in _shapes(EIP712_BYTES32_LOCAL)


def test_raw_dynamic_member_still_flagged():
    # The genuine bug (a `string` member passed raw) must still be caught.
    assert "eip712-dynamic-member-unhashed" in _shapes(EIP712_RAW_MEMBER)


# --- bytes32-local acceptance must be function-scoped AND hash-verified ------

# A raw `bytes memory data` parameter passed straight into `abi.encode`, while an
# UNRELATED `bytes32 data` local lives in another function. The bytes32-local
# acceptance used to do a file-wide, hash-unverified search, so that stray
# declaration wrongly marked the member pre-hashed and hid the real finding.
EIP712_RAW_MEMBER_SHADOWED_BY_OTHER_FUNC = """
contract Voter712 {
    bytes32 constant VOTE_TYPEHASH =
        keccak256("Vote(address voter,bytes data)");
    function hashVote(address voter, bytes memory data)
        internal pure returns (bytes32) {
        return keccak256(abi.encode(VOTE_TYPEHASH, voter, data));
    }
    function digest() internal pure returns (bytes32) {
        bytes32 data = keccak256("salt");
        return data;
    }
}
"""

# A `bytes32` local in the SAME function as the encode, but NOT assigned a hash
# (a plain cast) — it does not pre-hash the dynamic member, so the raw-member
# finding must still fire (the acceptance requires an actual keccak/hash bind).
EIP712_BYTES32_LOCAL_NOT_HASH = """
contract Mailer712X {
    bytes32 constant MAIL_TYPEHASH =
        keccak256("Mail(address from,string contents)");
    function hash(address from, string memory name) internal pure returns (bytes32) {
        bytes32 c = bytes32(uint256(123));
        return keccak256(abi.encode(MAIL_TYPEHASH, from, c));
    }
}
"""


def test_raw_member_not_hidden_by_bytes32_in_other_function():
    # `data` is a raw `bytes memory` parameter in hashVote(); an unrelated
    # `bytes32 data = keccak256(...)` local in digest() must NOT suppress the
    # genuine finding — the bytes32-local acceptance is scoped to the enclosing
    # function, not the whole file (was a file-wide false negative).
    assert "eip712-dynamic-member-unhashed" in _shapes(
        EIP712_RAW_MEMBER_SHADOWED_BY_OTHER_FUNC)


def test_bytes32_local_not_assigned_hash_still_flagged():
    # `c` is a bytes32 local in the same function but bound to a plain cast, not
    # a keccak/hash result — it does not pre-hash the `string` member, so the
    # raw-member finding must still fire (acceptance is hash-verified).
    assert "eip712-dynamic-member-unhashed" in _shapes(
        EIP712_BYTES32_LOCAL_NOT_HASH)


# --- #1905 finding 2: collision line under a multi-line signature -----------

MULTILINE_SIG = """
contract C {
    function id(
        string calldata a,
        string calldata b
    ) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
"""


def test_collision_line_accounts_for_multiline_signature():
    expected = next(
        i for i, ln in enumerate(MULTILINE_SIG.splitlines(), 1)
        if "encodePacked" in ln)
    coll = [i for i in _issues(MULTILINE_SIG)
            if i.shape == "encodepacked-collision"]
    assert len(coll) == 1
    # Pre-fix the newlines in the signature were dropped, pointing ~3 lines high.
    assert coll[0].line == expected


# --- #1905 finding 3: constructor / modifier bodies + call args ------------

CONSTRUCTOR_PACKED = """
contract C {
    bytes32 public h;
    constructor(string memory a, string memory b) {
        h = keccak256(abi.encodePacked(a, b));
    }
}
"""

MODIFIER_PACKED = """
contract C {
    modifier gate(string memory a, string memory b) {
        require(keccak256(abi.encodePacked(a, b)) != bytes32(0));
        _;
    }
}
"""

PARENLESS_MODIFIER = """
contract C {
    bool locked;
    modifier noReentry {
        require(!locked);
        _;
    }
    function f(string memory a, string memory b) external {
        bytes32 x = keccak256(abi.encodePacked(a, b));
    }
}
"""

CALL_ARGS_PACKED = """
contract C {
    function f() external view returns (bytes32) {
        return keccak256(abi.encodePacked(getName(), getNote()));
    }
    function getName() internal view returns (string memory) {}
    function getNote() internal view returns (string memory) {}
}
"""

FIXED_CALL_ARGS_QUIET = """
contract C {
    function f(bytes memory a, uint256 b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256(a), bytes32(b)));
    }
}
"""

# The canonical EIP-712 digest: `hex"1901"` is a fixed 2-byte literal (not a
# dynamic value), the domain separator is bytes32, the struct hash is bytes32.
# No two dynamic operands are adjacent, so it must not flag encodepacked-collision.
EIP712_DIGEST_QUIET = """
contract C {
    function _hashTypedData(bytes32 structHash_) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", _domainSeparatorV4(), structHash_));
    }
    function _domainSeparatorV4() internal view returns (bytes32) {}
}
"""


def test_encodepacked_in_constructor_flagged():
    assert "encodepacked-collision" in _shapes(CONSTRUCTOR_PACKED)


def test_encodepacked_in_modifier_flagged():
    assert "encodepacked-collision" in _shapes(MODIFIER_PACKED)


def test_parenless_modifier_does_not_hide_function_collision():
    # The paren-less `modifier noReentry { ... }` must parse without swallowing
    # the following function, whose encodePacked is the real collision.
    assert "encodepacked-collision" in _shapes(PARENLESS_MODIFIER)


def test_function_call_args_flagged():
    # `getName()` / `getNote()` have unknown (possibly dynamic) return types.
    assert "encodepacked-collision" in _shapes(CALL_ARGS_PACKED)


def test_fixed_width_call_args_quiet():
    # keccak256(...) and bytes32(...) are single fixed words — no collision.
    assert "encodepacked-collision" not in _shapes(FIXED_CALL_ARGS_QUIET)


def test_eip712_hex_prefix_digest_quiet():
    # `hex"1901"` is a fixed-width byte literal, not a dynamic operand — the
    # canonical EIP-712 digest must not be a false encodepacked-collision.
    assert "encodepacked-collision" not in _shapes(EIP712_DIGEST_QUIET)


def test_constructor_collision_folds_to_finding():
    findings = scan_findings([("E.sol", CONSTRUCTOR_PACKED)])
    coll = [f for f in findings if f.detector == "encodepacked-collision"]
    assert coll and coll[0].severity == "medium"


# -- review-defect regressions (#2628, #2631, #2797) -------------------------


def _shapes(src: str) -> list[str]:
    return [i.shape for i in _issues(src)]


# `extcodesize-eoa-check` fired on any occurrence of `.code.length` /
# `isContract(` / `extcodesize(` with no regard for the comparison's direction,
# so a code-*existence* check — `require(target.code.length > 0)`, the exact
# remediation `codeless_call_scan` prescribes — was reported as a bypassable EOA
# gate. Telling an auditor the recommended fix is itself a vulnerability costs
# as much as missing a bug. (#2628)
CODE_EXISTS_CHECK = """
contract SafeCaller {
    address public module;
    function setModule(address m) external {
        require(m.code.length > 0, "module has no code");
        module = m;
    }
    function run(bytes calldata payload) external {
        require(module.code.length > 0, "module gone");
        (bool ok, ) = module.call(payload);
        require(ok, "call failed");
    }
}
"""

EOA_GATE_EQ_ZERO = """
contract Gate {
    function claim() external {
        require(msg.sender.code.length == 0, "no contracts");
    }
}
"""

EOA_GATE_EXTCODESIZE = """
contract Gate {
    function claim() external {
        uint256 size;
        assembly { size := extcodesize(caller()) }
        require(size == 0, "no contracts");
    }
}
"""

EOA_GATE_NEGATED_ISCONTRACT = """
contract Gate {
    function claim() external {
        require(!isContract(msg.sender), "no contracts");
    }
}
"""


def test_code_existence_check_is_not_an_eoa_gate():
    assert "extcodesize-eoa-check" not in _shapes(CODE_EXISTS_CHECK)


def test_code_length_eq_zero_is_still_reported():
    assert "extcodesize-eoa-check" in _shapes(EOA_GATE_EQ_ZERO)


def test_extcodesize_eq_zero_is_still_reported():
    assert "extcodesize-eoa-check" in _shapes(EOA_GATE_EXTCODESIZE)


def test_negated_is_contract_is_still_reported():
    assert "extcodesize-eoa-check" in _shapes(EOA_GATE_NEGATED_ISCONTRACT)


def test_revert_message_mentioning_is_contract_fabricates_nothing():
    """The codesize loop ran over string-preserving text, so a revert message
    naming `isContract(` produced a finding pointing at a literal, not code.
    It is the one detection in the module that does not need strings. (#2797)"""
    src = """
contract T {
    function f(address a) external view returns (uint256) {
        require(a != address(0), "use isContract(a) instead");
        return a.balance;
    }
}
"""
    assert "extcodesize-eoa-check" not in _shapes(src)


def test_eip712_type_strings_still_visible_after_the_split():
    """The EIP-712 detections genuinely need string literals; giving the
    codesize loop its own stripped text must not blind them. (#2797)"""
    src = """
contract D {
    bytes32 constant TYPEHASH = keccak256("Order(string name,uint256 amount)");
    function hash(string memory name, uint256 amount) internal pure
        returns (bytes32)
    {
        return keccak256(abi.encode(TYPEHASH, name, amount));
    }
}
"""
    assert "eip712-dynamic-member-unhashed" in _shapes(src)


# `_dynamic_arg` treated any argument containing `[` as dynamic, so array and
# mapping *indexing* — a fixed-width element — counted toward the packed-encoding
# collision threshold, flagging the canonical Merkle leaf; meanwhile packing the
# whole state arrays, the case that really does collide, was missed. (#2631)
MERKLE_LEAF_INDEXED = """
contract Airdrop {
    function leaf(address[] calldata _accounts, uint256[] calldata _amounts,
                  uint256 i) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(_accounts[i], _amounts[i]));
    }
}
"""

MAPPING_READS = """
contract M {
    mapping(address => uint256) public balances;
    mapping(address => uint256) public nonces;
    function key(address u) external view returns (bytes32) {
        return keccak256(abi.encodePacked(balances[u], nonces[u]));
    }
}
"""

WHOLE_STATE_ARRAYS = """
contract Airdrop {
    address[] public accounts;
    uint256[] public amounts;
    function root() external view returns (bytes32) {
        return keccak256(abi.encodePacked(accounts, amounts));
    }
}
"""

WHOLE_PARAM_ARRAYS = """
contract Airdrop {
    function root(address[] calldata _accounts, uint256[] calldata _amounts)
        external pure returns (bytes32)
    {
        return keccak256(abi.encodePacked(_accounts, _amounts));
    }
}
"""


def test_indexed_array_reads_are_not_a_collision():
    assert "encodepacked-collision" not in _shapes(MERKLE_LEAF_INDEXED)


def test_mapping_reads_are_not_a_collision():
    assert "encodepacked-collision" not in _shapes(MAPPING_READS)


def test_whole_state_arrays_are_a_collision():
    """The real bug, previously missed: the parameter-only `dynamic` set never
    held file-scoped state-variable declarations. (#2631)"""
    assert "encodepacked-collision" in _shapes(WHOLE_STATE_ARRAYS)


def test_whole_param_arrays_are_still_a_collision():
    assert "encodepacked-collision" in _shapes(WHOLE_PARAM_ARRAYS)


def test_two_string_state_vars_are_a_collision():
    """`string public a; string public b;` — dynamic state declarations, which
    the parameter-only set also missed. (#2631)"""
    src = """
contract S {
    string public a;
    string public b;
    function h() external view returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
"""
    assert "encodepacked-collision" in _shapes(src)


def test_fixed_width_args_still_quiet():
    """The control: two fixed-width values are unambiguous packed. (#2631)"""
    src = """
contract S {
    function h(address a, uint256 v) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, v));
    }
}
"""
    assert "encodepacked-collision" not in _shapes(src)
