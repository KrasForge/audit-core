"""Tests for the signature-replay detector (#264)."""

from __future__ import annotations

import pytest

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


# ── signature malleability (SWC-117) ────────────────────────────────────────

# The signature's keccak hash is the anti-replay key, and there is no low-s
# bound: a reshaped (s -> n-s, v flipped) signature keys differently and replays.
MALLEABLE_SIG_KEY = """
contract Relayer {
    address owner;
    mapping(bytes32 => bool) public usedSignatures;
    function execute(address to, uint256 value, bytes calldata signature) external {
        bytes32 h = keccak256(abi.encode(to, value, block.chainid));
        bytes32 sigHash = keccak256(signature);
        require(!usedSignatures[sigHash], "replay");
        usedSignatures[sigHash] = true;
        (uint8 v, bytes32 r, bytes32 s) = _split(signature);
        require(ecrecover(h, v, r, s) == owner, "bad sig");
    }
    function _split(bytes calldata) internal pure returns (uint8, bytes32, bytes32) {}
}
"""

# Same, but the canonical low-s bound (secp256k1 n/2) + v in {27,28} is enforced.
LOWS_GUARDED = """
contract Relayer {
    address owner;
    mapping(bytes32 => bool) public usedSignatures;
    function execute(address to, uint256 value, bytes calldata signature) external {
        bytes32 h = keccak256(abi.encode(to, value, block.chainid));
        bytes32 sigHash = keccak256(signature);
        require(!usedSignatures[sigHash], "replay");
        usedSignatures[sigHash] = true;
        (uint8 v, bytes32 r, bytes32 s) = _split(signature);
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "high s");
        require(v == 27 || v == 28, "bad v");
        require(ecrecover(h, v, r, s) == owner, "bad sig");
    }
    function _split(bytes calldata) internal pure returns (uint8, bytes32, bytes32) {}
}
"""

# Signature-keyed replay, but recovery goes through OpenZeppelin ECDSA (which
# rejects high-s internally) and there is no raw ecrecover.
OZ_ECDSA_RECOVER = """
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
contract Relayer {
    using ECDSA for bytes32;
    address owner;
    mapping(bytes32 => bool) public usedSignatures;
    function execute(address to, uint256 value, bytes calldata signature) external {
        bytes32 h = keccak256(abi.encode(to, value, block.chainid));
        bytes32 sigHash = keccak256(signature);
        require(!usedSignatures[sigHash], "replay");
        usedSignatures[sigHash] = true;
        require(ECDSA.recover(h, signature) == owner, "bad sig");
    }
}
"""

# Replay keyed by the message digest (message fields, not the signature): a
# reshaped signature recovers the same signer over the same digest, so the digest
# key is unchanged and the replay is already blocked. Must stay silent.
MESSAGE_KEYED_REPLAY = """
contract Relayer {
    address owner;
    mapping(bytes32 => bool) public usedDigests;
    function execute(address to, uint256 value, uint256 nonce, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(to, value, nonce, block.chainid));
        require(!usedDigests[digest], "replay");
        usedDigests[digest] = true;
        require(ecrecover(digest, v, r, s) == owner, "bad sig");
    }
}
"""


class TestMalleabilityReplayKey:
    def test_sig_hash_key_without_low_s_flags(self):
        assert "malleable-signature-replay-key" in _shapes(MALLEABLE_SIG_KEY)

    def test_low_s_bound_silences_it(self):
        assert "malleable-signature-replay-key" not in _shapes(LOWS_GUARDED)

    def test_oz_ecdsa_recover_silences_it(self):
        assert "malleable-signature-replay-key" not in _shapes(OZ_ECDSA_RECOVER)

    def test_message_keyed_replay_is_silent(self):
        assert "malleable-signature-replay-key" not in _shapes(MESSAGE_KEYED_REPLAY)

    def test_nonce_keyed_permit_is_silent(self):
        # The canonical permit (nonce replay key, message digest) must not newly
        # trip the malleability shape.
        assert "malleable-signature-replay-key" not in _shapes(GOOD)

    def test_signer_address_key_is_not_flagged(self):
        # A mapping keyed by the recovered *signer* address is deterministic, not
        # malleable — "signer" must not be mistaken for a signature token.
        src = """
        contract C {
            address owner;
            mapping(address => bool) public usedSigners;
            function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
                address signer = ecrecover(h, v, r, s);
                require(!usedSigners[signer]);
                usedSigners[signer] = true;
            }
        }
        """
        assert "malleable-signature-replay-key" not in _shapes(src)

    def test_finding_metadata_via_signature_findings(self):
        from audit_core.phases.p3_automated_triage.token_signature_scan import (
            signature_findings,
        )
        f = next(f for f in signature_findings([("R.sol", MALLEABLE_SIG_KEY)])
                 if f.detector == "malleable-signature-replay-key")
        assert f.severity == "high"
        assert f.confidence == "medium"
        assert f.description.startswith("[signature-safety]")


# ── internal recover-helper: the caller validates, so the helper is quiet ────

# The ubiquitous pattern: `ecrecover` lives in an internal `_recover` helper, and
# the public caller spends a nonce, checks the deadline, and compares the return.
# The nonce/deadline/signer-check are all in the caller, so the helper body must
# not fabricate missing-nonce / missing-deadline / unchecked-ecrecover.
INTERNAL_RECOVER_HELPER = """
contract Vault {
    mapping(address => uint256) public nonces;
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    function claim(address owner, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, nonces[owner]++, deadline));
        address rec = _recover(d, v, r, s);
        require(rec == owner, "bad sig");
    }
    function _recover(bytes32 d, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(d, v, r, s);
    }
}
"""

# Same helper, but its return is *never* compared anywhere — the recovered signer
# is used straight as a mapping key. There is no call-site validation, so the
# unchecked-ecrecover shape must still fire (no over-suppression).
INTERNAL_RECOVER_UNCHECKED = """
contract Vault {
    mapping(address => bool) public credited;
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    function claim(bytes32 d, uint8 v, bytes32 r, bytes32 s) external {
        address rec = _recover(d, v, r, s);
        credited[rec] = true;
    }
    function _recover(bytes32 d, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(d, v, r, s);
    }
}
"""


def test_internal_recover_helper_is_quiet():
    # Every check the helper "misses" is done in the public caller.
    assert _shapes(INTERNAL_RECOVER_HELPER) == set()


def test_internal_recover_helper_not_over_suppressed():
    # Return never compared at a call site → still an unchecked recover.
    assert "unchecked-ecrecover" in _shapes(INTERNAL_RECOVER_UNCHECKED)


# ── ecrecover compared inline with a nested call in the digest position ──────

# `ecrecover(keccak256(abi.encode(...)), v, r, s) == signer`: the nested
# `keccak256(` used to break the paren-free receiver match, fabricating an
# unchecked-ecrecover FP even though the result is clearly compared.
NESTED_INLINE_COMPARE = """
contract Auth {
    mapping(address => uint256) public nonces;
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    function exec(bytes32 h, uint8 v, bytes32 r, bytes32 s, address signer, uint256 deadline)
        external {
        require(block.timestamp <= deadline);
        uint256 n = nonces[signer]++;
        require(ecrecover(keccak256(abi.encode(h, n)), v, r, s) == signer, "bad");
    }
}
"""


def test_nested_inline_ecrecover_compare_is_validated():
    assert "unchecked-ecrecover" not in _shapes(NESTED_INLINE_COMPARE)


def test_nested_inline_ecrecover_compare_fully_quiet():
    # chainId (file-wide), nonce, deadline and the signer check are all present.
    assert _shapes(NESTED_INLINE_COMPARE) == set()


# ── comment / string stripping ──────────────────────────────────────────────

# A bare `ecrecover(...)` mention inside a comment in an unrelated function must
# not fabricate missing-chainid / missing-nonce / missing-deadline / unchecked.
COMMENT_ECRECOVER = """
contract Token {
    function transfer(address to, uint256 amount) external {
        // historically this used ecrecover(digest, v, r, s) for gasless sends
        balances[to] += amount;
    }
}
"""


def test_commented_ecrecover_does_not_fire():
    assert _shapes(COMMENT_ECRECOVER) == set()


# ── malleability keyed on the raw (r, s, v) components ───────────────────────

# The replay key is `keccak256(abi.encodePacked(r, s, v))` — the raw signature
# components, no `signature`/`sig` token — with no low-s bound: still malleable.
RAW_RSV_KEY = """
contract Relayer {
    address owner;
    mapping(bytes32 => bool) public usedHash;
    function execute(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
        require(!usedHash[keccak256(abi.encodePacked(r, s, v))], "replay");
        usedHash[keccak256(abi.encodePacked(r, s, v))] = true;
        require(ecrecover(h, v, r, s) == owner, "bad sig");
    }
}
"""


class TestRawComponentReplayKey:
    def test_raw_rsv_key_without_low_s_flags(self):
        assert "malleable-signature-replay-key" in _shapes(RAW_RSV_KEY)

    def test_raw_rsv_key_silenced_by_low_s_bound(self):
        guarded = RAW_RSV_KEY.replace(
            '        require(ecrecover(h, v, r, s) == owner, "bad sig");',
            '        require(uint256(s) <= 0x7FFFFFFF, "high s");\n'
            '        require(ecrecover(h, v, r, s) == owner, "bad sig");')
        assert "malleable-signature-replay-key" not in _shapes(guarded)

    def test_message_field_key_without_rsv_is_silent(self):
        # A digest keyed on message fields whose names merely *contain* r/s/v (but
        # none standalone) must not be mistaken for a raw-component signature key.
        src = """
        contract C {
            mapping(bytes32 => bool) public usedHashes;
            function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {
                usedHashes[keccak256(abi.encode(recipient, value, version))] = true;
                require(ecrecover(h, v, r, s) == owner, "bad");
            }
        }
        """
        assert "malleable-signature-replay-key" not in _shapes(src)


# ── nonce CONSUMPTION, not a nonce word ─────────────────────────────────────

# A relayed claim that signs over a `nonce` parameter but has no nonce storage
# at all: the signature is fully replayable, yet the bare word suppressed the
# finding.
UNCONSUMED_NONCE_PARAM = """
contract Payout {
    bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
    function claim(address owner, uint256 amount, uint256 nonce, uint256 deadline,
                   uint8 v, bytes32 r, bytes32 s) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 d = keccak256(abi.encode(TYPEHASH, owner, amount, nonce, deadline));
        require(ecrecover(d, v, r, s) == owner, "bad sig");
        payable(owner).transfer(amount);
    }
}
"""


def test_unconsumed_nonce_param_still_flags_missing_nonce():
    # `has_nonce` was a word-presence test: naming an unconsumed `uint256 nonce`
    # parameter that is signed over but never recorded silenced missing-nonce,
    # hiding a fully replayable signature — the exact bug the pass promises to
    # catch. Deleting the word alone used to be the only way to get the finding.
    # (#2748)
    assert "missing-nonce" in _shapes(UNCONSUMED_NONCE_PARAM)


def test_nonce_read_without_store_still_flags_missing_nonce():
    # Reading a nonce mapping into the digest is not consuming it — without the
    # increment the same signature replays forever. (#2748)
    src = """
    contract C {
        mapping(address => uint256) public nonces;
        bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
        function claim(address o, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
            require(block.timestamp <= deadline);
            bytes32 d = keccak256(abi.encode(TYPEHASH, o, nonces[o], deadline));
            require(ecrecover(d, v, r, s) == o, "bad sig");
        }
    }
    """
    assert "missing-nonce" in _shapes(src)


def test_nonce_equality_check_without_bump_still_flags():
    # `require(nonce == nonces[o])` compares but never spends the nonce, so the
    # authorisation is still replayable. (#2748)
    src = """
    contract C {
        mapping(address => uint256) public nonces;
        bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
        function claim(address o, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
            external {
            require(block.timestamp <= deadline);
            require(nonce == nonces[o], "bad nonce");
            require(ecrecover(keccak256(abi.encode(o, nonce, deadline)), v, r, s) == o);
        }
    }
    """
    assert "missing-nonce" in _shapes(src)


@pytest.mark.parametrize("consume", [
    "nonces[o]++;",                                  # counter increment
    "nonces[o] += 1;",
    "++nonces[o];",
    "nonces[o] = nonces[o] + 1;",
    "usedNonces[nonce] = true;",                     # nonce-keyed used map
    "nonceBitmap[o][wordPos] |= bit;",               # Permit2 unordered nonce
    "_useNonce(o);",                                 # OZ ERC20Permit
    "_useCheckedNonce(o, nonce);",
    "_nonces[o].increment();",                       # OZ Counters
    "usedDigests[keccak256(abi.encode(o, nonce))] = true;",  # consumed digest
])
def test_real_nonce_consumption_keeps_the_pass_quiet(consume):
    # The tightened test must still recognise every idiom that genuinely spends a
    # nonce — a store, an in-place bump, a spend helper, or a consumed-digest map
    # — so the fix does not trade the false negative for a false alarm. (#2748)
    src = """
    contract C {
        mapping(address => uint256) public nonces;
        bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
        function claim(address o, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
            external {
            require(block.timestamp <= deadline);
            CONSUME
            require(ecrecover(keccak256(abi.encode(o, nonce, deadline)), v, r, s) == o);
        }
    }
    """.replace("CONSUME", consume)
    assert "missing-nonce" not in _shapes(src)


def test_nonce_store_in_a_called_helper_is_not_flagged():
    # The verifying function reads the nonce and delegates the store to a helper
    # in the same file — an ambiguous delegation, so the finding is withheld
    # rather than guessed. (#2748)
    src = """
    contract C {
        mapping(address => uint256) public nonces;
        bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
        function claim(address o, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
            require(block.timestamp <= deadline);
            bytes32 d = keccak256(abi.encode(TYPEHASH, o, nonces[o], deadline));
            require(ecrecover(d, v, r, s) == o, "bad sig");
            _spend(o);
        }
        function _spend(address o) internal { nonces[o]++; }
    }
    """
    assert "missing-nonce" not in _shapes(src)


def test_validated_helper_needs_a_consumed_nonce_filewide():
    # A validated recover-helper delegates the nonce to its caller, so the check
    # runs file-wide — but a file that only *names* a nonce, never spending one,
    # must still flag. (#2748)
    src = """
    contract C {
        bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(NAME, block.chainid));
        function claim(address o, uint256 nonce, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
            external {
            require(block.timestamp <= deadline);
            require(_recover(keccak256(abi.encode(o, nonce, deadline)), v, r, s) == o);
        }
        function _recover(bytes32 d, uint8 v, bytes32 r, bytes32 s)
            internal pure returns (address) {
            return ecrecover(d, v, r, s);
        }
    }
    """
    assert "missing-nonce" in _shapes(src)


def test_digest_keyed_replay_guard_is_not_a_missing_nonce():
    # A consumed-digest map blocks the replay exactly as a counter does, so the
    # message-keyed guard must not read as a missing nonce. (#2748)
    assert "missing-nonce" not in _shapes(MESSAGE_KEYED_REPLAY)
