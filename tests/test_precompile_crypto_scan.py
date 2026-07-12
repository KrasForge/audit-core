"""Golden fixtures and wiring tests for the precompile-crypto-scan pass (#1606)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.precompile_crypto_scan import (
    find_precompile_crypto_issues,
)

# ── BN254 (alt_bn128, EIP-196/197) ──────────────────────────────────────────

# Bad: a BN254 pairing precompile (0x08) is called and the returned success flag
# is discarded — an empty / mis-sized input silently returns success = 0 and a
# zeroed output that is then trusted.
BAD_BN254_SUCCESS = """
contract PairingVerifier {
    function verify(uint256[24] calldata input) external view returns (bool r) {
        assembly {
            // alt_bn128 precompile at 0x08
            pop(staticcall(sub(gas(), 2000), 8, input, 0x300, 0x00, 0x20))
            r := mload(0x00)
        }
    }
}
"""

# Bad: the pairing result is never required to equal 1 — an ecPairing outcome of
# 0 is not reverted.
BAD_BN254_PAIRING = """
contract PairingOnly {
    function check(uint256[24] calldata input) external view returns (bool r) {
        assembly {
            // ecPairing precompile
            let success := staticcall(sub(gas(), 2000), 8, input, 0x300, 0x00, 0x20)
            if iszero(success) { revert(0, 0) }
            r := mload(0x00)
        }
    }
}
"""

# Bad: a G1 point is fed to the ecAdd precompile with no on-curve / field check.
BAD_BN254_POINT = """
contract PointConsumer {
    struct G1Point { uint256 X; uint256 Y; }
    function add(G1Point memory a, G1Point memory b) internal view {
        // ecAdd precompile 0x06, points fed raw
        uint256[4] memory input = [a.X, a.Y, b.X, b.Y];
        assembly {
            let success := staticcall(sub(gas(), 2000), 6, input, 0x80, 0x00, 0x40)
            if iszero(success) { revert(0, 0) }
        }
    }
}
"""

# Good: success flag checked, pairing result required == 1, point validated
# on-curve / field-membership.
GOOD_BN254 = """
contract PairingVerifierSafe {
    uint256 constant FIELD_MODULUS =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    struct G1Point { uint256 X; uint256 Y; }
    function isOnCurve(G1Point memory p) internal pure returns (bool) {
        require(p.X < FIELD_MODULUS && p.Y < FIELD_MODULUS, "coord");
        return true;
    }
    function verify(uint256[24] calldata input, G1Point memory a)
        external view returns (bool)
    {
        require(isOnCurve(a), "off curve");
        bool success;
        uint256 out;
        assembly {
            // ecPairing precompile
            success := staticcall(sub(gas(), 2000), 8, input, 0x300, 0x00, 0x20)
            out := mload(0x00)
        }
        require(success, "pairing failed");
        require(out == 1, "invalid proof");
        return true;
    }
}
"""

# ── verifyProof return ignored ──────────────────────────────────────────────

BAD_VERIFYPROOF_IGNORED = """
contract App {
    IVerifier public verifier;
    function submit(bytes calldata proof, uint256[2] calldata pub) external {
        verifier.verifyProof(proof, pub);
        _reward(msg.sender);
    }
    function _reward(address a) internal {}
}
"""

GOOD_VERIFYPROOF = """
contract AppSafe {
    IVerifier public verifier;
    function submit(bytes calldata proof, uint256[2] calldata pub) external {
        require(verifier.verifyProof(proof, pub), "bad proof");
        _reward(msg.sender);
    }
    function _reward(address a) internal {}
}
"""

# ── BLS12-381 (EIP-2537) ────────────────────────────────────────────────────

BAD_BLS = """
contract BlsRegistry {
    // BLS12-381 aggregate pubkey registration
    function register(bytes calldata pubkey, bytes calldata sig) external {
        _store(pubkey);
    }
    function _store(bytes memory p) internal {}
}
"""

GOOD_BLS = """
contract BlsRegistrySafe {
    // BLS12-381 aggregate pubkey registration
    function register(bytes calldata pubkey, bytes calldata popSig) external {
        require(_subgroupCheck(pubkey), "not in subgroup");
        require(_verifyProofOfPossession(pubkey, popSig), "no PoP");
        _store(pubkey);
    }
    function _subgroupCheck(bytes memory p) internal returns (bool) {}
    function _verifyProofOfPossession(bytes memory p, bytes memory s)
        internal returns (bool) {}
    function _store(bytes memory p) internal {}
}
"""

# ── P-256 / RIP-7212 (0x100) ────────────────────────────────────────────────

BAD_P256 = """
contract PasskeyWallet {
    // RIP-7212 secp256r1 verify at 0x100
    function verifySig(bytes32 h, uint256 r, uint256 s, uint256 x, uint256 y)
        public view returns (bool ok)
    {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, h)
            ok := staticcall(gas(), 0x100, ptr, 0xa0, 0x00, 0x20)
        }
    }
}
"""

GOOD_P256 = """
contract PasskeyWalletSafe {
    uint256 constant P256_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    // RIP-7212 secp256r1 verify at 0x100
    function verifySig(bytes32 h, uint256 r, uint256 s, uint256 x, uint256 y)
        public view returns (bool)
    {
        require(s <= P256_N / 2, "high-s");
        require(isValidPublicKey(x, y), "bad pubkey");
        bool ok;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, h)
            ok := staticcall(gas(), 0x100, ptr, 0xa0, 0x00, 0x20)
        }
        require(ok, "verify failed");
        return ok;
    }
    function isValidPublicKey(uint256 x, uint256 y) internal pure returns (bool) {
        return true;
    }
}
"""

# ── WebAuthn ────────────────────────────────────────────────────────────────

BAD_WEBAUTHN = """
contract WebAuthnAccount {
    function isValidSignature(bytes32 hash, bytes calldata sig)
        external view returns (bytes4)
    {
        // WebAuthn authenticatorData + clientDataJSON verification
        (bytes memory authenticatorData, bytes memory clientDataJSON,
         uint256 r, uint256 s) =
            abi.decode(sig, (bytes, bytes, uint256, uint256));
        if (_verify(authenticatorData, clientDataJSON, r, s)) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
    function _verify(bytes memory a, bytes memory c, uint256 r, uint256 s)
        internal pure returns (bool) { return true; }
}
"""

GOOD_WEBAUTHN = """
contract WebAuthnAccountSafe {
    function isValidSignature(bytes32 challenge, bytes calldata sig)
        external view returns (bytes4)
    {
        // WebAuthn: bind challenge, type, origin, rpIdHash from clientDataJSON
        (bytes memory authenticatorData, string memory clientDataJSON,
         uint256 r, uint256 s) =
            abi.decode(sig, (bytes, string, uint256, uint256));
        require(_containsChallenge(clientDataJSON, challenge), "challenge");
        require(_checkType(clientDataJSON), "type");
        if (_verify(authenticatorData, clientDataJSON, r, s)) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
    function _containsChallenge(string memory c, bytes32 ch)
        internal pure returns (bool) { return true; }
    function _checkType(string memory c) internal pure returns (bool) {
        return true;
    }
    function _verify(bytes memory a, string memory c, uint256 r, uint256 s)
        internal pure returns (bool) { return true; }
}
"""

# ── ZK integration ──────────────────────────────────────────────────────────

# Bad: a ZK proof gating a withdraw is consumed with no nullifier — replayable.
BAD_ZK_NULLIFIER = """
contract Mixer {
    IVerifier public verifier;
    function withdraw(bytes calldata proof, uint256 root, address to) external {
        require(verifier.verifyProof(proof, root), "bad proof");
        _sendTo(to);
    }
    function _sendTo(address to) internal {}
}
"""

# Bad: a public input is not bound to on-chain context (chainId / nullifier).
BAD_ZK_CONTEXT = """
contract Attestor {
    IVerifier public verifier;
    function attest(bytes calldata proof, uint256[3] calldata publicSignals)
        external
    {
        require(verifier.verifyProof(proof, publicSignals), "bad proof");
        _record(publicSignals);
    }
    function _record(uint256[3] calldata s) internal {}
}
"""

GOOD_ZK = """
contract MixerSafe {
    IVerifier public verifier;
    mapping(bytes32 => bool) public nullifierUsed;
    function withdraw(
        bytes calldata proof, uint256[3] calldata publicSignals, bytes32 nullifier
    ) external {
        require(!nullifierUsed[nullifier], "spent");
        require(publicSignals[0] == block.chainid, "wrong chain");
        require(verifier.verifyProof(proof, publicSignals), "bad proof");
        nullifierUsed[nullifier] = true;
        _sendTo(msg.sender);
    }
    function _sendTo(address to) internal {}
}
"""

# Not a crypto-precompile / verifier contract at all.
NOT_CRYPTO = """
contract Token {
    mapping(address => uint256) bal;
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_precompile_crypto_issues([("C.sol", src)])}


# ── BN254 ───────────────────────────────────────────────────────────────────


def test_bn254_unchecked_success_flagged():
    assert "bn254-unchecked-precompile-success" in _shapes(BAD_BN254_SUCCESS)


def test_bn254_pairing_not_enforced_flagged():
    assert "bn254-pairing-not-enforced" in _shapes(BAD_BN254_PAIRING)


def test_bn254_point_not_validated_flagged():
    assert "bn254-point-not-validated" in _shapes(BAD_BN254_POINT)


def test_good_bn254_quiet():
    assert _shapes(GOOD_BN254) == set()


# ── verifyProof return ignored ──────────────────────────────────────────────


def test_verifyproof_return_ignored_flagged():
    assert "verifyproof-return-ignored" in _shapes(BAD_VERIFYPROOF_IGNORED)


def test_good_verifyproof_quiet():
    assert _shapes(GOOD_VERIFYPROOF) == set()


# ── BLS12-381 ───────────────────────────────────────────────────────────────


def test_bls_subgroup_check_missing_flagged():
    assert "bls-subgroup-check-missing" in _shapes(BAD_BLS)


def test_good_bls_quiet():
    assert _shapes(GOOD_BLS) == set()


# ── P-256 / RIP-7212 ────────────────────────────────────────────────────────


def test_p256_not_validated_flagged():
    assert "p256-signature-not-validated" in _shapes(BAD_P256)


def test_good_p256_quiet():
    assert _shapes(GOOD_P256) == set()


# ── WebAuthn ────────────────────────────────────────────────────────────────


def test_webauthn_challenge_not_bound_flagged():
    assert "webauthn-challenge-not-bound" in _shapes(BAD_WEBAUTHN)


def test_good_webauthn_quiet():
    assert _shapes(GOOD_WEBAUTHN) == set()


# ── ZK integration ──────────────────────────────────────────────────────────


def test_zk_no_nullifier_flagged():
    assert "zk-proof-no-nullifier" in _shapes(BAD_ZK_NULLIFIER)


def test_zk_input_not_context_bound_flagged():
    assert "zk-input-not-context-bound" in _shapes(BAD_ZK_CONTEXT)


def test_good_zk_quiet():
    assert _shapes(GOOD_ZK) == set()


# ── non-crypto contract stays quiet ─────────────────────────────────────────


def test_non_crypto_ignored():
    assert _shapes(NOT_CRYPTO) == set()


# ── CLI + MCP wiring ────────────────────────────────────────────────────────


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "App.sol").write_text(BAD_VERIFYPROOF_IGNORED)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "precompile-crypto-scan", str(repo),
         "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "precompile-crypto-scan")
    assert any(
        f["detector"] == "verifyproof-return-ignored" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import precompile_crypto_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(precompile_crypto_scan(str(repo), str(out)))
    assert any(r["tool"] == "precompile-crypto-scan" for r in payload["runs"])
