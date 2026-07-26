"""Golden fixtures and wiring tests for the fiat-shamir-scan pass (#1623).

Taxonomy row 16.7 — weak Fiat-Shamir / "Frozen Heart": a public input or a
prover commitment / round message omitted from the challenge transcript lets the
prover grind or choose challenges. Groth16 has no Fiat-Shamir transform → out of
scope; PLONK / Halo2 / Nova / Bulletproofs use one.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.fiat_shamir_scan import (
    find_fiat_shamir_issues,
)

# ── Reconstructable PLONK verifier, complete transcript (quiet) ─────────────
# The challenge-derivation function absorbs all public inputs and every wire /
# permutation / quotient commitment (A, B, C, Z, T1, T2, T3) before squeezing
# the corresponding challenges.
GOOD_PLONK = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    struct Proof {
        uint256[2] A;
        uint256[2] B;
        uint256[2] C;
        uint256[2] Z;
        uint256[2] T1;
        uint256[2] T2;
        uint256[2] T3;
    }
    function verifyProof(Proof calldata proof, uint256[] calldata publicInputs)
        external view returns (bool)
    {
        (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta) =
            deriveChallenges(proof, publicInputs);
        return _checkPairing(proof, beta, gamma, alpha, zeta);
    }
    // Fiat-Shamir transcript
    function deriveChallenges(Proof calldata proof, uint256[] calldata publicInputs)
        internal pure
        returns (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta)
    {
        // Round 1: absorb every public input and the wire commitments A, B, C
        bytes memory t = abi.encodePacked(publicInputs, proof.A, proof.B, proof.C);
        beta = uint256(keccak256(t)) % Q;
        gamma = uint256(keccak256(abi.encodePacked(beta))) % Q;
        // Round 2: absorb the permutation commitment Z, squeeze alpha
        alpha = uint256(keccak256(abi.encodePacked(gamma, proof.Z))) % Q;
        // Round 3: absorb the quotient commitments T1, T2, T3, squeeze zeta
        zeta = uint256(
            keccak256(abi.encodePacked(alpha, proof.T1, proof.T2, proof.T3))) % Q;
    }
    function _checkPairing(
        Proof calldata p, uint256 b, uint256 g, uint256 a, uint256 z
    ) internal pure returns (bool) { return true; }
}
"""

# ── Bad: an omitted public input ────────────────────────────────────────────
# Same PLONK verifier, but the transcript never absorbs `publicInputs` — the
# prover can choose the public inputs after the challenge is fixed.
BAD_PLONK_OMITTED_PUBLIC = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    struct Proof {
        uint256[2] A;
        uint256[2] B;
        uint256[2] C;
        uint256[2] Z;
        uint256[2] T1;
        uint256[2] T2;
        uint256[2] T3;
    }
    function verifyProof(Proof calldata proof, uint256[] calldata publicInputs)
        external view returns (bool)
    {
        (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta) =
            deriveChallenges(proof, publicInputs);
        return _checkPairing(proof, beta, gamma, alpha, zeta);
    }
    // Fiat-Shamir transcript — BUG: public inputs are never absorbed.
    function deriveChallenges(Proof calldata proof, uint256[] calldata publicInputs)
        internal pure
        returns (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta)
    {
        bytes memory t = abi.encodePacked(proof.A, proof.B, proof.C);
        beta = uint256(keccak256(t)) % Q;
        gamma = uint256(keccak256(abi.encodePacked(beta))) % Q;
        alpha = uint256(keccak256(abi.encodePacked(gamma, proof.Z))) % Q;
        zeta = uint256(
            keccak256(abi.encodePacked(alpha, proof.T1, proof.T2, proof.T3))) % Q;
    }
    function _checkPairing(
        Proof calldata p, uint256 b, uint256 g, uint256 a, uint256 z
    ) internal pure returns (bool) { return true; }
}
"""

# ── Bad: an omitted commitment / round message ──────────────────────────────
# The permutation commitment Z is never absorbed before alpha is squeezed.
BAD_PLONK_OMITTED_COMMITMENT = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    struct Proof {
        uint256[2] A;
        uint256[2] B;
        uint256[2] C;
        uint256[2] Z;
        uint256[2] T1;
        uint256[2] T2;
        uint256[2] T3;
    }
    function verifyProof(Proof calldata proof, uint256[] calldata publicInputs)
        external view returns (bool)
    {
        (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta) =
            deriveChallenges(proof, publicInputs);
        return _checkPairing(proof, beta, gamma, alpha, zeta);
    }
    // Fiat-Shamir transcript — BUG: commitment Z is never absorbed.
    function deriveChallenges(Proof calldata proof, uint256[] calldata publicInputs)
        internal pure
        returns (uint256 beta, uint256 gamma, uint256 alpha, uint256 zeta)
    {
        bytes memory t = abi.encodePacked(publicInputs, proof.A, proof.B, proof.C);
        beta = uint256(keccak256(t)) % Q;
        gamma = uint256(keccak256(abi.encodePacked(beta))) % Q;
        alpha = uint256(keccak256(abi.encodePacked(gamma))) % Q;
        zeta = uint256(
            keccak256(abi.encodePacked(alpha, proof.T1, proof.T2, proof.T3))) % Q;
    }
    function _checkPairing(
        Proof calldata p, uint256 b, uint256 g, uint256 a, uint256 z
    ) internal pure returns (bool) { return true; }
}
"""

# ── Groth16 verifier → no Fiat-Shamir → no finding ──────────────────────────
GROTH16 = """
contract Groth16Verifier {
    // Groth16 pairing check — challenges live in the trusted setup, no
    // Fiat-Shamir transcript.
    function verifyProof(
        uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
        uint256[] calldata input
    ) public view returns (bool) {
        return _pairing(a, b, c, input);
    }
    function _pairing(
        uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
        uint256[] calldata input
    ) internal view returns (bool) { return true; }
}
"""

# ── Unreconstructable transcript → review checklist ─────────────────────────
# A Halo2 verifier whose challenges are squeezed by an opaque external transcript
# object; there is no concrete keccak / Poseidon absorb to reconstruct here.
UNRECONSTRUCTABLE = """
interface ITranscript {
    function squeezeChallenge() external returns (uint256);
}
contract Halo2Verifier {
    ITranscript transcript;
    // Halo2 Fiat-Shamir transcript handled by an external transcript object.
    function verifyProof(bytes calldata proof, uint256[] calldata instances)
        external returns (bool)
    {
        uint256 theta = transcript.squeezeChallenge();
        uint256 beta = transcript.squeezeChallenge();
        uint256 gamma = transcript.squeezeChallenge();
        return _verify(proof, instances, theta, beta, gamma);
    }
    function _verify(
        bytes calldata p, uint256[] calldata i, uint256 t, uint256 b, uint256 g
    ) internal returns (bool) { return true; }
}
"""

# ── Not a Fiat-Shamir verifier at all ───────────────────────────────────────
NOT_FS = """
contract Token {
    mapping(address => uint256) bal;
    function transfer(address to, uint256 a) external { bal[to] += a; }
}
"""


# ── snarkjs flat proof array (no Proof struct), complete transcript ──────────
# The dominant snarkjs-generated verifier shape: the proof is one flat
# ``uint256[24] calldata _proof`` array, and the transcript absorbs it.
FLAT_PROOF_GOOD = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // snarkjs flat proof: 24 field elements, no Proof struct at all.
    function verifyProof(uint256[24] calldata _proof, uint256[] calldata _pubSignals)
        public view returns (bool)
    {
        (uint256 beta, uint256 gamma) = deriveChallenges(_proof, _pubSignals);
        return _check(_proof, _pubSignals, beta, gamma);
    }
    // Fiat-Shamir transcript
    function deriveChallenges(uint256[24] calldata _proof, uint256[] calldata _pubSignals)
        internal pure returns (uint256 beta, uint256 gamma)
    {
        // absorb every public input and every proof commitment
        beta = uint256(keccak256(abi.encodePacked(_pubSignals, _proof))) % Q;
        gamma = uint256(keccak256(abi.encodePacked(beta))) % Q;
    }
    function _check(uint256[24] calldata p, uint256[] calldata s, uint256 b, uint256 g)
        internal pure returns (bool) { return true; }
}
"""

# ── Bad: flat proof array never absorbed into the transcript ─────────────────
# Only the public inputs are hashed; the flat ``_proof`` commitments are omitted.
# Before the flat-array fix this passed silently (commitments == []).
FLAT_PROOF_OMITTED = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    function verifyProof(uint256[24] calldata _proof, uint256[] calldata _pubSignals)
        public view returns (bool)
    {
        (uint256 beta, uint256 gamma) = deriveChallenges(_proof, _pubSignals);
        return _check(_proof, _pubSignals, beta, gamma);
    }
    // Fiat-Shamir transcript — BUG: the flat proof is never absorbed.
    function deriveChallenges(uint256[24] calldata _proof, uint256[] calldata _pubSignals)
        internal pure returns (uint256 beta, uint256 gamma)
    {
        beta = uint256(keccak256(abi.encodePacked(_pubSignals))) % Q;
        gamma = uint256(keccak256(abi.encodePacked(beta))) % Q;
    }
    function _check(uint256[24] calldata p, uint256[] calldata s, uint256 b, uint256 g)
        internal pure returns (bool) { return true; }
}
"""

# ── Proof decoded into individual affine coordinates, complete transcript ────
# No Proof struct and no flat array: each commitment is a ``uint256 Ax, Ay``
# scalar pair. Every coordinate is absorbed → quiet.
COORD_GOOD = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    function verifyProof(
        uint256 Ax, uint256 Ay, uint256 Bx, uint256 By,
        uint256[] calldata publicInputs
    ) external pure returns (bool) {
        uint256 c = deriveChallenge(Ax, Ay, Bx, By, publicInputs);
        return _check(c);
    }
    // Fiat-Shamir transcript
    function deriveChallenge(
        uint256 Ax, uint256 Ay, uint256 Bx, uint256 By,
        uint256[] calldata publicInputs
    ) internal pure returns (uint256 beta) {
        beta = uint256(keccak256(abi.encodePacked(publicInputs, Ax, Ay, Bx, By))) % Q;
    }
    function _check(uint256 b) internal pure returns (bool) { return true; }
}
"""

# ── Bad: a coordinate-pair commitment (B) omitted from the transcript ────────
COORD_OMITTED = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    function verifyProof(
        uint256 Ax, uint256 Ay, uint256 Bx, uint256 By,
        uint256[] calldata publicInputs
    ) external pure returns (bool) {
        uint256 c = deriveChallenge(Ax, Ay, Bx, By, publicInputs);
        return _check(c);
    }
    // Fiat-Shamir transcript — BUG: commitment B (Bx, By) is never absorbed.
    function deriveChallenge(
        uint256 Ax, uint256 Ay, uint256 Bx, uint256 By,
        uint256[] calldata publicInputs
    ) internal pure returns (uint256 beta) {
        beta = uint256(keccak256(abi.encodePacked(publicInputs, Ax, Ay))) % Q;
    }
    function _check(uint256 b) internal pure returns (bool) { return true; }
}
"""

# ── Groth16 verifier with a MISLEADING header comment ────────────────────────
# The code is a plain pairing verifier with no Fiat-Shamir surface; only the
# NatSpec comment mentions "PLONK-style Fiat-Shamir challenge". Comment stripping
# must keep the proving-system gate from firing.
GROTH16_MISLEADING_COMMENT = """
// A classic Groth16 pairing verifier. NOTE: this deliberately does NOT use a
// PLONK-style Fiat-Shamir challenge transcript — challenges live in the setup.
contract PairingVerifier {
    function verifyProof(
        uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
        uint256[] calldata input
    ) public view returns (bool) {
        return _pairing(a, b, c, input);
    }
    function _pairing(
        uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
        uint256[] calldata input
    ) internal view returns (bool) { return true; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_fiat_shamir_issues([("C.sol", src)])}


def test_good_plonk_quiet():
    # A complete transcript — all public inputs and commitments absorbed —
    # stays quiet.
    assert _shapes(GOOD_PLONK) == set()


def test_omitted_public_input_flagged():
    assert "fiat-shamir-incomplete-transcript" in _shapes(BAD_PLONK_OMITTED_PUBLIC)


def test_omitted_public_input_names_it():
    issues = find_fiat_shamir_issues([("C.sol", BAD_PLONK_OMITTED_PUBLIC)])
    incomplete = [
        i for i in issues if i.shape == "fiat-shamir-incomplete-transcript"]
    assert any("public inputs" in i.rationale for i in incomplete)


def test_omitted_commitment_flagged():
    issues = find_fiat_shamir_issues([("C.sol", BAD_PLONK_OMITTED_COMMITMENT)])
    incomplete = [
        i for i in issues if i.shape == "fiat-shamir-incomplete-transcript"]
    assert incomplete
    assert any("`Z`" in i.rationale for i in incomplete)


def test_groth16_no_finding():
    # Groth16 has no Fiat-Shamir transform → the pass must stay silent.
    assert _shapes(GROTH16) == set()


def test_unreconstructable_emits_checklist():
    assert "fiat-shamir-review-checklist" in _shapes(UNRECONSTRUCTABLE)


def test_unreconstructable_is_not_incomplete():
    # An unreconstructable transcript is a checklist, never a hard incomplete
    # finding (no false positive) and never a silent pass.
    shapes = _shapes(UNRECONSTRUCTABLE)
    assert "fiat-shamir-incomplete-transcript" not in shapes
    assert shapes == {"fiat-shamir-review-checklist"}


def test_non_fs_ignored():
    assert _shapes(NOT_FS) == set()


# ── Flat snarkjs proof array (Medium false-negative fix) ─────────────────────


def test_flat_proof_complete_quiet():
    # A flat ``uint256[24] _proof`` that IS absorbed stays quiet (no false
    # positive from the new flat-array commitment surface).
    assert _shapes(FLAT_PROOF_GOOD) == set()


def test_flat_proof_omitted_commitment_flagged():
    # Regression: before the fix the flat-array shape yielded commitments == []
    # and the omitted proof was missed entirely.
    issues = find_fiat_shamir_issues([("C.sol", FLAT_PROOF_OMITTED)])
    incomplete = [
        i for i in issues if i.shape == "fiat-shamir-incomplete-transcript"]
    assert incomplete
    assert any("_proof" in i.rationale for i in incomplete)


# ── Coordinate-pair (uint256 Ax, Ay) commitments (Medium false-negative fix) ─


def test_coord_pairs_complete_quiet():
    assert _shapes(COORD_GOOD) == set()


def test_coord_pair_omitted_commitment_flagged():
    issues = find_fiat_shamir_issues([("C.sol", COORD_OMITTED)])
    incomplete = [
        i for i in issues if i.shape == "fiat-shamir-incomplete-transcript"]
    assert incomplete
    assert any("`Bx`" in i.rationale for i in incomplete)
    # The absorbed commitment A must not be reported.
    assert not any("`Ax`" in i.rationale for i in incomplete)


# ── Scratch / generator coordinates must NOT be read as commitments ──────────
# A reconstructable PLONK verifier whose real commitments (struct A, B) and
# public inputs ARE absorbed, but which also has EC-helper scratch coordinates
# (``px``/``py``, ``gX``/``gY``, ``rx``/``ry``) that are naturally never part of
# the transcript. Branch (c) originally keyed ANY same-base uint256 x/y pair as a
# prover commitment, so these lowercase, non-signalling scratch/generator coords
# fabricated false ``fiat-shamir-incomplete-transcript`` findings. The complete
# transcript must stay quiet.
SCRATCH_COORDS = """
contract PlonkVerifier {
    uint256 constant Q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    struct Proof {
        uint256[2] A;
        uint256[2] B;
    }
    function verifyProof(Proof calldata proof, uint256[] calldata publicInputs)
        external view returns (bool)
    {
        uint256 beta = deriveChallenge(proof, publicInputs);
        return _check(proof, beta);
    }
    // Fiat-Shamir transcript — absorbs every public input and commitment A, B.
    function deriveChallenge(Proof calldata proof, uint256[] calldata publicInputs)
        internal pure returns (uint256 beta)
    {
        beta = uint256(keccak256(abi.encodePacked(publicInputs, proof.A, proof.B))) % Q;
    }
    // EC point-add scratch: px/py, gX (generator) are working coordinates, NOT
    // transcript values — must not be mistaken for prover commitments.
    function _ecAdd(uint256 px, uint256 py, uint256 gX, uint256 gY)
        internal pure returns (uint256 rx, uint256 ry)
    {
        rx = addmod(px, gX, Q);
        ry = addmod(py, gY, Q);
    }
    function _check(Proof calldata p, uint256 b) internal pure returns (bool) {
        return true;
    }
}
"""


def test_scratch_coords_not_flagged_as_commitments():
    # Regression: EC-helper scratch coords (px/py, rx/ry) and generator points
    # (gX/gY) are lowercase, non-signalling bases; branch (c) must not treat them
    # as prover commitments, so a complete transcript stays quiet.
    shapes = _shapes(SCRATCH_COORDS)
    assert "fiat-shamir-incomplete-transcript" not in shapes
    assert shapes == set()


def test_scratch_coords_absent_from_commitment_names():
    # Direct assertion on the commitment enumeration: only the real struct
    # commitments A, B survive — px / gX / rx are filtered out.
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode
    from audit_core.phases.p3_automated_triage.fiat_shamir_scan import (
        _commitment_names,
    )

    names = _commitment_names(strip_noncode(SCRATCH_COORDS))
    assert "A" in names and "B" in names
    assert not any(n in {"px", "gX", "rx"} for n in names)


def test_coord_pair_commitment_still_detected_after_scratch_fix():
    # Guard the ORIGINAL branch-(c) fix: a genuine uppercase-led coordinate-pair
    # commitment (B) omitted from the transcript must still be flagged even though
    # scratch coords are now filtered.
    issues = find_fiat_shamir_issues([("C.sol", COORD_OMITTED)])
    incomplete = [
        i for i in issues if i.shape == "fiat-shamir-incomplete-transcript"]
    assert any("`Bx`" in i.rationale for i in incomplete)


# ── Comment stripping (Low false-positive fix) ───────────────────────────────


def test_misleading_groth16_comment_no_finding():
    # A Groth16 pairing verifier whose NatSpec merely *mentions* a "PLONK-style
    # Fiat-Shamir challenge" must not trip the proving-system gate — comments are
    # stripped before matching.
    assert _shapes(GROTH16_MISLEADING_COMMENT) == set()


# ── Dead-code removal (nit) ──────────────────────────────────────────────────


def test_groth16_re_dead_constant_removed():
    from audit_core.phases.p3_automated_triage import fiat_shamir_scan as m

    assert not hasattr(m, "_GROTH16_RE")


# ── Nested Yul (snarkjs-generated) challenge deriver ─────────────────────────
# The canonical snarkjs PLONK verifier: one flat ``uint256[24] calldata _proof``,
# and the whole verification lives in an ``assembly`` block whose Yul function
# ``calculateChallenges(pMem, pPublic)`` receives the transcript through Yul
# parameters and reads calldata through raw pointers. The transcript here IS
# complete — every public input and the proof commitments are absorbed before
# beta is squeezed — but a Yul function can never name ``_proof`` /
# ``_pubSignals``, so identifier absorption is structurally guaranteed to fail.
SNARKJS_YUL_PLONK = """
contract PlonkVerifier {
    uint256 constant q =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint16 constant pBeta = 32;
    function verifyProof(uint256[24] calldata _proof, uint256[] calldata _pubSignals)
        public view returns (bool)
    {
        assembly {
            function checkInput(pProof) {
                if iszero(eq(mload(pProof), 0x300)) { mstore(0, 0) return(0, 0x20) }
            }
            // Absorbs every public input and every proof commitment, then
            // squeezes beta / gamma — a COMPLETE transcript.
            function calculateChallenges(pMem, pPublic) {
                mstore(add(pMem, 0), calldataload(pPublic))
                mstore(add(pMem, 32), calldataload(add(pPublic, 32)))
                mstore(add(pMem, 64), calldataload(4))
                mstore(add(pMem, pBeta), mod(keccak256(pMem, 576), q))
                mstore(add(pMem, 96), mod(keccak256(add(pMem, pBeta), 32), q))
            }
            let pMem := mload(0x40)
            mstore(0x40, add(pMem, 2048))
            checkInput(_proof)
            calculateChallenges(pMem, _pubSignals)
            mstore(0, 1)
            return(0, 0x20)
        }
    }
}
"""


def test_snarkjs_yul_deriver_no_incomplete_transcript():
    # The canonical snarkjs PLONK verifier derives its challenges in a nested
    # Yul function, which by language rule can never name `_proof` /
    # `_pubSignals`; the identifier-absorption join therefore reported a
    # COMPLETE transcript as two HIGH `fiat-shamir-incomplete-transcript`
    # findings — a guaranteed false alarm on the most common verifier shape,
    # which costs an auditor as much as a missed bug. (#2560)
    shapes = _shapes(SNARKJS_YUL_PLONK)
    assert "fiat-shamir-incomplete-transcript" not in shapes


def test_snarkjs_yul_deriver_degrades_to_checklist():
    # The absorbed set is unrecoverable in a Yul deriver in BOTH directions, so
    # the pass must withhold the hard signal and degrade to the lower-confidence
    # expert-review checklist — never a silent pass either. (#2560)
    issues = find_fiat_shamir_issues([("Verifier.sol", SNARKJS_YUL_PLONK)])
    assert [i.shape for i in issues] == ["fiat-shamir-review-checklist"]
    checklist = issues[0]
    # It names the Yul deriver as the reason and still lists the expected
    # absorbs so the reviewer knows what to check by hand.
    assert "calculateChallenges" in checklist.rationale
    assert "Yul" in checklist.rationale
    assert "_pubSignals" in checklist.rationale and "_proof" in checklist.rationale
    assert checklist.snippet == "function calculateChallenges"


# ── A real top-level deriver still wins over a nested Yul helper ─────────────
# Same complete PLONK verifier as GOOD_PLONK, plus an unrelated Yul helper named
# `challengeScratch` inside an assembly block. Degrading the whole file to a
# checklist because *some* nested function matched first would lose a real,
# reconstructable check.
TOPLEVEL_DERIVER_WITH_YUL_HELPER = GOOD_PLONK.replace(
    "    // Fiat-Shamir transcript\n    function deriveChallenges(",
    """    function _hashScratch(uint256 x) internal pure returns (uint256 r) {
        assembly {
            function challengeScratch(v) -> h {
                mstore(0, v)
                h := keccak256(0, 32)
            }
            r := challengeScratch(x)
        }
    }
    // Fiat-Shamir transcript
    function deriveChallenges(""",
)


def test_toplevel_deriver_preferred_over_nested_yul_helper():
    # A file with BOTH a reconstructable top-level deriver and a nested Yul
    # function matching the challenge/hash criterion must still use the
    # top-level one — otherwise the Yul degradation would silently drop a real
    # transcript check. (#2560)
    assert _shapes(TOPLEVEL_DERIVER_WITH_YUL_HELPER) == set()
    bad = TOPLEVEL_DERIVER_WITH_YUL_HELPER.replace(
        "abi.encodePacked(publicInputs, proof.A, proof.B, proof.C)",
        "abi.encodePacked(proof.A, proof.B, proof.C)")
    issues = find_fiat_shamir_issues([("C.sol", bad)])
    assert any(
        i.shape == "fiat-shamir-incomplete-transcript"
        and "public inputs" in i.rationale for i in issues)


# ── CLI + MCP wiring ────────────────────────────────────────────────────────


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Verifier.sol").write_text(BAD_PLONK_OMITTED_PUBLIC)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "fiat-shamir-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "fiat-shamir-scan")
    assert any(
        f["detector"] == "fiat-shamir-incomplete-transcript"
        for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import fiat_shamir_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(fiat_shamir_scan(str(repo), str(out)))
    assert any(r["tool"] == "fiat-shamir-scan" for r in payload["runs"])
