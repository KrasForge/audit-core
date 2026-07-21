"""Phase 3 - Precompile / on-chain-verifier crypto-guard pass.

The advanced-crypto rows (taxonomy 9.19-9.20, 9.26-9.29, 16.4/16.5/16.8) each
have a *soundness* half — "is this the correct pairing equation / Fiat-Shamir /
trusted setup" — that stays a manual `4.19` review, and a *mechanical*
missing-guard half that has a concrete, matchable shape around the EVM crypto
precompiles and on-chain verifiers. This pass covers the mechanical half, in the
same file-scoped missing-guard style as ``oracle-guard-scan`` / ``lowlevel-scan``,
and maps to the ``signature-replay`` / ``zk-proof-forgery`` bug classes.

Shapes (fires only when the precompile / verifier surface is present and the
guard is absent; correctly-guarded verifiers stay quiet):

- **BN254, EIP-196/197 (9.28-9.29 / 16.8)** — a call to the ``ecPairing`` (0x08)
  / ``ecMul`` (0x07) / ``ecAdd`` (0x06) precompile whose success flag is not
  checked (the precompile silently returns ``success = 0`` on empty / mis-sized
  input, and the zeroed output buffer is then trusted as a valid result); a
  pairing whose result is never required to equal 1 (``ecPairing == 0`` not
  reverted); a ``G1`` / ``G2`` point consumed with no on-curve / field-membership
  check; a ``verifyProof`` whose boolean return is ignored.
- **BLS12-381, EIP-2537 (9.26-9.27)** — a ``G1`` / ``G2`` point consumed with no
  subgroup / on-curve check (the add/mul precompiles don't do it for you), and no
  proof-of-possession gate.
- **P-256 / RIP-7212, 0x100 (9.19)** — a secp256r1 verify with no low-s /
  malleability or public-key validation (and the silent-accept fallback that
  treats an absent precompile as success).
- **WebAuthn (9.20)** — an ``isValidSignature`` / WebAuthn verify that never binds
  the challenge (nor origin / type / RP-ID hash).
- **ZK integration (16.4-16.5)** — a proof consumed with no nullifier
  (replayable / double-spendable), and a public input not bound to on-chain
  context (chainId / nullifier / msg.sender).

Source-level heuristic pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# -- BN254 (alt_bn128) surface -----------------------------------------------
# Named precompile helpers, and unmistakable BN254 markers (the field prime, the
# canonical Pairing library shapes).
_BN254_HELPER_RE = re.compile(r"\becPairing\b|\becMul\b|\becAdd\b", re.IGNORECASE)
_BN254_MARKER_RE = re.compile(
    r"alt_bn128|\bbn128\b|\bbn254\b|Pairing\.pairing|pairingProd|G1Point|G2Point"
    r"|2188824287183927522224640574525727508", re.IGNORECASE)
# A staticcall whose *target* is a BN254 precompile: an explicit
# address(0x06/07/08).staticcall, a hex precompile address anywhere in a
# staticcall, the snarkjs `staticcall(sub(gas(), N), 8, ...)` decimal shape, or a
# precompile reached through a *named* BN254 constant in the address slot
# (`staticcall(gas(), ECPAIRING, ...)`) — a numeric literal is not required.
_PRECOMPILE_TARGET_RE = re.compile(
    r"address\s*\(\s*0x0*[678]\s*\)\s*\.\s*staticcall"
    r"|staticcall\s*\([^;{}]*?\b0x0*[678]\b"
    r"|staticcall\s*\(\s*(?:sub\s*\(\s*)?gas\s*\(\s*\)[^;{}]*?,\s*0*[678]\s*[,)]"
    r"|staticcall\s*\(\s*(?:sub\s*\(\s*)?gas\s*\(\s*\)[^;{}]*?,\s*"
    r"(?:EC_?(?:PAIRING|ADD|MUL)|(?:BN254|BN128|ALT_BN128)[A-Z0-9_]*"
    r"|[A-Z0-9_]*PAIRING[A-Z0-9_]*)\s*,",
    re.IGNORECASE)
# The staticcall success flag is actually consulted.
_SUCCESS_CHECK_RE = re.compile(
    r"iszero\s*\(\s*\w*success"
    r"|and\s*\(\s*\w*success"
    r"|require\s*\([^;{}]*\bsuccess"
    r"|assert\s*\([^;{}]*\bsuccess"
    r"|if\s*\(\s*!\s*\w*success"
    r"|\bsuccess\b\s*(?:==|!=|&&)"
    r"|(?:&&|\|\||==|!=)\s*\w*success", re.IGNORECASE)
# A pairing is present (result must be enforced == 1), and the enforcement itself.
_PAIRING_PRESENT_RE = re.compile(
    r"\becPairing\b|pairingProd|Pairing\.pairing|EIP-?197", re.IGNORECASE)
_PAIRING_ENFORCE_RE = re.compile(
    r"==\s*1\b|!=\s*1\b|require\s*\([^;{}]*[Pp]airing|return\s+[^;]*[Pp]airing"
    r"|\bpairingProd\w*\s*\([^;]*\)\s*==|out\s*\[\s*0\s*\]\s*==", re.IGNORECASE)
# A curve point is consumed, and any on-curve / field-membership guard.
_POINT_PRESENT_RE = re.compile(
    r"G1Point|G2Point|G1Affine|G2Affine|struct\s+G1|struct\s+G2", re.IGNORECASE)
_ONCURVE_RE = re.compile(
    r"isOnCurve|on_?curve|isValidPoint|checkPoint|subgroup|inField"
    r"|_isOnCurve|validateG1|validateG2|checkField|check_field"
    r"|<\s*(?:PRIME|FIELD_MODULUS|P_MOD|BABYJUB_P|Q_MOD)"
    r"|require\s*\([^;{}]*<\s*\w*(?:PRIME|MODULUS|FIELD|Q\b)", re.IGNORECASE)

# -- verifyProof return-value ignored ----------------------------------------
_VERIFYPROOF_CALL_RE = re.compile(r"\.\s*(?:verifyProof|verifyTx)\s*\(")
_CHECKED_PREFIX_RE = re.compile(
    r"\b(?:require|assert|if|while|return|revert)\b|=|&&|\|\|")

# -- BLS12-381 (EIP-2537) surface --------------------------------------------
_BLS_RE = re.compile(
    r"BLS12[-_]?381|EIP-?2537|blsSignature|BLSSignature|\bG1Add\b|\bG1Mul\b"
    r"|\bG1MSM\b|\bG2Add\b|\bG2Mul\b|\bG2MSM\b|MapFpToG1|MapFp2ToG2"
    r"|\bblsVerify\b|blsPubkey", re.IGNORECASE)
_BLS_SUBGROUP_RE = re.compile(
    r"subgroup|isInSubGroup|inSubgroup|clearCofactor|proofOfPossession|\bPoP\b"
    r"|checkG1|checkG2|isOnCurve|on_?curve|validatePubkey|_validatePubKey"
    r"|subgroupCheck", re.IGNORECASE)

# -- P-256 / RIP-7212 (0x100) surface ----------------------------------------
_P256_RE = re.compile(
    r"RIP[-_]?7212|secp256r1|P-?256\b|passkey"
    r"|address\s*\(\s*(?:0x0*100|256)\s*\)", re.IGNORECASE)
_P256_GUARD_RE = re.compile(
    r"low[_\s]?s|malleab|HALF_?N|HALF_?ORDER|isValidPublicKey|validatePubKey"
    r"|isValidPubKey|onCurve|on_?curve|SECP256R1_N|P256_N|\bs\s*<=?\s*"
    r"|>>\s*1\b|N\s*/\s*2", re.IGNORECASE)

# -- WebAuthn surface --------------------------------------------------------
_WEBAUTHN_RE = re.compile(
    r"WebAuthn|authenticatorData|clientDataJSON|webauthn\.get", re.IGNORECASE)
_CHALLENGE_RE = re.compile(r"challenge", re.IGNORECASE)

# -- ZK integration surface --------------------------------------------------
_ZK_SPEND_RE = re.compile(
    r"\bwithdraw|\bspend|\bclaim|\bredeem|commitment|merkleRoot|nullifierHash",
    re.IGNORECASE)
_NULLIFIER_RE = re.compile(r"nullifier", re.IGNORECASE)
_ZK_PUBINPUT_RE = re.compile(
    r"publicSignals|publicInputs|pubSignals|_pubSignals|input\s*\[|inputs\s*\[",
    re.IGNORECASE)
_CONTEXT_BIND_RE = re.compile(
    r"block\.chainid|chainId|chainid\s*\(\s*\)|nullifier|msg\.sender",
    re.IGNORECASE)


@dataclass(frozen=True)
class PrecompileCryptoIssue:
    """A missing crypto-precompile / verifier guard."""

    shape: str
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:120]


def _return_ignored(text: str, dot_pos: int) -> bool:
    """Whether the verifyProof call whose receiver-dot is at *dot_pos* has its
    boolean return discarded — the enclosing statement neither captures it into a
    variable nor consumes it in a require / if / return / boolean expression."""
    stmt_start = max(
        text.rfind(";", 0, dot_pos),
        text.rfind("{", 0, dot_pos),
        text.rfind("}", 0, dot_pos),
    ) + 1
    prefix = text[stmt_start:dot_pos]
    return _CHECKED_PREFIX_RE.search(prefix) is None


def _mk(
    path: str, text: str, shape: str, m: re.Match[str] | None, rationale: str,
) -> PrecompileCryptoIssue:
    pos = m.start() if m is not None else 0
    return PrecompileCryptoIssue(
        shape, path, _line_of(text, pos), _snippet(text, pos), rationale)


def find_precompile_crypto_issues(
    sources: list[tuple[str, str]],
) -> list[PrecompileCryptoIssue]:
    """Flag missing guards around crypto precompiles / on-chain verifiers."""
    issues: list[PrecompileCryptoIssue] = []
    for path, raw in sources:
        # Blank comments + string literals (offsets preserved) before running the
        # code-shape detectors, so a `.verifyProof(` / `nullifier` / precompile
        # token that appears only inside a NatSpec comment or a string does not
        # fabricate a guard-absence finding. Siblings (vrf / randomness /
        # encoding) strip the same way.
        text = strip_noncode(raw)
        # -- BN254 -----------------------------------------------------------
        precompile = _PRECOMPILE_TARGET_RE.search(text)
        bn_present = bool(
            _BN254_HELPER_RE.search(text) or _BN254_MARKER_RE.search(text)
            or precompile)
        if bn_present:
            if precompile and not _SUCCESS_CHECK_RE.search(text):
                issues.append(_mk(
                    path, text, "bn254-unchecked-precompile-success", precompile,
                    "a BN254 precompile (ecAdd 0x06 / ecMul 0x07 / ecPairing 0x08) "
                    "is called without checking the returned success flag; on empty "
                    "or mis-sized input the precompile returns success = 0 and a "
                    "zeroed output buffer, which is then trusted as a valid result "
                    "(empty-input `true`). Revert on `iszero(success)`"))
            pairing = _PAIRING_PRESENT_RE.search(text)
            if pairing and not _PAIRING_ENFORCE_RE.search(text):
                issues.append(_mk(
                    path, text, "bn254-pairing-not-enforced", pairing,
                    "the pairing result is never required to equal 1; an ecPairing "
                    "outcome of 0 (the pairing does not hold) is not reverted, so an "
                    "invalid proof passes. Require the pairing output word == 1"))
            point = _POINT_PRESENT_RE.search(text)
            if point and not _ONCURVE_RE.search(text):
                issues.append(_mk(
                    path, text, "bn254-point-not-validated", point,
                    "a G1 / G2 point is consumed with no on-curve / field-membership "
                    "check; the ecAdd / ecMul precompiles do not validate their "
                    "inputs, so an off-curve or >= field-prime coordinate is "
                    "accepted. Check each coordinate < field modulus and on-curve"))

        # -- verifyProof return ignored --------------------------------------
        for m in _VERIFYPROOF_CALL_RE.finditer(text):
            if _return_ignored(text, m.start()):
                issues.append(_mk(
                    path, text, "verifyproof-return-ignored", m,
                    "a verifyProof / verifyTx call's boolean return is ignored; a "
                    "verifier that returns false instead of reverting lets an invalid "
                    "proof through silently. Wrap the call in require(...)"))

        # -- BLS12-381 -------------------------------------------------------
        bls = _BLS_RE.search(text)
        if bls and not _BLS_SUBGROUP_RE.search(text):
            issues.append(_mk(
                path, text, "bls-subgroup-check-missing", bls,
                "a BLS12-381 G1 / G2 point is consumed with no subgroup / on-curve "
                "check (nor a proof-of-possession gate); the EIP-2537 add/mul "
                "precompiles do not perform the subgroup check for you, so a point "
                "in a small subgroup or off the curve is accepted — enabling "
                "rogue-key / signature forgery. Subgroup-check every input point"))

        # -- P-256 / RIP-7212 ------------------------------------------------
        p256 = _P256_RE.search(text)
        if p256 and not _P256_GUARD_RE.search(text):
            issues.append(_mk(
                path, text, "p256-signature-not-validated", p256,
                "a P-256 / RIP-7212 (0x100) verify has no low-s / malleability check "
                "nor public-key validation, and typically a silent-accept fallback "
                "that treats an absent precompile as success; a malleable signature "
                "or an unvalidated pubkey is accepted. Enforce low-s and validate "
                "the public key, and fail closed when the precompile is missing"))

        # -- WebAuthn --------------------------------------------------------
        webauthn = _WEBAUTHN_RE.search(text)
        if webauthn and not _CHALLENGE_RE.search(text):
            issues.append(_mk(
                path, text, "webauthn-challenge-not-bound", webauthn,
                "a WebAuthn verify / isValidSignature does not bind the challenge "
                "(nor origin / type / RP-ID hash) from clientDataJSON; without the "
                "challenge binding a signature over attacker-chosen client data is "
                "accepted (replay across origins). Bind the challenge, type, origin "
                "and RP-ID hash"))

        # -- ZK integration --------------------------------------------------
        vp = _VERIFYPROOF_CALL_RE.search(text)
        if vp:
            if _ZK_SPEND_RE.search(text) and not _NULLIFIER_RE.search(text):
                issues.append(_mk(
                    path, text, "zk-proof-no-nullifier", vp,
                    "a ZK proof gating a spend / withdraw / claim is consumed with no "
                    "nullifier; the same valid proof can be replayed to double-spend. "
                    "Record and reject a used nullifier before releasing funds"))
            if _ZK_PUBINPUT_RE.search(text) and not _CONTEXT_BIND_RE.search(text):
                issues.append(_mk(
                    path, text, "zk-input-not-context-bound", vp,
                    "a ZK public input is not bound to on-chain context (chainId / "
                    "nullifier / msg.sender); a proof produced for one chain or "
                    "caller is accepted on another. Mix the on-chain context into "
                    "the public inputs the verifier checks"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "precompile-crypto"
_META = {
    "bn254-unchecked-precompile-success": ("high", "medium"),
    "bn254-pairing-not-enforced": ("high", "medium"),
    "bn254-point-not-validated": ("medium", "medium"),
    "verifyproof-return-ignored": ("high", "medium"),
    "bls-subgroup-check-missing": ("high", "medium"),
    "p256-signature-not-validated": ("medium", "medium"),
    "webauthn-challenge-not-bound": ("high", "medium"),
    "zk-proof-no-nullifier": ("high", "medium"),
    "zk-input-not-context-bound": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_precompile_crypto_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="precompile-crypto-scan",
        command="audit-core precompile-crypto-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
