"""
Phase 1.9 — ZK Verifier-Key / Ceremony Provenance Harness (taxonomy 16.6)

Mechanical build-and-diff, not a source pattern. Row 16.6 (verifier-key /
trusted-setup mismatch) cannot be found by reading the verifier contract — you
have to *prove* the deployed verifying key corresponds to the audited circuit:

 - VK reproduction: recompile the circuit from source (circom/snarkjs),
   regenerate the verifying key, and diff it against the VK constants embedded
   in the deployed verifier contract. Match ⇒ the on-chain VK is the audited
   circuit's.
 - Ceremony verification: ``snarkjs zkey verify`` over the provided phase-1/
   phase-2 transcript to confirm the trusted setup was performed correctly.

The circom/snarkjs toolchain is usually ABSENT in the sandbox. This harness is
gated on toolchain availability and degrades to "unknown" (never "clean") when
the toolchain or the circuit sources are missing, mirroring the degradation-
provenance guarantee (empty ≠ clean). (#1621)
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from audit_core.models import ZkProvenance
from audit_core.runner import log, run, save_raw, which

PHASE = "1.9"

UNKNOWN = "unknown"

# Binaries that make up the ZK reproduction toolchain.
_CIRCUIT_TOOLS = ("circom", "snarkjs")

# uint256 constants embedded in a snarkjs-generated Groth16/Plonk Solidity
# verifier — these encode the verifying key (alpha/beta/gamma/delta + IC points).
_VK_CONST_RE = re.compile(r"uint256\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
# Bare hex/decimal constants used in some hand-written verifiers.
_BARE_CONST_RE = re.compile(r"\b(0x[0-9a-fA-F]{16,}|\d{20,})\b")


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── toolchain gate ──────────────────────────────────────────────────────────


def toolchain_available(*, skip_tools: bool = False) -> bool:
    """True when the full circom/snarkjs reproduction toolchain is on PATH.

    The non-degraded path recompiles the circuit and regenerates the verifying
    key, which needs both ``circom`` and ``snarkjs``. In a sandbox without them
    this returns False and the harness degrades to "unknown".
    """
    if skip_tools:
        return False
    return all(which(tool) for tool in _CIRCUIT_TOOLS)


# ── VK constant extraction (no toolchain required) ──────────────────────────


def extract_vk_constants(verifier_source: str) -> list[str]:
    """Pull the verifying-key numeric constants out of a verifier contract.

    Normalises every ``uint256(...)`` literal (and, as a fallback, any bare
    long hex/decimal constant) to a lowercase hex string with no leading zeros,
    so decimal- and hex-encoded copies of the same key hash identically.
    """
    raw = _VK_CONST_RE.findall(verifier_source)
    if not raw:
        raw = _BARE_CONST_RE.findall(verifier_source)
    normalised: list[str] = []
    for tok in raw:
        try:
            value = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
        except ValueError:
            continue
        normalised.append(format(value, "x"))
    return normalised


def _hash_constants(constants: list[str]) -> str:
    """Deterministic SHA-256 over an ordered list of normalised VK constants."""
    h = hashlib.sha256()
    for c in constants:
        h.update(c.encode())
        h.update(b"\n")
    return h.hexdigest()


def deployed_vk_hash(verifier_source: str) -> str:
    """Hash of the VK constants embedded in the deployed verifier contract.

    Returns ``"unknown"`` when no verifying-key constants can be located (e.g.
    the file is not actually a verifier).
    """
    constants = extract_vk_constants(verifier_source)
    if not constants:
        return UNKNOWN
    return _hash_constants(constants)


def vk_json_hash(vk: dict) -> str:
    """Hash of a snarkjs ``verification_key.json``.

    Serialised with sorted keys so the digest is independent of field ordering,
    letting a regenerated key be compared against the deployed one.
    """
    return hashlib.sha256(
        json.dumps(vk, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# ── match logic (pure — exercised by the fixture tests) ─────────────────────


def compare_vk(regenerated: str, deployed: str) -> bool | str:
    """Diff a regenerated VK hash against the deployed one.

    Returns ``"unknown"`` when either side is missing (we cannot prove or
    disprove the match), otherwise a bool. A True result means the on-chain
    verifying key is the audited circuit's.
    """
    if regenerated in ("", UNKNOWN) or deployed in ("", UNKNOWN):
        return UNKNOWN
    return regenerated == deployed


# ── source discovery ────────────────────────────────────────────────────────


def _find_circuit(repo: Path, circuit: Path | None) -> Path | None:
    """Locate the circuit source (``*.circom``), preferring an explicit path."""
    if circuit is not None:
        p = circuit if circuit.is_absolute() else repo / circuit
        return p if p.is_file() else None
    for candidate in sorted(repo.rglob("*.circom")):
        rel = str(candidate.relative_to(repo))
        if any(part in rel for part in ("node_modules/", "test/", "tests/")):
            continue
        return candidate
    return None


def _find_verifier(repo: Path, verifier: Path | None) -> Path | None:
    """Locate the deployed verifier contract, preferring an explicit path."""
    if verifier is not None:
        p = verifier if verifier.is_absolute() else repo / verifier
        return p if p.is_file() else None
    for candidate in sorted(repo.rglob("*erifier*.sol")):
        rel = str(candidate.relative_to(repo))
        if "node_modules/" in rel:
            continue
        return candidate
    return None


def _find_zkey(repo: Path, zkey: Path | None) -> Path | None:
    """Locate the final proving/verifying key (``*.zkey``) for ceremony verify."""
    if zkey is not None:
        p = zkey if zkey.is_absolute() else repo / zkey
        return p if p.is_file() else None
    for candidate in sorted(repo.rglob("*.zkey")):
        if "node_modules/" not in str(candidate.relative_to(repo)):
            return candidate
    return None


def _hash_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return UNKNOWN


# ── toolchain-gated steps (not exercised in a sandbox) ──────────────────────


def _resolve_final_zkey(
    repo: Path,
    r1cs: Path,
    zkey: Path | None,
    work: Path,
    output_dir: Path | None,
) -> Path | None:
    """Return a Groth16 ``final.zkey`` to export the verifying key from.

    A Groth16 verifying key is fixed by the ceremony's phase-2 contributions
    (gamma/delta), not by the circuit alone, so reproducing the exact on-chain
    VK needs the ceremony's final zkey. We therefore prefer a supplied/discovered
    ``*.zkey``; only when none exists do we fall back to ``snarkjs groth16 setup``
    over a discovered ``*.ptau`` to materialise a ``final.zkey`` (a best-effort
    fresh setup). Returns None when neither a zkey nor a ptau is available, so
    the caller degrades to "unknown" rather than exporting from a file that was
    never created.
    """
    supplied = zkey if zkey is not None else _find_zkey(repo, None)
    if supplied is not None and supplied.is_file():
        return supplied
    ptau = next(iter(sorted(repo.rglob("*.ptau"))), None)
    if ptau is None:
        _log("no final.zkey and no ptau for groth16 setup — degrading")
        return None
    _log(f"running groth16 setup from {ptau.name} to materialise final.zkey")
    final_zkey = work / "final.zkey"
    r = run(
        ["snarkjs", "groth16", "setup", str(r1cs), str(ptau), str(final_zkey)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-groth16-setup", (r.stdout or "") + (r.stderr or ""))
    if r.returncode != 0 or not final_zkey.is_file():
        _log("groth16 setup failed — degrading")
        return None
    return final_zkey


def _regenerate_vk(
    repo: Path,
    circuit: Path,
    output_dir: Path | None,
    zkey: Path | None = None,
) -> str | None:
    """Recompile *circuit* and regenerate its verifying key → VK hash.

    Recompiles the circuit to an r1cs (confirming the r1cs still matches the
    circuit source), obtains a Groth16 ``final.zkey`` via :func:`_resolve_final_zkey`
    (a supplied/discovered ceremony zkey, else ``groth16 setup`` from a ptau),
    and exports its verifying key. Requires the circom/snarkjs toolchain; returns
    None on any failure — including when no ``final.zkey`` can be produced — so
    the caller degrades to "unknown". This path is gated behind
    :func:`toolchain_available` and is not run in a sandbox without the tools.
    """
    work = (output_dir or repo) / "raw" / "zk-vk"
    work.mkdir(parents=True, exist_ok=True)
    _log(f"recompiling circuit {circuit.name} with circom")
    r1 = run(
        ["circom", str(circuit), "--r1cs", "--wasm", "-o", str(work)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-circom", (r1.stdout or "") + (r1.stderr or ""))
    if r1.returncode != 0:
        _log("circom compilation failed — degrading")
        return None
    r1cs = next(iter(sorted(work.glob("*.r1cs"))), None)
    if r1cs is None:
        _log("circom produced no r1cs — degrading")
        return None
    # A VK can only be exported from a final.zkey; produce or locate one first
    # (the previous code exported from a final.zkey that was never created).
    final_zkey = _resolve_final_zkey(repo, r1cs, zkey, work, output_dir)
    if final_zkey is None:
        return None
    vk_path = work / "verification_key.json"
    r2 = run(
        ["snarkjs", "zkey", "export", "verificationkey",
         str(final_zkey), str(vk_path)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-snarkjs-vk", (r2.stdout or "") + (r2.stderr or ""))
    if r2.returncode != 0 or not vk_path.is_file():
        _log("snarkjs VK export failed — degrading")
        return None
    try:
        vk = json.loads(vk_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return vk_json_hash(vk)


def _verify_ceremony(repo: Path, zkey: Path, output_dir: Path | None) -> bool | str:
    """Verify the trusted-setup transcript with ``snarkjs zkey verify``.

    Returns a bool once verified, else ``"unknown"``. Requires the toolchain and
    a transcript (r1cs + ptau + zkey); degrades to "unknown" otherwise.
    """
    r1cs = next(iter(sorted(repo.rglob("*.r1cs"))), None)
    ptau = next(iter(sorted(repo.rglob("*.ptau"))), None)
    if r1cs is None or ptau is None:
        _log("ceremony transcript incomplete (missing r1cs/ptau) — unknown")
        return UNKNOWN
    r = run(
        ["snarkjs", "zkey", "verify", str(r1cs), str(ptau), str(zkey)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-ceremony-verify", (r.stdout or "") + (r.stderr or ""))
    if r.returncode != 0:
        return False
    # A zero exit is necessary but not sufficient: snarkjs prints "ZKey Ok" only
    # when the transcript actually verifies, so require the marker (the trailing
    # ``or r.returncode == 0`` here was dead — it is always True at this point).
    return "ZKey Ok" in (r.stdout or "")


# ── orchestrator ────────────────────────────────────────────────────────────


def run_zk_provenance(
    repo: Path,
    *,
    circuit: Path | None = None,
    verifier: Path | None = None,
    zkey: Path | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ZkProvenance:
    """Phase 1.9 — ZK verifier-key / ceremony provenance → ZkProvenance.

    Extracts the deployed VK hash from the verifier contract and (when the
    toolchain and circuit sources are present) regenerates the verifying key to
    diff against it, plus verifies the setup ceremony. Degrades to "unknown"
    when the toolchain or circuit sources are absent — never "clean".
    """
    _log("starting ZK verifier-key / ceremony provenance check")
    prov = ZkProvenance()

    # ── deployed VK (source-only, no toolchain) ─────────────────────────────
    verifier_path = _find_verifier(repo, verifier)
    if verifier_path is not None:
        try:
            src = verifier_path.read_text(errors="replace")
        except OSError:
            src = ""
        prov.deployedVkHash = deployed_vk_hash(src)
        _log(f"deployed verifier: {verifier_path.name} vkHash={prov.deployedVkHash[:12]}")
    else:
        _log("no deployed verifier contract found")

    # ── circuit source hash (source-only, no toolchain) ─────────────────────
    circuit_path = _find_circuit(repo, circuit)
    if circuit_path is not None:
        prov.circuitHash = _hash_file(circuit_path)
        _log(f"circuit: {circuit_path.name} hash={prov.circuitHash[:12]}")

    # ── toolchain gate ──────────────────────────────────────────────────────
    toolchain = toolchain_available(skip_tools=skip_tools)
    if not toolchain or circuit_path is None:
        prov.degraded = True
        prov.vkMatch = UNKNOWN
        prov.ceremonyVerified = UNKNOWN
        reasons: list[str] = []
        if not toolchain:
            reasons.append("circom/snarkjs toolchain absent")
        if circuit_path is None:
            reasons.append("circuit sources absent")
        prov.notes = (
            "VK reproduction degraded (" + "; ".join(reasons) + "). "
            "Match is UNKNOWN, not clean: wire the circom/snarkjs toolchain into "
            "the environment and provide the circuit sources to prove provenance."
        )
        _log(f"degraded: {'; '.join(reasons)}")
        return prov

    # ── non-degraded path (needs toolchain — not run in a sandbox) ──────────
    # Discover the ceremony zkey first: the VK is exported from a final.zkey, so
    # the same key feeds both reproduction and ceremony verification.
    zkey_path = _find_zkey(repo, zkey)
    regenerated = _regenerate_vk(repo, circuit_path, output_dir, zkey_path)
    prov.regeneratedVkHash = regenerated or UNKNOWN

    if zkey_path is not None:
        prov.ceremonyVerified = _verify_ceremony(repo, zkey_path, output_dir)
    else:
        prov.ceremonyVerified = UNKNOWN

    prov.degraded = prov.regeneratedVkHash == UNKNOWN
    if prov.degraded:
        prov.vkMatch = UNKNOWN
        prov.notes = (
            "VK regeneration failed despite an available toolchain — treat as "
            "unknown, not clean."
        )
    else:
        # regeneratedVkHash is a canonical hash of snarkjs verification_key.json;
        # deployedVkHash hashes the uint256 constants extracted from the deployed
        # verifier Solidity. These live in two different domains and can never be
        # byte-equal even for a genuine match, so a direct compare would always
        # report a spurious MISMATCH. Record both as independent fingerprints and
        # report vkMatch as unknown — a definitive verdict needs a domain-aligned
        # VK extraction (both sides reduced to the same affine field-element
        # multiset), which this offline path does not perform. (#1835 re-review)
        prov.vkMatch = UNKNOWN
        prov.notes = (
            "VK reproduced from circuit source; regeneratedVkHash (VK JSON) and "
            "deployedVkHash (verifier constants) are recorded as independent "
            "cross-domain fingerprints, so an automated match is not asserted "
            "(compare manually)."
        )
    _log(f"done: vkMatch={prov.vkMatch} ceremonyVerified={prov.ceremonyVerified}")
    return prov
