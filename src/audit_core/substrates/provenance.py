"""Generalized ``p0`` ``provenance-check`` beyond EVM bytecode (BASANOS-213).

Verifies:
- OCI image layouts / manifests & layer blob SHA-256 digests against declared
  descriptors and SLSA v1.0 attestation metadata (subject digest + git commit).
- Reproducible ELF (``\\x7fELF``) and WebAssembly (``\\x00asm``) build hashes
  against expected digests and claimed git commits.

Tampering even 1 byte in a container layer or ELF/Wasm binary—or mismatching
the attested git commit—flags ``PROVENANCE_DRIFT`` in ``provenance.json``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROVENANCE_DRIFT = "PROVENANCE_DRIFT"
_ELF_MAGIC = b"\x7fELF"
_WASM_MAGIC = b"\x00asm"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_binary_format(path: Path) -> str:
    try:
        with Path(path).open("rb") as fh:
            head = fh.read(4)
    except OSError:
        return "unreadable"
    if head == _ELF_MAGIC:
        return "elf"
    if head == _WASM_MAGIC:
        return "wasm"
    return "raw"


def _strip_sha256_prefix(digest: str) -> str:
    raw = str(digest or "").strip().lower()
    return raw.removeprefix("sha256:")


def _commit_matches(expected: str, actual: str) -> bool:
    exp = expected.strip().lower()
    act = actual.strip().lower()
    if not exp or not act:
        return False
    return act.startswith(exp) or exp.startswith(act)


@dataclass
class ProvenanceCheckResult:
    """Outcome of a single OCI / SLSA / ELF / Wasm provenance verification."""

    kind: str
    subject: str
    verified: bool
    drift: bool
    flags: list[str] = field(default_factory=list)
    expected_digest: str = ""
    actual_digest: str = ""
    expected_commit: str = ""
    attested_commit: str = ""
    details: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "verified": self.verified,
            "drift": self.drift,
            "flags": list(self.flags),
            "expectedDigest": self.expected_digest,
            "actualDigest": self.actual_digest,
            "expectedCommit": self.expected_commit,
            "attestedCommit": self.attested_commit,
            "details": self.details,
        }


def verify_oci_image_provenance(
    image_dir: Path,
    *,
    expected_commit: str = "",
    slsa_attestation: Path | Mapping[str, Any] | None = None,
) -> list[ProvenanceCheckResult]:
    """Verify OCI image manifest, every layer/config blob digest, and optional SLSA attestation.

    Supports standard OCI image layout (``blobs/sha256/<hex>`` + ``manifest.json``
    or ``index.json``) as well as explicit ``layers: [{digest, path}]`` manifests.
    A 1-byte tamper in any layer or config blob flags ``PROVENANCE_DRIFT``.
    """
    image_dir = Path(image_dir)
    results: list[ProvenanceCheckResult] = []
    manifest_path = image_dir / "manifest.json"
    manifest_data: Mapping[str, Any] | None = None
    manifest_digest = ""

    if manifest_path.is_file():
        manifest_digest = sha256_file(manifest_path)
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    elif (image_dir / "index.json").is_file():
        index_data = json.loads((image_dir / "index.json").read_text(encoding="utf-8"))
        manifests = index_data.get("manifests") or []
        if manifests and isinstance(manifests[0], Mapping):
            dig = _strip_sha256_prefix(str(manifests[0].get("digest") or ""))
            blob = image_dir / "blobs" / "sha256" / dig
            if blob.is_file():
                actual_m_dig = sha256_file(blob)
                manifest_digest = actual_m_dig
                if actual_m_dig != dig:
                    results.append(ProvenanceCheckResult(
                        kind="oci_manifest",
                        subject=str(blob.relative_to(image_dir)),
                        verified=False,
                        drift=True,
                        flags=[PROVENANCE_DRIFT],
                        expected_digest=dig,
                        actual_digest=actual_m_dig,
                        details="OCI manifest blob digest does not match index.json",
                    ))
                    return results
                manifest_data = json.loads(blob.read_text(encoding="utf-8"))

    if manifest_data is None:
        return [ProvenanceCheckResult(
            kind="oci_manifest",
            subject=str(image_dir),
            verified=False,
            drift=False,
            details="no OCI manifest.json or index.json found",
        )]

    # Check config + all layers
    descriptors: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(manifest_data.get("config"), Mapping):
        descriptors.append(("oci_config", manifest_data["config"]))
    for idx, layer in enumerate(manifest_data.get("layers") or []):
        if isinstance(layer, Mapping):
            descriptors.append((f"oci_layer[{idx}]", layer))

    for kind, desc in descriptors:
        expected_dig = _strip_sha256_prefix(str(desc.get("digest") or ""))
        rel_path = desc.get("path")
        if isinstance(rel_path, str) and rel_path:
            blob_path = image_dir / rel_path
        else:
            blob_path = image_dir / "blobs" / "sha256" / expected_dig

        if not blob_path.is_file():
            results.append(ProvenanceCheckResult(
                kind=kind,
                subject=str(blob_path.name),
                verified=False,
                drift=True,
                flags=[PROVENANCE_DRIFT],
                expected_digest=expected_dig,
                details=f"referenced OCI blob is missing: {blob_path}",
            ))
            continue

        actual_dig = sha256_file(blob_path)
        if actual_dig != expected_dig:
            results.append(ProvenanceCheckResult(
                kind=kind,
                subject=blob_path.relative_to(image_dir).as_posix(),
                verified=False,
                drift=True,
                flags=[PROVENANCE_DRIFT],
                expected_digest=expected_dig,
                actual_digest=actual_dig,
                details="OCI layer/config byte digest differs from manifest descriptor",
            ))
        else:
            results.append(ProvenanceCheckResult(
                kind=kind,
                subject=blob_path.relative_to(image_dir).as_posix(),
                verified=True,
                drift=False,
                expected_digest=expected_dig,
                actual_digest=actual_dig,
                details="OCI blob digest matches manifest descriptor",
            ))

    # Optional SLSA attestation verification
    if slsa_attestation is not None:
        if isinstance(slsa_attestation, Path):
            att_data: Mapping[str, Any] = json.loads(
                slsa_attestation.read_text(encoding="utf-8")
            )
        else:
            att_data = slsa_attestation
        results.append(
            verify_slsa_attestation(
                att_data,
                actual_subject_digest=manifest_digest,
                expected_commit=expected_commit,
            )
        )

    return results


def verify_slsa_attestation(
    attestation: Mapping[str, Any],
    *,
    actual_subject_digest: str,
    expected_commit: str = "",
) -> ProvenanceCheckResult:
    """Verify a SLSA v1.0 in-toto provenance attestation against subject digest & git commit."""
    actual_clean = _strip_sha256_prefix(actual_subject_digest)
    subjects = attestation.get("subject") or []
    subj_digests: list[str] = []
    subj_name = "slsa_subject"
    if isinstance(subjects, Sequence):
        for s in subjects:
            if isinstance(s, Mapping):
                subj_name = str(s.get("name") or subj_name)
                dig = s.get("digest")
                if isinstance(dig, Mapping) and dig.get("sha256"):
                    subj_digests.append(_strip_sha256_prefix(str(dig["sha256"])))

    raw_pred = attestation.get("predicate")
    pred: Mapping[str, Any] = raw_pred if isinstance(raw_pred, Mapping) else {}
    attested_commit = ""
    raw_bd = pred.get("buildDefinition")
    build_def: Mapping[str, Any] = raw_bd if isinstance(raw_bd, Mapping) else {}
    for dep in build_def.get("resolvedDependencies") or []:
        if isinstance(dep, Mapping):
            dig = dep.get("digest")
            if isinstance(dig, Mapping):
                attested_commit = str(dig.get("gitCommit") or dig.get("sha1") or "")
                if attested_commit:
                    break
    if not attested_commit and isinstance(pred.get("gitCommit"), str):
        attested_commit = pred["gitCommit"]

    digest_ok = bool(subj_digests) and actual_clean in subj_digests
    commit_ok = True if not expected_commit else _commit_matches(expected_commit, attested_commit)

    if not digest_ok or not commit_ok:
        reasons: list[str] = []
        if not digest_ok:
            reasons.append(f"SLSA subject digest mismatch (actual={actual_clean}, attested={subj_digests})")
        if not commit_ok:
            reasons.append(f"SLSA git commit mismatch (expected={expected_commit}, attested={attested_commit})")
        return ProvenanceCheckResult(
            kind="slsa_attestation",
            subject=subj_name,
            verified=False,
            drift=True,
            flags=[PROVENANCE_DRIFT],
            expected_digest=subj_digests[0] if subj_digests else "",
            actual_digest=actual_clean,
            expected_commit=expected_commit,
            attested_commit=attested_commit,
            details="; ".join(reasons),
        )

    return ProvenanceCheckResult(
        kind="slsa_attestation",
        subject=subj_name,
        verified=True,
        drift=False,
        expected_digest=subj_digests[0],
        actual_digest=actual_clean,
        expected_commit=expected_commit,
        attested_commit=attested_commit,
        details="SLSA attestation subject digest and git commit verified",
    )


def verify_binary_reproducibility(
    binary_path: Path,
    *,
    expected_sha256: str,
    expected_commit: str = "",
    build_commit: str = "",
) -> ProvenanceCheckResult:
    """Verify an ELF or WebAssembly binary against its reproducible build SHA-256 & git commit."""
    binary_path = Path(binary_path)
    expected_clean = _strip_sha256_prefix(expected_sha256)
    fmt = detect_binary_format(binary_path)
    if not binary_path.is_file():
        return ProvenanceCheckResult(
            kind=f"binary_{fmt}",
            subject=binary_path.name,
            verified=False,
            drift=True,
            flags=[PROVENANCE_DRIFT],
            expected_digest=expected_clean,
            expected_commit=expected_commit,
            attested_commit=build_commit,
            details=f"binary artifact not found: {binary_path}",
        )

    actual_dig = sha256_file(binary_path)
    commit_ok = True if (not expected_commit or not build_commit) else _commit_matches(expected_commit, build_commit)
    digest_ok = actual_dig == expected_clean

    if not digest_ok or not commit_ok:
        reasons: list[str] = []
        if not digest_ok:
            reasons.append(f"{fmt.upper()} binary SHA-256 mismatch (expected={expected_clean}, actual={actual_dig})")
        if not commit_ok:
            reasons.append(f"build git commit mismatch (expected={expected_commit}, actual={build_commit})")
        return ProvenanceCheckResult(
            kind=f"binary_{fmt}",
            subject=binary_path.name,
            verified=False,
            drift=True,
            flags=[PROVENANCE_DRIFT],
            expected_digest=expected_clean,
            actual_digest=actual_dig,
            expected_commit=expected_commit,
            attested_commit=build_commit,
            details="; ".join(reasons),
        )

    return ProvenanceCheckResult(
        kind=f"binary_{fmt}",
        subject=binary_path.name,
        verified=True,
        drift=False,
        expected_digest=expected_clean,
        actual_digest=actual_dig,
        expected_commit=expected_commit,
        attested_commit=build_commit,
        details=f"{fmt.upper()} reproducible build hash verified",
    )


def verify_multi_substrate_provenance(
    *,
    expected_commit: str = "",
    oci_images: Sequence[tuple[Path, Path | Mapping[str, Any] | None]] = (),
    binaries: Sequence[Mapping[str, Any]] = (),
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run generalized OCI/SLSA + ELF/Wasm provenance checks and optionally write ``provenance.json``."""
    oci_results: list[ProvenanceCheckResult] = []
    for img_dir, slsa in oci_images:
        oci_results.extend(
            verify_oci_image_provenance(
                img_dir,
                expected_commit=expected_commit,
                slsa_attestation=slsa,
            )
        )

    bin_results: list[ProvenanceCheckResult] = []
    for entry in binaries:
        bin_results.append(
            verify_binary_reproducibility(
                Path(entry["path"]),
                expected_sha256=str(entry.get("expectedSha256") or ""),
                expected_commit=expected_commit,
                build_commit=str(entry.get("gitCommit") or ""),
            )
        )

    all_checks = [*oci_results, *bin_results]
    drift_detected = any(c.drift for c in all_checks)
    flags = sorted({f for c in all_checks for f in c.flags})
    if drift_detected and PROVENANCE_DRIFT not in flags:
        flags.append(PROVENANCE_DRIFT)

    if not all_checks:
        status = "unverified"
    elif drift_detected:
        status = PROVENANCE_DRIFT
    elif all(c.verified for c in all_checks):
        status = "verified"
    else:
        status = "unverified"

    payload: dict[str, Any] = {
        "schemaVersion": "basanos.provenance-v2",
        "status": status,
        "driftDetected": drift_detected,
        "flags": flags,
        "gitCommit": expected_commit,
        "ociChecks": [c.to_dict() for c in oci_results],
        "binaryChecks": [c.to_dict() for c in bin_results],
    }

    if output_path is not None:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        existing: dict[str, Any] = {}
        if output_path.is_file():
            try:
                loaded = json.loads(output_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, ValueError):
                existing = {}
        existing["multiSubstrateProvenance"] = payload
        existing["status"] = status
        existing["driftDetected"] = drift_detected
        existing["flags"] = sorted(set(existing.get("flags") or []) | set(flags))
        output_path.write_text(json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return payload
