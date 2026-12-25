"""Substrate-neutral Basanos reproduction receipts & Ed25519 key-ring verification.

Implements ``BASANOS-101`` (substrate-neutral ``basanos.reproduction-receipt-v1``
supporting ``evm_foundry_poc``, ``laplace_bundle``, and ``package_detonation``)
and ``OIKOS-205`` (multi-key ``trusted_keys.json`` ring with
``retired_valid_until`` rotation windows).

Security properties:
* **Fail-closed schema validation**: Draft 2020-12 schema rejects unknown fields,
  mismatched ``substrate``/``artifact.type`` pairs, and malformed digests.
* **Domain-separated Ed25519 signing**: the signed message binds the canonical
  unsigned receipt payload, ``keyId``, and ``signedAt`` so tampering with any
  artifact digest, verdict, ``issuedAt``, or ``signedAt`` invalidates the
  signature immediately.
* **Key rotation (OIKOS-205)**: a retired key with ``retired_valid_until``
  continues to verify historical pre-rotation receipts where both ``issuedAt``
  and ``signature.signedAt`` are ``<= retired_valid_until``, while any receipt
  or signature stamped after ``retired_valid_until`` fails closed. Revoked keys
  and retired keys without a cutoff always fail closed.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

RECEIPT_SCHEMA = "basanos.reproduction-receipt-v1"
TRUSTED_KEYS_SCHEMA = "basanos.trusted-keys-v1"
SUBSTRATES = frozenset({"evm_foundry_poc", "laplace_bundle", "package_detonation"})
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "schemas" / "basanos.reproduction-receipt-v1.json"
)


class KeyRingError(ValueError):
    """Raised when ``trusted_keys.json`` cannot be loaded or violates invariants."""


def parse_utc_timestamp(value: str) -> datetime:
    """Parse an ISO-8601/RFC 3339 timestamp with explicit timezone into UTC."""
    if not isinstance(value, str) or not _ISO_TS_RE.match(value):
        raise ValueError(f"invalid ISO-8601 timestamp: {value!r}")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must include timezone: {value!r}")
    return parsed.astimezone(UTC)


def format_utc_timestamp(value: datetime | None = None) -> str:
    """Format a UTC datetime as canonical RFC 3339 ``YYYY-MM-DDTHH:MM:SSZ``."""
    dt = (datetime.now(UTC) if value is None else value.astimezone(UTC)).replace(microsecond=0)
    return dt.isoformat().replace("+00:00", "Z")


def public_key_to_b64_der(public_key: Ed25519PublicKey) -> str:
    """Encode an Ed25519 public key as base64 X.509 SubjectPublicKeyInfo DER."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode("ascii")


def parse_ed25519_public_key(raw: str | bytes) -> tuple[Ed25519PublicKey, bytes]:
    """Load an Ed25519 public key from PEM, base64 X.509 DER, or base64 raw 32-byte key."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    stripped = data.strip()
    loaded: object
    if stripped.startswith(b"-----BEGIN "):
        loaded = serialization.load_pem_public_key(stripped)
    else:
        try:
            decoded = base64.b64decode(stripped, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise KeyRingError("invalid base64 public key encoding") from exc
        if len(decoded) == 32:
            loaded = Ed25519PublicKey.from_public_bytes(decoded)
        else:
            try:
                loaded = serialization.load_der_public_key(decoded)
            except ValueError as exc:
                raise KeyRingError("invalid DER Ed25519 public key") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise KeyRingError("trusted key must be Ed25519")
    der = loaded.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return loaded, der


@dataclass(frozen=True)
class TrustedKeyEntry:
    """One key entry in a ``trusted_keys.json`` ring (OIKOS-205)."""

    key_id: str
    public_key: Ed25519PublicKey
    public_key_der: bytes
    status: str = "active"
    not_before: datetime | None = None
    retired_valid_until: datetime | None = None

    @property
    def fingerprint_sha256(self) -> str:
        return hashlib.sha256(self.public_key_der).hexdigest()


def make_trusted_key_entry(
    public_key: Ed25519PublicKey,
    *,
    key_id: str,
    status: str = "active",
    not_before: str | datetime | None = None,
    retired_valid_until: str | datetime | None = None,
) -> dict[str, Any]:
    """Build a serializable ``trusted_keys.json`` key descriptor."""
    if not _KEY_ID_RE.match(key_id):
        raise ValueError(f"invalid key_id: {key_id!r}")
    if status not in ("active", "retired", "revoked"):
        raise ValueError(f"invalid key status: {status!r}")
    nb = (
        format_utc_timestamp(not_before)
        if isinstance(not_before, datetime)
        else not_before
    )
    rvu = (
        format_utc_timestamp(retired_valid_until)
        if isinstance(retired_valid_until, datetime)
        else retired_valid_until
    )
    return {
        "key_id": key_id,
        "algorithm": "Ed25519",
        "public_key": public_key_to_b64_der(public_key),
        "status": status,
        "not_before": nb,
        "retired_valid_until": rvu,
    }


class TrustedKeyRing:
    """Immutable multi-key Ed25519 verification ring supporting OIKOS-205 rotation."""

    def __init__(self, entries: list[TrustedKeyEntry]) -> None:
        if not entries:
            raise KeyRingError("trusted_keys ring must contain at least one key")
        by_id: dict[str, TrustedKeyEntry] = {}
        for entry in entries:
            if entry.key_id in by_id:
                raise KeyRingError(f"duplicate key_id in trusted_keys ring: {entry.key_id!r}")
            by_id[entry.key_id] = entry
        self._entries = by_id

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._entries.keys())

    def get(self, key_id: str) -> TrustedKeyEntry | None:
        return self._entries.get(key_id)

    @classmethod
    def from_dict(cls, data: object) -> TrustedKeyRing:
        if not isinstance(data, Mapping):
            raise KeyRingError("trusted_keys.json must be a JSON object")
        schema = data.get("schema")
        if schema is not None and schema != TRUSTED_KEYS_SCHEMA:
            raise KeyRingError(f"unsupported trusted_keys schema: {schema!r}")
        raw_keys = data.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise KeyRingError("trusted_keys.json must include a non-empty 'keys' list")
        entries: list[TrustedKeyEntry] = []
        for idx, item in enumerate(raw_keys):
            if not isinstance(item, Mapping):
                raise KeyRingError(f"keys[{idx}] must be an object")
            key_id = item.get("key_id") or item.get("keyId")
            if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
                raise KeyRingError(f"keys[{idx}] has invalid key_id")
            alg = item.get("algorithm", "Ed25519")
            if alg != "Ed25519":
                raise KeyRingError(f"keys[{idx}] has unsupported algorithm {alg!r}")
            raw_pub = item.get("public_key") or item.get("publicKey")
            if not isinstance(raw_pub, str) or not raw_pub.strip():
                raise KeyRingError(f"keys[{idx}] is missing public_key")
            pub_key, pub_der = parse_ed25519_public_key(raw_pub)
            raw_rvu = item.get("retired_valid_until")
            if raw_rvu is None:
                raw_rvu = item.get("retiredValidUntil")
            retired_until: datetime | None = None
            if raw_rvu is not None:
                try:
                    retired_until = parse_utc_timestamp(str(raw_rvu))
                except ValueError as exc:
                    raise KeyRingError(
                        f"keys[{idx}] has invalid retired_valid_until: {exc}"
                    ) from None
            raw_nb = item.get("not_before")
            if raw_nb is None:
                raw_nb = item.get("notBefore")
            not_before: datetime | None = None
            if raw_nb is not None:
                try:
                    not_before = parse_utc_timestamp(str(raw_nb))
                except ValueError as exc:
                    raise KeyRingError(f"keys[{idx}] has invalid not_before: {exc}") from None
            status_val = item.get("status")
            if status_val is None:
                status = "retired" if retired_until is not None else "active"
            elif status_val in ("active", "retired", "revoked"):
                status = str(status_val)
            else:
                raise KeyRingError(f"keys[{idx}] has unsupported status {status_val!r}")
            if not_before is not None and retired_until is not None and retired_until < not_before:
                raise KeyRingError(f"keys[{idx}] retired_valid_until precedes not_before")
            entries.append(
                TrustedKeyEntry(
                    key_id=key_id,
                    public_key=pub_key,
                    public_key_der=pub_der,
                    status=status,
                    not_before=not_before,
                    retired_valid_until=retired_until,
                )
            )
        return cls(entries)

    @classmethod
    def from_file(cls, path: Path) -> TrustedKeyRing:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise KeyRingError(f"cannot read trusted keys file {path}: {exc}") from None
        return cls.from_dict(data)

    def check_key_validity(
        self,
        key_id: str,
        *,
        issued_at: datetime,
        signed_at: datetime,
    ) -> tuple[TrustedKeyEntry | None, str, str]:
        """Validate key membership & OIKOS-205 rotation window.

        Returns ``(entry, code, reason)``; ``entry`` is ``None`` on refusal.
        """
        entry = self._entries.get(key_id)
        if entry is None:
            return None, "untrusted_key", f"signing key {key_id!r} is not in trusted_keys ring"
        if entry.status == "revoked":
            return None, "key_revoked", f"signing key {key_id!r} is revoked"
        if entry.not_before is not None and (
            issued_at < entry.not_before or signed_at < entry.not_before
        ):
            return (
                None,
                "key_not_yet_valid",
                f"receipt predates key {key_id!r} not_before ({format_utc_timestamp(entry.not_before)})",
            )
        if entry.status == "retired":
            if entry.retired_valid_until is None:
                return (
                    None,
                    "key_retired",
                    f"signing key {key_id!r} is retired with no retired_valid_until cutoff",
                )
            if issued_at > entry.retired_valid_until or signed_at > entry.retired_valid_until:
                return (
                    None,
                    "key_retired",
                    f"signing key {key_id!r} retired at "
                    f"{format_utc_timestamp(entry.retired_valid_until)}; "
                    f"post-retirement signature refused",
                )
        elif entry.retired_valid_until is not None and (
            issued_at > entry.retired_valid_until or signed_at > entry.retired_valid_until
        ):
            return (
                None,
                "key_retired",
                f"signing key {key_id!r} validity ended at "
                f"{format_utc_timestamp(entry.retired_valid_until)}",
            )
        return entry, "ok", "ok"


class KeyRingStore:
    """Hot-reloading ``trusted_keys.json`` holder for long-running HTTP services.

    A missing or damaged file fails closed (``load()`` returns ``None``).
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._stamp: tuple[int, int] | None = None
        self._ring: TrustedKeyRing | None = None

    def load(self) -> TrustedKeyRing | None:
        try:
            st = self.path.stat()
            stamp = (st.st_mtime_ns, st.st_ino)
            if stamp == self._stamp and self._ring is not None:
                return self._ring
            ring = TrustedKeyRing.from_file(self.path)
            self._ring, self._stamp = ring, stamp
            return ring
        except (OSError, KeyRingError):
            self._ring, self._stamp = None, None
            return None


@lru_cache(maxsize=1)
def load_receipt_schema() -> dict[str, Any]:
    """Load the strict Draft 2020-12 JSON Schema for ``basanos.reproduction-receipt-v1``."""
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_receipt_schema(receipt: object) -> list[str]:
    """Validate *receipt* against ``schemas/basanos.reproduction-receipt-v1.json``.

    Returns a sorted list of schema error messages (empty when valid).
    """
    if not isinstance(receipt, Mapping):
        return ["receipt must be a JSON object"]
    try:
        from jsonschema import Draft202012Validator
    except ImportError:  # pragma: no cover - jsonschema is installed in dev/runtime venv
        return _fallback_schema_errors(receipt)
    validator = Draft202012Validator(load_receipt_schema())
    errors = []
    for err in validator.iter_errors(dict(receipt)):
        path = ".".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{path}: {err.message}")
    return sorted(errors)


def _fallback_schema_errors(receipt: Mapping[str, Any]) -> list[str]:  # pragma: no cover
    errors: list[str] = []
    if receipt.get("schema") != RECEIPT_SCHEMA:
        errors.append("schema: must equal 'basanos.reproduction-receipt-v1'")
    if receipt.get("substrate") not in SUBSTRATES:
        errors.append("substrate: must be one of evm_foundry_poc, laplace_bundle, package_detonation")
    artifact = receipt.get("artifact")
    if not isinstance(artifact, Mapping) or artifact.get("type") != receipt.get("substrate"):
        errors.append("artifact.type: must match substrate")
    return errors


def unsigned_receipt_payload(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep copy of *receipt* with the ``signature`` envelope stripped."""
    return {k: copy.deepcopy(v) for k, v in receipt.items() if k != "signature"}


def canonical_receipt_bytes(receipt: Mapping[str, Any]) -> bytes:
    """Canonical UTF-8 JSON representation of the unsigned receipt body."""
    payload = unsigned_receipt_payload(receipt)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def receipt_payload_sha256(receipt: Mapping[str, Any]) -> str:
    """SHA-256 hex digest of the canonical unsigned receipt payload."""
    return hashlib.sha256(canonical_receipt_bytes(receipt)).hexdigest()


def signing_message(
    receipt: Mapping[str, Any],
    *,
    key_id: str,
    signed_at: str,
) -> bytes:
    """Domain-separated bytes signed by Ed25519 (binds payload, ``keyId``, and ``signedAt``)."""
    return b"\n".join(
        [
            RECEIPT_SCHEMA.encode("ascii"),
            canonical_receipt_bytes(receipt),
            key_id.encode("utf-8"),
            signed_at.encode("utf-8"),
        ]
    )


def sign_receipt(
    receipt: Mapping[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
    signed_at: str | datetime | None = None,
) -> dict[str, Any]:
    """Sign a schema-valid ``basanos.reproduction-receipt-v1`` payload with Ed25519."""
    if not _KEY_ID_RE.match(key_id):
        raise ValueError(f"invalid key_id: {key_id!r}")
    payload = unsigned_receipt_payload(receipt)
    schema_errors = validate_receipt_schema(payload)
    if schema_errors:
        raise ValueError(f"cannot sign invalid receipt: {schema_errors[0]}")
    if signed_at is None:
        ts = format_utc_timestamp()
    elif isinstance(signed_at, datetime):
        ts = format_utc_timestamp(signed_at)
    else:
        parse_utc_timestamp(signed_at)
        ts = signed_at
    digest = receipt_payload_sha256(payload)
    sig_bytes = private_key.sign(signing_message(payload, key_id=key_id, signed_at=ts))
    signed = copy.deepcopy(payload)
    signed["signature"] = {
        "algorithm": "Ed25519",
        "keyId": key_id,
        "payloadSha256": digest,
        "sig": base64.b64encode(sig_bytes).decode("ascii"),
        "signedAt": ts,
    }
    return signed


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Structured fail-closed verification verdict for a reproduction receipt."""

    ok: bool
    code: str
    reason: str
    receipt_id: str | None = None
    finding_id: str | None = None
    substrate: str | None = None
    key_id: str | None = None
    payload_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "basanos.validation-result/v1",
            "status": "pass" if self.ok else "fail",
            "valid": self.ok,
            "code": self.code,
            "reason": self.reason,
            "receiptId": self.receipt_id,
            "findingId": self.finding_id,
            "substrate": self.substrate,
            "keyId": self.key_id,
            "payloadSha256": self.payload_sha256,
        }


def _artifact_reproduction_error(substrate: str, artifact: Mapping[str, Any]) -> str | None:
    """Enforce substrate-specific mechanical proof invariants when ``verdict == reproduced``."""
    if substrate == "evm_foundry_poc":
        lint = artifact.get("cheatcodeLint")
        if not isinstance(lint, Mapping) or lint.get("passed") is not True or lint.get("violations"):
            return "evm_foundry_poc cheatcode lint did not pass cleanly"
        cf = artifact.get("counterfactual")
        if (
            not isinstance(cf, Mapping)
            or cf.get("status") != "pass"
            or cf.get("attackElidedFailed") is not True
        ):
            return "evm_foundry_poc counterfactual gate did not pass"
        fork = artifact.get("fork")
        if not isinstance(fork, Mapping) or fork.get("status") != "pass":
            return "evm_foundry_poc fork execution gate did not pass"
        return None
    if substrate == "laplace_bundle":
        replay = artifact.get("replay")
        if (
            not isinstance(replay, Mapping)
            or replay.get("coldBoot") is not True
            or replay.get("epochsDiverged") != 0
            or not isinstance(replay.get("epochs"), int)
            or replay["epochs"] < 1
        ):
            return "laplace_bundle cold-boot replay did not verify with 0 diverged epochs"
        return None
    if substrate == "package_detonation":
        dd = artifact.get("deadDropReport")
        if not isinstance(dd, Mapping) or dd.get("scanner") != "UNK_DeadDrop":
            return "package_detonation missing UNK_DeadDrop report"
        yara_hits = dd.get("yaraMatches") if isinstance(dd.get("yaraMatches"), list) else []
        ast_hits = dd.get("astMatches") if isinstance(dd.get("astMatches"), list) else []
        if not yara_hits and not ast_hits:
            return "package_detonation UNK_DeadDrop report contains neither YARA nor AST matches"
        cap = artifact.get("laplaceCapture")
        if not isinstance(cap, Mapping) or not _SHA256_RE.match(str(cap.get("bundleSha256") or "")):
            return "package_detonation missing Laplace capture bundle digest"
        return None
    return f"unsupported substrate: {substrate!r}"


def verify_receipt(
    receipt: object,
    key_ring: TrustedKeyRing,
    *,
    require_reproduced: bool = True,
) -> ReceiptVerificationResult:
    """Verify schema, Ed25519 signature, OIKOS-205 key-ring validity, and proof gates."""
    if not isinstance(receipt, Mapping):
        return ReceiptVerificationResult(
            ok=False, code="invalid_type", reason="receipt must be a JSON object"
        )
    receipt_id = str(receipt.get("receiptId")) if isinstance(receipt.get("receiptId"), str) else None
    finding_id = str(receipt.get("findingId")) if isinstance(receipt.get("findingId"), str) else None
    substrate = str(receipt.get("substrate")) if isinstance(receipt.get("substrate"), str) else None

    schema_errors = validate_receipt_schema(receipt)
    if schema_errors:
        return ReceiptVerificationResult(
            ok=False,
            code="schema_invalid",
            reason=f"receipt failed schema validation: {schema_errors[0]}",
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
        )

    sig_obj = receipt.get("signature")
    if not isinstance(sig_obj, Mapping):
        return ReceiptVerificationResult(
            ok=False,
            code="unsigned_receipt",
            reason="receipt is unsigned",
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
        )

    key_id = str(sig_obj["keyId"])
    signed_at_str = str(sig_obj["signedAt"])
    issued_at_str = str(receipt["issuedAt"])
    claimed_digest = str(sig_obj["payloadSha256"])
    actual_digest = receipt_payload_sha256(receipt)

    if claimed_digest != actual_digest:
        return ReceiptVerificationResult(
            ok=False,
            code="payload_digest_mismatch",
            reason="receipt payloadSha256 does not match canonical receipt body",
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
            key_id=key_id,
            payload_sha256=actual_digest,
        )

    try:
        issued_at = parse_utc_timestamp(issued_at_str)
        signed_at = parse_utc_timestamp(signed_at_str)
    except ValueError as exc:
        return ReceiptVerificationResult(
            ok=False,
            code="invalid_timestamp",
            reason=str(exc),
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
            key_id=key_id,
            payload_sha256=actual_digest,
        )

    entry, code, reason = key_ring.check_key_validity(
        key_id, issued_at=issued_at, signed_at=signed_at
    )
    if entry is None:
        return ReceiptVerificationResult(
            ok=False,
            code=code,
            reason=reason,
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
            key_id=key_id,
            payload_sha256=actual_digest,
        )

    try:
        sig_bytes = base64.b64decode(str(sig_obj["sig"]), validate=True)
        if len(sig_bytes) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")
        entry.public_key.verify(
            sig_bytes,
            signing_message(receipt, key_id=key_id, signed_at=signed_at_str),
        )
    except (InvalidSignature, binascii.Error, ValueError):
        return ReceiptVerificationResult(
            ok=False,
            code="invalid_signature",
            reason="Ed25519 signature verification failed",
            receipt_id=receipt_id,
            finding_id=finding_id,
            substrate=substrate,
            key_id=key_id,
            payload_sha256=actual_digest,
        )

    if require_reproduced:
        verdict = receipt.get("verdict")
        if verdict != "reproduced":
            return ReceiptVerificationResult(
                ok=False,
                code="verdict_not_reproduced",
                reason=f"receipt verdict is {verdict!r}, expected 'reproduced'",
                receipt_id=receipt_id,
                finding_id=finding_id,
                substrate=substrate,
                key_id=key_id,
                payload_sha256=actual_digest,
            )
        artifact = receipt.get("artifact")
        assert isinstance(artifact, Mapping) and substrate is not None
        gate_error = _artifact_reproduction_error(substrate, artifact)
        if gate_error is not None:
            return ReceiptVerificationResult(
                ok=False,
                code="artifact_gate_failed",
                reason=gate_error,
                receipt_id=receipt_id,
                finding_id=finding_id,
                substrate=substrate,
                key_id=key_id,
                payload_sha256=actual_digest,
            )

    return ReceiptVerificationResult(
        ok=True,
        code="ok",
        reason="basanos.reproduction_receipt.verified",
        receipt_id=receipt_id,
        finding_id=finding_id,
        substrate=substrate,
        key_id=key_id,
        payload_sha256=actual_digest,
    )
