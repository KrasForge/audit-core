"""Decisions from Modulo's Reviewer Inbox, applied to the findings they are about.

The other half of :mod:`audit_core.reviewer_cards`. Modulo signs each decision
over the digest of the card its reviewer saw. A decision counts here only if

* the signature is valid and made with the one key the operator trusts. The
  receipt carries its public key, so without a pinned key anybody could sign;
* the finding still has that digest. A finding that changed since is a different
  question, and the answer to the old one is refused, not carried over.

What a decision does, through the same writer as every other Phase 7 grade:

* ``APPROVED``: the proposed severity becomes the final one;
* ``REJECTED``: the record is closed as not a finding;
* ``MERGED``: the record is closed as a duplicate of the one it names;
* ``WAIVED``: nothing about the finding. The waiver is on record.

Every applied decision is kept with its signed receipt in
``reviewer-decisions.json``, so the sign-off can be checked later without Modulo.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.models import effective_severity
from audit_core.phases.p7_severity_triage.severity_proposals import apply_severity_decisions
from audit_core.reviewer_cards import (
    DECISIONS,
    KIND,
    TRIAGED,
    VALIDATED,
    digest,
    make_card,
    read_decisions,
    read_findings,
)

SCHEMA = "audit-core.reviewer-decisions/v1"
KEY_VARIABLE = "AUDIT_CORE_REVIEWER_KEY"

#: The fields of ``modulo.signoff-v1``, in the order in which they are signed.
_SIGNOFF = (
    "format", "key_id", "receipt_id", "card_id", "card_revision", "source", "kind", "external_id",
    "artifact_sha256", "artifact_checked", "outcome", "principal", "rationale", "decided_at",
)
#: Receipts from before that are ``modulo.approval.decision.v1``. They still count.
_FIELDS = (
    "format", "keyId", "decisionId", "requestId", "requestRevision", "runId", "runAttempt",
    "nodeId", "blueprintDigest", "evidenceDigest", "policyDigest", "nonceDigest", "checkpoint",
    "actor", "outcome", "comment", "commentDigest", "decidedAt", "idempotencyKey",
)
_FORMATS = {"modulo.signoff-v1": _SIGNOFF, "modulo.approval.decision.v1": _FIELDS}
_LARGEST_STATEMENT = 32768


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def trusted_key_id(text: str) -> str:
    """The pinned key: SHA-256 of the public key in DER form, as Modulo names it."""
    key = text.strip().lower().removeprefix("sha256:")
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("the trusted key has to be the SHA-256 of Modulo's public signing key "
                         "(64 hex digits)")
    return key


def verify(envelope: object, trusted: str) -> dict[str, str]:
    """The signed fields of one receipt, named as in ``modulo.signoff-v1``.

    Raises ``ValueError`` if it proves nothing.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    if not isinstance(envelope, dict):
        raise ValueError("a receipt is not an object")
    if envelope.get("formatVersion") != 1 or envelope.get("algorithm") != "Ed25519":
        raise ValueError("a receipt is unsigned or has an unknown format")
    statement, public, signature = (envelope.get(k) for k in ("statement", "publicKey", "signature"))
    if not (isinstance(statement, str) and isinstance(public, str) and isinstance(signature, str)):
        raise ValueError("a receipt is incomplete")
    try:
        signed = statement.encode("utf-8")
        der = base64.b64decode(public, validate=True)
        if _sha256(der) != trusted:
            raise ValueError("a receipt is signed with a key that is not trusted")
        key = load_der_public_key(der)
        if len(signed) > _LARGEST_STATEMENT or not isinstance(key, Ed25519PublicKey):
            raise ValueError("a receipt has an unknown format")
        key.verify(base64.b64decode(signature, validate=True), signed)
    except InvalidSignature:
        raise ValueError("the signature of a receipt is wrong") from None
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError("a receipt is damaged") from None
    # From here on everything read was signed.
    values = json.loads(statement)
    if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
        raise ValueError("a receipt has an unknown format")
    names = _FORMATS.get(values[0], ())
    if len(values) != len(names):
        raise ValueError("a receipt has an unknown format")
    fields = dict(zip(names, values, strict=True))
    if names is _FIELDS:
        fields = {
            "format": fields["format"], "key_id": fields["keyId"],
            "receipt_id": fields["decisionId"], "source": fields["runId"],
            "kind": fields["nodeId"].removeprefix("inbox:"), "external_id": fields["runAttempt"],
            "artifact_sha256": fields["evidenceDigest"], "outcome": fields["outcome"],
            "principal": fields["actor"], "rationale": fields["comment"],
            "decided_at": fields["decidedAt"],
        }
    if fields["key_id"] != trusted:
        raise ValueError("a receipt has an unknown format")
    return fields


def read_receipts(data: object) -> list[object]:
    """The envelopes in an answer of ``GET /api/inbox/receipts``, or in one receipt."""
    rows = data if isinstance(data, list) else [data]
    return [row["envelope"] if isinstance(row, dict) and "envelope" in row else row for row in rows]


def _proposal(finding: dict, outcome: str, rationale: str) -> dict:
    """What the decision changes in the finding, as a Phase 7 severity proposal."""
    if outcome == "WAIVED":
        return {}
    if outcome == "APPROVED":
        severity = str(effective_severity(finding) or "").strip().lower()
        if finding.get("finalSeverity") or severity in ("", "undetermined"):
            return {}
        proposal = {"finalSeverity": severity}
    else:
        proposal = {"finalSeverity": "duplicate" if outcome == "MERGED" else "not-a-finding"}
        if finding.get("finalSeverity"):
            proposal["correctionReason"] = rationale
    if not finding.get("justification"):
        proposal["justification"] = rationale
    return proposal


def apply_decisions(
    triaged: dict, proofs: list[dict], decisions: list[tuple[dict[str, str], dict]],
    earlier: list[dict], *, engagement: str,
) -> tuple[dict, list[dict], dict]:
    """Applies verified *decisions* (signed fields, envelope), oldest first. Pure.

    Returns the findings, the ledger of decisions, and what happened to each one.
    """
    triaged = copy.deepcopy(triaged)
    by_id = {str(p.get("id")): p for p in proofs if p.get("id")}
    findings = {}
    for finding in triaged["findings"]:
        if isinstance(finding, dict) and finding.get("id"):
            card = make_card(finding, by_id.get(str(finding["id"])), engagement=engagement)
            findings[card["id"]] = finding
    ledger = {row["decisionId"]: row for row in earlier}
    applied: list[dict] = []
    refused: list[dict] = []
    known = 0
    for fields, envelope in decisions:
        ident, outcome = fields["receipt_id"], fields["outcome"]
        if fields["source"] != "audit-core" or fields["kind"] != KIND:
            refused.append({"decisionId": ident, "reason": "not a decision about a finding"})
            continue
        found = findings.get(fields["external_id"])
        if found is None:
            refused.append({"decisionId": ident,
                            "reason": f"engagement '{engagement}' has no such finding"})
            continue
        name = str(found["id"])
        proof = by_id.get(name)
        card = make_card(found, proof, engagement=engagement)
        seen = "sha256:" + fields["artifact_sha256"]
        now = card["artifact"]["sha256"]
        # In the ledger but not in the findings: the last run was interrupted between the two.
        if ident in ledger and (now != seen or ledger[ident]["resultSha256"] == seen):
            known += 1
            continue
        if now != seen:
            refused.append({"decisionId": ident, "findingId": name,
                            "reason": "the finding changed after the reviewer saw it; "
                                      "send its new card"})
            continue
        if outcome not in card["actions"]:
            refused.append({"decisionId": ident, "findingId": name,
                            "reason": f"'{outcome}' was not offered"})
            continue
        proposal = _proposal(found, outcome, fields["rationale"])
        changed: list[str] = []
        if proposal:
            key = str(found.get("findingId") or name)
            result = apply_severity_decisions(triaged, {key: proposal})["apply"]
            if not result["applied"]:
                refused.append({"decisionId": ident, "findingId": name,
                                "reason": str(result["skipped"][0].get("reason"))})
                continue
            changed = result["applied"][0]["setKeys"]
        ledger[ident] = {
            "decisionId": ident, "findingId": name, "outcome": outcome,
            "severity": card["severity"], "actor": fields["principal"],
            "rationale": fields["rationale"], "decidedAt": fields["decided_at"],
            "artifactSha256": seen, "resultSha256": digest(found, proof), "receipt": envelope,
        }
        applied.append({"decisionId": ident, "findingId": name, "outcome": outcome,
                        "changed": changed})
    summary = {"applied": applied, "refused": refused, "alreadyApplied": known}
    return triaged, list(ledger.values()), summary


def run_reviewer_decisions(
    output_dir: Path, receipts: object, *, trusted: str, engagement: str,
) -> dict:
    """Verifies all receipts, then applies them. One bad signature stops all of them."""
    key = trusted_key_id(trusted)
    decisions = []
    for envelope in read_receipts(receipts):
        fields = verify(envelope, key)
        assert isinstance(envelope, dict)
        decisions.append((fields, envelope))
    decisions.sort(key=lambda one: one[0]["decided_at"])
    triaged_path, validated = output_dir / TRIAGED, output_dir / VALIDATED
    if not triaged_path.is_file():
        raise ValueError("Phase 7 has not written triaged-findings.json")
    read_findings(triaged_path)
    triaged = json.loads(triaged_path.read_text(encoding="utf-8"))
    proofs = read_findings(validated) if validated.is_file() else []
    after, ledger, summary = apply_decisions(
        triaged, proofs, decisions, read_decisions(output_dir), engagement=engagement)
    if summary["applied"]:
        # The ledger first: a run that stops in between is completed by the next one.
        atomic_write_text(output_dir / DECISIONS, json.dumps(
            {"schema": SCHEMA, "engagement": engagement, "decisions": ledger}, indent=2) + "\n")
        if after != triaged:
            atomic_write_text(triaged_path, json.dumps(after, indent=2) + "\n")
    return {"schema": SCHEMA, "engagement": engagement, **summary}
