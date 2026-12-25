"""Findings a person has to sign off, as cards for Modulo's Reviewer Inbox. (AUDIT-212)

A card asks one question about one finding and carries what is needed to answer
it: the severity proposed, whether a proof passed the AUDIT-INV-01 gate, and a
digest of the records it was made from. The inbox puts that digest in its signed
receipt (MODULO-INV-02) and asks again before it accepts a decision: a finding
that changed after the reviewer saw it has another digest, and the decision is
refused rather than applied to something else.

Modulo owns who may decide and what a decision is. Its signed receipts come back
through :mod:`audit_core.reviewer_decisions`; a finding that was decided and has
not changed since gets no card. :data:`SCHEMA` is versioned so that it can change.

Titles and summaries come from an audit of untrusted code. They are plain text
of bounded length, to be shown and never interpreted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path

from audit_core.models import effective_severity
from audit_core.validation_gate import admission_error

SCHEMA = "audit-core.inbox-card/v1"
FINDING_DIGEST_SCHEMA = "audit-core.finding-digest/v1"
KIND = "security_finding_triage"
ARTIFACT = "reviewer-cards.json"
TRIAGED = "p7_severity_triage/triaged-findings.json"
VALIDATED = "p6_exploit_development/validated-findings.json"
DECISIONS = "p7_severity_triage/reviewer-decisions.json"

_RANK = {"critical": 0, "high": 1, "medium": 2, "undetermined": 3}
_TITLE, _TEXT = 160, 1200


def _text(value: object, limit: int) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value or "")).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def digest(finding: dict, proof: dict | None) -> str:
    """SHA-256 of the two records, independent of key order and layout."""
    body = json.dumps([finding, proof], sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)
    return "sha256:" + hashlib.sha256(body.encode("utf-8", "surrogatepass")).hexdigest()


def _open_points(finding: dict, proof: dict | None, severity: str) -> list[str]:
    """Why a person is asked, most important first."""
    points = []
    if severity == "undetermined":
        points.append("the severity is undetermined")
    if proof is None:
        points.append("no validated proof exists for this finding")
    elif proof.get("nonExploit"):
        points.append("admitted without an exploit: "
                      + _text((proof["nonExploit"] or {}).get("reason"), 300))
    elif error := admission_error(proof):
        points.append(f"the proof does not pass the gate: {_text(error, 300)}")
    suggested = str(finding.get("suggestedSeverity") or "").strip().lower()
    if suggested and suggested != severity:
        points.append(f"rated {severity}, but the tools suggested {suggested}")
    if finding.get("duplicateOf"):
        points.append(f"possible duplicate of {_text(finding['duplicateOf'], 80)}")
    return points


def make_card(finding: dict, proof: dict | None, *, engagement: str) -> dict:
    """The card for one triaged *finding* and its Phase 6 record. Pure."""
    ident = str(finding.get("id") or "")
    severity = str(effective_severity(finding) or "undetermined").strip().lower()
    points = _open_points(finding, proof, severity)
    verified = bool(proof) and not (proof or {}).get("nonExploit") \
        and not admission_error(proof or {})
    poc = finding.get("poc") if isinstance(finding.get("poc"), dict) else {}
    actions = ["APPROVED", "REJECTED", "WAIVED"]
    if finding.get("duplicateOf"):
        actions.insert(2, "MERGED")
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "id": hashlib.sha256(f"{engagement}\0{ident}".encode()).hexdigest()[:32],
        "source": "audit-core",
        "engagement": engagement,
        "findingId": ident,
        "title": _text(finding.get("title"), _TITLE),
        "summary": _text(finding.get("impact") or finding.get("justification")
                         or finding.get("rootCause") or finding.get("conditions"), _TEXT),
        "severity": severity,
        "confidence": _text(finding.get("confidence"), 20),
        "verified": verified,
        "reproduce": _text((poc or {}).get("command"), 300),
        "openPoints": points,
        "actions": actions,
        "mergeInto": _text(finding.get("duplicateOf"), 80),
        "artifact": {"path": TRIAGED, "findingId": ident, "sha256": digest(finding, proof)},
    }


def read_findings(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"{path.name} has no findings list")
    return [r for r in rows if isinstance(r, dict)]


def read_decisions(output_dir: Path) -> list[dict]:
    """The decisions that were applied so far."""
    path = output_dir / DECISIONS
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("decisions") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"{path.name} has no decisions list")
    return rows


def make_cards(findings: Iterable[dict], proofs: Iterable[dict], *, engagement: str) -> list[dict]:
    """Cards for what a client could act on, most severe and least proven first."""
    by_id = {str(p.get("id")): p for p in proofs if p.get("id")}
    cards = [make_card(f, by_id.get(str(f.get("id"))), engagement=engagement)
             for f in findings if f.get("id")]
    return sorted((c for c in cards if c["severity"] in _RANK),
                  key=lambda c: (_RANK[c["severity"]], c["verified"], c["findingId"]))


def finding_digest(
    output_dir: Path,
    finding_id: str,
    *,
    engagement: str | None = None,
) -> dict[str, str] | None:
    """Canonical upstream digest for one finding (BASANOS-102 / Modulo ArtifactDrift).

    Matches by raw ``finding["id"]``, or by card ``id`` when *engagement* is
    known. Returns ``None`` if ``triaged-findings.json`` or the finding does
    not exist.
    """
    triaged_path, validated_path = output_dir / TRIAGED, output_dir / VALIDATED
    if not triaged_path.is_file():
        return None
    findings = read_findings(triaged_path)
    proofs = read_findings(validated_path) if validated_path.is_file() else []
    by_id = {str(p.get("id")): p for p in proofs if p.get("id")}
    for finding in findings:
        ident = str(finding.get("id") or "")
        if not ident:
            continue
        proof = by_id.get(ident)
        if ident == finding_id:
            return {
                "findingId": ident,
                "artifactSha256": digest(finding, proof),
                "schema": FINDING_DIGEST_SCHEMA,
            }
        if engagement is not None and make_card(finding, proof, engagement=engagement)["id"] == finding_id:
            return {
                "findingId": ident,
                "artifactSha256": digest(finding, proof),
                "schema": FINDING_DIGEST_SCHEMA,
            }
    return None


def run_reviewer_cards(output_dir: Path, *, engagement: str) -> dict:
    """The cards of one engagement. An unreadable input is an error, not "none"."""
    triaged, validated = output_dir / TRIAGED, output_dir / VALIDATED
    base = {"schema": SCHEMA, "engagement": engagement, "cards": []}
    if not triaged.is_file():
        return {**base, "skippedReason": "Phase 7 has not written triaged-findings.json"}
    findings = read_findings(triaged)
    proofs = read_findings(validated) if validated.is_file() else []
    decided = {(d["findingId"], d["resultSha256"]) for d in read_decisions(output_dir)}
    without_id = sum(1 for f in findings if not f.get("id"))
    cards = make_cards(findings, proofs, engagement=engagement)
    out = {**base, "cards": [c for c in cards
                             if (c["findingId"], c["artifact"]["sha256"]) not in decided]}
    if without_id:
        out["notes"] = [f"{without_id} finding(s) have no id and got no card"]
    return out
