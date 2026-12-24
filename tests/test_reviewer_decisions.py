"""Signed decisions of Modulo's Reviewer Inbox."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from audit_core.reviewer_cards import run_reviewer_cards
from audit_core.reviewer_decisions import _FIELDS, _SIGNOFF, run_reviewer_decisions, verify


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


KEY = Ed25519PrivateKey.from_private_bytes(b"\1" * 32)
TRUSTED = hashlib.sha256(_public(KEY)).hexdigest()
TRIAGED = "p7_severity_triage/triaged-findings.json"


def _receipt(card: dict, outcome: str, *, key: Ed25519PrivateKey = KEY, **fields: str) -> dict:
    values = dict.fromkeys(_SIGNOFF, "x") | {
        "format": "modulo.signoff-v1", "key_id": hashlib.sha256(_public(key)).hexdigest(),
        "receipt_id": f"{card['findingId']}-{outcome}", "source": "audit-core",
        "kind": card["kind"], "external_id": card["id"],
        "artifact_sha256": card["artifact"]["sha256"].removeprefix("sha256:"),
        "outcome": outcome, "principal": "https://sso|jo", "rationale": "Prüfung: fine",
        "decided_at": "2026-12-23T10:00:00.000Z"} | fields
    return _signed(card, key, [values[f] for f in _SIGNOFF])


def _old_receipt(card: dict, outcome: str) -> dict:
    values = dict.fromkeys(_FIELDS, "x") | {
        "format": "modulo.approval.decision.v1", "keyId": TRUSTED,
        "decisionId": f"{card['findingId']}-{outcome}", "runId": "audit-core",
        "runAttempt": card["id"], "nodeId": "inbox:" + card["kind"],
        "evidenceDigest": card["artifact"]["sha256"].removeprefix("sha256:"),
        "actor": "https://sso|jo", "outcome": outcome, "comment": "Prüfung: fine",
        "decidedAt": "2026-12-23T10:00:00.000Z"}
    return _signed(card, KEY, [values[f] for f in _FIELDS])


def _signed(card: dict, key: Ed25519PrivateKey, values: list[str]) -> dict:
    public = _public(key)
    statement = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    return {"externalId": card["id"], "envelope": {
        "formatVersion": 1, "algorithm": "Ed25519", "keyId": hashlib.sha256(public).hexdigest(),
        "publicKey": base64.b64encode(public).decode(), "statement": statement,
        "signature": base64.b64encode(key.sign(statement.encode())).decode()}}


@pytest.fixture
def out(tmp_path: Path) -> Path:
    _write(tmp_path, [
        {"id": "C1", "title": "t", "severity": "high"},
        {"id": "C2", "title": "u", "severity": "medium", "finalSeverity": "Medium",
         "justification": "tools"},
        {"id": "C3", "title": "v", "severity": "medium", "duplicateOf": "C1"}])
    return tmp_path


def _write(out: Path, findings: list[dict]) -> None:
    (out / TRIAGED).parent.mkdir(exist_ok=True)
    (out / TRIAGED).write_text(json.dumps({"findings": findings, "platform": "kept"}))


def _findings(out: Path) -> dict[str, dict]:
    data = json.loads((out / TRIAGED).read_text())
    assert data["platform"] == "kept"
    return {f["id"]: f for f in data["findings"]}


def _cards(out: Path) -> dict[str, dict]:
    return {c["findingId"]: c for c in run_reviewer_cards(out, engagement="e")["cards"]}


def _run(out: Path, *receipts: dict, engagement: str = "e") -> dict:
    return run_reviewer_decisions(out, list(receipts), trusted=TRUSTED, engagement=engagement)


def test_each_outcome(out):
    cards = _cards(out)
    r = _run(out, _receipt(cards["C1"], "APPROVED"), _receipt(cards["C2"], "REJECTED"),
             _receipt(cards["C3"], "MERGED"))
    assert not r["refused"] and len(r["applied"]) == 3
    f = _findings(out)
    assert f["C1"]["finalSeverity"] == "high" and f["C1"]["justification"] == "Prüfung: fine"
    assert f["C2"]["recordKind"] == "not-a-finding" and f["C2"]["justification"] == "tools"
    assert f["C2"]["justificationHistory"][0]["correctionReason"] == "Prüfung: fine"
    assert f["C3"]["recordKind"] == "duplicate" and f["C3"]["duplicateOf"] == "C1"
    assert _cards(out) == {}, "what is decided is not asked again"


def test_a_receipt_from_before_the_signoff_format_still_counts(out):
    cards = _cards(out)
    assert len(_run(out, _old_receipt(cards["C1"], "APPROVED"))["applied"]) == 1
    row = json.loads((out / "p7_severity_triage/reviewer-decisions.json").read_text())["decisions"][0]
    assert (row["actor"], row["rationale"]) == ("https://sso|jo", "Prüfung: fine")
    assert _findings(out)["C1"]["finalSeverity"] == "high"


def test_waiver_is_recorded_and_changes_nothing(out):
    before = (out / TRIAGED).read_text()
    assert _run(out, _receipt(_cards(out)["C1"], "WAIVED"))["applied"][0]["changed"] == []
    assert (out / TRIAGED).read_text() == before
    kept = json.loads((out / "p7_severity_triage/reviewer-decisions.json").read_text())
    row = kept["decisions"][0]
    assert row["actor"] == "https://sso|jo" and row["receipt"]["signature"]
    assert "C1" not in _cards(out)


def test_repeating_applies_once(out):
    receipts = [_receipt(_cards(out)["C1"], "APPROVED"), _receipt(_cards(out)["C2"], "WAIVED")]
    _run(out, *receipts)
    again = _run(out, *receipts)
    assert again["alreadyApplied"] == 2 and not again["applied"] and not again["refused"]


def test_an_interrupted_run_is_completed(out):
    before = (out / TRIAGED).read_text()
    receipt = _receipt(_cards(out)["C1"], "APPROVED")
    _run(out, receipt)
    (out / TRIAGED).write_text(before)
    assert _run(out, receipt)["applied"] and _findings(out)["C1"]["finalSeverity"] == "high"


def test_a_changed_finding_is_asked_again(out):
    receipt = _receipt(_cards(out)["C1"], "APPROVED")
    _write(out, [{"id": "C1", "title": "t", "severity": "critical"}])
    assert "changed after" in _run(out, receipt)["refused"][0]["reason"]
    assert "finalSeverity" not in _findings(out)["C1"] and "C1" in _cards(out)
    _run(out, _receipt(_cards(out)["C1"], "APPROVED", decisionId="2"))
    f = _findings(out)
    f["C1"]["title"] = "other"
    _write(out, list(f.values()))
    assert "C1" in _cards(out)


def test_decisions_that_do_not_belong_here(out):
    cards = _cards(out)
    r = _run(out, _receipt(cards["C1"], "MERGED"), _receipt(cards["C1"], "APPROVED", source="metron"))
    assert [x["reason"] for x in r["refused"]] == ["'MERGED' was not offered",
                                                   "not a decision about a finding"]
    assert "no such finding" in _run(out, _receipt(cards["C1"], "APPROVED"),
                                     engagement="other")["refused"][0]["reason"]


@pytest.mark.parametrize("damage", ["statement", "signature", "key", "unsigned", "publicKey"])
def test_one_bad_signature_stops_all(out, damage):
    cards = _cards(out)
    good, bad = _receipt(cards["C1"], "APPROVED"), _receipt(cards["C2"], "REJECTED")
    if damage == "statement":
        bad["envelope"]["statement"] = bad["envelope"]["statement"].replace("REJECTED", "APPROVED")
    elif damage == "signature":
        bad["envelope"]["signature"] = good["envelope"]["signature"]
    elif damage == "key":
        bad = _receipt(cards["C2"], "REJECTED", key=Ed25519PrivateKey.generate())
    elif damage == "unsigned":
        bad["envelope"] = {"signatureState": "UNSIGNED"}
    else:
        bad["envelope"]["publicKey"] = "?"
    before = (out / TRIAGED).read_text()
    with pytest.raises(ValueError):
        _run(out, good, bad)
    assert (out / TRIAGED).read_text() == before


def test_the_key_must_be_pinned(out):
    with pytest.raises(ValueError, match="64 hex"):
        run_reviewer_decisions(out, [], trusted="", engagement="e")


def test_reads_what_modulo_signs():
    """From shared/approval/vectors.json in Modulo, whose own signer and verifier are held to it."""
    fixtures = Path(__file__).parent / "fixtures"
    vector = json.loads((fixtures / "modulo-signoff.json").read_text(encoding="utf-8"))
    assert verify(vector["envelope"], vector["fields"]["key_id"]) == vector["fields"]
    old = json.loads((fixtures / "modulo-signed-decision.json").read_text(encoding="utf-8"))
    fields = verify(old["envelope"], old["fields"]["keyId"])
    assert fields["artifact_sha256"] == old["fields"]["evidenceDigest"]
    assert fields["rationale"] == old["fields"]["comment"]
