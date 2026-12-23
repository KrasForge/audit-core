"""Cards for Modulo's Reviewer Inbox. (AUDIT-212)"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.reviewer_cards import make_cards, run_reviewer_cards


def _f(ident: str = "C1", **kw) -> dict:
    return {"id": ident, "title": "t", "severity": "high", "suggestedSeverity": "high", **kw}


def _card(finding: dict, proof: dict | None = None) -> dict:
    return make_cards([finding], [proof] if proof else [], engagement="e")[0]


def test_only_what_a_client_acts_on():
    cards = make_cards([_f("a", severity="low"), _f("b", severity="medium"), _f("c"),
                        _f("d", severity="undetermined"), _f("e", finalSeverity="Critical"),
                        _f("", severity="high")], [], engagement="e")
    assert [c["findingId"] for c in cards] == ["e", "c", "b", "d"]


def test_unproven_finding_says_so():
    assert _card(_f())["openPoints"] == ["no validated proof exists for this finding"]
    card = _card(_f(), {"id": "C1", "status": "validated"})
    assert not card["verified"] and "does not pass the gate" in card["openPoints"][0]


def test_digest_follows_either_record_and_not_key_order():
    proof = {"id": "C1", "x": 1}
    one = _card(_f(), proof)["artifact"]["sha256"]
    assert one == _card(dict(reversed(_f().items())), proof)["artifact"]["sha256"]
    assert one != _card(_f(finalSeverity="medium"), proof)["artifact"]["sha256"]
    assert one != _card(_f(), {"id": "C1", "x": 2})["artifact"]["sha256"]


def test_identity_survives_a_change():
    assert _card(_f())["id"] == _card(_f(title="other"))["id"]


def test_merge_is_offered_only_for_a_duplicate():
    assert "MERGED" not in _card(_f())["actions"]
    assert "MERGED" in _card(_f(duplicateOf="C9"))["actions"]


def test_text_is_bounded_and_has_no_control_characters():
    card = _card(_f(title="a\x1b[31m\n" + "b" * 500))
    assert len(card["title"]) <= 160 and "\x1b" not in card["title"] and "\n" not in card["title"]


def _write(out: Path, text: str) -> None:
    (out / "p7_severity_triage").mkdir(parents=True)
    (out / "p7_severity_triage/triaged-findings.json").write_text(text)


def test_missing_and_damaged_input(tmp_path):
    assert "skippedReason" in run_reviewer_cards(tmp_path, engagement="e")
    _write(tmp_path, "{}")
    with pytest.raises(ValueError):
        run_reviewer_cards(tmp_path, engagement="e")


def test_run(tmp_path):
    _write(tmp_path, json.dumps({"findings": [_f(), {"title": "no id", "severity": "high"}]}))
    r = run_reviewer_cards(tmp_path, engagement="e")
    assert len(r["cards"]) == 1 and "1 finding(s) have no id" in r["notes"][0]
