"""Lock-in tests for per-finding lineage / traceability (#1292).

A finding accumulates a ``lineage`` trail of transition events as it moves
p3→p10; the report narrates that journey and the QA lens flags the transitions
that must never happen silently — a drop with no reason, a severity re-score
with no justification.
"""

from __future__ import annotations

from audit_core.lineage import (
    LINEAGE_EVENTS,
    append_event,
    finding_journey,
    finding_lineage,
    lineage_anomalies,
    make_event,
)
from audit_core.models import LineageEvent

# ── event construction / serialization ────────────────────────────────────


def test_make_event_uses_spec_json_shape():
    ev = make_event(
        "p7_severity_triage",
        "Severity-Set",
        from_state="Medium",
        to_state="High",
        reason="PoC drains vault",
        timestamp="2026-07-11T00:00:00Z",
    )
    # Canonical short keys from the issue, and event token lowercased.
    assert set(ev) == {"phase", "event", "from", "to", "reason", "timestamp"}
    assert ev["event"] == "severity-set"
    assert ev["from"] == "Medium"
    assert ev["to"] == "High"


def test_lineage_event_dataclass_serializes_from_to():
    d = LineageEvent(
        phase="p6_exploit_development", event="promoted", toState="CAND-001",
    ).to_dict()
    assert d["from"] == "" and d["to"] == "CAND-001"
    assert d["event"] == "promoted"


def test_known_events_cover_the_pipeline():
    for kind in ("detected", "promoted", "validated", "severity-set",
                 "chained", "dropped", "reported", "remediated", "monitored"):
        assert kind in LINEAGE_EVENTS


# ── append / read trail ────────────────────────────────────────────────────


def test_append_builds_trail_in_place_and_travels_with_finding():
    finding: dict = {"id": "F-1"}
    append_event(finding, "p3_automated_triage", "detected")
    append_event(finding, "p4_manual_review", "promoted", to_state="CAND-1")
    trail = finding_lineage(finding)
    assert [e["event"] for e in trail] == ["detected", "promoted"]
    # Mutated in place — the trail rides on the record.
    assert finding["lineage"] is trail or finding["lineage"] == trail


def test_finding_lineage_empty_when_absent():
    assert finding_lineage({"id": "F-9"}) == []
    assert finding_lineage({"id": "F-9", "lineage": None}) == []


# ── finding journey (report view) ──────────────────────────────────────────


def test_finding_journey_narrates_each_step_in_order():
    finding = {"id": "F-1", "lineage": [
        make_event("p3_automated_triage", "detected"),
        make_event("p7_severity_triage", "severity-set",
                   from_state="Medium", to_state="High", reason="PoC drains vault"),
        make_event("p8_reporting", "reported", to_state="H-01"),
    ]}
    journey = finding_journey(finding)
    assert [s["event"] for s in journey] == ["detected", "severity-set", "reported"]
    assert journey[0]["summary"].startswith("Detected")
    assert "Medium" in journey[1]["summary"] and "High" in journey[1]["summary"]
    assert "H-01" in journey[2]["summary"]


# ── QA lens ────────────────────────────────────────────────────────────────


def test_dropped_without_reason_is_flagged():
    finding = {"findingId": "F-1", "lineage": [
        make_event("p3_automated_triage", "detected"),
        make_event("p7_severity_triage", "dropped"),  # no reason
    ]}
    anomalies = lineage_anomalies([finding])
    assert len(anomalies) == 1
    a = anomalies[0]
    assert a["findingId"] == "F-1"
    assert a["kind"] == "dropped-without-reason"


def test_dropped_with_reason_is_clean():
    finding = {"findingId": "F-1", "lineage": [
        make_event("p7_severity_triage", "dropped", reason="duplicate of H-02"),
    ]}
    assert lineage_anomalies([finding]) == []


def test_severity_rescore_without_justification_is_flagged():
    finding = {"findingId": "F-2", "lineage": [
        make_event("p7_severity_triage", "severity-set",
                   from_state="High", to_state="Low"),  # unexplained downgrade
    ]}
    anomalies = lineage_anomalies([finding])
    assert len(anomalies) == 1
    assert anomalies[0]["kind"] == "severity-changed-without-justification"


def test_first_severity_assignment_is_not_flagged():
    # No ``from`` → this is an initial assignment, not a silent re-score.
    finding = {"findingId": "F-3", "lineage": [
        make_event("p7_severity_triage", "severity-set", to_state="High"),
    ]}
    assert lineage_anomalies([finding]) == []


def test_severity_rescore_with_justification_is_clean():
    finding = {"findingId": "F-4", "lineage": [
        make_event("p7_severity_triage", "severity-set",
                   from_state="High", to_state="Medium",
                   reason="privileged actor only — trust-adjusted"),
    ]}
    assert lineage_anomalies([finding]) == []


def test_anomalies_key_on_canonical_id_and_span_findings():
    a = {"findingId": "F-1", "lineage": [make_event("p7_severity_triage", "dropped")]}
    b = {"id": "F-2", "lineage": [
        make_event("p7_severity_triage", "severity-set",
                   from_state="Critical", to_state="Low"),
    ]}
    anomalies = lineage_anomalies([a, b])
    assert {x["findingId"] for x in anomalies} == {"F-1", "F-2"}
