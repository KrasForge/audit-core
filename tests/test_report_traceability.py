"""Tests for Phase 8C.6 — finding→PoC→invariant(→monitor) traceability (#710)."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import ReportFinding
from audit_core.phases.p8_reporting.manual_report_writing import (
    build_traceability,
    run_manual_report_writing,
)
from audit_core.render import render, render_html

_VALIDATED = {
    "findings": [
        {
            "id": "V-1",
            "title": "Unchecked withdraw drains vault",
            "invariantViolated": "sum(balances) == totalAssets",
            "sourcePhase": "p4_manual_review",
            "sourceId": "F-3",
            "poc": {"file": "test/Exploit.t.sol", "command": "forge test --mt testDrain"},
        },
    ],
}

_TRIAGED = {
    "findings": [
        {
            "id": "V-1",
            "title": "Unchecked withdraw drains vault",
            "sourcePhase": "p4_manual_review",
            "sourceId": "F-3",
        },
    ],
}

_REPORT_PREP = {"findingIds": [{"assignedId": "H-01", "findingId": "V-1"}]}


def _finding() -> ReportFinding:
    return ReportFinding(id="H-01", title="Unchecked withdraw drains vault", severity="High")


def test_build_traceability_joins_poc_and_invariant() -> None:
    links = build_traceability([_finding()], _REPORT_PREP, _TRIAGED, _VALIDATED)
    assert len(links) == 1
    t = links[0]
    assert t.findingId == "H-01"
    assert t.pocFile == "test/Exploit.t.sol"
    assert t.pocCommand == "forge test --mt testDrain"
    assert t.invariantViolated == "sum(balances) == totalAssets"
    # monitorRef is the invariant description — the join key into p10 coverage.
    assert t.monitorRef == "sum(balances) == totalAssets"
    assert t.sourcePhase == "p4_manual_review"
    assert t.sourceId == "F-3"


def test_build_traceability_joins_via_carried_finding_id() -> None:
    # #1281: ReportFinding now carries the upstream findingId/sourceId, so 8C.6
    # joins on the stable id WITHOUT re-deriving via report-prep.findingIds.
    # No findingIds map is supplied and the report title is deliberately
    # changed, so the id-based join is the only path that can resolve.
    f = ReportFinding(
        id="H-01",
        title="Polished: attacker can drain the vault",  # differs from V-1's title
        severity="High",
        findingId="V-1",
        sourceId="F-3",
    )
    links = build_traceability([f], {}, _TRIAGED, _VALIDATED)
    t = links[0]
    assert t.sourceId == "F-3"
    assert t.pocFile == "test/Exploit.t.sol"
    assert t.invariantViolated == "sum(balances) == totalAssets"


def test_build_traceability_matches_by_title_without_id_mapping() -> None:
    # No findingIds mapping — fall back to normalised-title match.
    links = build_traceability([_finding()], {}, _TRIAGED, _VALIDATED)
    assert links[0].pocFile == "test/Exploit.t.sol"
    assert links[0].invariantViolated == "sum(balances) == totalAssets"


def test_build_traceability_handles_string_poc_and_missing_source() -> None:
    validated = {"findings": [{"id": "V-9", "title": "Orphan", "poc": "test/P.t.sol"}]}
    f = ReportFinding(id="V-9", title="Orphan", severity="Medium")
    links = build_traceability([f], {}, {}, validated)
    assert links[0].pocFile == "test/P.t.sol"
    assert links[0].pocCommand == ""
    assert links[0].invariantViolated == ""
    # sourceId falls back to the finding id when no lineage is present.
    assert links[0].sourceId == "V-9"


def test_build_traceability_unmatched_finding_is_still_linked() -> None:
    f = ReportFinding(id="X-1", title="No upstream", severity="Low")
    links = build_traceability([f], {}, {}, _VALIDATED)
    assert len(links) == 1
    assert links[0].findingId == "X-1"
    assert links[0].pocFile == ""


def test_run_manual_report_writing_populates_traceability() -> None:
    report = run_manual_report_writing(
        Path("."),
        {"findingIds": [{"assignedId": "H-01", "findingId": "V-1"}],
         "preFilled": [{"assignedId": "H-01", "title": "Unchecked withdraw drains vault",
                        "severity": "High"}]},
        {},
        _TRIAGED,
        _VALIDATED,
        {},
        {},
        {},
    )
    assert report.traceability, "traceability should be populated"
    assert report.traceability[0].invariantViolated == "sum(balances) == totalAssets"


def test_traceability_renders_markdown_and_html() -> None:
    data = {
        "findings": [{"id": "H-01", "title": "Unchecked withdraw", "severity": "High"}],
        "traceability": [{
            "findingId": "H-01", "title": "Unchecked withdraw",
            "sourcePhase": "p4_manual_review", "sourceId": "F-3",
            "pocFile": "test/Exploit.t.sol", "pocCommand": "",
            "invariantViolated": "sum(balances) == totalAssets",
            "monitorRef": "sum(balances) == totalAssets",
        }],
    }
    md = render("report.json", data)
    assert "Traceability" in md
    assert "test/Exploit.t.sol" in md
    html = render_html("report.json", data)
    assert "Traceability" in html
    assert "sum(balances) == totalAssets" in html
