"""Tests for the Misti source-level SAST integration in the TON pack (#1722)."""

from __future__ import annotations

import json

from audit_core.ton import toolspec
from audit_core.ton.integrations import misti

# A representative Misti JSON result: numeric Severity enum (INFO=1..CRITICAL=5),
# a suppressed warning that must be dropped, and dict locations.
_MISTI_JSON = json.dumps({
    "kind": "warnings",
    "warnings": [
        {"detectorId": "ReadOnlyVariables", "description": "read-only variable",
         "severity": 2, "category": "Optimization", "suppressed": False,
         "location": {"file": "contracts/foo.tact", "line": 12}},
        {"detectorId": "DivideBeforeMultiply", "description": "divide before multiply",
         "severity": 4, "category": "Security", "suppressed": False,
         "location": {"file": "contracts/foo.tact", "line": 30}},
        {"detectorId": "Ignored", "description": "silenced", "severity": 5,
         "suppressed": True, "location": {"file": "x.tact", "line": 1}},
    ],
})


class TestNormalise:
    def test_maps_severity_detector_and_location(self):
        findings = misti._normalise(json.loads(_MISTI_JSON))
        assert len(findings) == 2  # suppressed warning dropped
        by_det = {f.detector: f for f in findings}
        low = by_det["ton.misti.ReadOnlyVariables"]
        assert low.severity == "low"          # Severity 2 -> low
        assert low.category == "Optimization"  # Misti category carried
        assert (low.file, low.line) == ("contracts/foo.tact", 12)
        high = by_det["ton.misti.DivideBeforeMultiply"]
        assert high.severity == "high"        # Severity 4 -> high
        assert high.message == "divide before multiply"

    def test_kind_ok_has_no_findings(self):
        assert misti._normalise({"kind": "ok"}) == []

    def test_string_severity_and_location_tolerated(self):
        # Defensive: a release that serialises severity by name / location as a
        # "path:line" string must still parse.
        findings = misti._normalise({"warnings": [
            {"detectorId": "X", "description": "d", "severity": "CRITICAL",
             "location": "contracts/bar.tact:7"},
        ]})
        assert findings[0].severity == "high"
        assert (findings[0].file, findings[0].line) == ("contracts/bar.tact", 7)

    def test_missing_fields_default_safely(self):
        findings = misti._normalise({"warnings": [{}]})
        assert findings[0].detector == "ton.misti"
        assert findings[0].category == "static-analysis"
        assert findings[0].severity == "info"


class TestRunMisti:
    def test_toolspec_registered(self):
        assert any(t.name == "misti" for t in toolspec.all_tools())

    def test_skip_tools(self, tmp_path):
        res = misti.run_misti(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["findings"] == []
        assert "skip" in res["skippedReason"].lower()

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(misti, "which", lambda name: False)
        res = misti.run_misti(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_skips_when_no_tact_project(self, tmp_path, monkeypatch):
        monkeypatch.setattr(misti, "which", lambda name: True)
        res = misti.run_misti(tmp_path)  # empty dir: no tact.config.json / *.tact
        assert res["ran"] is False
        assert "Tact project" in res["skippedReason"]

    def test_parses_output(self, tmp_path, monkeypatch):
        (tmp_path / "tact.config.json").write_text("{}")

        class _Proc:
            returncode = 1  # Misti exits non-zero when it reports warnings
            stdout = _MISTI_JSON
            stderr = ""

        monkeypatch.setattr(misti, "which", lambda name: True)
        monkeypatch.setattr(misti, "run", lambda *a, **k: _Proc())
        res = misti.run_misti(tmp_path)
        assert res["ran"] is True and res["ok"] is True
        assert len(res["findings"]) == 2
        assert res["findings"][0]["detector"].startswith("ton.misti.")


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "p"
    pkg.mkdir()
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ton-misti", str(pkg), "--skip-tools", "--output-dir", str(out)],
    )
    main()
    assert (out / "ton" / "misti.json").is_file()
