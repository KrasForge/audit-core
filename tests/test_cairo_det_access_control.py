"""Detector test: access-control (#566)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.access_control import DETECTOR
from audit_core.cairo.detectors import DetectorContext
from tests.cairo_golden import GOLDEN

PAIR = GOLDEN["access-control"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "access-control" for f in findings)
    assert all(f.severity in {"high", "medium", "low", "info"} for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(PAIR["good"])) == []


def test_detector_identity():
    assert DETECTOR.id == "cairo.access-control"
    assert DETECTOR.category == "access-control"


def test_detect_command_lists_detector(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "c.cairo").write_text(PAIR["bad"])
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-detect", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "cairo" / "findings.json").read_text())
    assert "cairo.access-control" in data["detectorsRun"]
