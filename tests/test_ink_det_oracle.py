"""Detector test: oracle-validation (#600)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.oracle_validation import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["oracle-validation"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "oracle-validation"
    assert f.severity == "medium"
    assert f.detector == "ink.oracle-validation"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_detect_command_lists_detector(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    prog = tmp_path / "program"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(_PAIR["bad"])
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-detect", str(prog), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "ink" / "findings.json").read_text())
    assert "ink.oracle-validation" in data["detectorsRun"]
