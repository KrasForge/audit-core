"""Detector test: native-value-accounting (#561)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.native_value_accounting import DETECTOR
from audit_core.solana.detectors import DetectorContext
from tests.solana_golden import GOLDEN

BAD = GOLDEN["native-value-accounting"]["bad"]
GOOD = GOLDEN["native-value-accounting"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "native-value-accounting"
    assert f.severity == "medium"
    assert f.detector == "solana.native-value-accounting"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_detect_command_lists_detector(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    prog = tmp_path / "program"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-detect", str(prog), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "solana" / "findings.json").read_text())
    assert "solana.native-value-accounting" in data["detectorsRun"]
    assert any(f["detector"] == "solana.native-value-accounting" for f in data["findings"])
