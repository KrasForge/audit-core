"""Detector test: access-control (#611)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.access_control import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["access-control"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "access-control"
    assert f.severity == "high"
    assert f.detector == "rust_wasm.access-control"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    prog = tmp_path / "contract"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(_PAIR["bad"])
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rust-wasm-detect", str(prog), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "rust_wasm" / "findings.json").read_text())
    assert "rust_wasm.access-control" in data["detectorsRun"]
    assert any(f["detector"] == "rust_wasm.access-control" for f in data["findings"])
