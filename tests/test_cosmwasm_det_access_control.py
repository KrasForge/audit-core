"""Detector test: access-control (#573)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.access_control import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext
from tests.cosmwasm_golden import GOLDEN

_PAIR = GOLDEN["access-control"]
BAD = _PAIR["bad"]
GOOD = _PAIR["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "access-control" for f in findings)
    assert all(f.detector == "cosmwasm.access-control" for f in findings)
    assert all(f.severity == "high" for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_empty():
    assert DETECTOR.run(_ctx("// nothing here")) == []


def test_detect_command_lists_new_detectors(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "contract.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cosmwasm-detect", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "cosmwasm" / "findings.json").read_text())
    run = set(data["detectorsRun"])
    for det_id in (
        "cosmwasm.access-control",
        "cosmwasm.oracle-validation",
        "cosmwasm.governance-flashloan",
        "cosmwasm.mev-ordering",
        "cosmwasm.signature-safety",
    ):
        assert det_id in run
