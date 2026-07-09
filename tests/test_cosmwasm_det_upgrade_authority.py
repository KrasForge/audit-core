"""Detector test: upgrade-authority (#575)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.upgrade_authority import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext
from tests.cosmwasm_golden import GOLDEN

_PAIR = GOLDEN["upgrade-authority"]
BAD = _PAIR["bad"]
GOOD = _PAIR["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "upgrade-authority" for f in findings)
    assert all(f.detector == "cosmwasm.upgrade-authority" for f in findings)
    assert all(f.severity == "medium" for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_empty():
    assert DETECTOR.run(_ctx("// nothing here")) == []
