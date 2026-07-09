"""Detector test: vault-share-accounting (#586)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.vault_share_accounting import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext
from tests.cosmwasm_golden import GOLDEN

_PAIR = GOLDEN["vault-share-accounting"]
BAD = _PAIR["bad"]
GOOD = _PAIR["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "vault-share-accounting" for f in findings)
    assert all(f.detector == "cosmwasm.vault-share-accounting" for f in findings)
    assert all(f.severity == "high" for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_empty():
    assert DETECTOR.run(_ctx("// nothing here")) == []
