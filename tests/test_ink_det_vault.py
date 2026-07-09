"""Detector test: vault-share-accounting (#624)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.vault_accounting import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["vault-share-accounting"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "vault-share-accounting"
    assert f.severity == "high"
    assert f.detector == "ink.vault-share-accounting"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
