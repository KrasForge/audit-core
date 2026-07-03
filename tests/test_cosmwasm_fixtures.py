"""Coverage test: every CosmWasm detector has a golden good/bad fixture (#126).

Parametrized over the live detector registry, so a detector added without a
golden fixture fails here and each detector is proven to flag its bad contract
and stay quiet on its good one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import audit_core.cosmwasm.checks  # noqa: F401  (registers all detectors)
from audit_core.cosmwasm.detectors import DetectorContext, all_detectors
from tests.cosmwasm_golden import GOLDEN

_DETECTORS = all_detectors()


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("contract.rs", text)])


def test_every_detector_has_a_golden_pair():
    missing = [d.category for d in _DETECTORS if d.category not in GOLDEN]
    assert not missing, f"detectors without golden fixtures: {missing}"


@pytest.mark.parametrize("detector", _DETECTORS, ids=lambda d: d.id)
def test_bad_fixture_is_flagged(detector):
    pair = GOLDEN[detector.category]
    findings = detector.run(_ctx(pair["bad"]))
    assert findings, f"{detector.id} did not flag its bad fixture"
    assert all(f.category == detector.category for f in findings)


@pytest.mark.parametrize("detector", _DETECTORS, ids=lambda d: d.id)
def test_good_fixture_is_quiet(detector):
    pair = GOLDEN[detector.category]
    findings = detector.run(_ctx(pair["good"]))
    assert findings == [], f"{detector.id} flagged its good fixture: {findings}"
