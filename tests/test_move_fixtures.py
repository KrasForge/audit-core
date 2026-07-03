"""Coverage test: every Move detector has a golden good/bad fixture (#75).

Parametrized over the live detector registry, spanning both Aptos and Sui, so a
detector added without a golden fixture fails here and each detector is proven
to flag its bad package and stay quiet on its good one.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import audit_core.move_lang.checks  # noqa: F401  (registers all detectors)
from audit_core.move_lang.detectors import DetectorContext, all_detectors
from tests.move_golden import GOLDEN

_DETECTORS = all_detectors()


def _ctx(text: str, chain: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], chain)


def test_every_detector_has_a_golden_pair():
    missing = [d.category for d in _DETECTORS if d.category not in GOLDEN]
    assert not missing, f"detectors without golden fixtures: {missing}"


def test_corpus_spans_both_chains():
    chains = {pair["chain"] for pair in GOLDEN.values()}
    assert {"aptos", "sui"} <= chains


@pytest.mark.parametrize("detector", _DETECTORS, ids=lambda d: d.id)
def test_bad_fixture_is_flagged(detector):
    pair = GOLDEN[detector.category]
    findings = detector.run(_ctx(pair["bad"], pair["chain"]))
    assert findings, f"{detector.id} did not flag its bad fixture"
    assert all(f.category == detector.category for f in findings)


@pytest.mark.parametrize("detector", _DETECTORS, ids=lambda d: d.id)
def test_good_fixture_is_quiet(detector):
    pair = GOLDEN[detector.category]
    findings = detector.run(_ctx(pair["good"], pair["chain"]))
    assert findings == [], f"{detector.id} flagged its good fixture: {findings}"
