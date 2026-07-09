"""Detector test: weak-randomness (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ton.checks.weak_randomness import DETECTOR
from audit_core.ton.detectors import DetectorContext
from tests.ton_golden import GOLDEN

_PAIR = GOLDEN["weak-randomness"]


def _ctx(text: str, name: str = "main.fc") -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [(name, text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "weak-randomness"
    assert f.severity == "high"
    assert f.detector == "ton.weak-randomness"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_lottery_seeded_from_cur_lt():
    src = """
int draw_lottery(int player_count) {
    int seed = cur_lt();
    return seed % player_count;
}
"""
    assert DETECTOR.run(_ctx(src))


def test_quiet_when_strong_source_overrides_weak_entropy():
    src = """
int pick_winner(int players_count) {
    int submitted_at = now();
    int seed = reveal_commit();
    return seed % players_count;
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_without_weak_entropy():
    src = """
int pick_winner(int players_count, int seed) {
    return seed % players_count;
}
"""
    assert DETECTOR.run(_ctx(src)) == []
