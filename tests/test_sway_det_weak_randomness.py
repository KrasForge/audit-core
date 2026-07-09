"""Detector test: weak-randomness (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.weak_randomness import DETECTOR
from audit_core.sway.detectors import DetectorContext
from tests.sway_golden import GOLDEN

_PAIR = GOLDEN["weak-randomness"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.sw", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "weak-randomness"
    assert f.severity == "high"
    assert f.detector == "sway.weak-randomness"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_shuffle_seeded_from_timestamp():
    src = (
        "contract;\n\n"
        "abi Deck {\n    fn shuffle(cards: Vec<u64>) -> Vec<u64>;\n}\n\n"
        "impl Deck for Contract {\n"
        "    fn shuffle(cards: Vec<u64>) -> Vec<u64> {\n"
        "        let seed = std::block::timestamp();\n"
        "        let _ = seed;\n"
        "        cards\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src))


def test_quiet_when_strong_source_overrides_weak_entropy():
    # A weak-looking block value is present but the actual draw is bound to a
    # commit-reveal / VRF marker, so the weak source is not the entropy used.
    src = (
        "contract;\n\n"
        "abi Lottery {\n    fn pick_winner(players: Vec<Identity>) -> Identity;\n}\n\n"
        "impl Lottery for Contract {\n"
        "    fn pick_winner(players: Vec<Identity>) -> Identity {\n"
        "        let _submitted_at = height();\n"
        "        let seed = reveal_commit();\n"
        "        players.get(seed % players.len()).unwrap()\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_without_weak_entropy():
    src = (
        "contract;\n\n"
        "abi Lottery {\n    fn pick_winner(players: Vec<Identity>, seed: u64) -> Identity;\n}\n\n"
        "impl Lottery for Contract {\n"
        "    fn pick_winner(players: Vec<Identity>, seed: u64) -> Identity {\n"
        "        players.get(seed % players.len()).unwrap()\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []
