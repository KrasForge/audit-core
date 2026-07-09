"""Detector test: weak-randomness (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.weak_randomness import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["weak-randomness"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "weak-randomness"
    assert f.severity == "high"
    assert f.detector == "ink.weak-randomness"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_shuffle_from_block_number():
    findings = DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn shuffle_deck(&mut self, cards: Vec<u8>) -> Vec<u8> {\n"
        "    let seed = self.env().block_number();\n"
        "    let mut deck = cards.clone();\n"
        "    deck.rotate_left((seed as usize) % deck.len());\n"
        "    deck\n"
        "}\n"
    ))
    assert findings, "detector did not flag block_number-seeded shuffle"


def test_quiet_with_no_randomness_wording():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn now(&self) -> u64 {\n"
        "    self.env().block_timestamp()\n"
        "}\n"
    )) == []


def test_quiet_without_weak_entropy_source():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn pick_winner(&mut self, players: Vec<AccountId>, index: u32) -> AccountId {\n"
        "    players[index as usize]\n"
        "}\n"
    )) == []
