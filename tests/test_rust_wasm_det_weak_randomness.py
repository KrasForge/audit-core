"""Detector test: weak-randomness (#732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.weak_randomness import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["weak-randomness"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "weak-randomness"
    assert f.severity == "high"
    assert f.detector == "rust_wasm.weak-randomness"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_blockhash_shuffle():
    findings = DETECTOR.run(_ctx(
        "pub fn shuffle(&mut self, deck: Vec<u8>) -> Vec<u8> {\n"
        "    let seed = self.env().block_number();\n"
        "    let mut random = deck.clone();\n"
        "    random.rotate_left((seed as usize) % random.len());\n"
        "    random\n"
        "}\n"
    ))
    assert findings


def test_quiet_when_strong_source_overrides_weak_entropy():
    # A weak-looking block value is present but the actual draw is bound to a
    # commit-reveal / VRF marker, so the weak source is not the entropy used.
    assert DETECTOR.run(_ctx(
        "pub fn pick_winner(&mut self, players: Vec<Address>) -> Address {\n"
        "    let _submitted_at = self.env().block_timestamp();\n"
        "    let seed = self.reveal_commit();\n"
        "    let winner = players[(seed as usize) % players.len()];\n"
        "    winner\n"
        "}\n"
    )) == []


def test_quiet_without_weak_entropy():
    assert DETECTOR.run(_ctx(
        "pub fn pick_winner(&mut self, players: Vec<Address>, seed: u64) -> Address {\n"
        "    let winner = players[(seed as usize) % players.len()];\n"
        "    winner\n"
        "}\n"
    )) == []
