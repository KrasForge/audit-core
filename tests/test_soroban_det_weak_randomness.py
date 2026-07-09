"""Detector test: weak / manipulable randomness (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.weak_randomness import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["weak-randomness"]["bad"]
GOOD = GOLDEN["weak-randomness"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_winner_pick_seeded_from_ledger_timestamp() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "soroban.weak-randomness"
    assert f.category == "weak-randomness"
    assert f.severity == "high"
    assert "pick_winner" in f.message


def test_quiet_when_commit_reveal_marker_present() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_ledger_timestamp_without_random_decision_not_flagged() -> None:
    src = """
#[contractimpl]
impl Vault {
    pub fn record(env: Env, amount: i128) {
        let ts = env.ledger().timestamp();
        env.storage().persistent().set(&ts, &amount);
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_random_word_without_ledger_entropy_not_flagged() -> None:
    src = """
#[contractimpl]
impl Lottery {
    pub fn pick_winner(env: Env, players: Vec<Address>, vrf_output: u32) -> Address {
        let idx = vrf_output % players.len();
        players.get(idx).unwrap()
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
