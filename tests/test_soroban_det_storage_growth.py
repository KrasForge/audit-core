"""Detector test: unbounded persistent storage growth (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.storage_growth import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["storage-growth"]["bad"]
GOOD = GOLDEN["storage-growth"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_uncapped_persistent_push() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "soroban.storage-growth"
    assert f.category == "storage-growth"
    assert f.severity == "medium"
    assert "join" in f.message


def test_quiet_when_size_capped() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_non_pub_function_not_flagged() -> None:
    src = """
#[contractimpl]
impl Waitlist {
    fn join(env: Env, who: Address) {
        let mut entries: Vec<Address> = env.storage().persistent()
            .get(&DataKey::Entries).unwrap_or(Vec::new(&env));
        entries.push_back(who);
        env.storage().persistent().set(&DataKey::Entries, &entries);
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_push_without_persistent_write_not_flagged() -> None:
    src = """
#[contractimpl]
impl Waitlist {
    pub fn join(env: Env, who: Address) {
        let mut entries: Vec<Address> = env.storage().instance()
            .get(&DataKey::Entries).unwrap_or(Vec::new(&env));
        entries.push_back(who);
        env.storage().instance().set(&DataKey::Entries, &entries);
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
