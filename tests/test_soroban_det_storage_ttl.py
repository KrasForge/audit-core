"""Detector test: storage TTL / archival handling (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.storage_ttl import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["storage-ttl-archival"]["bad"]
GOOD = GOLDEN["storage-ttl-archival"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_persistent_set_without_ttl() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "storage-ttl-archival"
    assert f.severity == "medium"
    assert "persistent" in f.message


def test_quiet_when_ttl_extended() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_instance_storage_not_flagged() -> None:
    inst = """
#[contractimpl]
impl Ledger {
    pub fn set_admin(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
    }
}
"""
    assert DETECTOR.run(_ctx(inst)) == []
