"""Detector test: unsafe / colliding storage key (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.unsafe_storage_key import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["unsafe-storage-key"]["bad"]
GOOD = GOLDEN["unsafe-storage-key"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_raw_scalar_key() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "unsafe-storage-key"
    assert f.severity == "medium"
    assert "id" in f.message


def test_quiet_on_typed_datakey() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_address_key_not_flagged() -> None:
    addr_key = """
#[contractimpl]
impl Registry {
    pub fn store(env: Env, who: Address, amount: i128) {
        env.storage().persistent().set(&who, &amount);
    }
}
"""
    assert DETECTOR.run(_ctx(addr_key)) == []
