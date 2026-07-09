"""Detector test: upgrade authority & Wasm migration (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.upgrade_authority import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["upgrade-authority"]["bad"]
GOOD = GOLDEN["upgrade-authority"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_ungated_upgrade() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "upgrade-authority"
    assert f.severity == "high"
    assert f.context == "upgrade"


def test_quiet_when_require_auth_gates_upgrade() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_no_upgrade_call_is_quiet() -> None:
    plain = """
#[contractimpl]
impl Upgradeable {
    pub fn ping(env: Env) -> u32 { 1 }
}
"""
    assert DETECTOR.run(_ctx(plain)) == []
