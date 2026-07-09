"""Detector test: admin / access control on privileged setters (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.admin_access_control import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["admin-access-control"]["bad"]
GOOD = GOLDEN["admin-access-control"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_ungated_setter() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "admin-access-control"
    assert f.severity == "high"
    assert f.context == "set_admin"


def test_quiet_when_admin_gated() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_non_privileged_function_not_flagged() -> None:
    plain = """
#[contractimpl]
impl Config {
    pub fn record(env: Env, who: Address, amount: i128) {
        env.storage().persistent().set(&who, &amount);
    }
}
"""
    assert DETECTOR.run(_ctx(plain)) == []
