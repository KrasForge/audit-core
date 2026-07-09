"""Detector test: unsafe cross-contract invocation (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.unsafe_cross_contract import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["unsafe-cross-contract"]["bad"]
GOOD = GOLDEN["unsafe-cross-contract"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_caller_supplied_target() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "unsafe-cross-contract"
    assert f.severity == "high"
    assert "token" in f.message


def test_quiet_when_target_from_storage() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_when_target_validated() -> None:
    validated = """
#[contractimpl]
impl Router {
    pub fn route(env: Env, token: Address, to: Address, amount: i128) {
        let expected: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        require!(token == expected, Error::BadTarget);
        let client = TokenClient::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
"""
    assert DETECTOR.run(_ctx(validated)) == []
