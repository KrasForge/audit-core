"""Detector test: reentrancy via call_contract (#88)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.reentrancy import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD = '''
fn withdraw(ref self: ContractState, amount: u256) {
    let token = IERC20Dispatcher { contract_address: self.token.read() };
    token.transfer(get_caller_address(), amount);
    self.balance.write(self.balance.read() - amount);
}
'''

GOOD_CEI = '''
fn withdraw(ref self: ContractState, amount: u256) {
    self.balance.write(self.balance.read() - amount);
    let token = IERC20Dispatcher { contract_address: self.token.read() };
    token.transfer(get_caller_address(), amount);
}
'''

GOOD_GUARD = '''
fn withdraw(ref self: ContractState, amount: u256) {
    self.reentrancy_guard.start();
    let token = IERC20Dispatcher { contract_address: self.token.read() };
    token.transfer(get_caller_address(), amount);
    self.balance.write(self.balance.read() - amount);
    self.reentrancy_guard.end();
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_write_after_call():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "reentrancy"


def test_quiet_on_cei_order():
    assert DETECTOR.run(_ctx(GOOD_CEI)) == []


def test_quiet_with_guard():
    assert DETECTOR.run(_ctx(GOOD_GUARD)) == []
