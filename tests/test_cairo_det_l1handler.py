"""Detector test: l1_handler authorization (#85)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.l1_handler_auth import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD = '''
#[l1_handler]
fn handle(ref self: ContractState, from_address: felt252, amount: u256) {
    self.total.write(self.total.read() + amount);
}
'''

GOOD = '''
#[l1_handler]
fn handle(ref self: ContractState, from_address: felt252, amount: u256) {
    assert(from_address == self.l1_bridge.read(), 'bad sender');
    self.total.write(self.total.read() + amount);
}
'''

READONLY = '''
#[l1_handler]
fn ping(ref self: ContractState, from_address: felt252) {
    let _ = from_address;
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_unauthorized_handler():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "l1-handler-auth"


def test_quiet_with_sender_check():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_when_no_action():
    assert DETECTOR.run(_ctx(READONLY)) == []
