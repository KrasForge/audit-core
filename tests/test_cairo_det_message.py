"""Detector test: L1->L2 message replay (#84)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.message_replay import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD = '''
#[l1_handler]
fn handle_deposit(ref self: ContractState, from_address: felt252, user: ContractAddress, amount: u256) {
    self.balances.write(user, self.balances.read(user) + amount);
}
'''

GOOD = '''
#[l1_handler]
fn handle_deposit(ref self: ContractState, from_address: felt252, nonce: felt252, user: ContractAddress, amount: u256) {
    assert(!self.processed.read(nonce), 'replayed');
    self.processed.write(nonce, true);
    self.balances.write(user, self.balances.read(user) + amount);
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


def test_flags_unguarded_handler():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "l1l2-message-replay"


def test_quiet_with_nonce_guard():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_when_no_state_write():
    assert DETECTOR.run(_ctx(READONLY)) == []
