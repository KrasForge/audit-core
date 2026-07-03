"""Detector test: missing access control on #[ink(message)] (#102)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.access_control import DETECTOR
from audit_core.ink.detectors import DetectorContext

BAD = '''
#[ink(message)]
pub fn set_owner(&mut self, new_owner: AccountId) {
    self.owner = new_owner;
}
'''

GOOD = '''
#[ink(message)]
pub fn set_owner(&mut self, new_owner: AccountId) {
    assert!(self.env().caller() == self.owner, "not owner");
    self.owner = new_owner;
}
'''

UNPRIVILEGED = '''
#[ink(message)]
pub fn flip(&mut self) {
    self.value = !self.value;
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unprotected_privileged_message():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "missing-access-control"


def test_quiet_with_caller_check():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_unprivileged_message():
    assert DETECTOR.run(_ctx(UNPRIVILEGED)) == []
