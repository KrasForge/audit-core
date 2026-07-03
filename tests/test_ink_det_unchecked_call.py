"""Detector test: unchecked cross-contract call result (#104)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.unchecked_call import DETECTOR
from audit_core.ink.detectors import DetectorContext

BAD = '''
#[ink(message)]
pub fn forward(&mut self, to: AccountId, amount: Balance) {
    let _ = build_call::<DefaultEnvironment>()
        .call(self.token)
        .returns::<Result<(), Error>>()
        .try_invoke();
}
'''

BAD_REF = '''
#[ink(message)]
pub fn notify_all(&mut self) {
    let other: OtherRef = self.other.clone();
    let _ = other.ping();
}
'''

GOOD = '''
#[ink(message)]
pub fn forward(&mut self, to: AccountId, amount: Balance) -> Result<(), Error> {
    let other: OtherRef = self.other.clone();
    other.receive(to, amount)?;
    Ok(())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_discarded_call_result():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "unchecked-call-result"


def test_flags_discarded_ref_call():
    assert len(DETECTOR.run(_ctx(BAD_REF))) == 1


def test_quiet_when_result_propagated():
    assert DETECTOR.run(_ctx(GOOD)) == []
