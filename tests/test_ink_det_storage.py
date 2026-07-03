"""Detector test: storage exhaustion / trapping (#103)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.storage_exhaustion import DETECTOR
from audit_core.ink.detectors import DetectorContext

BAD_ITER = '''
#[ink(message)]
pub fn total_supply(&self) -> Balance {
    let mut total = 0;
    for holder in self.holders.iter() {
        total += self.balances.get(holder).unwrap_or(0);
    }
    total
}
'''

BAD_PUSH = '''
#[ink(message)]
pub fn register(&mut self, who: AccountId) {
    self.holders.push(who);
}
'''

GOOD = '''
#[ink(message)]
pub fn balance_of(&self, who: AccountId) -> Balance {
    self.balances.get(who).unwrap_or(0)
}
'''

GOOD_CAPPED = '''
#[ink(message)]
pub fn register(&mut self, who: AccountId) {
    assert!(self.holders.len() < MAX_HOLDERS, "full");
    self.holders.push(who);
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unbounded_iteration():
    findings = DETECTOR.run(_ctx(BAD_ITER))
    assert any("iterates an unbounded" in f.message for f in findings)
    assert findings[0].category == "storage-exhaustion"


def test_flags_uncapped_growth():
    findings = DETECTOR.run(_ctx(BAD_PUSH))
    assert any("no\n" in f.message or "size cap" in f.message for f in findings)


def test_quiet_on_mapping_get():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_when_capped():
    assert DETECTOR.run(_ctx(GOOD_CAPPED)) == []
