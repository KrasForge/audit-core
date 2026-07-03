"""Detector test: cross-contract reentrancy (#100)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.reentrancy import DETECTOR
from audit_core.ink.detectors import DetectorContext

BAD = '''
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    let caller = self.env().caller();
    let other: OtherRef = self.other.clone();
    other.notify();
    self.balances.insert(caller, &(self.get(caller) - amount));
}
'''

GOOD_CEI = '''
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    let caller = self.env().caller();
    self.balances.insert(caller, &(self.get(caller) - amount));
    let other: OtherRef = self.other.clone();
    other.notify();
}
'''

GOOD_GUARD = '''
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    assert!(!self.lock, "reentrancy");
    self.lock = true;
    let other: OtherRef = self.other.clone();
    other.notify();
    self.balances.insert(self.env().caller(), &amount);
    self.lock = false;
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_write_after_call():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "cross-contract-reentrancy"


def test_quiet_on_cei_order():
    assert DETECTOR.run(_ctx(GOOD_CEI)) == []


def test_quiet_with_guard():
    assert DETECTOR.run(_ctx(GOOD_GUARD)) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "lib.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-detect", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "ink" / "findings.json").read_text())
    assert data["counts"]["high"] >= 1
    assert "ink.cross-contract-reentrancy" in data["detectorsRun"]
