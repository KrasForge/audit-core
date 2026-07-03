"""Detector test: resource leak / missing acquires (#68)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.resource_leak import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module 0xA::bank {
    struct Vault has key { balance: u64 }
    public fun read(addr: address): u64 {
        borrow_global<Vault>(addr).balance
    }
}
'''

GOOD = '''
module 0xA::bank {
    struct Vault has key { balance: u64 }
    public fun read(addr: address): u64 acquires Vault {
        borrow_global<Vault>(addr).balance
    }
}
'''

NO_GLOBAL = '''
module 0xA::bank {
    public fun pure(x: u64): u64 { x + 1 }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_missing_acquires():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "resource-leak"
    assert "Vault" in findings[0].message


def test_quiet_with_acquires():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_without_global_access():
    assert DETECTOR.run(_ctx(NO_GLOBAL)) == []
