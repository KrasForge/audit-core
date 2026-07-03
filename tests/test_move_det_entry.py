"""Detector test: public entry over-exposure (#69)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.public_entry import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun set_fee(new_fee: u64) acquires Config {
        let c = borrow_global_mut<Config>(@0xA);
        c.fee = new_fee;
    }
}
'''

GOOD_ASSERT = '''
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun set_fee(s: &signer, new_fee: u64) acquires Config {
        assert!(signer::address_of(s) == @0xA, 1);
        let c = borrow_global_mut<Config>(@0xA);
        c.fee = new_fee;
    }
}
'''

GOOD_CAP = '''
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun set_fee(_cap: &AdminCap, new_fee: u64) acquires Config {
        let c = borrow_global_mut<Config>(@0xA);
        c.fee = new_fee;
    }
}
'''

GOOD_READONLY = '''
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun noop(x: u64) { let _ = x; }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_unauthorized_entry():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "public-entry-exposure"


def test_quiet_with_signer_assert():
    assert DETECTOR.run(_ctx(GOOD_ASSERT)) == []


def test_quiet_with_capability():
    assert DETECTOR.run(_ctx(GOOD_CAP)) == []


def test_quiet_on_readonly_entry():
    assert DETECTOR.run(_ctx(GOOD_READONLY)) == []
