"""Detector test: Sui object ownership / transfer bugs (#70)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.sui_ownership import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module ex::registry {
    use sui::transfer;
    struct Registry has key, store { id: UID, count: u64 }
    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
'''

GOOD_NO_STORE = '''
module ex::registry {
    use sui::transfer;
    struct Registry has key { id: UID, count: u64 }
    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
'''

GOOD_NOT_SHARED = '''
module ex::registry {
    use sui::transfer;
    struct Registry has key, store { id: UID, count: u64 }
    public entry fun give(reg: Registry, to: address) {
        transfer::public_transfer(reg, to);
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "sui")


def test_flags_shared_store_object():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "sui-object-ownership"
    assert "Registry" in findings[0].message


def test_quiet_when_no_store():
    assert DETECTOR.run(_ctx(GOOD_NO_STORE)) == []


def test_quiet_when_not_shared():
    assert DETECTOR.run(_ctx(GOOD_NOT_SHARED)) == []
