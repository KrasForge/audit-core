"""Detector test: generic type confusion (#67)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.generic_confusion import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module 0xA::coin {
    struct Coin<phantom T> has store { value: u64 }
    public fun mint<T>(value: u64): Coin<T> {
        Coin<T> { value }
    }
}
'''

GOOD_WITNESS = '''
module 0xA::coin {
    struct Coin<phantom T> has store { value: u64 }
    public fun mint<T>(_witness: T, value: u64): Coin<T> {
        Coin<T> { value }
    }
}
'''

GOOD_PRIVATE = '''
module 0xA::coin {
    struct Coin<phantom T> has store { value: u64 }
    fun mint<T>(value: u64): Coin<T> {
        Coin<T> { value }
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_witnessless_generic():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "generic-type-confusion"
    assert "witness" in findings[0].message


def test_quiet_with_witness():
    assert DETECTOR.run(_ctx(GOOD_WITNESS)) == []


def test_quiet_when_private():
    assert DETECTOR.run(_ctx(GOOD_PRIVATE)) == []
