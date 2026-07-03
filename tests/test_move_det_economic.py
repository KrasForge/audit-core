"""Detector test: flash-loan-style economic bugs (#71)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.economic import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module 0xA::pool {
    struct Receipt { amount: u64 }
    public fun flash_borrow<T>(amount: u64): (Coin<T>, Receipt) {
        (withdraw(amount), Receipt { amount })
    }
}
'''

GOOD_NO_RECEIPT = '''
module 0xA::pool {
    public fun withdraw<T>(amount: u64): Coin<T> {
        take(amount)
    }
}
'''

GOOD_DROPPABLE_RECEIPT = '''
module 0xA::pool {
    struct Receipt has drop { amount: u64 }
    public fun flash_borrow<T>(amount: u64): (Coin<T>, Receipt) {
        (withdraw(amount), Receipt { amount })
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_flash_loan_flow():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "economic-invariant"
    assert "repayment" in findings[0].message


def test_quiet_without_receipt():
    assert DETECTOR.run(_ctx(GOOD_NO_RECEIPT)) == []


def test_quiet_when_receipt_is_droppable():
    # A droppable receipt is not a hot potato, so no forced repayment flow.
    assert DETECTOR.run(_ctx(GOOD_DROPPABLE_RECEIPT)) == []
