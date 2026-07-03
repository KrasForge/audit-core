"""Detector test: arithmetic overflow / precision loss (#66)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.arithmetic import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD_PRECISION = '''
module 0xA::fees {
    public fun payout(amount: u64, total: u64, reward: u64): u64 {
        amount / total * reward
    }
}
'''

BAD_CAST = '''
module 0xA::cast {
    public fun shrink(big: u128): u64 {
        (big as u64)
    }
}
'''

GOOD = '''
module 0xA::fees {
    public fun payout(amount: u64, total: u64, reward: u64): u64 {
        amount * reward / total
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_div_before_mul():
    findings = DETECTOR.run(_ctx(BAD_PRECISION))
    assert any("precision" in f.message for f in findings)
    assert findings[0].category == "arithmetic-overflow"


def test_flags_narrowing_cast():
    findings = DETECTOR.run(_ctx(BAD_CAST))
    assert any("truncate" in f.message for f in findings)


def test_quiet_on_mul_before_div():
    assert DETECTOR.run(_ctx(GOOD)) == []
