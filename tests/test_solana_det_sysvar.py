"""Detector test: sysvar spoofing (#51)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.sysvar_spoofing import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Tick<'info> {
    /// CHECK: raw clock, address unverified
    pub clock: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
'''

GOOD_TYPED = '''
#[derive(Accounts)]
pub struct Tick<'info> {
    pub clock: Sysvar<'info, Clock>,
    pub authority: Signer<'info>,
}
'''

GOOD_CHECKED = '''
#[derive(Accounts)]
pub struct Tick<'info> {
    /// CHECK: verified by address
    #[account(address = sysvar::clock::ID)]
    pub clock: AccountInfo<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_raw_sysvar():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "sysvar-spoofing"
    assert "clock" in findings[0].message


def test_quiet_on_sysvar_type():
    assert DETECTOR.run(_ctx(GOOD_TYPED)) == []


def test_quiet_with_address_constraint():
    assert DETECTOR.run(_ctx(GOOD_CHECKED)) == []
