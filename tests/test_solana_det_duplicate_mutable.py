"""Detector test: duplicate mutable accounts (#50)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.duplicate_mutable import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut)]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
}
'''

GOOD = '''
#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut, constraint = from.key() != to.key())]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
}
'''

DIFFERENT_TYPES = '''
#[derive(Accounts)]
pub struct Mix<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub config: Account<'info, Config>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_two_same_type_mutable():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "duplicate-mutable-accounts"
    assert "TokenAccount" in findings[0].message


def test_quiet_with_distinctness_constraint():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_on_different_types():
    assert DETECTOR.run(_ctx(DIFFERENT_TYPES)) == []
