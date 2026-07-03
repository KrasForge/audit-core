"""Detector test: missing owner / is_writable check (#45)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.missing_owner import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Update<'info> {
    /// CHECK: no owner constraint, and mutated
    #[account(mut)]
    pub data_account: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
'''

GOOD_TYPED = '''
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut)]
    pub data_account: Account<'info, Data>,
    pub authority: Signer<'info>,
}
'''

GOOD_OWNER = '''
#[derive(Accounts)]
pub struct Update<'info> {
    /// CHECK: constrained by owner
    #[account(mut, owner = crate::ID)]
    pub data_account: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unchecked_mutated_account():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "missing-owner-check"
    assert findings[0].severity == "high"  # mutated


def test_quiet_on_typed_account():
    assert DETECTOR.run(_ctx(GOOD_TYPED)) == []


def test_quiet_with_owner_constraint():
    assert DETECTOR.run(_ctx(GOOD_OWNER)) == []


def test_system_program_exempt():
    src = '''
    #[derive(Accounts)]
    pub struct X<'info> {
        /// CHECK: program
        pub system_program: AccountInfo<'info>,
    }
    '''
    assert DETECTOR.run(_ctx(src)) == []
