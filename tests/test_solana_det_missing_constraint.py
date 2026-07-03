"""Detector test: missing has_one / constraint validation (#53)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.missing_constraint import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

GOOD_HAS_ONE = '''
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

GOOD_CONSTRAINT = '''
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut, constraint = vault.owner == authority.key())]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

NO_AUTHORITY = '''
#[derive(Accounts)]
pub struct View<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unlinked_mutable_account():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "missing-constraint"


def test_quiet_with_has_one():
    assert DETECTOR.run(_ctx(GOOD_HAS_ONE)) == []


def test_quiet_with_constraint_referencing_authority():
    assert DETECTOR.run(_ctx(GOOD_CONSTRAINT)) == []


def test_quiet_without_signer_authority():
    assert DETECTOR.run(_ctx(NO_AUTHORITY)) == []
