"""Detector test: account type confusion / cosplay (#46)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.account_cosplay import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
    let vault = Vault::try_from_slice(&ctx.accounts.vault.data.borrow())?;
    Ok(())
}
'''

BAD_UNPACK = '''
pub fn read(ctx: Context<Read>) -> Result<()> {
    let token = SplToken::unpack_unchecked(&account.data.borrow())?;
    Ok(())
}
'''

GOOD = '''
#[derive(Accounts)]
pub struct Withdraw<'info> {
    pub vault: Account<'info, Vault>,
}

pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
    let vault = &ctx.accounts.vault;
    Ok(())
}
'''

GUARDED = '''
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
    let vault = Vault::try_from_slice(&data)?; // discriminator checked above
    Ok(())
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_try_from_slice():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "account-type-confusion"
    assert findings[0].line == 3


def test_flags_unpack_unchecked():
    assert len(DETECTOR.run(_ctx(BAD_UNPACK))) == 1


def test_quiet_on_typed_account():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_quiet_when_discriminator_mentioned_on_line():
    assert DETECTOR.run(_ctx(GUARDED)) == []
