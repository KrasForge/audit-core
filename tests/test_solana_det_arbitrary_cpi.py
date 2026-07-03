"""Detector test: arbitrary CPI / unchecked target program (#47)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.arbitrary_cpi import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Proxy<'info> {
    /// CHECK: target program is unchecked
    pub target_program: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    invoke(&ix, &[ctx.accounts.authority.to_account_info()])?;
    Ok(())
}
'''

GOOD_TYPED = '''
#[derive(Accounts)]
pub struct Proxy<'info> {
    pub target_program: Program<'info, MyProgram>,
    pub authority: Signer<'info>,
}

pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    invoke(&ix, &[])?;
    Ok(())
}
'''

GOOD_CHECKED = '''
#[derive(Accounts)]
pub struct Proxy<'info> {
    /// CHECK: verified below
    pub target_program: UncheckedAccount<'info>,
}

pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    require_keys_eq!(ctx.accounts.target_program.key(), expected::ID);
    invoke(&ix, &[])?;
    Ok(())
}
'''

NO_CPI = '''
#[derive(Accounts)]
pub struct Proxy<'info> {
    /// CHECK: unused
    pub target_program: UncheckedAccount<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unchecked_cpi_target():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "arbitrary-cpi"


def test_quiet_on_typed_program():
    assert DETECTOR.run(_ctx(GOOD_TYPED)) == []


def test_quiet_when_key_checked():
    assert DETECTOR.run(_ctx(GOOD_CHECKED)) == []


def test_quiet_without_cpi():
    assert DETECTOR.run(_ctx(NO_CPI)) == []
