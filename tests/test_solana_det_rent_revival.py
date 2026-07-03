"""Detector test: rent-exemption / close-then-reinit (#49)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.rent_revival import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD_INIT = '''
#[derive(Accounts)]
pub struct Setup<'info> {
    #[account(init_if_needed, payer = user, space = 8 + 40)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user: Signer<'info>,
}
'''

BAD_DRAIN = '''
pub fn close(ctx: Context<Close>) -> Result<()> {
    let vault = &ctx.accounts.vault;
    **vault.to_account_info().try_borrow_mut_lamports()? = 0;
    Ok(())
}
'''

GOOD_CLOSE = '''
#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut, close = recipient)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub recipient: Signer<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_init_if_needed():
    findings = DETECTOR.run(_ctx(BAD_INIT))
    assert any("init_if_needed" in f.message for f in findings)
    assert findings[0].category == "rent-and-revival"


def test_flags_manual_lamport_drain():
    findings = DETECTOR.run(_ctx(BAD_DRAIN))
    assert any("revived" in f.message for f in findings)


def test_quiet_on_anchor_close():
    assert DETECTOR.run(_ctx(GOOD_CLOSE)) == []
