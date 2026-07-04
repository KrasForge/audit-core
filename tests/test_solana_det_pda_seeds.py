"""Detector test: PDA seed collision and bump handling (#48)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.pda_seeds import DETECTOR, _is_static_seeds
from audit_core.solana.detectors import DetectorContext

STATIC_SEEDS = '''
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

DYNAMIC_SEEDS = '''
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

BAD_BUMP = '''
#[derive(Accounts)]
pub struct Use<'info> {
    #[account(seeds = [b"vault", authority.key().as_ref()], bump = params.bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''

GOOD_BUMP = '''
#[derive(Accounts)]
pub struct Use<'info> {
    #[account(seeds = [b"vault", authority.key().as_ref()], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_is_static_seeds_helper():
    assert _is_static_seeds('b"vault"') is True
    assert _is_static_seeds('b"config", b"v1"') is True
    assert _is_static_seeds('b"vault", authority.key().as_ref()') is False
    assert _is_static_seeds('b"vault", user.key()') is False


def test_flags_static_only_seeds():
    findings = DETECTOR.run(_ctx(STATIC_SEEDS))
    assert any("static seeds" in f.message for f in findings)
    assert findings[0].category == "pda-seed-handling"


def test_quiet_on_dynamic_seeds():
    assert DETECTOR.run(_ctx(DYNAMIC_SEEDS)) == []


def test_flags_caller_supplied_bump():
    findings = DETECTOR.run(_ctx(BAD_BUMP))
    assert any("bump" in f.message.lower() for f in findings)


def test_quiet_on_stored_bump():
    assert DETECTOR.run(_ctx(GOOD_BUMP)) == []


def test_no_cross_context_cache_aliasing():
    # Regression: the parse cache was keyed by id(ctx), so a garbage-collected
    # context's id could be reused by a new context with different sources,
    # returning stale structs. Each ephemeral context must reflect its own
    # sources; run many alternating contexts to shake out id reuse.
    for i in range(60):
        src = STATIC_SEEDS if i % 2 == 0 else DYNAMIC_SEEDS
        findings = DETECTOR.run(_ctx(src))
        if i % 2 == 0:
            assert any("static seeds" in f.message for f in findings), i
        else:
            assert findings == [], i
