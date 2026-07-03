"""Detector test: missing signer check (#44)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.missing_signer import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = '''
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: authority is not verified as a signer (bug)
    pub authority: UncheckedAccount<'info>,
}
'''

GOOD = '''
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unsigned_authority():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "missing-signer-check"
    assert f.severity == "high"
    assert "authority" in f.message


def test_quiet_on_signer():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_pda_authority_not_flagged():
    pda_auth = '''
    #[derive(Accounts)]
    pub struct X<'info> {
        #[account(seeds = [b"auth"], bump)]
        pub authority: UncheckedAccount<'info>,
    }
    '''
    assert DETECTOR.run(_ctx(pda_auth)) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "program"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "solana-detect", str(prog), "--output-dir", str(out)],
    )
    main()
    import json

    data = json.loads((out / "solana" / "findings.json").read_text())
    assert data["counts"]["high"] >= 1
    assert "solana.missing-signer-check" in data["detectorsRun"]
