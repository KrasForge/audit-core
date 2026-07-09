"""Tests for the ``solana-run`` one-command pipeline runner."""

from __future__ import annotations

import audit_core.rust_wasm.kani as kani_mod
from audit_core.cli import main

# A vault program with a planted missing-signer authority on withdraw and a
# raw-ratio share mint, so the detectors produce findings for the pipeline.
VULN_LIB = '''
use anchor_lang::prelude::*;
use anchor_spl::token::{Mint, TokenAccount, Token};

declare_id!("Vau1t1111111111111111111111111111111111111");

#[program]
pub mod vault {
    use super::*;

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        let shares = amount * vault.total_shares / vault.total_assets;
        vault.total_shares += shares;
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub depositor: Signer<'info>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    /// CHECK: authority is not required to sign (planted bug)
    #[account(mut)]
    pub authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
}

#[account]
pub struct Vault {
    pub authority: Pubkey,
    pub total_shares: u64,
    pub total_assets: u64,
}
'''


def _write_program(tmp_path):
    prog = tmp_path / "program"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(VULN_LIB)
    (prog / "Cargo.toml").write_text(
        "[package]\nname = \"vault\"\n\n[dependencies]\n"
        "anchor-lang = \"0.30\"\nanchor-spl = \"0.30\"\n"
    )
    return prog


def _run(monkeypatch, prog, out, *extra):
    argv = ["audit-core", "solana-run", str(prog), "--output-dir", str(out), *extra]
    monkeypatch.setattr("sys.argv", argv)
    main()


class TestSolanaRun:
    def test_writes_full_artefact_set_and_summary(self, tmp_path, monkeypatch, capsys):
        prog = _write_program(tmp_path)
        out = tmp_path / "out"

        _run(monkeypatch, prog, out)

        solana_out = out / "solana"
        for name in (
            "fingerprint.json",
            "threat-model.json",
            "findings.json",
            "exploit-prep.json",
        ):
            assert (solana_out / name).is_file(), f"missing {name}"

        captured = capsys.readouterr().out
        assert "solana-run:" in captured
        assert "artefacts written" in captured
        assert "finding counts:" in captured

    def test_bridges_findings_into_engine(self, tmp_path, monkeypatch):
        prog = _write_program(tmp_path)
        out = tmp_path / "out"

        _run(monkeypatch, prog, out)

        vf = out / "p6_exploit_development" / "validated-findings.json"
        assert vf.is_file()

    def test_tolerates_missing_kani_binary(self, tmp_path, monkeypatch, capsys):
        prog = _write_program(tmp_path)
        out = tmp_path / "out"

        # No kani binary on PATH: the run must still complete cleanly.
        monkeypatch.setattr(kani_mod.shutil, "which", lambda _name: None)

        _run(monkeypatch, prog, out)

        captured = capsys.readouterr().out
        assert "solana-run:" in captured
        # the pipeline produced its core artefacts despite the missing tool
        assert (out / "solana" / "findings.json").is_file()

    def test_skip_tools_flag_is_accepted(self, tmp_path, monkeypatch, capsys):
        prog = _write_program(tmp_path)
        out = tmp_path / "out"

        _run(monkeypatch, prog, out, "--skip-tools")

        captured = capsys.readouterr().out
        assert "solana-run:" in captured
        assert (out / "solana" / "fingerprint.json").is_file()
