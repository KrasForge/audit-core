"""Tests for the Solana p2 threat-model step (actors, boundaries, invariants)."""

from __future__ import annotations

from audit_core.solana.threat_model import run_threat_model

ANCHOR_LIB = '''
use anchor_lang::prelude::*;
use anchor_spl::token::{Mint, TokenAccount, Token};

declare_id!("Vau1t1111111111111111111111111111111111111");

#[program]
pub mod vault {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>, bump: u8) -> Result<()> {
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(init, payer = authority, space = 8 + 40,
              seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub mint: Account<'info, Mint>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    /// CHECK: recipient is unchecked on purpose
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
}

#[account]
pub struct Vault {
    pub authority: Pubkey,
    pub balance: u64,
}
'''


def _write_program(tmp_path, lib_text=ANCHOR_LIB):
    prog = tmp_path / "program"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(lib_text)
    (prog / "Cargo.toml").write_text(
        "[package]\nname = \"vault\"\n\n[dependencies]\n"
        "anchor-lang = \"0.30\"\nanchor-spl = \"0.30\"\n"
    )
    return prog


class TestThreatModelArtefact:
    def test_shape_and_provenance(self, tmp_path):
        prog = _write_program(tmp_path)
        tm = run_threat_model(prog)
        assert set(tm) >= {"actors", "trustBoundaries", "invariants", "assumptions"}
        assert tm["framework"] == "anchor"
        assert tm["programId"].startswith("Vau1t")

    def test_actors_non_empty_and_include_authorities(self, tmp_path):
        prog = _write_program(tmp_path)
        tm = run_threat_model(prog)
        assert tm["actors"]
        kinds = {a["kind"] for a in tm["actors"]}
        assert "transaction-signer" in kinds
        assert "upgrade-authority" in kinds
        assert "fee-payer" in kinds
        # anchor-spl usage surfaces the mint / freeze authorities
        assert "mint-authority" in kinds

    def test_trust_boundaries_seeded(self, tmp_path):
        prog = _write_program(tmp_path)
        tm = run_threat_model(prog)
        boundary_ids = {b["id"] for b in tm["trustBoundaries"]}
        assert "cpi-targets" in boundary_ids       # Program<> fields present
        assert "token-program" in boundary_ids     # anchor_spl imported

    def test_invariants_non_empty_and_tied_to_taxonomy(self, tmp_path):
        prog = _write_program(tmp_path)
        tm = run_threat_model(prog)
        invs = tm["invariants"]
        assert invs
        for inv in invs:
            assert set(inv) == {"id", "statement", "category", "severity"}
            assert inv["severity"] in {"high", "medium", "low", "info"}
        by_id = {inv["id"]: inv for inv in invs}
        # expected invariant id + category (lamport conservation)
        assert by_id["inv-lamport-conservation"]["category"] == "native-value-accounting"
        assert by_id["inv-vault-supply-conservation"]["category"] == "vault-share-accounting"
        assert by_id["inv-discriminator-soundness"]["category"] == "account-type-confusion"


class TestThreatModelCli:
    def test_cli_writes_artefact(self, tmp_path, monkeypatch):
        import json
        import sys

        from audit_core.cli import main

        prog = _write_program(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "solana-threat-model", str(prog), "--output-dir", str(out)],
        )
        main()
        written = out / "solana" / "threat-model.json"
        assert written.is_file()
        data = json.loads(written.read_text())
        assert data["invariants"]
        assert data["actors"]
