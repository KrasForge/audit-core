"""Tests for the Solana fingerprint step (source scan + IDL + native fallback)."""

from __future__ import annotations

from audit_core.solana import source
from audit_core.solana.fingerprint import run_fingerprint

ANCHOR_LIB = '''
use anchor_lang::prelude::*;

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
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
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

NATIVE_LIB = '''
use solana_program::entrypoint;

entrypoint!(process_instruction);

pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match data[0] {
        0 => process_initialize(accounts),
        1 => process_transfer(accounts),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn process_initialize(accounts: &[AccountInfo]) -> ProgramResult { Ok(()) }
fn process_transfer(accounts: &[AccountInfo]) -> ProgramResult { Ok(()) }
'''


def _write_program(tmp_path, lib_text, with_cargo=True):
    prog = tmp_path / "program"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(lib_text)
    if with_cargo:
        (prog / "Cargo.toml").write_text(
            "[package]\nname = \"vault\"\n\n[dependencies]\n"
            "anchor-lang = \"0.30\"\nsolana-program = \"1.18\"\n"
        )
    return prog


class TestSourceScan:
    def test_declare_id_and_anchor(self, tmp_path):
        prog = _write_program(tmp_path, ANCHOR_LIB)
        sources = source.load_program(prog)
        assert source.is_anchor(sources)
        assert source.find_program_id(sources) == "Vau1t1111111111111111111111111111111111111"

    def test_accounts_structs_and_constraints(self, tmp_path):
        prog = _write_program(tmp_path, ANCHOR_LIB)
        sources = source.load_program(prog)
        structs = {s.name: s for s in source.parse_accounts_structs(sources)}
        assert set(structs) == {"Initialize", "Withdraw"}
        init_fields = {f.name: f for f in structs["Initialize"].fields}
        assert init_fields["vault"].is_init is True
        assert init_fields["vault"].seeds  # captured seeds expression
        assert init_fields["vault"].has_bump is True
        assert init_fields["authority"].is_signer is True
        wd = {f.name: f for f in structs["Withdraw"].fields}
        assert wd["vault"].has_one == ["authority"]
        assert wd["recipient"].is_unchecked is True

    def test_instructions(self, tmp_path):
        prog = _write_program(tmp_path, ANCHOR_LIB)
        sources = source.load_program(prog)
        ix = {i.name: i for i in source.parse_instructions(sources)}
        assert set(ix) == {"initialize", "withdraw"}
        assert ix["initialize"].accounts_struct == "Initialize"


class TestFingerprintArtefact:
    def test_anchor_fingerprint_shape(self, tmp_path):
        prog = _write_program(tmp_path, ANCHOR_LIB)
        fp = run_fingerprint(prog)
        assert fp["isAnchor"] is True
        assert fp["framework"] == "anchor"
        assert fp["programId"].startswith("Vau1t")
        assert {i["name"] for i in fp["instructions"]} == {"initialize", "withdraw"}
        assert "Vault" in fp["accounts"]
        assert any(p["source"] == "constraint" and p["bump"] for p in fp["pdas"])
        assert "anchor-lang" in fp["crates"]
        # discriminators derived for each instruction
        assert set(fp["discriminators"]["instructions"]) == {"initialize", "withdraw"}

    def test_native_fallback(self, tmp_path):
        prog = _write_program(tmp_path, NATIVE_LIB)
        fp = run_fingerprint(prog)
        assert fp["isAnchor"] is False
        assert fp["nativeFallback"] is True
        names = {i["name"] for i in fp["instructions"]}
        assert "process_initialize" in names and "process_transfer" in names
        assert "partial" in fp["notes"].lower()

    def test_idl_takes_precedence(self, tmp_path):
        prog = _write_program(tmp_path, ANCHOR_LIB)
        idl_dir = prog / "target" / "idl"
        idl_dir.mkdir(parents=True)
        (idl_dir / "vault.json").write_text(
            '{"address":"Prog1111111111111111111111111111111111111111",'
            '"metadata":{"name":"vault","version":"0.30.1"},'
            '"instructions":[{"name":"initialize","discriminator":[175,175,109,31,13,152,155,237],'
            '"accounts":[],"args":[]}],'
            '"accounts":[{"name":"Vault","discriminator":[211,8,232,43,2,66,60,108]}],'
            '"types":[]}'
        )
        fp = run_fingerprint(prog)
        assert fp["programId"] == "Vau1t1111111111111111111111111111111111111"  # declare_id wins
        assert fp["anchorVersion"] == "0.30.1"
        # explicit IDL discriminator used, not the derived one
        assert fp["discriminators"]["instructions"]["initialize"] == "afaf6d1f0d989bed"


class TestFingerprintCli:
    def test_cli_writes_artefact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        prog = _write_program(tmp_path, ANCHOR_LIB)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "solana-fingerprint", str(prog),
             "--output-dir", str(out), "--skip-tools"],
        )
        main()
        assert (out / "solana" / "fingerprint.json").is_file()
