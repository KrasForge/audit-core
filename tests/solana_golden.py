"""Golden good/bad Anchor fixtures, one pair per Solana detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
program (which the detector must flag) and a ``good`` program (which it must
leave quiet). These are the golden corpus behind ``test_solana_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "missing-signer-check": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: authority not required to sign (bug)
    pub authority: UncheckedAccount<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
""",
    },
    "missing-owner-check": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    /// CHECK: no owner constraint, mutated (bug)
    #[account(mut)]
    pub data_account: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut)]
    pub data_account: Account<'info, Data>,
    pub authority: Signer<'info>,
}
""",
    },
    "account-type-confusion": {
        "bad": """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
    let vault = Vault::try_from_slice(&ctx.accounts.vault.data.borrow())?;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Withdraw<'info> {
    pub vault: Account<'info, Vault>,
}
pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
    let vault = &ctx.accounts.vault;
    Ok(())
}
""",
    },
    "arbitrary-cpi": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Proxy<'info> {
    /// CHECK: unchecked CPI target (bug)
    pub target_program: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    invoke(&ix, &[ctx.accounts.authority.to_account_info()])?;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Proxy<'info> {
    pub target_program: Program<'info, MyProgram>,
    pub authority: Signer<'info>,
}
pub fn proxy(ctx: Context<Proxy>) -> Result<()> {
    invoke(&ix, &[])?;
    Ok(())
}
""",
    },
    "pda-seed-handling": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, seeds = [b"vault"], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Init<'info> {
    #[account(init, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
""",
    },
    "rent-and-revival": {
        "bad": """
use anchor_lang::prelude::*;
pub fn close(ctx: Context<Close>) -> Result<()> {
    let vault = &ctx.accounts.vault;
    **vault.to_account_info().try_borrow_mut_lamports()? = 0;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Close<'info> {
    #[account(mut, close = recipient)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub recipient: Signer<'info>,
}
""",
    },
    "duplicate-mutable-accounts": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut)]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut, constraint = from.key() != to.key())]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
}
""",
    },
    "sysvar-spoofing": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Tick<'info> {
    /// CHECK: raw clock (bug)
    pub clock: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Tick<'info> {
    pub clock: Sysvar<'info, Clock>,
    pub authority: Signer<'info>,
}
""",
    },
    "unchecked-math": {
        "bad": """
use anchor_lang::prelude::*;
pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
    ctx.accounts.vault.balance = ctx.accounts.vault.balance + amount;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
    ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_add(amount).unwrap();
    Ok(())
}
""",
    },
    "missing-constraint": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
""",
    },
}
