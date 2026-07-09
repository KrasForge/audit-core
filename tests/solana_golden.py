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
    "oracle-validation": {
        "bad": """
use anchor_lang::prelude::*;
pub fn settle(ctx: Context<Settle>) -> Result<()> {
    let feed = load_price_feed_from_account_info(&ctx.accounts.pyth)?;
    let price = feed.get_price_unchecked();
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn settle(ctx: Context<Settle>) -> Result<()> {
    let feed = load_price_feed_from_account_info(&ctx.accounts.pyth)?;
    let price = feed.get_price_no_older_than(&clock, MAX_AGE)?;
    require!(price.conf < MAX_CONF, Err::Conf);
    Ok(())
}
""",
    },
    "arithmetic-cast": {
        "bad": """
use anchor_lang::prelude::*;
pub fn scale(ctx: Context<Scale>, amount: u64) -> Result<()> {
    let small = amount as u32;
    ctx.accounts.state.units = small;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn scale(ctx: Context<Scale>, amount: u64) -> Result<()> {
    let small = u32::try_from(amount).map_err(|_| Err::Overflow)?;
    ctx.accounts.state.units = small;
    Ok(())
}
""",
    },
    "access-control": {
        "bad": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SetConfig<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    /// CHECK: no authorization gate (bug)
    pub caller: UncheckedAccount<'info>,
}
""",
        "good": """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SetConfig<'info> {
    #[account(mut, has_one = admin)]
    pub config: Account<'info, Config>,
    pub admin: Signer<'info>,
}
""",
    },
    "upgrade-authority": {
        "bad": """
use anchor_lang::prelude::*;
pub fn migrate(ctx: Context<Migrate>) -> Result<()> {
    let cfg = ConfigV2::deserialize(&mut &ctx.accounts.config.data.borrow()[..])?;
    ctx.accounts.config.set_inner(cfg);
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn migrate(ctx: Context<Migrate>) -> Result<()> {
    require!(ctx.accounts.config.version == 1, Err::Version);
    ctx.accounts.config.version = 2;
    Ok(())
}
""",
    },
    "reentrancy": {
        "bad": """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    invoke(&transfer_ix, &accts)?;
    ctx.accounts.vault.balance = ctx.accounts.vault.balance - amount;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    ctx.accounts.vault.balance = ctx.accounts.vault.balance - amount;
    invoke(&transfer_ix, &accts)?;
    Ok(())
}
""",
    },
    "dos-griefing": {
        "bad": """
use anchor_lang::prelude::*;
pub fn distribute(ctx: Context<Distribute>) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        pay(acc)?;
    }
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn distribute(ctx: Context<Distribute>) -> Result<()> {
    require!(ctx.remaining_accounts.len() <= MAX_RECIPIENTS, Err::TooMany);
    for acc in ctx.remaining_accounts.iter() {
        pay(acc)?;
    }
    Ok(())
}
""",
    },
    "rounding-direction": {
        "bad": """
use anchor_lang::prelude::*;
pub fn mint_shares(ctx: Context<Mint>, amount: u64) -> Result<()> {
    let shares = amount / ctx.accounts.vault.price;
    ctx.accounts.user.shares = shares;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn mint_shares(ctx: Context<Mint>, amount: u64) -> Result<()> {
    let shares = amount.div_ceil(ctx.accounts.vault.price);
    ctx.accounts.user.shares = shares;
    Ok(())
}
""",
    },
    "vault-share-accounting": {
        "bad": """
use anchor_lang::prelude::*;
pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
    let shares = amount * ctx.accounts.vault.total_shares / ctx.accounts.vault.total_assets;
    ctx.accounts.user.shares = shares;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
    let shares = if ctx.accounts.vault.total_shares == 0 {
        amount
    } else {
        amount * ctx.accounts.vault.total_shares / ctx.accounts.vault.total_assets
    };
    ctx.accounts.user.shares = shares;
    Ok(())
}
""",
    },
    "signature-safety": {
        "bad": """
use anchor_lang::prelude::*;
pub fn claim(ctx: Context<Claim>, sig: [u8; 64]) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    verify_signature(&ix, &sig)?;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn claim(ctx: Context<Claim>, sig: [u8; 64], nonce: u64) -> Result<()> {
    require!(!ctx.accounts.state.used_nonces.contains(&nonce), Err::Replay);
    verify_signature(&sig)?;
    ctx.accounts.state.used_nonces.push(nonce);
    Ok(())
}
""",
    },
    "token-compatibility": {
        "bad": """
use anchor_lang::prelude::*;
pub fn quote(ctx: Context<Quote>, ui_amount: u64) -> Result<()> {
    let base = ui_amount * 1_000_000_000;
    ctx.accounts.state.base = base;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn quote(ctx: Context<Quote>, ui_amount: u64) -> Result<()> {
    let factor = 10u64.pow(ctx.accounts.mint.decimals as u32);
    let base = ui_amount.checked_mul(factor).unwrap();
    ctx.accounts.state.base = base;
    Ok(())
}
""",
    },
    "input-validation": {
        "bad": """
use anchor_lang::prelude::*;
pub fn route(ctx: Context<Route>) -> Result<()> {
    let target = &ctx.remaining_accounts[0];
    settle(target)?;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn route(ctx: Context<Route>) -> Result<()> {
    let target = ctx.remaining_accounts.get(0).ok_or(Err::Missing)?;
    require_keys_eq!(*target.owner, expected::ID);
    settle(target)?;
    Ok(())
}
""",
    },
    "emergency-pause": {
        "bad": """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    transfer(&ctx, amount)?;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    require!(!ctx.accounts.config.paused, Err::Paused);
    transfer(&ctx, amount)?;
    Ok(())
}
""",
    },
    "native-value-accounting": {
        "bad": """
use anchor_lang::prelude::*;
pub fn redeem(ctx: Context<Redeem>, amount: u64) -> Result<()> {
    require!(ctx.accounts.vault.to_account_info().lamports() >= amount, Err::Short);
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn redeem(ctx: Context<Redeem>, amount: u64) -> Result<()> {
    require!(ctx.accounts.vault.tracked_balance >= amount, Err::Short);
    ctx.accounts.vault.tracked_balance -= amount;
    Ok(())
}
""",
    },
    "mev-ordering": {
        "bad": """
use anchor_lang::prelude::*;
#[program]
pub mod amm {
    use super::*;
    pub fn swap(ctx: Context<Swap>, amount_in: u64) -> Result<()> {
        Ok(())
    }
}
""",
        "good": """
use anchor_lang::prelude::*;
#[program]
pub mod amm {
    use super::*;
    pub fn swap(ctx: Context<Swap>, amount_in: u64, min_amount_out: u64) -> Result<()> {
        Ok(())
    }
}
""",
    },
    "governance-flashloan": {
        "bad": """
use anchor_lang::prelude::*;
pub fn cast_vote(ctx: Context<CastVote>, choice: u8) -> Result<()> {
    let weight = ctx.accounts.token_account.amount;
    ctx.accounts.proposal.tally[choice as usize] += weight;
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn cast_vote(ctx: Context<CastVote>, choice: u8) -> Result<()> {
    let weight = ctx.accounts.escrow.locked_amount;
    ctx.accounts.proposal.tally[choice as usize] += weight;
    Ok(())
}
""",
    },
    "unvalidated-remaining-accounts": {
        "bad": """
use anchor_lang::prelude::*;
pub fn distribute(ctx: Context<Distribute>, amount: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        let ix = system_instruction::transfer(ctx.accounts.vault.key, acc.key, amount);
        invoke(&ix, &[ctx.accounts.vault.to_account_info(), acc.clone()])?;
    }
    Ok(())
}
""",
        "good": """
use anchor_lang::prelude::*;
pub fn distribute(ctx: Context<Distribute>, amount: u64) -> Result<()> {
    for acc in ctx.remaining_accounts.iter() {
        require_keys_eq!(*acc.owner, spl_token::ID);
        let ix = system_instruction::transfer(ctx.accounts.vault.key, acc.key, amount);
        invoke(&ix, &[ctx.accounts.vault.to_account_info(), acc.clone()])?;
    }
    Ok(())
}
""",
    },
}
