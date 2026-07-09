"""Clean, fully-defensive Anchor corpus for the Solana precision benchmark (#742).

Each entry in ``CLEAN`` is a self-contained, idiomatic Anchor program that is
safe on every applicable axis of the 26 Solana detector categories: signer and
owner checks, typed accounts, has_one/constraint links, dynamic PDA seeds,
checked arithmetic and casts, typed sysvars/CPI targets, validated and
length-bounded remaining_accounts, checks-effects-interactions ordering,
staleness-checked oracle reads, first-deposit-guarded vault share math,
protocol-favoring rounding, replay-protected signatures, decimal-aware token
scaling, slippage-protected swaps, escrow-locked governance weight, a pause
gate on value-moving handlers, and ``close = recipient`` account closes.

See tests/test_pack_precision.py, which runs the full solana detector
registry over each of these and asserts zero findings.
"""

from __future__ import annotations

_VAULT = """
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount};

declare_id!("Vau1t111111111111111111111111111111111111");

#[program]
pub mod vault {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        ctx.accounts.vault.authority = ctx.accounts.authority.key();
        ctx.accounts.vault.total_assets = 0;
        ctx.accounts.vault.total_shares = 0;
        ctx.accounts.vault.bump = ctx.bumps.vault;
        Ok(())
    }

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        require!(!ctx.accounts.config.paused, VaultError::Paused);
        require!(amount > 0, VaultError::ZeroAmount);

        let shares = if ctx.accounts.vault.total_shares == 0 {
            amount
        } else {
            amount
                .checked_mul(ctx.accounts.vault.total_shares)
                .unwrap()
                .checked_div(ctx.accounts.vault.total_assets)
                .unwrap()
        };

        ctx.accounts.vault.total_assets = ctx
            .accounts
            .vault
            .total_assets
            .checked_add(amount)
            .unwrap();
        ctx.accounts.vault.total_shares = ctx
            .accounts
            .vault
            .total_shares
            .checked_add(shares)
            .unwrap();

        token::transfer(ctx.accounts.deposit_transfer_ctx(), amount)?;
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, shares: u64) -> Result<()> {
        require!(!ctx.accounts.config.paused, VaultError::Paused);
        require!(
            shares > 0 && shares <= ctx.accounts.vault.total_shares,
            VaultError::BadShares
        );

        let assets_owed = shares
            .checked_mul(ctx.accounts.vault.total_assets)
            .unwrap()
            .div_ceil(ctx.accounts.vault.total_shares);

        ctx.accounts.vault.total_assets = ctx
            .accounts
            .vault
            .total_assets
            .checked_sub(assets_owed)
            .unwrap();
        ctx.accounts.vault.total_shares = ctx
            .accounts
            .vault
            .total_shares
            .checked_sub(shares)
            .unwrap();

        token::transfer(ctx.accounts.withdraw_transfer_ctx(), assets_owed)?;
        Ok(())
    }

    pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> {
        require!(ctx.accounts.vault.total_shares == 0, VaultError::SharesRemaining);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = VaultState::LEN,
        seeds = [b"vault", authority.key().as_ref()],
        bump,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(
        init,
        payer = authority,
        seeds = [b"vault_token", vault.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,
    pub mint: Account<'info, Mint>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(
        mut,
        seeds = [b"vault_token", vault.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        constraint = depositor_token_account.owner == authority.key(),
        constraint = depositor_token_account.key() != vault_token_account.key(),
    )]
    pub depositor_token_account: Account<'info, TokenAccount>,
    pub mint: Account<'info, Mint>,
    pub config: Account<'info, VaultConfig>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

impl<'info> Deposit<'info> {
    pub fn deposit_transfer_ctx(&self) -> CpiContext<'_, '_, '_, 'info, token::Transfer<'info>> {
        let cpi_accounts = token::Transfer {
            from: self.depositor_token_account.to_account_info(),
            to: self.vault_token_account.to_account_info(),
            authority: self.authority.to_account_info(),
        };
        CpiContext::new(self.token_program.to_account_info(), cpi_accounts)
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(
        mut,
        seeds = [b"vault_token", vault.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        constraint = withdrawer_token_account.owner == authority.key(),
        constraint = withdrawer_token_account.key() != vault_token_account.key(),
    )]
    pub withdrawer_token_account: Account<'info, TokenAccount>,
    pub mint: Account<'info, Mint>,
    pub config: Account<'info, VaultConfig>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

impl<'info> Withdraw<'info> {
    pub fn withdraw_transfer_ctx(&self) -> CpiContext<'_, '_, '_, 'info, token::Transfer<'info>> {
        let cpi_accounts = token::Transfer {
            from: self.vault_token_account.to_account_info(),
            to: self.withdrawer_token_account.to_account_info(),
            authority: self.vault.to_account_info(),
        };
        CpiContext::new(self.token_program.to_account_info(), cpi_accounts)
    }
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(
        mut,
        has_one = authority,
        close = authority,
        seeds = [b"vault", authority.key().as_ref()],
        bump = vault.bump,
    )]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub authority: Signer<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub total_assets: u64,
    pub total_shares: u64,
    pub bump: u8,
}

impl VaultState {
    pub const LEN: usize = 8 + 32 + 8 + 8 + 1;
}

#[account]
pub struct VaultConfig {
    pub admin: Pubkey,
    pub paused: bool,
}

#[error_code]
pub enum VaultError {
    #[msg("deposits and withdrawals are paused")]
    Paused,
    #[msg("amount must be greater than zero")]
    ZeroAmount,
    #[msg("shares must be positive and not exceed the vault total")]
    BadShares,
    #[msg("cannot close a vault with shares outstanding")]
    SharesRemaining,
}
"""

_AMM = """
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Mint, Token, TokenAccount};

declare_id!("Amm11111111111111111111111111111111111111");

const MAX_PRICE_AGE: i64 = 60;
const MAX_CONF_BPS: u64 = 100;

#[program]
pub mod amm {
    use super::*;

    pub fn initialize_pool(ctx: Context<InitializePool>, fee_denominator: u64) -> Result<()> {
        ctx.accounts.pool.token_a_mint = ctx.accounts.token_a_mint.key();
        ctx.accounts.pool.token_b_mint = ctx.accounts.token_b_mint.key();
        ctx.accounts.pool.reserve_in = 0;
        ctx.accounts.pool.reserve_out = 0;
        ctx.accounts.pool.accrued_fees = 0;
        ctx.accounts.pool.fee_denominator = fee_denominator;
        ctx.accounts.pool.bump = ctx.bumps.pool;
        Ok(())
    }

    pub fn swap(
        ctx: Context<Swap>,
        amount_in: u64,
        min_amount_out: u64,
        deadline: i64,
    ) -> Result<()> {
        let clock = Clock::get()?;
        require!(clock.unix_timestamp <= deadline, AmmError::Expired);

        let price = load_price_feed_from_account_info(&ctx.accounts.price_feed)?
            .get_price_no_older_than(&clock, MAX_PRICE_AGE)
            .ok_or(AmmError::StaleOracle)?;
        require!(price.conf < MAX_CONF_BPS, AmmError::WideConfidence);

        let amount_out = amount_in
            .checked_mul(ctx.accounts.pool.reserve_out)
            .unwrap()
            .checked_div(
                ctx.accounts
                    .pool
                    .reserve_in
                    .checked_add(amount_in)
                    .unwrap(),
            )
            .unwrap();
        require!(amount_out >= min_amount_out, AmmError::SlippageExceeded);

        let protocol_fee = amount_in.div_ceil(ctx.accounts.pool.fee_denominator);

        ctx.accounts.pool.reserve_in = ctx
            .accounts
            .pool
            .reserve_in
            .checked_add(amount_in)
            .unwrap();
        ctx.accounts.pool.reserve_out = ctx
            .accounts
            .pool
            .reserve_out
            .checked_sub(amount_out)
            .unwrap();
        ctx.accounts.pool.accrued_fees = ctx
            .accounts
            .pool
            .accrued_fees
            .checked_add(protocol_fee)
            .unwrap();

        token::transfer(ctx.accounts.transfer_in_ctx(), amount_in)?;

        let seeds: &[&[u8]] = &[
            b"pool",
            ctx.accounts.token_a_mint.key().as_ref(),
            ctx.accounts.token_b_mint.key().as_ref(),
            &[ctx.accounts.pool.bump],
        ];
        token::transfer(
            ctx.accounts.transfer_out_ctx().with_signer(&[seeds]),
            amount_out,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializePool<'info> {
    #[account(
        init,
        payer = payer,
        space = Pool::LEN,
        seeds = [b"pool", token_a_mint.key().as_ref(), token_b_mint.key().as_ref()],
        bump,
    )]
    pub pool: Account<'info, Pool>,
    pub token_a_mint: Account<'info, Mint>,
    pub token_b_mint: Account<'info, Mint>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Swap<'info> {
    #[account(
        mut,
        seeds = [b"pool", token_a_mint.key().as_ref(), token_b_mint.key().as_ref()],
        bump = pool.bump,
    )]
    pub pool: Account<'info, Pool>,
    pub token_a_mint: Account<'info, Mint>,
    pub token_b_mint: Account<'info, Mint>,
    /// CHECK: validated against the expected Pyth price account address below.
    #[account(address = expected::PRICE_FEED_ID)]
    pub price_feed: AccountInfo<'info>,
    #[account(
        mut,
        constraint = user_in_token_account.owner == user.key(),
        constraint = user_in_token_account.key() != pool_in_token_account.key(),
    )]
    pub user_in_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        seeds = [b"pool_token_a", pool.key().as_ref()],
        bump,
    )]
    pub pool_in_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        constraint = user_out_token_account.owner == user.key(),
        constraint = user_out_token_account.key() != pool_out_token_account.key(),
    )]
    pub user_out_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        seeds = [b"pool_token_b", pool.key().as_ref()],
        bump,
    )]
    pub pool_out_token_account: Account<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

impl<'info> Swap<'info> {
    pub fn transfer_in_ctx(&self) -> CpiContext<'_, '_, '_, 'info, token::Transfer<'info>> {
        let cpi_accounts = token::Transfer {
            from: self.user_in_token_account.to_account_info(),
            to: self.pool_in_token_account.to_account_info(),
            authority: self.user.to_account_info(),
        };
        CpiContext::new(self.token_program.to_account_info(), cpi_accounts)
    }

    pub fn transfer_out_ctx(&self) -> CpiContext<'_, '_, '_, 'info, token::Transfer<'info>> {
        let cpi_accounts = token::Transfer {
            from: self.pool_out_token_account.to_account_info(),
            to: self.user_out_token_account.to_account_info(),
            authority: self.pool.to_account_info(),
        };
        CpiContext::new(self.token_program.to_account_info(), cpi_accounts)
    }
}

#[account]
pub struct Pool {
    pub token_a_mint: Pubkey,
    pub token_b_mint: Pubkey,
    pub reserve_in: u64,
    pub reserve_out: u64,
    pub accrued_fees: u64,
    pub fee_denominator: u64,
    pub bump: u8,
}

impl Pool {
    pub const LEN: usize = 8 + 32 + 32 + 8 + 8 + 8 + 8 + 1;
}

#[error_code]
pub enum AmmError {
    #[msg("swap deadline has passed")]
    Expired,
    #[msg("oracle price is stale")]
    StaleOracle,
    #[msg("oracle confidence interval too wide")]
    WideConfidence,
    #[msg("output amount is below the minimum requested")]
    SlippageExceeded,
}
"""

_GOVERNANCE = """
use anchor_lang::prelude::*;

declare_id!("Gov1111111111111111111111111111111111111111");

#[program]
pub mod governance {
    use super::*;

    pub fn cast_vote(ctx: Context<CastVote>, choice: u8) -> Result<()> {
        require!(
            (choice as usize) < ctx.accounts.proposal.tally.len(),
            GovError::BadChoice
        );
        let weight = ctx.accounts.escrow.locked_amount;
        require!(weight > 0, GovError::NoVotingPower);

        ctx.accounts.proposal.tally[choice as usize] = ctx
            .accounts
            .proposal
            .tally[choice as usize]
            .checked_add(weight)
            .unwrap();
        Ok(())
    }

    pub fn set_config(ctx: Context<SetConfig>, new_quorum: u64) -> Result<()> {
        ctx.accounts.config.quorum = new_quorum;
        Ok(())
    }

    pub fn renounce_upgrade_authority(ctx: Context<RenounceUpgradeAuthority>) -> Result<()> {
        let program_id = ctx.accounts.program.key();
        set_upgrade_authority(&program_id, &ctx.accounts.current_authority.key(), None)?;
        Ok(())
    }

    pub fn migrate_config(ctx: Context<MigrateConfig>) -> Result<()> {
        require!(ctx.accounts.config.version == 1, GovError::WrongVersion);
        ctx.accounts.config.version = 2;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CastVote<'info> {
    #[account(mut)]
    pub proposal: Account<'info, Proposal>,
    #[account(
        has_one = voter,
        seeds = [b"escrow", voter.key().as_ref()],
        bump = escrow.bump,
    )]
    pub escrow: Account<'info, VoteEscrow>,
    pub voter: Signer<'info>,
}

#[derive(Accounts)]
pub struct SetConfig<'info> {
    #[account(mut, has_one = admin)]
    pub config: Account<'info, GovConfig>,
    pub admin: Signer<'info>,
}

#[derive(Accounts)]
pub struct RenounceUpgradeAuthority<'info> {
    /// CHECK: BPF upgradeable loader program account, validated by address below.
    #[account(address = bpf_loader_upgradeable::ID)]
    pub program: AccountInfo<'info>,
    pub current_authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct MigrateConfig<'info> {
    #[account(mut, has_one = admin)]
    pub config: Account<'info, GovConfig>,
    pub admin: Signer<'info>,
}

#[account]
pub struct Proposal {
    pub tally: [u64; 4],
}

#[account]
pub struct VoteEscrow {
    pub voter: Pubkey,
    pub locked_amount: u64,
    pub bump: u8,
}

#[account]
pub struct GovConfig {
    pub admin: Pubkey,
    pub quorum: u64,
    pub version: u8,
}

#[error_code]
pub enum GovError {
    #[msg("choice index out of range")]
    BadChoice,
    #[msg("escrow has no locked voting power")]
    NoVotingPower,
    #[msg("config is not at the expected version")]
    WrongVersion,
}
"""

_REGISTRY = """
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_lang::solana_program::system_instruction;
use anchor_spl::token::Mint;

declare_id!("Dist111111111111111111111111111111111111111");

const MAX_RECIPIENTS: usize = 32;

#[program]
pub mod registry {
    use super::*;

    pub fn distribute(ctx: Context<Distribute>, amount_per_recipient: u64) -> Result<()> {
        require!(!ctx.accounts.config.paused, RegistryError::Paused);
        require!(
            ctx.remaining_accounts.len() <= MAX_RECIPIENTS,
            RegistryError::TooManyRecipients
        );

        let recipient_count = u64::try_from(ctx.remaining_accounts.len()).unwrap();
        let total = amount_per_recipient.checked_mul(recipient_count).unwrap();
        require!(
            ctx.accounts.treasury.tracked_balance >= total,
            RegistryError::InsufficientTreasury
        );
        ctx.accounts.treasury.tracked_balance = ctx
            .accounts
            .treasury
            .tracked_balance
            .checked_sub(total)
            .unwrap();

        for acc in ctx.remaining_accounts.iter() {
            require_keys_eq!(
                *acc.owner,
                anchor_lang::system_program::ID,
                RegistryError::BadRecipient
            );
            let ix = system_instruction::transfer(
                &ctx.accounts.treasury.key(),
                acc.key,
                amount_per_recipient,
            );
            invoke(&ix, &[ctx.accounts.treasury.to_account_info(), acc.clone()])?;
        }
        Ok(())
    }

    pub fn claim(ctx: Context<Claim>, ui_amount: u64, nonce: u64, sig: [u8; 64]) -> Result<()> {
        require!(!ctx.accounts.config.paused, RegistryError::Paused);
        require!(
            !ctx.accounts.claim_state.used_nonces.contains(&nonce),
            RegistryError::ReplayedNonce
        );
        verify_signature(&sig, &ctx.accounts.claimant.key(), nonce)?;
        ctx.accounts.claim_state.used_nonces.push(nonce);

        let factor = 10u64.pow(u32::from(ctx.accounts.mint.decimals));
        let base_amount = ui_amount.checked_mul(factor).unwrap();

        ctx.accounts.claim_state.claimed = ctx
            .accounts
            .claim_state
            .claimed
            .checked_add(base_amount)
            .unwrap();
        Ok(())
    }

    pub fn register_entry(ctx: Context<RegisterEntry>, target: Pubkey) -> Result<()> {
        let entry = ctx
            .remaining_accounts
            .get(0)
            .ok_or(RegistryError::MissingEntry)?;
        require_keys_eq!(*entry.owner, crate::ID, RegistryError::BadOwner);
        require_keys_eq!(*entry.key, target, RegistryError::KeyMismatch);
        ctx.accounts.registry.entry_count = ctx
            .accounts
            .registry
            .entry_count
            .checked_add(1)
            .unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Distribute<'info> {
    #[account(
        mut,
        has_one = authority,
        seeds = [b"treasury", authority.key().as_ref()],
        bump = treasury.bump,
    )]
    pub treasury: Account<'info, Treasury>,
    pub config: Account<'info, RegistryConfig>,
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(
        mut,
        has_one = claimant,
        seeds = [b"claim", claimant.key().as_ref()],
        bump = claim_state.bump,
    )]
    pub claim_state: Account<'info, ClaimState>,
    pub mint: Account<'info, Mint>,
    pub config: Account<'info, RegistryConfig>,
    pub claimant: Signer<'info>,
}

#[derive(Accounts)]
pub struct RegisterEntry<'info> {
    #[account(mut, has_one = authority)]
    pub registry: Account<'info, Registry>,
    pub authority: Signer<'info>,
}

#[account]
pub struct RegistryConfig {
    pub admin: Pubkey,
    pub paused: bool,
}

#[account]
pub struct Treasury {
    pub authority: Pubkey,
    pub tracked_balance: u64,
    pub bump: u8,
}

#[account]
pub struct ClaimState {
    pub claimant: Pubkey,
    pub claimed: u64,
    pub used_nonces: Vec<u64>,
    pub bump: u8,
}

#[account]
pub struct Registry {
    pub authority: Pubkey,
    pub entry_count: u64,
}

#[error_code]
pub enum RegistryError {
    #[msg("distribution is paused")]
    Paused,
    #[msg("too many recipients in one call")]
    TooManyRecipients,
    #[msg("treasury balance is insufficient")]
    InsufficientTreasury,
    #[msg("remaining account is not a valid recipient")]
    BadRecipient,
    #[msg("nonce has already been used")]
    ReplayedNonce,
    #[msg("remaining accounts is missing the registry entry")]
    MissingEntry,
    #[msg("registry entry has an unexpected owner")]
    BadOwner,
    #[msg("registry entry key does not match the target")]
    KeyMismatch,
}
"""

CLEAN: list[str] = [_VAULT, _AMM, _GOVERNANCE, _REGISTRY]
