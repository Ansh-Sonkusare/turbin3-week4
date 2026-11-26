//! A payment agent. A user sets up a mandate ("pay this account, at most this much each time")
//! and approves the mandate PDA as delegate on their token account. After that, anyone (a keeper
//! bot, a cron service) can trigger payments within the mandate, without the user signing.

use anchor_lang::prelude::*;
use anchor_spl::token_interface::{
    transfer_checked, Mint, TokenAccount, TokenInterface, TransferChecked,
};

declare_id!("H4R4F8hh5qxagtoAf9n5RU6jP356iHEf317gA1ZqsGPE");

#[program]
pub mod agent {
    use super::*;

    pub fn create_mandate(ctx: Context<CreateMandate>, max_payment: u64) -> Result<()> {
        ctx.accounts.mandate.set_inner(Mandate {
            source: ctx.accounts.source.key(),
            destination: ctx.accounts.destination.key(),
            max_payment,
            bump: ctx.bumps.mandate,
        });
        Ok(())
    }

    /// The delegated path: the mandate PDA signs as the delegate. Anyone can call it.
    pub fn pay(ctx: Context<Pay>, amount: u64) -> Result<()> {
        let a = &ctx.accounts;
        require!(amount <= a.mandate.max_payment, AgentError::OverLimit);
        let source = a.source.key();
        let seeds: &[&[u8]] = &[b"mandate", source.as_ref(), &[a.mandate.bump]];
        let accounts = TransferChecked {
            from: a.source.to_account_info(),
            mint: a.mint.to_account_info(),
            to: a.destination.to_account_info(),
            authority: a.mandate.to_account_info(),
        };
        transfer_checked(
            CpiContext::new_with_signer(a.token_program.key(), accounts, &[seeds]),
            amount,
            a.mint.decimals,
        )
    }

    /// For comparison only: the owner signs the transaction and the program moves tokens with the
    /// owner's authority. This is the path CPI Guard exists to block.
    pub fn pay_as_owner(ctx: Context<PayAsOwner>, amount: u64) -> Result<()> {
        let a = &ctx.accounts;
        let accounts = TransferChecked {
            from: a.source.to_account_info(),
            mint: a.mint.to_account_info(),
            to: a.destination.to_account_info(),
            authority: a.owner.to_account_info(),
        };
        transfer_checked(
            CpiContext::new(a.token_program.key(), accounts),
            amount,
            a.mint.decimals,
        )
    }
}

#[account]
#[derive(InitSpace)]
pub struct Mandate {
    pub source: Pubkey,
    pub destination: Pubkey,
    pub max_payment: u64,
    pub bump: u8,
}

#[error_code]
pub enum AgentError {
    #[msg("Payment is above the mandate's limit")]
    OverLimit,
}

#[derive(Accounts)]
pub struct CreateMandate<'info> {
    #[account(mut)]
    pub owner: Signer<'info>,
    #[account(token::authority = owner, token::token_program = token_program)]
    pub source: InterfaceAccount<'info, TokenAccount>,
    #[account(token::mint = source.mint, token::token_program = token_program)]
    pub destination: InterfaceAccount<'info, TokenAccount>,
    #[account(
        init,
        payer = owner,
        space = 8 + Mandate::INIT_SPACE,
        seeds = [b"mandate", source.key().as_ref()],
        bump,
    )]
    pub mandate: Account<'info, Mandate>,
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Pay<'info> {
    #[account(
        seeds = [b"mandate", source.key().as_ref()],
        bump = mandate.bump,
        has_one = source,
        has_one = destination,
    )]
    pub mandate: Account<'info, Mandate>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub source: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub destination: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
pub struct PayAsOwner<'info> {
    pub owner: Signer<'info>,
    #[account(mut, token::mint = mint, token::authority = owner, token::token_program = token_program)]
    pub source: InterfaceAccount<'info, TokenAccount>,
    #[account(mut, token::mint = mint, token::token_program = token_program)]
    pub destination: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
