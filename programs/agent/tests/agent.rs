//! Extension: a program spends a user's tokens through Approve, and CPI Guard doesn't break it.

use anchor_lang::{InstructionData, ToAccountMetas};
use litesvm::{types::TransactionResult, LiteSVM};
use solana_keypair::Keypair;
use solana_signer::Signer;
use stablecoin::*;
use token::extension::cpi_guard::{self, CpiGuard};

struct World {
    svm: LiteSVM,
    issuer: Keypair,
    mint: Pubkey,
    user: Keypair,
    source: Pubkey,
    payee: Pubkey,
    keeper: Keypair,
}

const LIMIT: u64 = 20 * ONE;

impl World {
    /// The remittance mint, a user with 100 tokens, a KYC'd payee, and a mandate to pay the payee
    /// up to 20 tokens at a time, with the mandate approved as delegate for 50 tokens in total.
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program(agent::ID, include_bytes!("../../../target/deploy/agent.so"))
            .unwrap();
        let (issuer, user, keeper) = (Keypair::new(), Keypair::new(), Keypair::new());
        for k in [&issuer, &user, &keeper] {
            svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
        }
        let mint = Keypair::new();
        create_mint(&mut svm, &issuer, &mint, &MintKind::Remittance).unwrap();
        let mint = mint.pubkey();

        let source = create_ata(&mut svm, &issuer, &user.pubkey(), &mint);
        let payee = create_ata(&mut svm, &issuer, &Keypair::new().pubkey(), &mint);
        for account in [&source, &payee] {
            approve_kyc(&mut svm, &issuer, account, &mint).unwrap();
        }
        mint_to(&mut svm, &issuer, &mint, &source, 100 * ONE);

        let mut w = World {
            svm,
            issuer,
            mint,
            user,
            source,
            payee,
            keeper,
        };
        let ix = w.ix(
            agent::accounts::CreateMandate {
                owner: w.user.pubkey(),
                source,
                destination: payee,
                mandate: w.mandate(),
                token_program: TOKEN_2022,
                system_program: solana_system_interface::program::ID,
            },
            agent::instruction::CreateMandate { max_payment: LIMIT },
        );
        let approve = token_ix::approve_checked(
            &TOKEN_2022,
            &source,
            &mint,
            &w.mandate(),
            &w.user.pubkey(),
            &[],
            50 * ONE,
            DECIMALS,
        )
        .unwrap();
        let user = w.user.insecure_clone();
        send(&mut w.svm, &user, &[ix, approve], &[]).unwrap();
        w
    }

    fn mandate(&self) -> Pubkey {
        Pubkey::find_program_address(&[b"mandate", self.source.as_ref()], &agent::ID).0
    }

    fn ix(&self, accounts: impl ToAccountMetas, data: impl InstructionData) -> Instruction {
        Instruction {
            program_id: agent::ID,
            accounts: accounts.to_account_metas(None),
            data: data.data(),
        }
    }

    /// The keeper triggers a payment. The user doesn't sign.
    fn pay(&mut self, destination: Pubkey, amount: u64) -> TransactionResult {
        let ix = self.ix(
            agent::accounts::Pay {
                mandate: self.mandate(),
                source: self.source,
                destination,
                mint: self.mint,
                token_program: TOKEN_2022,
            },
            agent::instruction::Pay { amount },
        );
        let keeper = self.keeper.insecure_clone();
        send(&mut self.svm, &keeper, &[ix], &[])
    }

    fn pay_as_owner(&mut self, amount: u64) -> TransactionResult {
        let ix = self.ix(
            agent::accounts::PayAsOwner {
                owner: self.user.pubkey(),
                source: self.source,
                destination: self.payee,
                mint: self.mint,
                token_program: TOKEN_2022,
            },
            agent::instruction::PayAsOwner { amount },
        );
        let user = self.user.insecure_clone();
        send(&mut self.svm, &user, &[ix], &[])
    }

    /// The owner adds the CpiGuard extension to their account and turns it on.
    fn enable_cpi_guard(&mut self) {
        let owner = self.user.pubkey();
        let ixs = [
            token_ix::reallocate(
                &TOKEN_2022,
                &self.source,
                &owner,
                &owner,
                &[],
                &[ExtensionType::CpiGuard],
            )
            .unwrap(),
            cpi_guard::instruction::enable_cpi_guard(&TOKEN_2022, &self.source, &owner, &[])
                .unwrap(),
        ];
        let user = self.user.insecure_clone();
        send(&mut self.svm, &user, &ixs, &[]).unwrap();
        assert!(with_account(&self.svm, &self.source, |a| {
            bool::from(a.get_extension::<CpiGuard>().unwrap().lock_cpi)
        }));
    }
}

fn failed_with(result: TransactionResult, text: &str) -> bool {
    result.is_err_and(|e| e.meta.logs.iter().any(|l| l.contains(text)))
}

#[test]
fn delegated_path_still_works_after_cpi_guard() {
    let mut w = World::new();
    let payee = w.payee;

    w.pay(payee, 10 * ONE).unwrap();
    let fee = expected_fee(&w.svm, &w.mint, 10 * ONE);
    assert_eq!(balance(&w.svm, &w.source), 90 * ONE);
    assert_eq!(balance(&w.svm, &payee), 10 * ONE - fee);

    w.enable_cpi_guard();

    // Same instruction, same accounts, unchanged program: still works.
    w.pay(payee, 10 * ONE).unwrap();
    assert_eq!(balance(&w.svm, &w.source), 80 * ONE);
    assert_eq!(balance(&w.svm, &payee), 2 * (10 * ONE - fee));
}

#[test]
fn cpi_guard_blocks_the_owner_signed_cpi() {
    let mut w = World::new();
    w.pay_as_owner(ONE).unwrap();

    w.enable_cpi_guard();
    // The owner's signature can no longer be used inside a CPI to move tokens.
    assert!(failed_with(w.pay_as_owner(ONE), "CPI Guard"));
    assert_eq!(balance(&w.svm, &w.source), 99 * ONE);
}

#[test]
fn agent_stays_inside_the_mandate_and_the_allowance() {
    let mut w = World::new();
    let payee = w.payee;

    // Above the per-payment limit.
    assert!(failed_with(w.pay(payee, LIMIT + 1), "OverLimit"));

    // To a destination that isn't the mandate's.
    let (issuer, mint) = (w.issuer.insecure_clone(), w.mint);
    let other = create_ata(&mut w.svm, &issuer, &Keypair::new().pubkey(), &mint);
    approve_kyc(&mut w.svm, &issuer, &other, &mint).unwrap();
    assert!(failed_with(w.pay(other, ONE), "ConstraintHasOne"));

    // Past the approved total of 50: 20 + 20 work, the next 20 doesn't.
    w.pay(payee, LIMIT).unwrap();
    w.pay(payee, LIMIT).unwrap();
    assert!(failed_with(w.pay(payee, LIMIT), "insufficient funds"));

    // The user can revoke at any time.
    let revoke = token_ix::revoke(&TOKEN_2022, &w.source, &w.user.pubkey(), &[]).unwrap();
    let user = w.user.insecure_clone();
    send(&mut w.svm, &user, &[revoke], &[]).unwrap();
    assert!(w.pay(payee, ONE).is_err());
    assert_eq!(balance(&w.svm, &w.source), 60 * ONE);
}
