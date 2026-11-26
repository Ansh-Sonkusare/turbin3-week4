//! Tasks 5-6: the re-issued mint with a permanent delegate and confidential transfers, and the
//! scenario behind the written finding.

use litesvm::{types::TransactionResult, LiteSVM};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_zk_sdk::encryption::elgamal::{ElGamalCiphertext, ElGamalKeypair};
use stablecoin::*;
use token::extension::{
    confidential_transfer_fee::ConfidentialTransferFeeAmount, permanent_delegate::PermanentDelegate,
};

struct World {
    svm: LiteSVM,
    issuer: Keypair,
    /// The issuer's compliance key: auditor of every confidential transfer, and owner of the
    /// confidential withheld fees.
    auditor: ElGamalKeypair,
    mint: Pubkey,
}

struct User {
    owner: Keypair,
    account: Pubkey,
    keys: ConfidentialKeys,
}

impl World {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let issuer = Keypair::new();
        svm.airdrop(&issuer.pubkey(), 100_000_000_000).unwrap();
        let auditor = ElGamalKeypair::new_rand();
        let mint = Keypair::new();
        let kind = MintKind::Regulated {
            auditor: *auditor.pubkey(),
        };
        create_mint(&mut svm, &issuer, &mint, &kind).unwrap();
        World {
            svm,
            issuer,
            auditor,
            mint: mint.pubkey(),
        }
    }

    /// KYC'd, confidential-approved user with `amount` in their public balance.
    fn user(&mut self, amount: u64) -> User {
        let owner = Keypair::new();
        self.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
        let account = create_ata(&mut self.svm, &self.issuer, &owner.pubkey(), &self.mint);
        approve_kyc(&mut self.svm, &self.issuer, &account, &self.mint).unwrap();
        let keys = configure_confidential(&mut self.svm, &owner, &account, &self.mint).unwrap();
        approve_confidential(&mut self.svm, &self.issuer, &account, &self.mint).unwrap();
        if amount > 0 {
            mint_to(&mut self.svm, &self.issuer, &self.mint, &account, amount);
        }
        User {
            owner,
            account,
            keys,
        }
    }

    /// Public balance -> available confidential balance.
    fn shield(&mut self, user: &User, amount: u64) {
        deposit(
            &mut self.svm,
            &user.owner,
            &user.account,
            &self.mint,
            amount,
        )
        .unwrap();
        apply_pending(&mut self.svm, &user.owner, &user.account, &user.keys).unwrap();
    }

    fn balances(&self, user: &User) -> (u64, u64, u64) {
        let (pending, available) = confidential_balances(&self.svm, &user.account, &user.keys);
        (balance(&self.svm, &user.account), pending, available)
    }

    fn freeze(&mut self, account: &Pubkey) {
        let ix =
            token_ix::freeze_account(&TOKEN_2022, account, &self.mint, &self.issuer.pubkey(), &[])
                .unwrap();
        send(&mut self.svm, &self.issuer, &[ix], &[]).unwrap();
    }
}

fn failed_with(result: TransactionResult, text: &str) -> bool {
    result.is_err_and(|e| e.meta.logs.iter().any(|l| l.contains(text)))
}

#[test]
fn reissued_mint_carries_forward_the_extensions_and_adds_two() {
    let w = World::new();
    with_mint(&w.svm, &w.mint, |m| {
        let types = m.get_extension_types().unwrap();
        for t in (MintKind::Regulated {
            auditor: *w.auditor.pubkey(),
        })
        .extensions()
        {
            assert!(types.contains(&t), "missing {t:?}");
        }
        assert!(types.contains(&ExtensionType::TokenMetadata));

        let delegate = m.get_extension::<PermanentDelegate>().unwrap();
        assert_eq!(
            delegate.delegate,
            Some(w.issuer.pubkey()).try_into().unwrap()
        );

        let ct = m.get_extension::<ConfidentialTransferMint>().unwrap();
        assert!(
            !bool::from(ct.auto_approve_new_accounts),
            "approve policy must be manual"
        );
        assert_eq!(ct.authority, Some(w.issuer.pubkey()).try_into().unwrap());
    });
}

#[test]
fn fee_plus_confidential_needs_the_confidential_fee_extension() {
    let mut svm = LiteSVM::new();
    let issuer = Keypair::new();
    svm.airdrop(&issuer.pubkey(), 10_000_000_000).unwrap();
    let mint = Keypair::new();
    let kind = MintKind::Regulated {
        auditor: *ElGamalKeypair::new_rand().pubkey(),
    };

    // Same mint, minus ConfidentialTransferFeeConfig (both the space and the init instruction).
    let mut ixs = create_mint_instructions(&svm, &issuer.pubkey(), &mint.pubkey(), &kind);
    let exts: Vec<_> = kind
        .extensions()
        .into_iter()
        .filter(|t| *t != ExtensionType::ConfidentialTransferFeeConfig)
        .collect();
    let space = ExtensionType::try_calculate_account_len::<Mint>(&exts).unwrap();
    ixs[0] = solana_system_interface::instruction::create_account(
        &issuer.pubkey(),
        &mint.pubkey(),
        svm.minimum_balance_for_rent_exemption(space + 200),
        space as u64,
        &TOKEN_2022,
    );
    ixs.remove(7);
    let result = send(&mut svm, &issuer, &ixs, &[&mint]);
    let logs = result.as_ref().unwrap_err().meta.logs.join("\n");
    assert!(logs.contains("invalid combination of extensions"), "{logs}");
}

#[test]
fn only_the_owner_can_configure_and_the_issuer_must_approve() {
    let mut w = World::new();
    let owner = Keypair::new();
    let stranger = Keypair::new();
    for k in [&owner, &stranger] {
        w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    }
    // The stranger can create the owner's ATA...
    let account = create_ata(&mut w.svm, &stranger, &owner.pubkey(), &w.mint);
    approve_kyc(&mut w.svm, &w.issuer, &account, &w.mint).unwrap();
    // ...but can't configure it for confidential transfers.
    assert!(configure_confidential(&mut w.svm, &stranger, &account, &w.mint).is_err());

    let keys = configure_confidential(&mut w.svm, &owner, &account, &w.mint).unwrap();
    assert!(!bool::from(confidential_state(&w.svm, &account).approved));
    mint_to(&mut w.svm, &w.issuer, &w.mint, &account, 10 * ONE);

    // Manual approval: no deposits until the issuer approves the account.
    assert!(failed_with(
        deposit(&mut w.svm, &owner, &account, &w.mint, ONE),
        "not approved"
    ));
    // Only the confidential transfer authority can approve.
    let ix = ct_ix::approve_account(&TOKEN_2022, &account, &w.mint, &owner.pubkey(), &[]).unwrap();
    assert!(send(&mut w.svm, &owner, &[ix], &[]).is_err());

    approve_confidential(&mut w.svm, &w.issuer, &account, &w.mint).unwrap();
    deposit(&mut w.svm, &owner, &account, &w.mint, ONE).unwrap();
    assert_eq!(confidential_balances(&w.svm, &account, &keys), (ONE, 0));
}

#[test]
fn full_confidential_lifecycle() {
    let mut w = World::new();
    let alice = w.user(100 * ONE);
    let bob = w.user(0);

    // Deposit: public -> pending.
    deposit(&mut w.svm, &alice.owner, &alice.account, &w.mint, 100 * ONE).unwrap();
    assert_eq!(w.balances(&alice), (0, 100 * ONE, 0));

    // Pending can't be spent or withdrawn yet.
    assert!(withdraw(
        &mut w.svm,
        &alice.owner,
        &alice.account,
        &w.mint,
        &alice.keys,
        ONE
    )
    .is_err());

    // Apply: pending -> available.
    apply_pending(&mut w.svm, &alice.owner, &alice.account, &alice.keys).unwrap();
    assert_eq!(w.balances(&alice), (0, 0, 100 * ONE));

    // Confidential transfer of 40. The 0.5% fee (0.2) is withheld, encrypted.
    let amount = 40 * ONE;
    let fee = expected_fee(&w.svm, &w.mint, amount);
    confidential_transfer(
        &mut w.svm,
        &alice.owner,
        &alice.account,
        &w.mint,
        &bob.account,
        &alice.keys,
        amount,
    )
    .unwrap();
    assert_eq!(w.balances(&alice), (0, 0, 60 * ONE));
    assert_eq!(w.balances(&bob), (0, amount - fee, 0));

    // Only the issuer's compliance key can read the withheld fee.
    let withheld: ElGamalCiphertext = with_account(&w.svm, &bob.account, |a| {
        a.get_extension::<ConfidentialTransferFeeAmount>()
            .unwrap()
            .withheld_amount
    })
    .try_into()
    .unwrap();
    assert_eq!(withheld.decrypt_u32(w.auditor.secret()), Some(fee));

    // Bob applies, then withdraws everything to his public balance.
    apply_pending(&mut w.svm, &bob.owner, &bob.account, &bob.keys).unwrap();
    withdraw(
        &mut w.svm,
        &bob.owner,
        &bob.account,
        &w.mint,
        &bob.keys,
        amount - fee,
    )
    .unwrap();
    assert_eq!(w.balances(&bob), (amount - fee, 0, 0));

    // Withdrawing more than the available balance can't produce a valid proof.
    assert!(withdraw(
        &mut w.svm,
        &alice.owner,
        &alice.account,
        &w.mint,
        &alice.keys,
        61 * ONE
    )
    .is_err());
}

#[test]
fn permanent_delegate_seizes_a_public_balance() {
    let mut w = World::new();
    let sanctioned = w.user(100 * ONE);
    let treasury = w.user(0);

    // The issuer moves the funds without the owner's signature.
    let issuer = w.issuer.insecure_clone();
    let fee = transfer(
        &mut w.svm,
        &issuer,
        &sanctioned.account,
        &w.mint,
        &treasury.account,
        100 * ONE,
    )
    .unwrap();
    assert_eq!(balance(&w.svm, &sanctioned.account), 0);
    assert_eq!(balance(&w.svm, &treasury.account), 100 * ONE - fee);
}

#[test]
fn freezing_blocks_seizure_too() {
    let mut w = World::new();
    let sanctioned = w.user(100 * ONE);
    let treasury = w.user(0);
    w.freeze(&sanctioned.account);

    // A frozen account is frozen for the permanent delegate too, so the order is: seize first,
    // or thaw, seize, freeze again in one transaction.
    let issuer = w.issuer.insecure_clone();
    let err = transfer(
        &mut w.svm,
        &issuer,
        &sanctioned.account,
        &w.mint,
        &treasury.account,
        ONE,
    )
    .unwrap_err();
    assert!(err.meta.logs.iter().any(|l| l.contains("frozen")));
}

/// The written finding: a sanctioned user who moves their balance into the confidential system
/// first can't have it seized. The issuer can only freeze it.
#[test]
fn shielded_balance_is_out_of_reach_of_the_permanent_delegate() {
    let mut w = World::new();
    let sanctioned = w.user(100 * ONE);
    let treasury = w.user(0);
    let issuer = w.issuer.insecure_clone();

    // Sanctions announced. The user shields everything before the issuer acts.
    w.shield(&sanctioned, 100 * ONE);
    assert_eq!(w.balances(&sanctioned), (0, 0, 100 * ONE));

    // The permanent delegate can only move the public `amount`, which is now 0.
    let seize = transfer(
        &mut w.svm,
        &issuer,
        &sanctioned.account,
        &w.mint,
        &treasury.account,
        ONE,
    );
    assert!(seize
        .unwrap_err()
        .meta
        .logs
        .iter()
        .any(|l| l.contains("insufficient funds")));

    // The encrypted balance is out of reach too. The issuer's keys can't even read it...
    let issuer_keys = ConfidentialKeys::derive(&issuer);
    let state = confidential_state(&w.svm, &sanctioned.account);
    let decryptable = state.decryptable_available_balance.try_into().unwrap();
    assert_eq!(issuer_keys.aes.decrypt(&decryptable), None);
    assert_ne!(state.elgamal_pubkey, (*issuer_keys.elgamal.pubkey()).into());
    // ...nor build the proofs to move it, even knowing the balance (say, from the auditor key):
    // the proofs need the owner's ElGamal secret key, so generating them fails client-side.
    let forged = withdraw_from_balance(
        &mut w.svm,
        &issuer,
        &sanctioned.account,
        &w.mint,
        &issuer_keys,
        100 * ONE,
        ONE,
    );
    assert_eq!(forged.unwrap_err(), "inner proof generation failed");
    // Even with the owner's keys stolen, the program only accepts the owner as authority for
    // confidential instructions. The permanent delegate has no power there.
    let err = withdraw(
        &mut w.svm,
        &issuer,
        &sanctioned.account,
        &w.mint,
        &sanctioned.keys,
        ONE,
    )
    .unwrap_err();
    assert!(err.contains("owner does not match"));
    assert_eq!(w.balances(&sanctioned), (0, 0, 100 * ONE));

    // What the issuer can do: freeze. Then the owner can't move it either.
    w.freeze(&sanctioned.account);
    let owner = sanctioned.owner.insecure_clone();
    let frozen = withdraw(
        &mut w.svm,
        &owner,
        &sanctioned.account,
        &w.mint,
        &sanctioned.keys,
        ONE,
    );
    assert!(frozen.unwrap_err().contains("Account is frozen"));
    assert!(confidential_transfer(
        &mut w.svm,
        &owner,
        &sanctioned.account,
        &w.mint,
        &treasury.account,
        &sanctioned.keys,
        ONE
    )
    .is_err());
    assert_eq!(w.balances(&sanctioned), (0, 0, 100 * ONE));
}
