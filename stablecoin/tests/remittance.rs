//! Tasks 1-4: the remittance mint, fee-aware transfers, StateWithExtensions reads, KYC thaw.

use litesvm::LiteSVM;
use solana_clock::Clock;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spl_token_metadata_interface::state::TokenMetadata;
use stablecoin::*;
use transfer_fee::{TransferFeeAmount, TransferFeeConfig};

fn setup() -> (LiteSVM, Keypair, Pubkey) {
    let mut svm = LiteSVM::new();
    let issuer = Keypair::new();
    svm.airdrop(&issuer.pubkey(), 100_000_000_000).unwrap();
    let mint = Keypair::new();
    create_mint(&mut svm, &issuer, &mint, &MintKind::Remittance).unwrap();
    (svm, issuer, mint.pubkey())
}

/// A user with a KYC-approved account holding `amount`.
fn funded_user(
    svm: &mut LiteSVM,
    issuer: &Keypair,
    mint: &Pubkey,
    amount: u64,
) -> (Keypair, Pubkey) {
    let user = Keypair::new();
    svm.airdrop(&user.pubkey(), 1_000_000_000).unwrap();
    let account = create_ata(svm, issuer, &user.pubkey(), mint);
    approve_kyc(svm, issuer, &account, mint).unwrap();
    if amount > 0 {
        mint_to(svm, issuer, mint, &account, amount);
    }
    (user, account)
}

fn failed_with(result: litesvm::types::TransactionResult, text: &str) -> bool {
    result.is_err_and(|e| e.meta.logs.iter().any(|l| l.contains(text)))
}

fn warp_epochs(svm: &mut LiteSVM, epochs: u64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.epoch += epochs;
    svm.set_sysvar(&clock);
}

#[test]
fn mint_has_all_four_extensions_and_metadata_on_itself() {
    let (svm, issuer, mint) = setup();

    with_mint(&svm, &mint, |m| {
        let mut types = m.get_extension_types().unwrap();
        types.sort_by_key(|t| *t as u16);
        assert_eq!(
            types,
            vec![
                ExtensionType::TransferFeeConfig,
                ExtensionType::MintCloseAuthority,
                ExtensionType::DefaultAccountState,
                ExtensionType::MetadataPointer,
                ExtensionType::TokenMetadata,
            ]
        );
        assert_eq!(m.base.decimals, DECIMALS);
        assert_eq!(m.base.freeze_authority, Some(issuer.pubkey()).into());

        let fee = m.get_extension::<TransferFeeConfig>().unwrap();
        assert_eq!(
            u16::from(fee.newer_transfer_fee.transfer_fee_basis_points),
            FEE_BPS
        );
        assert_eq!(u64::from(fee.newer_transfer_fee.maximum_fee), MAX_FEE);

        let state = m
            .get_extension::<default_account_state::DefaultAccountState>()
            .unwrap();
        assert_eq!(state.state, AccountState::Frozen as u8);

        let close = m
            .get_extension::<token::extension::mint_close_authority::MintCloseAuthority>()
            .unwrap();
        assert_eq!(
            close.close_authority,
            Some(issuer.pubkey()).try_into().unwrap()
        );

        let pointer = m
            .get_extension::<metadata_pointer::MetadataPointer>()
            .unwrap();
        assert_eq!(pointer.metadata_address, Some(mint).try_into().unwrap());

        let metadata = m.get_variable_len_extension::<TokenMetadata>().unwrap();
        assert_eq!(
            (metadata.name.as_str(), metadata.symbol.as_str()),
            (NAME, SYMBOL)
        );
    });

    // The account is the computed fixed size plus one TLV entry for the metadata.
    // tlv_size_of() counts the generic TLV header (8-byte discriminator + 4-byte length), but
    // Token-2022 entries have a 4-byte header (u16 type + u16 length), so it is 8 bytes too big.
    let fixed =
        ExtensionType::try_calculate_account_len::<Mint>(&MintKind::Remittance.extensions())
            .unwrap();
    let metadata_entry = metadata(&issuer.pubkey(), &mint).tlv_size_of().unwrap() - 8;
    assert_eq!(
        svm.get_account(&mint).unwrap().data.len(),
        fixed + metadata_entry
    );
}

#[test]
fn extension_init_after_initialize_mint_fails() {
    let mut svm = LiteSVM::new();
    let issuer = Keypair::new();
    svm.airdrop(&issuer.pubkey(), 10_000_000_000).unwrap();
    let mint = Keypair::new();

    let mut ixs = create_mint_instructions(
        &svm,
        &issuer.pubkey(),
        &mint.pubkey(),
        &MintKind::Remittance,
    );
    // Move InitializeMint2 (second to last) to just after create_account.
    let init_mint = ixs.remove(ixs.len() - 2);
    ixs.insert(1, init_mint);
    let result = send(&mut svm, &issuer, &ixs, &[&mint]);
    // InitializeMint2 can't parse an account that is bigger than a mint but has no extension
    // entries written yet.
    assert!(failed_with(result, "InvalidAccountData"));
    assert!(svm
        .get_account(&mint.pubkey())
        .is_none_or(|a| a.data.is_empty()));
}

#[test]
fn accounts_start_frozen_until_kyc() {
    let (mut svm, issuer, mint) = setup();
    let (alice, alice_ata) = funded_user(&mut svm, &issuer, &mint, 100 * ONE);

    // A stranger opens Bob's account. It starts frozen, so Alice can't pay Bob yet.
    let stranger = Keypair::new();
    svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let bob = Keypair::new();
    let bob_ata = create_ata(&mut svm, &stranger, &bob.pubkey(), &mint);
    assert!(is_frozen(&svm, &bob_ata));
    let err = transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, ONE).unwrap_err();
    assert!(err.meta.logs.iter().any(|l| l.contains("frozen")));

    // Only the freeze authority can thaw.
    let ix = token_ix::thaw_account(&TOKEN_2022, &bob_ata, &mint, &stranger.pubkey(), &[]).unwrap();
    assert!(send(&mut svm, &stranger, &[ix], &[]).is_err());

    approve_kyc(&mut svm, &issuer, &bob_ata, &mint).unwrap();
    assert!(!is_frozen(&svm, &bob_ata));
    transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, ONE).unwrap();

    // Thawing one account doesn't change the mint default: the next account is frozen again.
    with_mint(&svm, &mint, |m| {
        let state = m
            .get_extension::<default_account_state::DefaultAccountState>()
            .unwrap();
        assert_eq!(state.state, AccountState::Frozen as u8);
    });
    let carol = create_ata(&mut svm, &stranger, &Keypair::new().pubkey(), &mint);
    assert!(is_frozen(&svm, &carol));
}

#[test]
fn transfer_charges_and_withholds_the_fee() {
    let (mut svm, issuer, mint) = setup();
    let (alice, alice_ata) = funded_user(&mut svm, &issuer, &mint, 1_000 * ONE);
    let (_, bob_ata) = funded_user(&mut svm, &issuer, &mint, 0);

    // 0.5% of 100 = 0.5 tokens.
    let fee = transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 100 * ONE).unwrap();
    assert_eq!(fee, ONE / 2);
    assert_eq!(balance(&svm, &alice_ata), 900 * ONE);
    assert_eq!(balance(&svm, &bob_ata), 100 * ONE - fee);
    let withheld = with_account(&svm, &bob_ata, |a| {
        u64::from(
            a.get_extension::<TransferFeeAmount>()
                .unwrap()
                .withheld_amount,
        )
    });
    assert_eq!(withheld, fee);

    // The fee is capped: 0.5% of 10,000 would be 50, the cap is 5.
    mint_to(&mut svm, &issuer, &mint, &alice_ata, 10_000 * ONE);
    assert_eq!(
        transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 10_000 * ONE).unwrap(),
        MAX_FEE
    );
}

#[test]
fn a_wrong_fee_is_rejected() {
    let (mut svm, issuer, mint) = setup();
    let (alice, alice_ata) = funded_user(&mut svm, &issuer, &mint, 100 * ONE);
    let (_, bob_ata) = funded_user(&mut svm, &issuer, &mint, 0);
    let result =
        transfer_with_stated_fee(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 100 * ONE, 0);
    assert!(failed_with(
        result,
        "Calculated fee does not match expected fee"
    ));
    assert_eq!(balance(&svm, &alice_ata), 100 * ONE);
}

#[test]
fn fee_is_computed_for_the_current_epoch_not_cached() {
    let (mut svm, issuer, mint) = setup();
    let (alice, alice_ata) = funded_user(&mut svm, &issuer, &mint, 1_000 * ONE);
    let (_, bob_ata) = funded_user(&mut svm, &issuer, &mint, 0);
    let cached = expected_fee(&svm, &mint, 100 * ONE);

    // The fee authority raises the fee to 1%. Token-2022 only applies it two epochs later.
    let ix = transfer_fee::instruction::set_transfer_fee(
        &TOKEN_2022,
        &mint,
        &issuer.pubkey(),
        &[],
        100,
        MAX_FEE,
    )
    .unwrap();
    send(&mut svm, &issuer, &[ix], &[]).unwrap();
    assert_eq!(
        transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 100 * ONE).unwrap(),
        cached
    );

    warp_epochs(&mut svm, 2);
    assert_eq!(expected_fee(&svm, &mint, 100 * ONE), ONE);
    // A client that cached the old rate now fails...
    let stale = transfer_with_stated_fee(
        &mut svm,
        &alice,
        &alice_ata,
        &mint,
        &bob_ata,
        100 * ONE,
        cached,
    );
    assert!(failed_with(
        stale,
        "Calculated fee does not match expected fee"
    ));
    // ...and calculate_epoch_fee gets it right.
    assert_eq!(
        transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 100 * ONE).unwrap(),
        ONE
    );
}

#[test]
fn mint_can_be_closed_once_supply_is_zero() {
    let (mut svm, issuer, mint) = setup();
    let (alice, alice_ata) = funded_user(&mut svm, &issuer, &mint, 100 * ONE);
    let (bob, bob_ata) = funded_user(&mut svm, &issuer, &mint, 0);
    let (treasurer, treasury) = funded_user(&mut svm, &issuer, &mint, 0);
    let fee = transfer(&mut svm, &alice, &alice_ata, &mint, &bob_ata, 100 * ONE).unwrap();

    let close =
        token_ix::close_account(&TOKEN_2022, &mint, &issuer.pubkey(), &issuer.pubkey(), &[])
            .unwrap();
    assert!(failed_with(
        send(&mut svm, &issuer, std::slice::from_ref(&close), &[]),
        "non-zero supply"
    ));

    // Collect the withheld fee: Bob's account -> mint -> treasury.
    let harvest =
        transfer_fee::instruction::harvest_withheld_tokens_to_mint(&TOKEN_2022, &mint, &[&bob_ata])
            .unwrap();
    let withdraw = transfer_fee::instruction::withdraw_withheld_tokens_from_mint(
        &TOKEN_2022,
        &mint,
        &treasury,
        &issuer.pubkey(),
        &[],
    )
    .unwrap();
    send(&mut svm, &issuer, &[harvest, withdraw], &[]).unwrap();
    assert_eq!(balance(&svm, &treasury), fee);

    // Decommission: holders burn everything, then the close authority closes the mint.
    let burn = |owner: &Keypair, account: &Pubkey, amount: u64| {
        token_ix::burn_checked(
            &TOKEN_2022,
            account,
            &mint,
            &owner.pubkey(),
            &[],
            amount,
            DECIMALS,
        )
        .unwrap()
    };
    send(
        &mut svm,
        &bob,
        &[burn(&bob, &bob_ata, 100 * ONE - fee)],
        &[],
    )
    .unwrap();
    send(
        &mut svm,
        &treasurer,
        &[burn(&treasurer, &treasury, fee)],
        &[],
    )
    .unwrap();
    assert_eq!(with_mint(&svm, &mint, |m| m.base.supply), 0);

    let mint_rent = svm.get_balance(&mint).unwrap();
    let before = svm.get_balance(&issuer.pubkey()).unwrap();
    send(&mut svm, &issuer, &[close], &[]).unwrap();
    assert!(svm.get_account(&mint).is_none_or(|a| a.lamports == 0));
    assert_eq!(
        svm.get_balance(&issuer.pubkey()).unwrap(),
        before + mint_rent - 5000
    );
}
