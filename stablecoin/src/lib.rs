//! Client code for a remittance stablecoin on Token-2022, run against LiteSVM.
//!
//! The issuer keypair is the payer and every authority on the mint (mint, freeze, fee,
//! metadata, close, permanent delegate, confidential transfer). In production these would be
//! separate keys, ideally multisigs.

use std::mem::size_of;

use bytemuck::Pod;
pub use solana_instruction::Instruction;
pub use solana_pubkey::Pubkey;

use litesvm::{types::TransactionResult, LiteSVM};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_zk_elgamal_proof_interface::{
    self as zk_elgamal_proof_program,
    instruction::{close_context_state, ContextStateInfo, ProofInstruction},
    proof_data::ZkProofData,
    state::ProofContextState,
};
use solana_zk_sdk::encryption::{
    auth_encryption::{AeCiphertext, AeKey},
    derivation::{derive_confidential_keys_from_ikm, STANDARD_DERIVATION_MESSAGE},
    elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
};
use solana_zk_sdk::zk_elgamal_proof_program::pubkey_validity::build_pubkey_validity_proof_data;
use solana_zk_sdk_pod::encryption::elgamal::PodElGamalPubkey;
use spl_token_confidential_transfer_proof_generation::{
    transfer_with_fee::transfer_with_fee_split_proof_data, withdraw::withdraw_proof_data,
};
use spl_token_metadata_interface::state::TokenMetadata;

pub use spl_associated_token_account_interface::address::get_associated_token_address_with_program_id;
pub use spl_token_2022_interface::{
    self as token,
    extension::{
        confidential_transfer::{
            self, instruction as ct_ix, ConfidentialTransferAccount, ConfidentialTransferMint,
        },
        confidential_transfer_fee::{self, ConfidentialTransferFeeConfig},
        default_account_state, metadata_pointer, transfer_fee, BaseStateWithExtensions,
        ExtensionType, StateWithExtensions,
    },
    instruction as token_ix,
    state::{Account, AccountState, Mint},
    ID as TOKEN_2022,
};
use spl_token_confidential_transfer_proof_extraction::instruction::ProofLocation;

pub const DECIMALS: u8 = 6;
/// 1 token in base units.
pub const ONE: u64 = 10u64.pow(DECIMALS as u32);
/// 0.5% per transfer, capped at 5 tokens.
pub const FEE_BPS: u16 = 50;
pub const MAX_FEE: u64 = 5 * ONE;
/// How many incoming confidential credits an account can receive before the owner must apply them.
pub const MAX_PENDING_CREDITS: u64 = 65_536;

pub const NAME: &str = "Remit USD";
pub const SYMBOL: &str = "rUSD";
pub const URI: &str =
    "https://raw.githubusercontent.com/Ansh-Sonkusare/turbin3-week4/main/metadata.json";

/// Which version of the mint to issue.
pub enum MintKind {
    /// Tasks 1-4: transfer fee, metadata on the mint, frozen by default, closable.
    Remittance,
    /// Tasks 5-6: the same extensions, plus a permanent delegate (seizure) and confidential
    /// transfers with manual approval. `auditor` can decrypt every confidential transfer amount and
    /// the withheld confidential fees.
    Regulated { auditor: ElGamalPubkey },
}

impl MintKind {
    pub fn extensions(&self) -> Vec<ExtensionType> {
        let mut exts = vec![
            ExtensionType::TransferFeeConfig,
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
            ExtensionType::MintCloseAuthority,
        ];
        if let MintKind::Regulated { .. } = self {
            exts.extend([
                ExtensionType::PermanentDelegate,
                ExtensionType::ConfidentialTransferMint,
                // Token-2022 refuses a mint with TransferFeeConfig + ConfidentialTransferMint
                // unless this one is there too, so fees can be withheld on encrypted amounts.
                ExtensionType::ConfidentialTransferFeeConfig,
            ]);
        }
        exts
    }
}

pub fn metadata(issuer: &Pubkey, mint: &Pubkey) -> TokenMetadata {
    TokenMetadata {
        update_authority: Some(*issuer).try_into().unwrap(),
        mint: *mint,
        name: NAME.into(),
        symbol: SYMBOL.into(),
        uri: URI.into(),
        additional_metadata: vec![],
    }
}

/// Task 1 (and 5): every instruction needed to create the mint, in order.
///
/// The account is allocated with exactly the fixed-size extensions. Token metadata is
/// variable-length, so it is not part of the allocation; the account is only funded for it, and
/// the metadata instruction grows the account after `InitializeMint`.
pub fn create_mint_instructions(
    svm: &LiteSVM,
    issuer: &Pubkey,
    mint: &Pubkey,
    kind: &MintKind,
) -> Vec<Instruction> {
    let space = ExtensionType::try_calculate_account_len::<Mint>(&kind.extensions()).unwrap();
    // Over-estimates by 8 bytes (generic TLV header vs Token-2022's 4-byte one). Harmless here:
    // it only funds a little extra rent.
    let metadata_space = metadata(issuer, mint).tlv_size_of().unwrap();
    let lamports = svm.minimum_balance_for_rent_exemption(space + metadata_space);

    let mut ixs = vec![
        solana_system_interface::instruction::create_account(
            issuer,
            mint,
            lamports,
            space as u64,
            &TOKEN_2022,
        ),
        transfer_fee::instruction::initialize_transfer_fee_config(
            &TOKEN_2022,
            mint,
            Some(issuer),
            Some(issuer),
            FEE_BPS,
            MAX_FEE,
        )
        .unwrap(),
        // Point at the mint itself, so wallets read the metadata from the mint account.
        metadata_pointer::instruction::initialize(&TOKEN_2022, mint, Some(*issuer), Some(*mint))
            .unwrap(),
        default_account_state::instruction::initialize_default_account_state(
            &TOKEN_2022,
            mint,
            &AccountState::Frozen,
        )
        .unwrap(),
        token_ix::initialize_mint_close_authority(&TOKEN_2022, mint, Some(issuer)).unwrap(),
    ];
    if let MintKind::Regulated { auditor } = kind {
        let auditor = PodElGamalPubkey::from(*auditor);
        ixs.extend([
            token_ix::initialize_permanent_delegate(&TOKEN_2022, mint, issuer).unwrap(),
            ct_ix::initialize_mint(
                &TOKEN_2022,
                mint,
                Some(*issuer),
                false, // approve_policy = manual
                Some(auditor),
            )
            .unwrap(),
            confidential_transfer_fee::instruction::initialize_confidential_transfer_fee_config(
                &TOKEN_2022,
                mint,
                Some(*issuer),
                &auditor,
            )
            .unwrap(),
        ]);
    }
    ixs.extend([
        // Freeze authority is required by DefaultAccountState::Frozen.
        token_ix::initialize_mint2(&TOKEN_2022, mint, issuer, Some(issuer), DECIMALS).unwrap(),
        spl_token_metadata_interface::instruction::initialize(
            &TOKEN_2022,
            mint,
            issuer,
            mint,
            issuer,
            NAME.into(),
            SYMBOL.into(),
            URI.into(),
        ),
    ]);
    ixs
}

pub fn create_mint(
    svm: &mut LiteSVM,
    issuer: &Keypair,
    mint: &Keypair,
    kind: &MintKind,
) -> TransactionResult {
    let ixs = create_mint_instructions(svm, &issuer.pubkey(), &mint.pubkey(), kind);
    send(svm, issuer, &ixs, &[mint])
}

/// Sends `ixs` with `payer` paying and signing, plus any `extra` signers.
pub fn send(
    svm: &mut LiteSVM,
    payer: &Keypair,
    ixs: &[Instruction],
    extra: &[&Keypair],
) -> TransactionResult {
    svm.expire_blockhash();
    let mut signers = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(
        ixs,
        Some(&payer.pubkey()),
        &signers,
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
}

// ---------------------------------------------------------------------------------------------
// Task 3: all state is read through StateWithExtensions.

pub fn with_mint<R>(
    svm: &LiteSVM,
    mint: &Pubkey,
    f: impl FnOnce(&StateWithExtensions<Mint>) -> R,
) -> R {
    let account = svm.get_account(mint).expect("mint exists");
    f(&StateWithExtensions::<Mint>::unpack(&account.data).unwrap())
}

pub fn with_account<R>(
    svm: &LiteSVM,
    account: &Pubkey,
    f: impl FnOnce(&StateWithExtensions<Account>) -> R,
) -> R {
    let account = svm.get_account(account).expect("token account exists");
    f(&StateWithExtensions::<Account>::unpack(&account.data).unwrap())
}

pub fn balance(svm: &LiteSVM, account: &Pubkey) -> u64 {
    with_account(svm, account, |a| a.base.amount)
}

pub fn is_frozen(svm: &LiteSVM, account: &Pubkey) -> bool {
    with_account(svm, account, |a| a.base.state == AccountState::Frozen)
}

// ---------------------------------------------------------------------------------------------
// Accounts, KYC and transfers.

pub fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    get_associated_token_address_with_program_id(owner, mint, &TOKEN_2022)
}

/// Anyone can create anyone's ATA. With DefaultAccountState::Frozen it starts frozen.
pub fn create_ata(svm: &mut LiteSVM, payer: &Keypair, owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    let ix = spl_associated_token_account_interface::instruction::create_associated_token_account(
        &payer.pubkey(),
        owner,
        mint,
        &TOKEN_2022,
    );
    send(svm, payer, &[ix], &[]).unwrap();
    ata(owner, mint)
}

/// Task 4: the freeze authority thaws one account after KYC clears. The mint's default state
/// stays Frozen, so every account opened later still starts frozen.
pub fn approve_kyc(
    svm: &mut LiteSVM,
    issuer: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
) -> TransactionResult {
    let ix = token_ix::thaw_account(&TOKEN_2022, account, mint, &issuer.pubkey(), &[]).unwrap();
    send(svm, issuer, &[ix], &[])
}

pub fn mint_to(svm: &mut LiteSVM, issuer: &Keypair, mint: &Pubkey, to: &Pubkey, amount: u64) {
    let ix = token_ix::mint_to_checked(
        &TOKEN_2022,
        mint,
        to,
        &issuer.pubkey(),
        &[],
        amount,
        DECIMALS,
    )
    .unwrap();
    send(svm, issuer, &[ix], &[]).unwrap();
}

/// The fee the mint charges on `amount` in the current epoch. Read fresh every time: the fee
/// authority can schedule a new rate, which starts two epochs later.
pub fn expected_fee(svm: &LiteSVM, mint: &Pubkey, amount: u64) -> u64 {
    let epoch = svm.get_sysvar::<solana_clock::Clock>().epoch;
    with_mint(svm, mint, |m| {
        m.get_extension::<transfer_fee::TransferFeeConfig>()
            .unwrap()
            .calculate_epoch_fee(epoch, amount)
            .unwrap()
    })
}

/// Task 2: transfer with `transfer_checked_with_fee`, so the transaction fails if the fee the
/// sender expects is not the fee the mint charges. Returns the fee.
pub fn transfer(
    svm: &mut LiteSVM,
    owner: &Keypair,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    amount: u64,
) -> Result<u64, litesvm::types::FailedTransactionMetadata> {
    let fee = expected_fee(svm, mint, amount);
    transfer_with_stated_fee(svm, owner, source, mint, destination, amount, fee)?;
    Ok(fee)
}

pub fn transfer_with_stated_fee(
    svm: &mut LiteSVM,
    owner: &Keypair,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    amount: u64,
    fee: u64,
) -> TransactionResult {
    let decimals = with_mint(svm, mint, |m| m.base.decimals);
    let ix = transfer_fee::instruction::transfer_checked_with_fee(
        &TOKEN_2022,
        source,
        mint,
        destination,
        &owner.pubkey(),
        &[],
        amount,
        decimals,
        fee,
    )
    .unwrap();
    send(svm, owner, &[ix], &[])
}

// ---------------------------------------------------------------------------------------------
// Task 6: the confidential lifecycle.

/// An account owner's confidential keys: an ElGamal keypair (balances and transfer amounts are
/// encrypted to it) and an AES key (the owner's own fast-to-decrypt copy of the balance).
pub struct ConfidentialKeys {
    pub elgamal: ElGamalKeypair,
    pub aes: AeKey,
}

impl ConfidentialKeys {
    /// The standard derivation every Token-2022 client uses: one signature by the wallet over a
    /// fixed message. So the keys belong to the wallet and are the same for all its accounts.
    pub fn derive(owner: &Keypair) -> Self {
        // Same as zk-sdk's derive_confidential_keys(owner), which wants a newer Signer trait
        // than LiteSVM's Keypair implements: sign the standard message, derive from the bytes.
        let signature = owner.sign_message(STANDARD_DERIVATION_MESSAGE);
        let (elgamal, aes) = derive_confidential_keys_from_ikm(signature.as_ref()).unwrap();
        ConfidentialKeys { elgamal, aes }
    }
}

pub fn confidential_state(svm: &LiteSVM, account: &Pubkey) -> ConfidentialTransferAccount {
    with_account(svm, account, |a| {
        *a.get_extension::<ConfidentialTransferAccount>().unwrap()
    })
}

/// (pending, available) confidential balance, decrypted with the owner's keys.
pub fn confidential_balances(
    svm: &LiteSVM,
    account: &Pubkey,
    keys: &ConfidentialKeys,
) -> (u64, u64) {
    let state = confidential_state(svm, account);
    let lo: ElGamalCiphertext = state.pending_balance_lo.try_into().unwrap();
    let hi: ElGamalCiphertext = state.pending_balance_hi.try_into().unwrap();
    let secret = keys.elgamal.secret();
    // The pending balance is split into a 16-bit low part and a 32-bit high part, so each part
    // is small enough to decrypt by brute-forcing the discrete log.
    let pending = lo.decrypt_u32(secret).unwrap() + (hi.decrypt_u32(secret).unwrap() << 16);
    let available = available_balance(&state, keys);
    (pending, available)
}

fn available_balance(state: &ConfidentialTransferAccount, keys: &ConfidentialKeys) -> u64 {
    let decryptable: AeCiphertext = state.decryptable_available_balance.try_into().unwrap();
    keys.aes.decrypt(&decryptable).unwrap()
}

/// ConfigureAccount. Only the owner can do this, because it needs the owner's signature and
/// keys. Creating the ATA (anyone) does not add the confidential extensions, so the owner first
/// reallocates the account to make room for them.
pub fn configure_confidential(
    svm: &mut LiteSVM,
    owner: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
) -> Result<ConfidentialKeys, litesvm::types::FailedTransactionMetadata> {
    let keys = ConfidentialKeys::derive(owner);
    let proof = build_pubkey_validity_proof_data(&keys.elgamal).unwrap();
    let mut ixs = vec![token_ix::reallocate(
        &TOKEN_2022,
        account,
        &owner.pubkey(),
        &owner.pubkey(),
        &[],
        &[
            ExtensionType::ConfidentialTransferAccount,
            ExtensionType::ConfidentialTransferFeeAmount,
        ],
    )
    .unwrap()];
    ixs.extend(
        ct_ix::configure_account(
            &TOKEN_2022,
            account,
            mint,
            &keys.aes.encrypt(0).into(),
            MAX_PENDING_CREDITS,
            &owner.pubkey(),
            &[],
            // The pubkey validity proof is small, so it goes in the next instruction of the
            // same transaction.
            ProofLocation::InstructionOffset(1.try_into().unwrap(), &proof),
        )
        .unwrap(),
    );
    send(svm, owner, &ixs, &[])?;
    Ok(keys)
}

/// approve_policy = manual: the confidential transfer authority approves each account.
pub fn approve_confidential(
    svm: &mut LiteSVM,
    issuer: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
) -> TransactionResult {
    let ix = ct_ix::approve_account(&TOKEN_2022, account, mint, &issuer.pubkey(), &[]).unwrap();
    send(svm, issuer, &[ix], &[])
}

/// Public balance -> pending confidential balance.
pub fn deposit(
    svm: &mut LiteSVM,
    owner: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
    amount: u64,
) -> TransactionResult {
    let ix = ct_ix::deposit(
        &TOKEN_2022,
        account,
        mint,
        amount,
        DECIMALS,
        &owner.pubkey(),
        &[],
    )
    .unwrap();
    send(svm, owner, &[ix], &[])
}

/// Pending -> available. The program can't add encrypted numbers into the owner's AES
/// ciphertext, so the owner decrypts both, adds them, and sends the new AES ciphertext.
pub fn apply_pending(
    svm: &mut LiteSVM,
    owner: &Keypair,
    account: &Pubkey,
    keys: &ConfidentialKeys,
) -> TransactionResult {
    let (pending, available) = confidential_balances(svm, account, keys);
    let credits = u64::from(confidential_state(svm, account).pending_balance_credit_counter);
    let ix = ct_ix::apply_pending_balance(
        &TOKEN_2022,
        account,
        credits,
        &keys.aes.encrypt(available + pending).into(),
        &owner.pubkey(),
        &[],
    )
    .unwrap();
    send(svm, owner, &[ix], &[])
}

/// Available confidential balance -> public balance. Only the available balance can be
/// withdrawn, so pending credits must be applied first.
pub fn withdraw(
    svm: &mut LiteSVM,
    owner: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
    keys: &ConfidentialKeys,
    amount: u64,
) -> Result<(), String> {
    let available = available_balance(&confidential_state(svm, account), keys);
    withdraw_from_balance(svm, owner, account, mint, keys, available, amount)
}

/// `withdraw`, with the current available balance given instead of decrypted. Exists so a test
/// can play an attacker who doesn't have the owner's keys and guesses the balance.
pub fn withdraw_from_balance(
    svm: &mut LiteSVM,
    owner: &Keypair,
    account: &Pubkey,
    mint: &Pubkey,
    keys: &ConfidentialKeys,
    available: u64,
    amount: u64,
) -> Result<(), String> {
    let state = confidential_state(svm, account);
    let ciphertext: ElGamalCiphertext = state.available_balance.try_into().unwrap();
    let proofs = withdraw_proof_data(&ciphertext, available, amount, &keys.elgamal)
        .map_err(|e| e.to_string())?;

    let equality = verify_proof(
        svm,
        owner,
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &proofs.equality_proof_data,
    )?;
    let range = verify_proof(
        svm,
        owner,
        ProofInstruction::VerifyBatchedRangeProofU64,
        &proofs.range_proof_data,
    )?;
    let ixs = ct_ix::withdraw(
        &TOKEN_2022,
        account,
        mint,
        amount,
        DECIMALS,
        &keys.aes.encrypt(available - amount).into(),
        &owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&equality),
        ProofLocation::ContextStateAccount(&range),
    )
    .unwrap();
    let result = send(svm, owner, &ixs, &[]).map(|_| ()).map_err(log_text);
    close_proofs(svm, owner, &[equality, range]);
    result
}

/// A confidential transfer on a mint with a transfer fee. The amount, the fee and both balances
/// stay encrypted. Five proofs are needed, so each is verified into its own context account first.
pub fn confidential_transfer(
    svm: &mut LiteSVM,
    owner: &Keypair,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    keys: &ConfidentialKeys,
    amount: u64,
) -> Result<(), String> {
    let state = confidential_state(svm, source);
    let available = available_balance(&state, keys);
    let destination_pubkey: ElGamalPubkey = confidential_state(svm, destination)
        .elgamal_pubkey
        .try_into()
        .unwrap();
    let epoch = svm.get_sysvar::<solana_clock::Clock>().epoch;
    let (auditor, withheld_authority, fee) = with_mint(svm, mint, |m| {
        let ct = m.get_extension::<ConfidentialTransferMint>().unwrap();
        let auditor: Option<PodElGamalPubkey> = ct.auditor_elgamal_pubkey.into();
        let ct_fee = m.get_extension::<ConfidentialTransferFeeConfig>().unwrap();
        let fee = *m
            .get_extension::<transfer_fee::TransferFeeConfig>()
            .unwrap()
            .get_epoch_fee(epoch);
        (
            auditor.map(|a| ElGamalPubkey::try_from(a).unwrap()),
            ElGamalPubkey::try_from(ct_fee.withdraw_withheld_authority_elgamal_pubkey).unwrap(),
            fee,
        )
    });

    let proofs = transfer_with_fee_split_proof_data(
        &state.available_balance.try_into().unwrap(),
        &state.decryptable_available_balance.try_into().unwrap(),
        amount,
        &keys.elgamal,
        &keys.aes,
        &destination_pubkey,
        auditor.as_ref(),
        &withheld_authority,
        u16::from(fee.transfer_fee_basis_points),
        u64::from(fee.maximum_fee),
    )
    .map_err(|e| e.to_string())?;

    let validity = &proofs.transfer_amount_ciphertext_validity_proof_data_with_ciphertext;
    let contexts = [
        verify_proof(
            svm,
            owner,
            ProofInstruction::VerifyCiphertextCommitmentEquality,
            &proofs.equality_proof_data,
        )?,
        verify_proof(
            svm,
            owner,
            ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
            &validity.proof_data,
        )?,
        verify_proof(
            svm,
            owner,
            ProofInstruction::VerifyPercentageWithCap,
            &proofs.percentage_with_cap_proof_data,
        )?,
        verify_proof(
            svm,
            owner,
            ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
            &proofs.fee_ciphertext_validity_proof_data,
        )?,
        verify_proof(
            svm,
            owner,
            ProofInstruction::VerifyBatchedRangeProofU256,
            &proofs.range_proof_data,
        )?,
    ];
    let ixs = ct_ix::transfer_with_fee(
        &TOKEN_2022,
        source,
        mint,
        destination,
        &keys.aes.encrypt(available - amount).into(),
        &validity.ciphertext_lo,
        &validity.ciphertext_hi,
        &owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&contexts[0]),
        ProofLocation::ContextStateAccount(&contexts[1]),
        ProofLocation::ContextStateAccount(&contexts[2]),
        ProofLocation::ContextStateAccount(&contexts[3]),
        ProofLocation::ContextStateAccount(&contexts[4]),
    )
    .unwrap();
    let result = send(svm, owner, &ixs, &[]).map(|_| ()).map_err(log_text);
    close_proofs(svm, owner, &contexts);
    result
}

/// Verifies a proof with the ZK ElGamal proof program and stores the result in a new context
/// state account, which the token instruction then reads. Proofs like the range proofs are too
/// big to fit in the same transaction as the token instruction.
fn verify_proof<T, U>(
    svm: &mut LiteSVM,
    payer: &Keypair,
    instruction: ProofInstruction,
    proof: &T,
) -> Result<Pubkey, String>
where
    T: Pod + ZkProofData<U>,
    U: Pod,
{
    let context = Keypair::new();
    let space = size_of::<ProofContextState<U>>();
    let ixs = [
        solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(
            1_400_000,
        ),
        solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &context.pubkey(),
            svm.minimum_balance_for_rent_exemption(space),
            space as u64,
            &zk_elgamal_proof_program::id(),
        ),
        instruction.encode_verify_proof(
            Some(ContextStateInfo {
                context_state_account: &context.pubkey(),
                context_state_authority: &payer.pubkey(),
            }),
            proof,
        ),
    ];
    send(svm, payer, &ixs, &[&context]).map_err(log_text)?;
    Ok(context.pubkey())
}

/// Closes proof context accounts and returns their rent to `payer`.
fn close_proofs(svm: &mut LiteSVM, payer: &Keypair, contexts: &[Pubkey]) {
    let ixs: Vec<_> = contexts
        .iter()
        .map(|context| {
            close_context_state(
                ContextStateInfo {
                    context_state_account: context,
                    context_state_authority: &payer.pubkey(),
                },
                &payer.pubkey(),
            )
        })
        .collect();
    send(svm, payer, &ixs, &[]).unwrap();
}

pub fn log_text(e: litesvm::types::FailedTransactionMetadata) -> String {
    format!("{:?}\n{}", e.err, e.meta.logs.join("\n"))
}
