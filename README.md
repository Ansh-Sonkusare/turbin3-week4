# Turbin3 Q4 2026: Week 4 (Token-2022 and Confidential Transfers)

A remittance stablecoin ("Remit USD", `rUSD`) on Token-2022, written as Rust client code and tested end to end in LiteSVM. Version one has a transfer fee, metadata on the mint, accounts frozen until KYC, and a close authority. Version two, the re-issued mint, adds a seizure authority and confidential transfers. There is also an on-chain agent program for the extension challenge.

| Part | File |
|------|------|
| Client library (mint setup, transfers, KYC, confidential lifecycle) | [`stablecoin/src/lib.rs`](stablecoin/src/lib.rs) |
| Tasks 1-4 tests (7) | [`stablecoin/tests/remittance.rs`](stablecoin/tests/remittance.rs) |
| Tasks 5-6 tests and the written finding (7) | [`stablecoin/tests/regulated.rs`](stablecoin/tests/regulated.rs) |
| Extension: agent program | [`programs/agent/src/lib.rs`](programs/agent/src/lib.rs) |
| Extension tests (3) | [`programs/agent/tests/agent.rs`](programs/agent/tests/agent.rs) |

Assignment checklist:

1. **Mint with four extensions**: `create_mint_instructions` stacks TransferFeeConfig, MetadataPointer (pointing at the mint), DefaultAccountState (frozen) and MintCloseAuthority. The size comes from `ExtensionType::try_calculate_account_len`, and every extension init comes before `InitializeMint2`.
2. **Transfer with the fee**: `transfer` uses `transfer_checked_with_fee`, and the fee comes from `calculate_epoch_fee(current_epoch, amount)` on every call.
3. **StateWithExtensions only**: `with_mint` and `with_account` are the only way the code reads token state.
4. **Unfreeze path**: `approve_kyc` thaws one account. The mint's default state stays frozen.
5. **Re-issued mint**: the same extensions plus PermanentDelegate and ConfidentialTransferMint with `auto_approve_new_accounts = false` (manual approval).
6. **Confidential lifecycle**: ConfigureAccount (owner only) → Deposit → ApplyPendingBalance → confidential Transfer (with fee) → ApplyPendingBalance → Withdraw.
7. **Extension**: an agent program that spends through `Approve`. It keeps working after the user turns on CPI Guard.
8. **Written finding**: [What if a sanctioned user goes confidential first?](#written-finding-what-if-a-sanctioned-user-goes-confidential-first)

## Run it

You need Rust and the Solana platform tools (`cargo-build-sbf`). The agent tests load the compiled program, so build it first:

```bash
(cd programs/agent && cargo-build-sbf)
cargo test --test remittance --test regulated --test agent
```

There is no on-chain program for tasks 1-6. They are client-side work, so they run against the real Token-2022 program (v11) and the ZK ElGamal proof program built into LiteSVM.

![All tests passing](tests-passing.png)

## Tasks 1-4: the remittance mint

### Creating the mint

```
create_account(space = try_calculate_account_len::<Mint>(&[TransferFeeConfig, MetadataPointer,
                                                          DefaultAccountState, MintCloseAuthority]),
               lamports = rent(space + metadata))
initialize_transfer_fee_config(50 bps, max 5 rUSD)
metadata_pointer::initialize(metadata_address = the mint itself)
initialize_default_account_state(Frozen)
initialize_mint_close_authority(issuer)
initialize_mint2(decimals 6, freeze authority = issuer)
token_metadata::initialize("Remit USD", "rUSD", uri)
```

Extensions must be initialized before `InitializeMint2`. The account is already allocated at the full size, and `InitializeMint2` can only read it if the extension entries are already written. `extension_init_after_initialize_mint_fails` moves `InitializeMint2` to the front, and it fails with `InvalidAccountData`.

The token metadata instruction is the exception, and it has to come last. Metadata is variable length, so it is not part of `try_calculate_account_len`. The account is only *funded* for it, and the metadata instruction grows the account after the mint exists, signed by the mint authority.

### Transfers

`transfer` reads the mint through `StateWithExtensions`, gets `TransferFeeConfig`, and calls `calculate_epoch_fee` with the current epoch from the `Clock` sysvar. It passes that fee to `transfer_checked_with_fee`, which fails if the mint would charge something else. This matters because the fee authority can change the rate:

`fee_is_computed_for_the_current_epoch_not_cached` raises the fee from 0.5% to 1%. Token-2022 keeps charging the old rate for two epochs. After the test moves the clock two epochs forward, a client that cached the old fee fails with `Calculated fee does not match expected fee`, and `transfer` charges the new one.

The fee is not paid to anyone right away. It stays in the recipient's account as `withheld_amount`, and the issuer collects it with `harvest_withheld_tokens_to_mint` and `withdraw_withheld_tokens_from_mint`.

### KYC

Every new account starts frozen, even one that a stranger creates for you. `approve_kyc` is a plain `ThawAccount` by the freeze authority on one account. `accounts_start_frozen_until_kyc` checks that:
- a payment to a frozen account fails
- only the freeze authority can thaw
- after one account is thawed, the mint's default state is still Frozen, and the next new account starts frozen

### Closing the mint

`mint_can_be_closed_once_supply_is_zero` goes through decommissioning. Closing fails while supply is not zero. The withheld fees are collected, every holder burns, and then the close authority closes the mint and gets the rent back.

## Tasks 5-6: the re-issued mint

Confidential transfers can't be added to an existing mint, so `MintKind::Regulated` creates a new one with the same extensions plus:

| Extension | Setting |
|-----------|---------|
| PermanentDelegate | the issuer: the seizure authority |
| ConfidentialTransferMint | authority = issuer, `auto_approve_new_accounts = false`, auditor = the issuer's compliance ElGamal key |
| ConfidentialTransferFeeConfig | withheld confidential fees are encrypted to the compliance key |

### Gap 1: fees and confidentiality need a third extension

I did not plan to add ConfidentialTransferFeeConfig. Without it, `InitializeMint2` fails with `Mint or account is initialized to an invalid combination of extensions` (test: `fee_plus_confidential_needs_the_confidential_fee_extension`).

A transfer fee is a percentage of the amount. In a confidential transfer the amount is encrypted, so the program can't calculate the fee. The sender has to encrypt the fee too and prove it is correct (a "percentage with cap" proof), and the fee is withheld encrypted. Someone has to be able to decrypt it, which is what this extension's ElGamal key is for. So a confidential transfer on this mint needs five proofs instead of three.

### The confidential lifecycle

| Step | Who | What happens |
|------|-----|--------------|
| Create ATA | anyone | Same as before. The account has no confidential extension yet. |
| ConfigureAccount | **owner only** | Reallocates the account for the confidential extensions and registers the owner's ElGamal public key, with a proof that the owner knows the secret key. A stranger can't do this. |
| ApproveAccount | issuer | Required because approval is manual. Deposits fail with "not approved" before this. |
| Deposit | owner | Public balance → *pending* confidential balance. |
| ApplyPendingBalance | owner | Pending → *available*. Only the available balance can be spent. |
| Transfer | owner | Five proofs, each verified into its own context account (see below). The recipient gets `amount - fee` in their pending balance. |
| Withdraw | owner | Available → public balance. Needs an equality proof and a range proof. |

`full_confidential_lifecycle` runs all of it and decrypts the balances at each step. Withdrawing before `ApplyPendingBalance` fails, because the money is still pending. The test also checks that the issuer's compliance key decrypts the withheld fee to exactly 0.5% of the amount.

**Why pending and available are separate.** If incoming transfers changed the available balance directly, a sender's proof (made against the balance they saw) could be invalidated by someone sending them money in the same slot. Incoming money waits in pending until the owner applies it.

**Why ApplyPendingBalance needs the owner.** The account stores the balance twice: as an ElGamal ciphertext (the program can add to it) and as an AES ciphertext (fast for the owner to decrypt). The program can't update the AES copy, so the owner decrypts pending + available, adds them, and sends the new AES ciphertext.

**Why proofs go in separate accounts.** A range proof alone is too big to fit in one transaction with the token instruction. `verify_proof` sends each proof to the ZK ElGamal proof program, which stores "this was verified" in a context account. The token instruction then points at those accounts, and they are closed afterwards to get the rent back.

### Seizure

`permanent_delegate_seizes_a_public_balance`: the issuer signs a `transfer_checked_with_fee` from the sanctioned user's account. The user does not sign.

`freezing_blocks_seizure_too`: a frozen account is frozen for the permanent delegate as well. So the issuer must seize before freezing (or thaw, seize, and freeze again in one transaction).

## Written finding: what if a sanctioned user goes confidential first?

**The issuer can freeze the money, but can't seize it.** `shielded_balance_is_out_of_reach_of_the_permanent_delegate` shows each step:

1. The user deposits and applies everything, so the public balance is 0 and the confidential balance is 100.
2. The permanent delegate tries to seize and fails with `insufficient funds`. Its power covers the public `amount` field only. The encrypted balance is not a number the program can subtract from.
3. The issuer's keys can't decrypt the balance. Even if the issuer knows the amount (for example, from auditing the transfers that funded the account), it can't move the money. Every confidential debit needs proofs about the account's ciphertext, and those proofs need the owner's ElGamal secret key. With the wrong key, proof generation fails before anything is sent.
4. Even with the owner's keys stolen, a confidential Withdraw signed by the issuer fails with `owner does not match`. Confidential instructions only accept the account owner. The permanent delegate has no power there.
5. What does work is **freezing**. A confidential withdraw or transfer from a frozen account fails with `Account is frozen`, so the money is locked where it is.

**The gap:** the permanent delegate's power over an account stops at the line between public and encrypted balances. The auditor key gives *visibility* (amounts and fees can be decrypted) but not *control*. A sanctioned user who shields their balance before the delegate acts can't be seized from. The issuer can only freeze them indefinitely, which is not the same as recovering the funds a regulator may require.

**How to close it:**
- **Act first.** Freeze at the moment of designation, then seize the public balance. Anything already shielded stays frozen.
- **Use manual approval as a gate.** With `auto_approve_new_accounts = false`, only accounts that passed KYC can enter the confidential system at all. That limits who can do this, but not when.
- **Accept the limit and design around it.** Under the current Token-2022 design, seizing encrypted balances is impossible. An issuer that must be able to seize everything has to choose between confidentiality and full seizure. Possible designs are a regulator-held key escrow for the ElGamal secret, or not allowing large balances to stay confidential for long. Both weaken the privacy that users asked for.

## Extension: an agent with delegated authority

[`programs/agent`](programs/agent/src/lib.rs) is a small payment agent. The user creates a **mandate**: a PDA that records the source account, a single allowed destination, and a maximum per payment. The user then `Approve`s the mandate PDA as delegate for a total allowance. After that, anyone (a keeper bot, for example) can call `pay`, and the program signs the transfer as the delegate with the PDA's seeds. The user does not sign.

`delegated_path_still_works_after_cpi_guard` pays once, then the user reallocates their account for CpiGuard and turns it on, and the same `pay` instruction still works. `cpi_guard_blocks_the_owner_signed_cpi` shows what CPI Guard does block: `pay_as_owner`, where the program moves tokens using the *owner's* signature inside a CPI, fails with `CPI Guard`.

CPI Guard protects against a program you call misusing your signature, for example a malicious "claim airdrop" program that transfers your tokens while you signed for something else. A delegate approval is a decision you made earlier, outside any CPI, with a fixed allowance. So the guard lets it through. This makes delegation the safe pattern for automation.

`agent_stays_inside_the_mandate_and_the_allowance`: payments above the limit, to another destination, or beyond the approved total fail, and `Revoke` stops the agent.

## What I learned

**Confidential transfers depend on exact crate versions.** My first proofs, made with `solana-zk-sdk` 4.0, were rejected with `proof verification failed: SigmaProof(PubkeyValidity, AlgebraicRelation)`. LiteSVM's proof program is built on zk-sdk 7. The 4.0 proofs did not match what that verifier expects (most likely because the Fiat-Shamir transcript changed between versions), so a correct proof still failed verification. After I moved to `spl-token-2022-interface` 4.0 and proof generation 0.7 (zk-sdk 8), everything verified.

**`TokenMetadata::tlv_size_of()` over-counts by 8 bytes.** It counts the generic TLV header (8-byte discriminator + 4-byte length), but Token-2022 entries use a 4-byte header (2-byte type + 2-byte length). It only funds a little extra rent, but my exact-size test caught it.

**The key derivation changed.** zk-sdk 8 derives one ElGamal keypair and one AES key per wallet, from a signature over a fixed message, so every Token-2022 client derives the same keys. Older code derived keys per token account.

**Freezing affects the permanent delegate too.** I expected the delegate to work on frozen accounts. It doesn't, so the order of operations in a seizure matters.

## Where this applies

- **Stablecoins and RWA tokens**: transfer fees are protocol revenue, a frozen default state plus thaw implements KYC, and the permanent delegate implements court-ordered recovery. All of it is enforced by the token program, not by an off-chain list.
- **Payroll and B2B payments**: confidential transfers hide salaries and invoice amounts from the public, while the auditor key keeps them visible to compliance.
- **Subscriptions and automation**: the mandate + delegate pattern lets a keeper pay on the user's behalf within limits the user set, and it still works on accounts protected by CPI Guard.
