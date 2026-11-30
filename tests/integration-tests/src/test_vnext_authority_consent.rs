use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_nonce::{state::State as NonceState, versions::Versions as NonceVersions};
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_system_interface::instruction::{advance_nonce_account, create_nonce_account};
use solana_transaction::Transaction;
use spl_token_2022_interface::state::Account as TokenAccount;

use crate::{
    tests::{
        asserts::TransactionResultExt,
        constants::{MINT_DECIMALS, PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID},
        utils::{build_and_send_transaction, fetch_account, init_ata, init_aux_token_account, init_mint, setup},
    },
    AuthorityConsentRegistry, SubscriptionsError, VNextSubscriptionAuthority, AUTHORITY_REGISTRY_ACTIVE,
    AUTHORITY_REGISTRY_REVOKED,
};

fn create_initialized_nonce_account(
    litesvm: &mut litesvm::LiteSVM,
    payer: &Keypair,
    nonce_authority: &Keypair,
) -> Pubkey {
    let nonce_account = Keypair::new();
    let nonce_lamports = litesvm.minimum_balance_for_rent_exemption(NonceState::size());
    let create_instructions =
        create_nonce_account(&payer.pubkey(), &nonce_account.pubkey(), &nonce_authority.pubkey(), nonce_lamports);
    let create_transaction = Transaction::new(
        &[payer, &nonce_account],
        Message::new(&create_instructions, Some(&payer.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(create_transaction).assert_ok();

    let account = litesvm.get_account(&nonce_account.pubkey()).unwrap();
    assert_eq!(account.owner, SYSTEM_PROGRAM_ID);
    let versions: NonceVersions = bincode::deserialize(&account.data).unwrap();
    match versions.state() {
        NonceState::Initialized(data) => assert_eq!(data.authority, nonce_authority.pubkey()),
        NonceState::Uninitialized => panic!("System Program did not initialize the nonce account"),
    }

    nonce_account.pubkey()
}

fn read_initialized_nonce_hash(litesvm: &litesvm::LiteSVM, nonce_account: &Pubkey) -> Hash {
    let account = litesvm.get_account(nonce_account).unwrap();
    assert_eq!(account.owner, SYSTEM_PROGRAM_ID);
    let versions: NonceVersions = bincode::deserialize(&account.data).unwrap();
    match versions.state() {
        NonceState::Initialized(data) => data.blockhash(),
        NonceState::Uninitialized => panic!("Durable nonce account is not initialized"),
    }
}

fn sign_durable_nonce_authorization(
    subscriber: &Keypair,
    nonce_authority: &Keypair,
    nonce_account: &Pubkey,
    nonce_hash: Hash,
    authorize: &Instruction,
) -> Transaction {
    let instructions = [advance_nonce_account(nonce_account, &nonce_authority.pubkey()), authorize.clone()];
    assert_eq!(instructions[0].program_id, SYSTEM_PROGRAM_ID);
    Transaction::new(
        &[subscriber, nonce_authority],
        Message::new(&instructions, Some(&subscriber.pubkey())),
        nonce_hash,
    )
}

fn to_address(key: &Pubkey) -> pinocchio::Address {
    pinocchio::Address::from(key.to_bytes())
}

fn to_pubkey(address: pinocchio::Address) -> Pubkey {
    Pubkey::new_from_array(address.to_bytes())
}

fn derive_vnext_accounts(subscriber: &Pubkey, mint: &Pubkey, source: &Pubkey) -> (Pubkey, Pubkey) {
    let subscriber = to_address(subscriber);
    let mint = to_address(mint);
    let source = to_address(source);

    let registry = AuthorityConsentRegistry::find_pda(&subscriber, &mint, &source).0;
    let authority = VNextSubscriptionAuthority::find_pda(&subscriber, &mint, &source).0;

    (to_pubkey(registry), to_pubkey(authority))
}

fn authority_action_data(
    discriminator: u8,
    expected_generation: u64,
    expected_nonce: u64,
    not_after_ts: i64,
) -> Vec<u8> {
    [
        vec![discriminator],
        expected_generation.to_le_bytes().to_vec(),
        expected_nonce.to_le_bytes().to_vec(),
        not_after_ts.to_le_bytes().to_vec(),
    ]
    .concat()
}

fn authorize_ix(
    subscriber: &Pubkey,
    registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    expected_generation: u64,
    expected_nonce: u64,
    not_after_ts: i64,
) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*subscriber, true),
            AccountMeta::new(registry, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
        ],
        data: authority_action_data(18, expected_generation, expected_nonce, not_after_ts),
    }
}

fn revoke_ix(
    subscriber: &Pubkey,
    registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    expected_generation: u64,
    expected_nonce: u64,
    not_after_ts: i64,
) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*subscriber, true),
            AccountMeta::new(registry, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
        ],
        data: authority_action_data(19, expected_generation, expected_nonce, not_after_ts),
    }
}

#[test]
fn vnext_authorize_and_revoke_preserve_persistent_generation() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);
    let deadline = crate::tests::utils::current_ts() + 3_600;

    let authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let registry_account = litesvm.get_account(&registry).unwrap();
    let registry_state = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry_state.authority_generation;
    let authorize_nonce = registry_state.authorize_nonce;
    let status = registry_state.status;
    assert_eq!(generation, 1);
    assert_eq!(authorize_nonce, 1);
    assert_eq!(status, AUTHORITY_REGISTRY_ACTIVE);

    let authority_account = litesvm.get_account(&authority).unwrap();
    let authority_state = VNextSubscriptionAuthority::load(&authority_account.data).unwrap();
    let authority_generation = authority_state.authority_generation;
    let authority_source = authority_state.source_token_account;
    assert_eq!(authority_generation, 1);
    assert_eq!(authority_source.to_bytes(), source.to_bytes());

    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_state.delegate.is_some());
    assert_eq!(source_state.delegate.unwrap(), authority);
    assert_eq!(source_state.delegated_amount, u64::MAX);

    let revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &revoke).assert_ok();

    let registry_account = litesvm.get_account(&registry).unwrap();
    let registry_state = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry_state.authority_generation;
    let revoke_nonce = registry_state.revoke_nonce;
    let status = registry_state.status;
    assert_eq!(generation, 2);
    assert_eq!(revoke_nonce, 1);
    assert_eq!(status, AUTHORITY_REGISTRY_REVOKED);

    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_state.delegate.is_none());
    assert_eq!(source_state.delegated_amount, 0);
    assert!(litesvm.get_account(&authority).is_none());

    // Reauthorization is an explicit new VNext consent, consuming the next
    // authorization nonce and a fresh generation on the same dedicated source.
    let reauthorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        2,
        1,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &reauthorize).assert_ok();

    let registry_account = litesvm.get_account(&registry).unwrap();
    let registry_state = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry_state.authority_generation;
    let authorize_nonce = registry_state.authorize_nonce;
    let status = registry_state.status;
    assert_eq!(generation, 3);
    assert_eq!(authorize_nonce, 2);
    assert_eq!(status, AUTHORITY_REGISTRY_ACTIVE);

    let authority_account = litesvm.get_account(&authority).unwrap();
    let authority_state = VNextSubscriptionAuthority::load(&authority_account.data).unwrap();
    let authority_generation = authority_state.authority_generation;
    assert_eq!(authority_generation, 3);
    let source_after_reauthorize = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_after_reauthorize.delegate, Some(authority).into());
    assert_eq!(source_after_reauthorize.delegated_amount, u64::MAX);
}

#[test]
fn vnext_revoke_tombstone_preempts_unsubmitted_authorization() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);

    // Keep a real customer-signed authorization transaction pending while the
    // revoke tombstone is submitted with the same still-valid recent blockhash.
    let stale_authorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        0,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    let stale_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_authorize), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );

    let revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    let revoke_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&revoke), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(revoke_signed).assert_ok();

    let registry_account = litesvm.get_account(&registry).unwrap();
    let registry_state = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry_state.authority_generation;
    let status = registry_state.status;
    assert_eq!(generation, 2);
    assert_eq!(status, AUTHORITY_REGISTRY_REVOKED);
    assert!(litesvm.get_account(&authority).is_none());

    // The exact transaction signed before revoke is still submitted after
    // invalidation. It must fail on the persistent generation tombstone.
    litesvm.send_transaction(stale_signed).assert_err(SubscriptionsError::StaleAuthorityGeneration);

    // Re-sign the same stale instruction with a fresh recent blockhash. This
    // rules out blockhash expiry as the reason the replay is rejected.
    litesvm.expire_blockhash();
    let replay_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_authorize), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replay_signed).assert_err(SubscriptionsError::StaleAuthorityGeneration);

    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_state.delegate.is_none());
    assert!(litesvm.get_account(&authority).is_none());
}

#[test]
fn vnext_authorize_rejects_a_signed_action_after_its_onchain_deadline() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);

    let deadline = crate::tests::utils::current_ts() + 60;
    let authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);
    let signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&authorize), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );

    // Move only the on-chain Unix clock. The recent blockhash/slot remains
    // valid, so the Program deadline—not transaction expiry—must reject it.
    let original_slot = litesvm.get_sysvar::<solana_clock::Clock>().slot;
    crate::tests::utils::set_clock(litesvm, deadline + 1);
    assert_eq!(litesvm.get_sysvar::<solana_clock::Clock>().slot, original_slot);

    litesvm.send_transaction(signed).assert_err(SubscriptionsError::AuthorityActionExpired);

    assert!(litesvm.get_account(&registry).is_none());
    assert!(litesvm.get_account(&authority).is_none());
    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_state.amount, 1_000_000);
    assert!(source_state.delegate.is_none());
}

#[test]
fn vnext_authorize_rejects_ata_source_account() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let ata = init_ata(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &ata);

    let authorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        ata,
        0,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize)
        .assert_err(SubscriptionsError::NonAssociatedSourceAccountRequired);

    let revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        ata,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &revoke)
        .assert_err(SubscriptionsError::NonAssociatedSourceAccountRequired);
}

#[test]
fn vnext_authority_consent_is_bound_to_exact_non_ata_source_account() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source_a = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let source_b = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    assert_ne!(source_a, source_b);

    let (registry_a, authority_a) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source_a);
    let (registry_b, authority_b) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source_b);
    assert_ne!(registry_a, registry_b);
    assert_ne!(authority_a, authority_b);

    let deadline = crate::tests::utils::current_ts() + 3_600;
    let authorize_a = authorize_ix(&subscriber.pubkey(), registry_a, authority_a, mint, source_a, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize_a).assert_ok();

    let source_a_state = fetch_account::<TokenAccount>(litesvm, &source_a);
    assert_eq!(source_a_state.delegate.unwrap(), authority_a);
    assert_eq!(source_a_state.delegated_amount, u64::MAX);
    assert!(litesvm.get_account(&registry_b).is_none());
    assert!(litesvm.get_account(&authority_b).is_none());

    // A Registry for source B cannot be paired with source A's Authority.
    let cross_bound_authorize =
        authorize_ix(&subscriber.pubkey(), registry_b, authority_a, mint, source_b, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &cross_bound_authorize)
        .assert_err(SubscriptionsError::VNextAuthorityInvalidPda);

    // Source A's Registry cannot be replayed against source B, including for revoke.
    let substituted_authorize =
        authorize_ix(&subscriber.pubkey(), registry_a, authority_a, mint, source_b, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &substituted_authorize)
        .assert_err(SubscriptionsError::AuthorityConsentRegistryInvalidPda);

    let substituted_revoke = revoke_ix(&subscriber.pubkey(), registry_a, authority_a, mint, source_b, 1, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &substituted_revoke)
        .assert_err(SubscriptionsError::AuthorityConsentRegistryInvalidPda);

    let source_b_state = fetch_account::<TokenAccount>(litesvm, &source_b);
    assert!(source_b_state.delegate.is_none());
    assert_eq!(source_b_state.amount, 1_000_000);
    assert!(litesvm.get_account(&registry_b).is_none());
    assert!(litesvm.get_account(&authority_b).is_none());

    // The second source can be authorized independently; revoking A must not
    // revoke B because the persistent consent lineage is tuple-bound.
    let authorize_b = authorize_ix(&subscriber.pubkey(), registry_b, authority_b, mint, source_b, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize_b).assert_ok();

    let revoke_a = revoke_ix(
        &subscriber.pubkey(),
        registry_a,
        authority_a,
        mint,
        source_a,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &revoke_a).assert_ok();

    let source_a_after_revoke = fetch_account::<TokenAccount>(litesvm, &source_a);
    let source_b_after_revoke = fetch_account::<TokenAccount>(litesvm, &source_b);
    assert!(source_a_after_revoke.delegate.is_none());
    assert_eq!(source_a_after_revoke.delegated_amount, 0);
    assert_eq!(source_b_after_revoke.delegate.unwrap(), authority_b);
    assert_eq!(source_b_after_revoke.delegated_amount, u64::MAX);

    let registry_a_account = litesvm.get_account(&registry_a).unwrap();
    let registry_b_account = litesvm.get_account(&registry_b).unwrap();
    let registry_a_state = AuthorityConsentRegistry::load(&registry_a_account.data).unwrap();
    let registry_b_state = AuthorityConsentRegistry::load(&registry_b_account.data).unwrap();
    let registry_a_generation = registry_a_state.authority_generation;
    let registry_a_status = registry_a_state.status;
    let registry_b_generation = registry_b_state.authority_generation;
    let registry_b_status = registry_b_state.status;
    assert_eq!(registry_a_generation, 2);
    assert_eq!(registry_a_status, AUTHORITY_REGISTRY_REVOKED);
    assert_eq!(registry_b_generation, 1);
    assert_eq!(registry_b_status, AUTHORITY_REGISTRY_ACTIVE);
}

#[test]
fn vnext_authority_consent_rejects_multiple_remaining_accounts_atomically() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);
    let extra_a = crate::tests::utils::init_wallet(litesvm, 1_000_000);
    let extra_b = crate::tests::utils::init_wallet(litesvm, 1_000_000);
    let deadline = crate::tests::utils::current_ts() + 3_600;

    // More than one trailing account must be rejected before Registry,
    // Authority, or token-delegate state is initialized.
    let mut malformed_authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);
    malformed_authorize.accounts.push(AccountMeta::new_readonly(extra_a.pubkey(), false));
    malformed_authorize.accounts.push(AccountMeta::new_readonly(extra_b.pubkey(), false));
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &malformed_authorize)
        .assert_err(SubscriptionsError::InvalidInstructionData);

    assert!(litesvm.get_account(&registry).is_none());
    assert!(litesvm.get_account(&authority).is_none());
    let source_after_failed_authorize = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_after_failed_authorize.delegate.is_none());
    assert_eq!(source_after_failed_authorize.amount, 1_000_000);

    // A malformed Revoke must not advance the Registry or remove an existing
    // delegate. The same exact one-account tail policy applies to both paths.
    let authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let mut malformed_revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    malformed_revoke.accounts.push(AccountMeta::new_readonly(extra_a.pubkey(), false));
    malformed_revoke.accounts.push(AccountMeta::new_readonly(extra_b.pubkey(), false));
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &malformed_revoke)
        .assert_err(SubscriptionsError::InvalidInstructionData);

    let registry_account = litesvm.get_account(&registry).unwrap();
    let registry_state = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry_state.authority_generation;
    let authorize_nonce = registry_state.authorize_nonce;
    let revoke_nonce = registry_state.revoke_nonce;
    let status = registry_state.status;
    assert_eq!(generation, 1);
    assert_eq!(authorize_nonce, 1);
    assert_eq!(revoke_nonce, 0);
    assert_eq!(status, AUTHORITY_REGISTRY_ACTIVE);

    assert!(litesvm.get_account(&authority).is_some());
    let source_after_failed_revoke = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_after_failed_revoke.delegate.unwrap(), authority);
    assert_eq!(source_after_failed_revoke.delegated_amount, u64::MAX);
}

#[test]
fn vnext_durable_nonce_authorization_is_rejected_after_generation_invalidation() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);

    let nonce_authority = Keypair::new();
    let nonce_account = create_initialized_nonce_account(litesvm, subscriber, &nonce_authority);
    let original_nonce_hash = read_initialized_nonce_hash(litesvm, &nonce_account);
    let deadline = crate::tests::utils::current_ts() + 3_600;
    let authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);

    // Retain both a regular-blockhash transaction and a genuine durable-nonce
    // transaction before the subscriber invalidates the Authority generation.
    let recent_blockhash_transaction = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&authorize), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    let durable_nonce_transaction =
        sign_durable_nonce_authorization(subscriber, &nonce_authority, &nonce_account, original_nonce_hash, &authorize);
    let durable_nonce_replay = durable_nonce_transaction.clone();

    let revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &revoke).assert_ok();

    let revoked_registry_account = litesvm.get_account(&registry).unwrap();
    let revoked_registry = AuthorityConsentRegistry::load(&revoked_registry_account.data).unwrap();
    let revoked_generation = revoked_registry.authority_generation;
    let revoked_status = revoked_registry.status;
    assert_eq!(revoked_generation, 2);
    assert_eq!(revoked_status, AUTHORITY_REGISTRY_REVOKED);
    assert!(litesvm.get_account(&authority).is_none());

    // Expire the ordinary recent blockhash explicitly. LiteSVM's Revoke
    // helper also rotates it, but this explicit call makes the test's premise
    // independent of helper side effects. The action deadline remains valid.
    litesvm.expire_blockhash();
    assert!(litesvm.get_sysvar::<solana_clock::Clock>().unix_timestamp < deadline);
    assert!(
        litesvm.send_transaction(recent_blockhash_transaction).is_err(),
        "a regular recent-blockhash transaction must expire after the slot window"
    );
    assert_eq!(read_initialized_nonce_hash(litesvm, &nonce_account), original_nonce_hash);

    // The nonce transaction passes runtime nonce validation and reaches the
    // VNext instruction, which must reject its stale expected generation.
    litesvm.send_transaction(durable_nonce_transaction).assert_err_at(1, SubscriptionsError::StaleAuthorityGeneration);

    // LiteSVM 0.12.0 records included failed signatures but does not sync
    // post_accounts after an instruction error. Therefore its nonce account
    // remains unchanged here; real-validator failure semantics require a
    // separate validator/Devnet proof and are not inferred from this harness.
    let nonce_hash_after_failure = read_initialized_nonce_hash(litesvm, &nonce_account);
    assert_eq!(nonce_hash_after_failure, original_nonce_hash);

    // LiteSVM rejects this identical signature through transaction history;
    // this is not evidence that the nonce account was consumed.
    assert!(litesvm.send_transaction(durable_nonce_replay).is_err());
    assert_eq!(read_initialized_nonce_hash(litesvm, &nonce_account), nonce_hash_after_failure);

    let final_registry_account = litesvm.get_account(&registry).unwrap();
    let final_registry = AuthorityConsentRegistry::load(&final_registry_account.data).unwrap();
    let final_generation = final_registry.authority_generation;
    let final_status = final_registry.status;
    assert_eq!(final_generation, 2);
    assert_eq!(final_status, AUTHORITY_REGISTRY_REVOKED);
    assert!(litesvm.get_account(&authority).is_none());
    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_state.delegate.is_none());
    assert_eq!(source_state.delegated_amount, 0);
    assert_eq!(source_state.amount, 1_000_000);
}

#[test]
fn vnext_durable_nonce_authorization_is_rejected_after_onchain_deadline() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);

    let nonce_authority = Keypair::new();
    let nonce_account = create_initialized_nonce_account(litesvm, subscriber, &nonce_authority);
    let original_nonce_hash = read_initialized_nonce_hash(litesvm, &nonce_account);
    let deadline = crate::tests::utils::current_ts() + 3_600;
    let authorize = authorize_ix(&subscriber.pubkey(), registry, authority, mint, source, 0, 0, deadline);
    let durable_nonce_transaction =
        sign_durable_nonce_authorization(subscriber, &nonce_authority, &nonce_account, original_nonce_hash, &authorize);
    let durable_nonce_replay = durable_nonce_transaction.clone();

    // Expire the ordinary recent blockhash and advance only the on-chain
    // action clock. The stored nonce must still reach the Program, which
    // enforces its original deadline independently of transaction freshness.
    litesvm.expire_blockhash();
    crate::tests::utils::set_clock(litesvm, deadline + 1);
    assert!(litesvm.get_sysvar::<solana_clock::Clock>().unix_timestamp > deadline);

    litesvm.send_transaction(durable_nonce_transaction).assert_err_at(1, SubscriptionsError::AuthorityActionExpired);

    // LiteSVM 0.12.0 records included failed signatures but does not sync
    // post_accounts after an instruction error. Therefore its nonce account
    // remains unchanged here; real-validator failure semantics require a
    // separate validator/Devnet proof and are not inferred from this harness.
    let nonce_hash_after_failure = read_initialized_nonce_hash(litesvm, &nonce_account);
    assert_eq!(nonce_hash_after_failure, original_nonce_hash);

    // LiteSVM rejects this identical signature through transaction history;
    // this is not evidence that the nonce account was consumed.
    assert!(litesvm.send_transaction(durable_nonce_replay).is_err());
    assert_eq!(read_initialized_nonce_hash(litesvm, &nonce_account), nonce_hash_after_failure);

    assert!(litesvm.get_account(&registry).is_none());
    assert!(litesvm.get_account(&authority).is_none());
    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert!(source_state.delegate.is_none());
    assert_eq!(source_state.delegated_amount, 0);
    assert_eq!(source_state.amount, 1_000_000);
}

#[test]
fn vnext_durable_nonce_advance_persists_on_success_and_rejects_replay() {
    let (litesvm, subscriber) = &mut setup();
    let nonce_authority = Keypair::new();
    let nonce_account = create_initialized_nonce_account(litesvm, subscriber, &nonce_authority);
    let original_nonce_hash = read_initialized_nonce_hash(litesvm, &nonce_account);

    let advance = advance_nonce_account(&nonce_account, &nonce_authority.pubkey());
    let transaction = Transaction::new(
        &[&*subscriber, &nonce_authority],
        Message::new(std::slice::from_ref(&advance), Some(&subscriber.pubkey())),
        original_nonce_hash,
    );
    let replay = transaction.clone();

    // Expiring the ordinary blockhash must not invalidate a transaction
    // whose message is backed by the current on-chain nonce value.
    litesvm.expire_blockhash();
    litesvm.send_transaction(transaction).assert_ok();

    let advanced_nonce_hash = read_initialized_nonce_hash(litesvm, &nonce_account);
    assert_ne!(advanced_nonce_hash, original_nonce_hash);

    // After a successful advance, the old nonce value is no longer valid.
    assert!(litesvm.send_transaction(replay).is_err());
    assert_eq!(read_initialized_nonce_hash(litesvm, &nonce_account), advanced_nonce_hash);
}

#[test]
fn vnext_delayed_revoke_cannot_revoke_a_newer_authority_generation() {
    let (litesvm, subscriber) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);

    let nonce_authority = Keypair::new();
    let nonce_account = create_initialized_nonce_account(litesvm, subscriber, &nonce_authority);
    let original_nonce_hash = read_initialized_nonce_hash(litesvm, &nonce_account);

    // Establish generation 1, then retain a customer-signed durable-nonce
    // Revoke for exactly that generation and action nonce without submitting it.
    let authorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        0,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let delayed_revoke_ix = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        crate::tests::utils::current_ts() + 3_600,
    );
    let delayed_revoke = sign_durable_nonce_authorization(
        subscriber,
        &nonce_authority,
        &nonce_account,
        original_nonce_hash,
        &delayed_revoke_ix,
    );

    // A different, current customer-signed Revoke wins first. Reauthorization
    // then establishes generation 3 and a live delegate at the same PDA.
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &delayed_revoke_ix).assert_ok();
    let reauthorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        2,
        1,
        crate::tests::utils::current_ts() + 3_600,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &reauthorize).assert_ok();

    let registry_before_stale_revoke = litesvm.get_account(&registry).unwrap();
    let state_before_stale_revoke = AuthorityConsentRegistry::load(&registry_before_stale_revoke.data).unwrap();
    let generation_before_stale_revoke = state_before_stale_revoke.authority_generation;
    let authorize_nonce_before_stale_revoke = state_before_stale_revoke.authorize_nonce;
    let revoke_nonce_before_stale_revoke = state_before_stale_revoke.revoke_nonce;
    let status_before_stale_revoke = state_before_stale_revoke.status;
    assert_eq!(generation_before_stale_revoke, 3);
    assert_eq!(authorize_nonce_before_stale_revoke, 2);
    assert_eq!(revoke_nonce_before_stale_revoke, 1);
    assert_eq!(status_before_stale_revoke, AUTHORITY_REGISTRY_ACTIVE);

    let authority_before_stale_revoke = litesvm.get_account(&authority).unwrap();
    let authority_state = VNextSubscriptionAuthority::load(&authority_before_stale_revoke.data).unwrap();
    let authority_generation_before_stale_revoke = authority_state.authority_generation;
    assert_eq!(authority_generation_before_stale_revoke, 3);
    let source_before_stale_revoke = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_before_stale_revoke.delegate, Some(authority).into());
    assert_eq!(source_before_stale_revoke.delegated_amount, u64::MAX);
    let balance_before_stale_revoke = source_before_stale_revoke.amount;

    // The retained transaction still has a valid on-chain durable nonce and
    // deadline. Its expected generation is stale, so the Program must reject it
    // before any Registry, Authority-close or token-delegate side effect.
    litesvm.send_transaction(delayed_revoke).assert_err_at(1, SubscriptionsError::VNextAuthorityIdentityMismatch);

    let registry_after_stale_revoke = litesvm.get_account(&registry).unwrap();
    let state_after_stale_revoke = AuthorityConsentRegistry::load(&registry_after_stale_revoke.data).unwrap();
    let generation_after_stale_revoke = state_after_stale_revoke.authority_generation;
    let authorize_nonce_after_stale_revoke = state_after_stale_revoke.authorize_nonce;
    let revoke_nonce_after_stale_revoke = state_after_stale_revoke.revoke_nonce;
    let status_after_stale_revoke = state_after_stale_revoke.status;
    assert_eq!(generation_after_stale_revoke, 3);
    assert_eq!(authorize_nonce_after_stale_revoke, 2);
    assert_eq!(revoke_nonce_after_stale_revoke, 1);
    assert_eq!(status_after_stale_revoke, AUTHORITY_REGISTRY_ACTIVE);
    assert!(litesvm.get_account(&authority).is_some());
    let authority_after_stale_revoke = litesvm.get_account(&authority).unwrap();
    let authority_state = VNextSubscriptionAuthority::load(&authority_after_stale_revoke.data).unwrap();
    let authority_generation_after_stale_revoke = authority_state.authority_generation;
    assert_eq!(authority_generation_after_stale_revoke, 3);
    let source_after_stale_revoke = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_after_stale_revoke.delegate, Some(authority).into());
    assert_eq!(source_after_stale_revoke.delegated_amount, u64::MAX);
    assert_eq!(source_after_stale_revoke.amount, balance_before_stale_revoke);
}

#[test]
fn vnext_revoke_rejects_subscriber_mint_authority_and_token_program_substitution_atomically() {
    let (litesvm, subscriber) = &mut setup();
    let wrong_subscriber = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let wrong_mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let wrong_source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 500_000);
    let (registry, authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &source);
    let (_, wrong_source_authority) = derive_vnext_accounts(&subscriber.pubkey(), &mint, &wrong_source);
    let deadline = current_ts() + 3_600;

    let authorize = authorize_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        0,
        0,
        deadline,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let registry_before = litesvm.get_account(&registry).unwrap();
    let authority_before = litesvm.get_account(&authority).unwrap();
    let source_before = litesvm.get_account(&source).unwrap();
    let source_state_before = crate::tests::utils::fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_state_before.delegate, Some(authority).into());
    assert_eq!(source_state_before.delegated_amount, u64::MAX);

    // A different valid mint or signer cannot borrow the consent lineage PDA.
    let wrong_mint_revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        authority,
        wrong_mint,
        source,
        1,
        0,
        deadline,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &wrong_mint_revoke)
        .assert_err(SubscriptionsError::AuthorityConsentRegistryInvalidPda);

    let wrong_subscriber_revoke = revoke_ix(
        &wrong_subscriber.pubkey(),
        registry,
        authority,
        mint,
        source,
        1,
        0,
        deadline,
    );
    build_and_send_transaction(litesvm, &[&wrong_subscriber], &wrong_subscriber.pubkey(), &wrong_subscriber_revoke)
        .assert_err(SubscriptionsError::AuthorityConsentRegistryInvalidPda);

    // A valid Authority PDA for another source account is not interchangeable
    // with the Authority recorded in this Registry.
    let wrong_authority_revoke = revoke_ix(
        &subscriber.pubkey(),
        registry,
        wrong_source_authority,
        mint,
        source,
        1,
        0,
        deadline,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &wrong_authority_revoke)
        .assert_err(SubscriptionsError::VNextAuthorityInvalidPda);

    // A mint owned by SPL Token cannot be processed as though Token-2022 owned
    // it. The runtime owner check must fail before any Registry/delegate write.
    let wrong_token_program_revoke = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(subscriber.pubkey(), true),
            AccountMeta::new(registry, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(TOKEN_2022_PROGRAM_ID, false),
        ],
        data: authority_action_data(19, 1, 0, deadline),
    };
    assert!(
        build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &wrong_token_program_revoke).is_err(),
        "a Token Program substitution must fail"
    );

    let registry_after = litesvm.get_account(&registry).unwrap();
    let authority_after = litesvm.get_account(&authority).unwrap();
    let source_after = litesvm.get_account(&source).unwrap();
    assert_eq!(registry_after.data, registry_before.data, "failed revoke changed Registry bytes");
    assert_eq!(registry_after.lamports, registry_before.lamports, "failed revoke changed Registry rent");
    assert_eq!(authority_after.data, authority_before.data, "failed revoke changed Authority bytes");
    assert_eq!(authority_after.lamports, authority_before.lamports, "failed revoke changed Authority rent");
    assert_eq!(source_after.data, source_before.data, "failed revoke changed source token bytes");
    assert_eq!(source_after.lamports, source_before.lamports, "failed revoke changed source token rent");

    let source_state_after = crate::tests::utils::fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_state_after.amount, source_state_before.amount);
    assert_eq!(source_state_after.delegate, Some(authority).into());
    assert_eq!(source_state_after.delegated_amount, u64::MAX);
    let wrong_source_state = crate::tests::utils::fetch_account::<TokenAccount>(litesvm, &wrong_source);
    assert_eq!(wrong_source_state.amount, 500_000);
    assert!(wrong_source_state.delegate.is_none());
}
