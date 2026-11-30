use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use spl_token_2022_interface::{extension::ExtensionType, state::Account as TokenAccount};

use crate::{
    instructions::{
        create_plan::{PlanData, PlanTerms},
        vnext_plan::{VNextCreatePlanData, VNextPlanUpdateData},
        vnext_subscription::{RevisionActionData, VNextSubscribeData, VNextTransferV2Data},
    },
    state::{
        common::PlanStatus, AuthorityConsentRegistry, PlanRevisionRegistry, SubscriptionLifecycleRegistry, VNextPlan,
        VNextSubscription, VNextSubscriptionAuthority, AUTHORITY_REGISTRY_REVOKED,
    },
    tests::{
        asserts::TransactionResultExt,
        constants::{MINT_DECIMALS, PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID},
        utils::{
            build_and_send_transaction, current_ts, fetch_account, get_ata_balance, init_ata, init_aux_token_account,
            init_mint, install_transfer_hook_extra_metas, load_transfer_hook_example, set_transfer_hook_config, setup,
            TRANSFER_HOOK_EXAMPLE_PROGRAM_ID,
        },
    },
    SubscriptionsError,
};

fn to_address(key: &Pubkey) -> pinocchio::Address {
    pinocchio::Address::from(key.to_bytes())
}

fn to_pubkey(address: pinocchio::Address) -> Pubkey {
    Pubkey::new_from_array(address.to_bytes())
}

fn payload_bytes<T>(value: &T) -> Vec<u8> {
    unsafe { core::slice::from_raw_parts(value as *const T as *const u8, core::mem::size_of::<T>()).to_vec() }
}

fn instruction(discriminator: u8, payload: &[u8], accounts: Vec<AccountMeta>) -> Instruction {
    let mut data = Vec::with_capacity(1 + payload.len());
    data.push(discriminator);
    data.extend_from_slice(payload);
    Instruction { program_id: PROGRAM_ID, accounts, data }
}

fn assert_invalid_account_owner(result: litesvm::types::TransactionResult) {
    match result {
        Ok(_) => panic!("Expected missing VNext Authority PDA to fail account-owner validation"),
        Err(failed) => {
            assert_eq!(failed.err, TransactionError::InstructionError(0, InstructionError::InvalidAccountOwner))
        }
    }
}

fn event_authority() -> Pubkey {
    Pubkey::find_program_address(&[b"event_authority"], &PROGRAM_ID).0
}

/// The VNext dispatcher must keep every legacy Fixed/Recurring permission
/// creation and transfer route fail-closed until their generation-bound VNext
/// replacements, persistent lifecycle tombstones and V2 revoke path exist.
#[test]
fn vnext_dispatch_keeps_legacy_fixed_recurring_routes_disabled() {
    let (mut litesvm, payer) = setup();
    let cases: [(u8, Vec<u8>); 4] = [
        (1, vec![0; 32]), // CreateFixedDelegationData
        (2, vec![0; 48]), // CreateRecurringDelegationData
        (4, vec![0; 72]), // TransferData / TransferFixed
        (5, vec![0; 72]), // TransferData / TransferRecurring
    ];

    for (discriminator, payload) in cases {
        let legacy_instruction = instruction(discriminator, &payload, vec![]);
        build_and_send_transaction(&mut litesvm, &[&payer], &payer.pubkey(), &legacy_instruction)
            .assert_err(SubscriptionsError::LegacyInstructionDisabled);
    }
}

fn metadata(value: &str) -> [u8; 128] {
    let mut result = [0u8; 128];
    result[..value.len()].copy_from_slice(value.as_bytes());
    result
}

fn create_plan_ix(
    merchant: &Pubkey,
    mint: Pubkey,
    plan_id: u64,
    token_program: Pubkey,
) -> (Instruction, Pubkey, Pubkey) {
    let merchant_address = to_address(merchant);
    let mint_address = to_address(&mint);
    let (plan, _) = VNextPlan::find_pda(&merchant_address, plan_id);
    let (registry, _) = PlanRevisionRegistry::find_pda(&merchant_address, &plan);
    let data = VNextCreatePlanData {
        not_after_ts: current_ts() + 3_600,
        plan_data: PlanData {
            plan_id,
            mint: mint_address,
            terms: PlanTerms { amount: 1_000_000, period_hours: 24, created_at: 0 },
            end_ts: 0,
            destinations: [
                merchant_address,
                pinocchio::Address::default(),
                pinocchio::Address::default(),
                pinocchio::Address::default(),
            ],
            pullers: [pinocchio::Address::default(); 4],
            metadata_uri: metadata("A"),
        },
    };
    let ix = instruction(
        20,
        &payload_bytes(&data),
        vec![
            AccountMeta::new(*merchant, true),
            AccountMeta::new(to_pubkey(plan), false),
            AccountMeta::new(to_pubkey(registry), false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(token_program, false),
        ],
    );
    (ix, to_pubkey(plan), to_pubkey(registry))
}

fn update_plan_ix(
    merchant: &Pubkey,
    plan: Pubkey,
    registry: Pubkey,
    expected_revision: u64,
    expected_nonce: u64,
    expected_metadata: &str,
    next_metadata: &str,
    not_after_ts: i64,
) -> Instruction {
    let data = VNextPlanUpdateData {
        expected_revision,
        expected_nonce,
        not_after_ts,
        expected_status: PlanStatus::Active as u8,
        status: PlanStatus::Active as u8,
        expected_pullers: [pinocchio::Address::default(); 4],
        pullers: [pinocchio::Address::default(); 4],
        expected_metadata_uri: metadata(expected_metadata),
        metadata_uri: metadata(next_metadata),
    };
    instruction(
        21,
        &payload_bytes(&data),
        vec![
            AccountMeta::new_readonly(*merchant, true),
            AccountMeta::new(plan, false),
            AccountMeta::new(registry, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

fn authorize_ix(
    subscriber: &Pubkey,
    registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    token_program: Pubkey,
) -> Instruction {
    let mut data = vec![18];
    data.extend_from_slice(&0u64.to_le_bytes()); // expected generation
    data.extend_from_slice(&0u64.to_le_bytes()); // authorize nonce
    data.extend_from_slice(&(current_ts() + 3_600).to_le_bytes());
    instruction(
        18,
        &data[1..],
        vec![
            AccountMeta::new(*subscriber, true),
            AccountMeta::new(registry, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(token_program, false),
        ],
    )
}

fn revoke_authority_ix(
    subscriber: &Pubkey,
    registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    expected_generation: u64,
    expected_nonce: u64,
    not_after_ts: i64,
    token_program: Pubkey,
) -> Instruction {
    let mut data = vec![19];
    data.extend_from_slice(&expected_generation.to_le_bytes());
    data.extend_from_slice(&expected_nonce.to_le_bytes());
    data.extend_from_slice(&not_after_ts.to_le_bytes());
    instruction(
        19,
        &data[1..],
        vec![
            AccountMeta::new(*subscriber, true),
            AccountMeta::new(registry, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(token_program, false),
        ],
    )
}

fn subscribe_ix(
    subscriber: &Pubkey,
    merchant: &Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    consent_registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    plan_bump: u8,
    created_at: i64,
    lifecycle_revision: u64,
    lifecycle_nonce: u64,
    token_program: Pubkey,
) -> Instruction {
    let data = VNextSubscribeData {
        plan_id: 7,
        plan_bump,
        expected_plan_revision: 1,
        expected_plan_nonce: 1,
        expected_lifecycle_revision: lifecycle_revision,
        expected_lifecycle_nonce: lifecycle_nonce,
        expected_authority_generation: 1,
        not_after_ts: current_ts() + 3_600,
        expected_mint: to_address(&mint),
        expected_amount: 1_000_000,
        expected_period_hours: 24,
        expected_created_at: created_at,
    };
    instruction(
        22,
        &payload_bytes(&data),
        vec![
            AccountMeta::new(*subscriber, true),
            AccountMeta::new_readonly(*merchant, false),
            AccountMeta::new_readonly(plan, false),
            AccountMeta::new_readonly(plan_revision_registry, false),
            AccountMeta::new(subscription, false),
            AccountMeta::new(lifecycle_registry, false),
            AccountMeta::new_readonly(consent_registry, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

fn cancel_ix(
    subscriber: &Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    revision: u64,
    nonce: u64,
) -> Instruction {
    let data =
        RevisionActionData { expected_revision: revision, expected_nonce: nonce, not_after_ts: current_ts() + 3_600 };
    instruction(
        23,
        &payload_bytes(&data),
        vec![
            AccountMeta::new_readonly(*subscriber, true),
            AccountMeta::new_readonly(plan, false),
            AccountMeta::new_readonly(plan_revision_registry, false),
            AccountMeta::new(subscription, false),
            AccountMeta::new(lifecycle_registry, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

fn cancel_now_ix(
    subscriber: &Pubkey,
    merchant: &Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    revision: u64,
    nonce: u64,
) -> Instruction {
    let data =
        RevisionActionData { expected_revision: revision, expected_nonce: nonce, not_after_ts: current_ts() + 3_600 };
    instruction(
        24,
        &payload_bytes(&data),
        vec![
            AccountMeta::new_readonly(*subscriber, true),
            AccountMeta::new_readonly(*merchant, true),
            AccountMeta::new_readonly(plan, false),
            AccountMeta::new_readonly(plan_revision_registry, false),
            AccountMeta::new(subscription, false),
            AccountMeta::new(lifecycle_registry, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

fn resume_ix(
    subscriber: &Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    consent_registry: Pubkey,
    authority: Pubkey,
    mint: Pubkey,
    source: Pubkey,
    revision: u64,
    nonce: u64,
) -> Instruction {
    let data =
        RevisionActionData { expected_revision: revision, expected_nonce: nonce, not_after_ts: current_ts() + 3_600 };
    instruction(
        25,
        &payload_bytes(&data),
        vec![
            AccountMeta::new_readonly(*subscriber, true),
            AccountMeta::new_readonly(plan, false),
            AccountMeta::new_readonly(plan_revision_registry, false),
            AccountMeta::new(subscription, false),
            AccountMeta::new(lifecycle_registry, false),
            AccountMeta::new_readonly(consent_registry, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(source, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

fn transfer_ix(
    subscriber: &Pubkey,
    merchant: &Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    consent_registry: Pubkey,
    authority: Pubkey,
    source: Pubkey,
    destination: Pubkey,
    mint: Pubkey,
    lifecycle_revision: u64,
    lifecycle_nonce: u64,
    amount: u64,
    expected_period_start_ts: i64,
    expected_amount_pulled_in_period: u64,
    not_after_ts: i64,
    token_program: Pubkey,
) -> Instruction {
    let data = VNextTransferV2Data {
        amount,
        delegator: to_address(subscriber),
        mint: to_address(&mint),
        expected_period_start_ts,
        expected_amount_pulled_in_period,
        expected_plan_revision: 1,
        expected_plan_nonce: 1,
        expected_lifecycle_revision: lifecycle_revision,
        expected_lifecycle_nonce: lifecycle_nonce,
        expected_authority_generation: 1,
        not_after_ts,
    };
    instruction(
        27,
        &payload_bytes(&data),
        vec![
            AccountMeta::new(subscription, false),
            AccountMeta::new_readonly(plan, false),
            AccountMeta::new_readonly(plan_revision_registry, false),
            AccountMeta::new_readonly(lifecycle_registry, false),
            AccountMeta::new_readonly(consent_registry, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new(source, false),
            AccountMeta::new(destination, false),
            AccountMeta::new_readonly(*merchant, true),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new_readonly(event_authority(), false),
            AccountMeta::new_readonly(PROGRAM_ID, false),
        ],
    )
}

#[test]
fn vnext_plan_revision_rejects_delayed_aba_update() {
    let (litesvm, merchant) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, None, &[]);
    let (create, plan, registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[merchant], &merchant.pubkey(), &create).assert_ok();

    let stale = update_plan_ix(&merchant.pubkey(), plan, registry, 1, 1, "A", "C", current_ts() + 3_600);
    let stale_signed = Transaction::new(
        &[&*merchant],
        Message::new(std::slice::from_ref(&stale), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );

    let to_b = update_plan_ix(&merchant.pubkey(), plan, registry, 1, 1, "A", "B", current_ts() + 3_600);
    let tx_b = Transaction::new(
        &[&*merchant],
        Message::new(std::slice::from_ref(&to_b), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(tx_b).assert_ok();

    let to_a = update_plan_ix(&merchant.pubkey(), plan, registry, 2, 2, "B", "A", current_ts() + 3_600);
    let tx_a = Transaction::new(
        &[&*merchant],
        Message::new(std::slice::from_ref(&to_a), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(tx_a).assert_ok();

    litesvm.send_transaction(stale_signed).assert_err(SubscriptionsError::StalePlanRevision);

    // Re-sign the same obsolete approval with a fresh blockhash. It must still
    // fail because the persistent Plan revision/nonce advanced through A -> B -> A.
    litesvm.expire_blockhash();
    let replay_signed = Transaction::new(
        &[&*merchant],
        Message::new(std::slice::from_ref(&stale), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replay_signed).assert_err(SubscriptionsError::StalePlanRevision);

    let account = litesvm.get_account(&registry).unwrap();
    let state = PlanRevisionRegistry::load(&account.data).unwrap();
    let revision = state.revision;
    let nonce = state.action_nonce;
    assert_eq!(revision, 3);
    assert_eq!(nonce, 3);
}

#[test]
fn vnext_plan_update_rejects_an_expired_delayed_signature() {
    let (litesvm, merchant) = &mut setup();
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, None, &[]);
    let (create, plan, registry) = create_plan_ix(&merchant.pubkey(), mint, 8, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[merchant], &merchant.pubkey(), &create).assert_ok();

    let deadline = current_ts() + 60;
    let update = update_plan_ix(&merchant.pubkey(), plan, registry, 1, 1, "A", "B", deadline);
    let signed = Transaction::new(
        &[&*merchant],
        Message::new(std::slice::from_ref(&update), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );

    // Keep the transaction's recent blockhash valid while advancing only the
    // Program's on-chain time beyond the signed authorization deadline.
    let original_slot = litesvm.get_sysvar::<solana_clock::Clock>().slot;
    crate::tests::utils::set_clock(litesvm, deadline + 1);
    assert_eq!(litesvm.get_sysvar::<solana_clock::Clock>().slot, original_slot);

    litesvm.send_transaction(signed).assert_err(SubscriptionsError::AuthorityActionExpired);

    let registry_account = litesvm.get_account(&registry).unwrap();
    let (revision, nonce) = {
        let state = PlanRevisionRegistry::load(&registry_account.data).unwrap();
        (state.revision, state.action_nonce)
    };
    assert_eq!(revision, 1);
    assert_eq!(nonce, 1);

    let plan_account = litesvm.get_account(&plan).unwrap();
    let (metadata_uri, status) = {
        let state = VNextPlan::load(&plan_account.data).unwrap();
        (state.data.metadata_uri, state.status)
    };
    assert_eq!(metadata_uri, metadata("A"));
    assert_eq!(status, PlanStatus::Active as u8);
}

#[test]
fn vnext_token_2022_transfer_hook_requires_and_executes_extra_accounts() {
    let (litesvm, subscriber) = &mut setup();
    load_transfer_hook_example(litesvm);
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);

    let mint = init_mint(
        litesvm,
        TOKEN_2022_PROGRAM_ID,
        MINT_DECIMALS,
        1_000_000_000,
        Some(subscriber.pubkey()),
        &[ExtensionType::TransferHook],
    );
    set_transfer_hook_config(litesvm, mint, Some(subscriber.pubkey()), Some(TRANSFER_HOOK_EXAMPLE_PROGRAM_ID));
    let (validation_pda, counter) = install_transfer_hook_extra_metas(litesvm, mint);

    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let destination = init_ata(litesvm, mint, merchant.pubkey(), 0);
    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    let authorize =
        authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_2022_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_2022_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_2022_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    let missing_hook_accounts = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_2022_PROGRAM_ID,
    );
    let missing_result = build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &missing_hook_accounts);
    assert!(missing_result.is_err(), "VNext TransferHook transfer without extra accounts must fail");
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 1_000_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 0);

    let mut hooked_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_2022_PROGRAM_ID,
    );
    hooked_transfer.accounts.extend([
        AccountMeta::new_readonly(TRANSFER_HOOK_EXAMPLE_PROGRAM_ID, false),
        AccountMeta::new_readonly(validation_pda, false),
        AccountMeta::new(counter, false),
    ]);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &hooked_transfer).assert_ok();

    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 900_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 100_000);
    assert_eq!(litesvm.get_account(&counter).unwrap().data[0], 1, "VNext transfer hook must execute once");
}

#[test]
fn vnext_subscription_lifecycle_invalidates_delayed_subscribe_and_transfer() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let destination = init_ata(litesvm, mint, merchant.pubkey(), 0);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let plan_state = VNextPlan::load(&plan_account.data).unwrap();
    let created_at = plan_state.data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    let fresh_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );
    let fresh_transfer_signed = Transaction::new(
        &[&merchant],
        Message::new(std::slice::from_ref(&fresh_transfer), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(fresh_transfer_signed).assert_ok();
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 900_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 100_000);

    // The exact same transfer payload, re-signed with a fresh blockhash, must
    // not consume the same billing-period allowance a second time.
    litesvm.expire_blockhash();
    let replayed_transfer = Transaction::new(
        &[&merchant],
        Message::new(std::slice::from_ref(&fresh_transfer), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replayed_transfer).assert_err(SubscriptionsError::StaleSubscriptionTransferSnapshot);
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 900_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 100_000);

    // Hold a customer Subscribe signed against lifecycle revision/nonce 1.
    // Sign it after the blockhash refresh above so the later stale-state check
    // cannot be confused with a transaction-level BlockhashNotFound result.
    let stale_subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        1,
        1,
        TOKEN_PROGRAM_ID,
    );
    let stale_subscribe_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_subscribe), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );

    // A validly signed pull must expire at the Program's on-chain deadline even
    // while its recent blockhash remains valid. No token or period usage changes.
    let transfer_deadline = current_ts() + 60;
    let expired_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        100_000,
        transfer_deadline,
        TOKEN_PROGRAM_ID,
    );
    let expired_transfer_signed = Transaction::new(
        &[&merchant],
        Message::new(std::slice::from_ref(&expired_transfer), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    let original_slot = litesvm.get_sysvar::<solana_clock::Clock>().slot;
    crate::tests::utils::set_clock(litesvm, transfer_deadline + 1);
    assert_eq!(litesvm.get_sysvar::<solana_clock::Clock>().slot, original_slot);
    litesvm.send_transaction(expired_transfer_signed).assert_err(SubscriptionsError::AuthorityActionExpired);
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 900_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 100_000);

    // Ordinary cancellation and Resume each consume a distinct lifecycle revision.
    let cancel = cancel_ix(&subscriber.pubkey(), plan, plan_revision_registry, subscription, lifecycle_registry, 1, 1);
    let cancel_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&cancel), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(cancel_signed).assert_ok();

    let resume = resume_ix(
        &subscriber.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        2,
        2,
    );
    let resume_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&resume), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(resume_signed).assert_ok();

    // Sign a pull while the resumed lifecycle is current, then retain it
    // across CancelNow and re-subscription.
    let stale_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        3,
        3,
        200_000,
        created_at,
        100_000,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );
    let stale_transfer_signed = Transaction::new(
        &[&merchant],
        Message::new(std::slice::from_ref(&stale_transfer), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );

    // CancelNow invalidates all previously signed pull/subscribe payloads.
    let cancel_now = cancel_now_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        3,
        3,
    );
    let cancel_now_signed = Transaction::new(
        &[&*subscriber, &merchant],
        Message::new(std::slice::from_ref(&cancel_now), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(cancel_now_signed).assert_ok();

    // Submit the old customer signature after invalidation but before the
    // fresh Subscribe. It must fail on the persistent revision, not time.
    litesvm.send_transaction(stale_subscribe_signed).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);

    let resubscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        4,
        4,
        TOKEN_PROGRAM_ID,
    );
    let resubscribe_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&resubscribe), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(resubscribe_signed).assert_ok();

    // The transfer signature was retained from revision 3. It must remain
    // stale after the same Subscription PDA is reused at revision 5.
    litesvm.send_transaction(stale_transfer_signed).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);

    // A fresh blockhash must not make the obsolete Subscribe or Transfer usable.
    // The active re-subscription rejects the old Subscribe as AlreadySubscribed;
    // the old Transfer must be rejected by the persistent lifecycle revision.
    litesvm.expire_blockhash();
    let replayed_subscribe = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_subscribe), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replayed_subscribe).assert_err(SubscriptionsError::AlreadySubscribed);
    let replayed_transfer = Transaction::new(
        &[&merchant],
        Message::new(std::slice::from_ref(&stale_transfer), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replayed_transfer).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);

    let lifecycle_account = litesvm.get_account(&lifecycle_registry).unwrap();
    let lifecycle = SubscriptionLifecycleRegistry::load(&lifecycle_account.data).unwrap();
    let revision = lifecycle.revision;
    let nonce = lifecycle.action_nonce;
    assert_eq!(revision, 5);
    assert_eq!(nonce, 5);
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, 900_000);
    assert_eq!(get_ata_balance(litesvm, &destination), 100_000);
}

#[test]
fn vnext_tombstone_invalidates_pending_authorize_and_subscribe() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    // A real Plan and its revision registry exist before the customer signs
    // Subscribe. Authority consent and the Subscription itself do not yet exist.
    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let stale_authorize =
        authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    let stale_subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );

    // Both customer approvals are held against the same still-valid recent
    // blockhash. The Subscribe payload expects generation 1, which the pending
    // Authorize would create if it landed first.
    let original_blockhash = litesvm.latest_blockhash();
    let stale_authorize_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_authorize), Some(&subscriber.pubkey())),
        original_blockhash,
    );
    let stale_subscribe_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_subscribe), Some(&subscriber.pubkey())),
        original_blockhash,
    );

    // Invalidate generation 1 before either held approval is submitted. With
    // no Registry or Authority yet, Revoke must create a persistent tombstone.
    let revoke = revoke_authority_ix(
        &subscriber.pubkey(),
        consent_registry,
        authority,
        mint,
        source,
        1,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );
    let revoke_signed = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&revoke), Some(&subscriber.pubkey())),
        original_blockhash,
    );
    litesvm.send_transaction(revoke_signed).assert_ok();

    let registry_account = litesvm.get_account(&consent_registry).unwrap();
    let registry = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation = registry.authority_generation;
    let status = registry.status;
    let authorize_nonce = registry.authorize_nonce;
    let revoke_nonce = registry.revoke_nonce;
    assert_eq!(generation, 2);
    assert_eq!(status, AUTHORITY_REGISTRY_REVOKED);
    assert_eq!(authorize_nonce, 0);
    assert_eq!(revoke_nonce, 1);

    // Submit both exact customer-signed messages while their original
    // blockhash is still valid. Neither may recreate spend authority.
    litesvm.send_transaction(stale_authorize_signed).assert_err(SubscriptionsError::StaleAuthorityGeneration);
    assert_invalid_account_owner(litesvm.send_transaction(stale_subscribe_signed));

    // Re-sign both obsolete payloads with a fresh blockhash. Their rejection
    // must come from persistent Registry state, not blockhash expiry.
    litesvm.expire_blockhash();
    let replayed_authorize = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_authorize), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(replayed_authorize).assert_err(SubscriptionsError::StaleAuthorityGeneration);

    let replayed_subscribe = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_subscribe), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    assert_invalid_account_owner(litesvm.send_transaction(replayed_subscribe));

    let registry_account = litesvm.get_account(&consent_registry).unwrap();
    let registry = AuthorityConsentRegistry::load(&registry_account.data).unwrap();
    let generation_after_replays = registry.authority_generation;
    let status_after_replays = registry.status;
    assert_eq!(generation_after_replays, 2);
    assert_eq!(status_after_replays, AUTHORITY_REGISTRY_REVOKED);
    assert!(litesvm.get_account(&authority).is_none());
    assert!(litesvm.get_account(&subscription).is_none());
    assert!(litesvm.get_account(&lifecycle_registry).is_none());

    let source_state = fetch_account::<TokenAccount>(litesvm, &source);
    assert_eq!(source_state.amount, 1_000_000);
    assert!(source_state.delegate.is_none());
    assert_eq!(source_state.delegated_amount, 0);
}

#[test]
fn vnext_stale_cancel_now_and_resume_cannot_survive_same_timestamp_aba() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);

    // Freeze Program time so both cancellation incarnations have exactly the
    // same stop timestamp. Timestamp equality must not revive old approvals.
    let now = litesvm.get_sysvar::<solana_clock::Clock>().unix_timestamp;
    crate::tests::utils::set_clock(litesvm, now);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    // First cancellation creates lifecycle revision 2 / nonce 2.
    let cancel_first =
        cancel_ix(&subscriber.pubkey(), plan, plan_revision_registry, subscription, lifecycle_registry, 1, 1);
    let cancel_first_tx = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&cancel_first), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(cancel_first_tx).assert_ok();
    let first_subscription_account = litesvm.get_account(&subscription).unwrap();
    let first_expiry = VNextSubscription::load(&first_subscription_account.data).unwrap().expires_at_ts;

    // Retain an obsolete Resume approval at revision 2/nonce 2. Use a
    // different bounded deadline for the valid Resume below so both signed
    // messages can coexist under the same recent blockhash.
    let mut stale_resume = resume_ix(
        &subscriber.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        2,
        2,
    );
    stale_resume.data[17..25].copy_from_slice(&(now + 1_800).to_le_bytes());
    let stale_resume_tx = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_resume), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );

    let mut valid_resume = resume_ix(
        &subscriber.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        2,
        2,
    );
    valid_resume.data[17..25].copy_from_slice(&(now + 3_600).to_le_bytes());
    let valid_resume_tx = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&valid_resume), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(valid_resume_tx).assert_ok();

    // Cancel again at the identical Program timestamp. This recreates the
    // same expires_at value while advancing the persistent lifecycle lineage.
    let cancel_second =
        cancel_ix(&subscriber.pubkey(), plan, plan_revision_registry, subscription, lifecycle_registry, 3, 3);
    let cancel_second_tx = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&cancel_second), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(cancel_second_tx).assert_ok();
    let second_subscription_account = litesvm.get_account(&subscription).unwrap();
    let second_expiry = VNextSubscription::load(&second_subscription_account.data).unwrap().expires_at_ts;
    assert_eq!(first_expiry, second_expiry, "test must exercise same-timestamp cancellation ABA");

    // The old Resume must fail because its revision/nonce belongs to the
    // first cancellation, even though the current cancellation timestamp is
    // byte-for-byte identical. Replaying with a fresh blockhash must also fail.
    litesvm.send_transaction(stale_resume_tx).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);
    litesvm.expire_blockhash();
    let stale_resume_replay = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&stale_resume), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(stale_resume_replay).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);

    // Retain a dual-signed CancelNow approval for revision 4/nonce 4, then
    // execute a distinct valid one against the same state.
    let mut stale_cancel_now = cancel_now_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        4,
        4,
    );
    stale_cancel_now.data[17..25].copy_from_slice(&(now + 1_800).to_le_bytes());
    let stale_cancel_now_tx = Transaction::new(
        &[&*subscriber, &merchant],
        Message::new(std::slice::from_ref(&stale_cancel_now), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );

    let mut valid_cancel_now = cancel_now_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        4,
        4,
    );
    valid_cancel_now.data[17..25].copy_from_slice(&(now + 3_600).to_le_bytes());
    let valid_cancel_now_tx = Transaction::new(
        &[&*subscriber, &merchant],
        Message::new(std::slice::from_ref(&valid_cancel_now), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(valid_cancel_now_tx).assert_ok();

    // Re-subscribe at the same logical Subscription PDA after the immediate
    // stop boundary. The permanent lifecycle Registry must not be reset.
    let resubscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        5,
        5,
        TOKEN_PROGRAM_ID,
    );
    let resubscribe_tx = Transaction::new(
        &[&*subscriber],
        Message::new(std::slice::from_ref(&resubscribe), Some(&subscriber.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm.send_transaction(resubscribe_tx).assert_ok();

    // The retained CancelNow cannot cancel the new Subscription incarnation.
    litesvm.send_transaction(stale_cancel_now_tx).assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);
    litesvm.expire_blockhash();
    let stale_cancel_now_replay = Transaction::new(
        &[&*subscriber, &merchant],
        Message::new(std::slice::from_ref(&stale_cancel_now), Some(&merchant.pubkey())),
        litesvm.latest_blockhash(),
    );
    litesvm
        .send_transaction(stale_cancel_now_replay)
        .assert_err(SubscriptionsError::StaleSubscriptionLifecycleRevision);

    let lifecycle_account = litesvm.get_account(&lifecycle_registry).unwrap();
    let lifecycle = SubscriptionLifecycleRegistry::load(&lifecycle_account.data).unwrap();
    let lifecycle_revision = lifecycle.revision;
    let lifecycle_action_nonce = lifecycle.action_nonce;
    assert_eq!(lifecycle_revision, 6);
    assert_eq!(lifecycle_action_nonce, 6);

    let current_subscription_account = litesvm.get_account(&subscription).unwrap();
    let current_subscription = VNextSubscription::load(&current_subscription_account.data).unwrap();
    let current_lifecycle_revision = current_subscription.lifecycle_revision;
    let current_expires_at_ts = current_subscription.expires_at_ts;
    assert_eq!(current_lifecycle_revision, 6);
    assert_eq!(current_expires_at_ts, 0);
}

#[test]
fn vnext_transfer_rejects_token_program_substitution_without_state_mutation() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let destination = init_ata(litesvm, mint, merchant.pubkey(), 0);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    let source_before = fetch_account::<TokenAccount>(litesvm, &source).amount;
    let destination_before = get_ata_balance(litesvm, &destination);
    let subscription_before = litesvm.get_account(&subscription).unwrap().data;

    // The mint and source account are owned by the classic SPL Token Program.
    // Supplying the Token-2022 Program in the same otherwise-valid transfer
    // must fail closed before any Subscription period accounting or token
    // balance can change.
    let substituted_token_program = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_2022_PROGRAM_ID,
    );
    let result = build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &substituted_token_program);
    assert!(result.is_err(), "VNext transfer must reject a substituted token program");

    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, source_before);
    assert_eq!(get_ata_balance(litesvm, &destination), destination_before);
    assert_eq!(litesvm.get_account(&subscription).unwrap().data, subscription_before);
}

#[test]
fn vnext_transfer_rejects_mint_substitution_without_state_mutation() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let destination = init_ata(litesvm, mint, merchant.pubkey(), 0);
    let substituted_mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 0, None, &[]);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    let source_before = fetch_account::<TokenAccount>(litesvm, &source).amount;
    let destination_before = get_ata_balance(litesvm, &destination);
    let subscription_before = litesvm.get_account(&subscription).unwrap().data;

    // The Plan, Subscription and source account are bound to the original mint.
    // Substituting a different initialized SPL mint must fail before transfer or
    // period accounting can change.
    let substituted_mint_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        source,
        destination,
        substituted_mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &substituted_mint_transfer)
        .assert_err(SubscriptionsError::LifecycleRegistryIdentityMismatch);

    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, source_before);
    assert_eq!(get_ata_balance(litesvm, &destination), destination_before);
    assert_eq!(litesvm.get_account(&subscription).unwrap().data, subscription_before);
}

#[test]
fn vnext_transfer_rejects_source_account_substitution_without_state_mutation() {
    let (litesvm, subscriber) = &mut setup();
    let merchant = crate::tests::utils::init_wallet(litesvm, 10_000_000_000);
    let mint = init_mint(litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 1_000_000);
    let substituted_source = init_aux_token_account(litesvm, mint, subscriber.pubkey(), 500_000);
    let destination = init_ata(litesvm, mint, merchant.pubkey(), 0);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    let source_before = fetch_account::<TokenAccount>(litesvm, &source).amount;
    let substituted_source_before = fetch_account::<TokenAccount>(litesvm, &substituted_source).amount;
    let destination_before = get_ata_balance(litesvm, &destination);
    let subscription_before = litesvm.get_account(&subscription).unwrap().data;

    // The alternative account has the same owner and mint but was not the
    // source account recorded in the signed Authority consent and Subscription.
    let substituted_source_transfer = transfer_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        substituted_source,
        destination,
        mint,
        1,
        1,
        100_000,
        created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(litesvm, &[&merchant], &merchant.pubkey(), &substituted_source_transfer)
        .assert_err(SubscriptionsError::LifecycleRegistryIdentityMismatch);

    assert_eq!(fetch_account::<TokenAccount>(litesvm, &source).amount, source_before);
    assert_eq!(fetch_account::<TokenAccount>(litesvm, &substituted_source).amount, substituted_source_before);
    assert_eq!(get_ata_balance(litesvm, &destination), destination_before);
    assert_eq!(litesvm.get_account(&subscription).unwrap().data, subscription_before);
}

/// Reusable full on-chain fixture for VNext transfer authorization tests.
/// All operations run in LiteSVM; no RPC or external chain is contacted.
struct VNextTransferFixture {
    litesvm: litesvm::LiteSVM,
    subscriber: Keypair,
    merchant: Keypair,
    mint: Pubkey,
    source: Pubkey,
    destination: Pubkey,
    plan: Pubkey,
    plan_revision_registry: Pubkey,
    subscription: Pubkey,
    lifecycle_registry: Pubkey,
    consent_registry: Pubkey,
    authority: Pubkey,
    created_at: i64,
}

fn setup_vnext_transfer_fixture() -> VNextTransferFixture {
    let (mut litesvm, subscriber) = setup();
    let merchant = crate::tests::utils::init_wallet(&mut litesvm, 10_000_000_000);
    let mint = init_mint(&mut litesvm, TOKEN_PROGRAM_ID, MINT_DECIMALS, 1_000_000_000, Some(subscriber.pubkey()), &[]);
    let source = init_aux_token_account(&mut litesvm, mint, subscriber.pubkey(), 2_000_000);
    let destination = init_ata(&mut litesvm, mint, merchant.pubkey(), 0);

    let subscriber_address = to_address(&subscriber.pubkey());
    let mint_address = to_address(&mint);
    let source_address = to_address(&source);
    let consent_registry =
        to_pubkey(AuthorityConsentRegistry::find_pda(&subscriber_address, &mint_address, &source_address).0);
    let authority =
        to_pubkey(VNextSubscriptionAuthority::find_pda(&subscriber_address, &mint_address, &source_address).0);

    let authorize = authorize_ix(&subscriber.pubkey(), consent_registry, authority, mint, source, TOKEN_PROGRAM_ID);
    build_and_send_transaction(&mut litesvm, &[&subscriber], &subscriber.pubkey(), &authorize).assert_ok();

    let (create, plan, plan_revision_registry) = create_plan_ix(&merchant.pubkey(), mint, 7, TOKEN_PROGRAM_ID);
    build_and_send_transaction(&mut litesvm, &[&merchant], &merchant.pubkey(), &create).assert_ok();

    let plan_address = to_address(&plan);
    let subscription = to_pubkey(VNextSubscription::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let lifecycle_registry =
        to_pubkey(SubscriptionLifecycleRegistry::find_pda(&plan_address, &subscriber_address, &source_address).0);
    let plan_bump = VNextPlan::find_pda(&to_address(&merchant.pubkey()), 7).1;
    let plan_account = litesvm.get_account(&plan).unwrap();
    let created_at = VNextPlan::load(&plan_account.data).unwrap().data.terms.created_at;

    let subscribe = subscribe_ix(
        &subscriber.pubkey(),
        &merchant.pubkey(),
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        mint,
        source,
        plan_bump,
        created_at,
        0,
        0,
        TOKEN_PROGRAM_ID,
    );
    build_and_send_transaction(&mut litesvm, &[&subscriber], &subscriber.pubkey(), &subscribe).assert_ok();

    VNextTransferFixture {
        litesvm,
        subscriber,
        merchant,
        mint,
        source,
        destination,
        plan,
        plan_revision_registry,
        subscription,
        lifecycle_registry,
        consent_registry,
        authority,
        created_at,
    }
}

#[test]
fn vnext_rejects_unapproved_puller_without_state_mutation() {
    let mut fixture = setup_vnext_transfer_fixture();
    let unauthorized_puller = crate::tests::utils::init_wallet(&mut fixture.litesvm, 10_000_000_000);
    // The fee payer is deliberately a different wallet from the instruction caller.
    // Transaction fee payment alone must not grant Plan Puller authorization.
    let independent_fee_payer = crate::tests::utils::init_wallet(&mut fixture.litesvm, 10_000_000_000);
    let transfer = transfer_ix(
        &fixture.subscriber.pubkey(),
        &unauthorized_puller.pubkey(),
        fixture.plan,
        fixture.plan_revision_registry,
        fixture.subscription,
        fixture.lifecycle_registry,
        fixture.consent_registry,
        fixture.authority,
        fixture.source,
        fixture.destination,
        fixture.mint,
        1,
        1,
        100_000,
        fixture.created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );

    let source_before = fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount;
    let destination_before = get_ata_balance(&fixture.litesvm, &fixture.destination);
    let subscription_before = fixture.litesvm.get_account(&fixture.subscription).unwrap().data;

    build_and_send_transaction(
        &mut fixture.litesvm,
        &[&unauthorized_puller, &independent_fee_payer],
        &independent_fee_payer.pubkey(),
        &transfer,
    )
    .assert_err(SubscriptionsError::Unauthorized);

    assert_eq!(fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount, source_before);
    assert_eq!(get_ata_balance(&fixture.litesvm, &fixture.destination), destination_before);
    assert_eq!(fixture.litesvm.get_account(&fixture.subscription).unwrap().data, subscription_before);
}

#[test]
fn vnext_rejects_destination_outside_plan_allowlist_without_state_mutation() {
    let mut fixture = setup_vnext_transfer_fixture();
    let unlisted_owner = Pubkey::new_unique();
    let unlisted_destination = init_ata(&mut fixture.litesvm, fixture.mint, unlisted_owner, 0);
    let transfer = transfer_ix(
        &fixture.subscriber.pubkey(),
        &fixture.merchant.pubkey(),
        fixture.plan,
        fixture.plan_revision_registry,
        fixture.subscription,
        fixture.lifecycle_registry,
        fixture.consent_registry,
        fixture.authority,
        fixture.source,
        unlisted_destination,
        fixture.mint,
        1,
        1,
        100_000,
        fixture.created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );

    let source_before = fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount;
    let destination_before = get_ata_balance(&fixture.litesvm, &unlisted_destination);
    let subscription_before = fixture.litesvm.get_account(&fixture.subscription).unwrap().data;

    build_and_send_transaction(&mut fixture.litesvm, &[&fixture.merchant], &fixture.merchant.pubkey(), &transfer)
        .assert_err(SubscriptionsError::UnauthorizedDestination);

    assert_eq!(fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount, source_before);
    assert_eq!(get_ata_balance(&fixture.litesvm, &unlisted_destination), destination_before);
    assert_eq!(fixture.litesvm.get_account(&fixture.subscription).unwrap().data, subscription_before);
}

#[test]
fn vnext_rejects_cumulative_period_overdraft_without_state_mutation() {
    let mut fixture = setup_vnext_transfer_fixture();
    let transfer = transfer_ix(
        &fixture.subscriber.pubkey(),
        &fixture.merchant.pubkey(),
        fixture.plan,
        fixture.plan_revision_registry,
        fixture.subscription,
        fixture.lifecycle_registry,
        fixture.consent_registry,
        fixture.authority,
        fixture.source,
        fixture.destination,
        fixture.mint,
        1,
        1,
        1_000_001,
        fixture.created_at,
        0,
        current_ts() + 3_600,
        TOKEN_PROGRAM_ID,
    );

    let source_before = fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount;
    let destination_before = get_ata_balance(&fixture.litesvm, &fixture.destination);
    let subscription_before = fixture.litesvm.get_account(&fixture.subscription).unwrap().data;

    build_and_send_transaction(&mut fixture.litesvm, &[&fixture.merchant], &fixture.merchant.pubkey(), &transfer)
        .assert_err(SubscriptionsError::AmountExceedsPeriodLimit);

    assert_eq!(fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source).amount, source_before);
    assert_eq!(get_ata_balance(&fixture.litesvm, &fixture.destination), destination_before);
    assert_eq!(fixture.litesvm.get_account(&fixture.subscription).unwrap().data, subscription_before);
}

/// Legacy compatibility selectors that remain in the VNext dispatcher must not
/// reinterpret, revoke, or recover VNext-owned accounts. This tests the VNext
/// binary itself (not only the immutable v0.5.0 binary) and snapshots every
/// account in the source lineage before exercising legacy close/revoke/recovery
/// and Authority-migration account-substitution attempts.
#[test]
fn vnext_legacy_revoke_and_recovery_reject_vnext_account_substitution_atomically() {
    let mut fixture = setup_vnext_transfer_fixture();
    let tracked = [
        ("Authority Consent Registry", fixture.consent_registry),
        ("VNext Authority", fixture.authority),
        ("VNext Plan", fixture.plan),
        ("Plan Revision Registry", fixture.plan_revision_registry),
        ("VNext Subscription", fixture.subscription),
        ("Subscription Lifecycle Registry", fixture.lifecycle_registry),
        ("VNext source token account", fixture.source),
        ("destination token account", fixture.destination),
    ];
    let snapshots: Vec<_> = tracked
        .iter()
        .map(|(label, address)| {
            let account = fixture.litesvm.get_account(address).expect("fixture account must exist");
            (*label, *address, account.data, account.lamports, account.owner)
        })
        .collect();

    // RevokeDelegation is intentionally still available for legacy Fixed,
    // Recurring and Subscription accounts. VNext-owned discriminators must not
    // be treated as any of those legacy account kinds.
    for (label, target) in [
        ("Authority Consent Registry", fixture.consent_registry),
        ("Plan Revision Registry", fixture.plan_revision_registry),
        ("Subscription Lifecycle Registry", fixture.lifecycle_registry),
        ("VNext Authority", fixture.authority),
        ("VNext Plan", fixture.plan),
        ("VNext Subscription", fixture.subscription),
    ] {
        let ix = instruction(
            3,
            &[],
            vec![AccountMeta::new(fixture.subscriber.pubkey(), true), AccountMeta::new(target, false)],
        );
        build_and_send_transaction(&mut fixture.litesvm, &[&fixture.subscriber], &fixture.subscriber.pubkey(), &ix)
            .assert_err(SubscriptionsError::InvalidAccountDiscriminator);
        assert!(fixture.litesvm.get_account(&target).is_some(), "{label} must remain open");
    }

    // Sponsor recovery must reject each VNext account family rather than close
    // it as a legacy Fixed/Recurring delegation. Account substitution here is
    // attempted by placing a VNext account in the legacy delegation position.
    for (label, target) in [
        ("Authority Consent Registry", fixture.consent_registry),
        ("Plan Revision Registry", fixture.plan_revision_registry),
        ("Subscription Lifecycle Registry", fixture.lifecycle_registry),
        ("VNext Authority", fixture.authority),
        ("VNext Plan", fixture.plan),
        ("VNext Subscription", fixture.subscription),
    ] {
        let ix = instruction(
            15,
            &[],
            vec![
                AccountMeta::new(fixture.subscriber.pubkey(), true),
                AccountMeta::new(target, false),
                AccountMeta::new_readonly(fixture.authority, false),
            ],
        );
        build_and_send_transaction(&mut fixture.litesvm, &[&fixture.subscriber], &fixture.subscriber.pubkey(), &ix)
            .assert_err(SubscriptionsError::InvalidAccountDiscriminator);
        assert!(fixture.litesvm.get_account(&target).is_some(), "{label} must remain open");
    }

    // The legacy abandoned-Subscription recovery handler must not close
    // the VNext Subscription or reinterpret any VNext-owned Registry/Plan/
    // Authority account as a legacy SubscriptionDelegation.
    for (label, target) in [
        ("Authority Consent Registry", fixture.consent_registry),
        ("Plan Revision Registry", fixture.plan_revision_registry),
        ("Subscription Lifecycle Registry", fixture.lifecycle_registry),
        ("VNext Authority", fixture.authority),
        ("VNext Plan", fixture.plan),
        ("VNext Subscription", fixture.subscription),
    ] {
        let abandoned = instruction(
            16,
            &[],
            vec![
                AccountMeta::new(fixture.subscriber.pubkey(), true),
                AccountMeta::new(target, false),
                AccountMeta::new_readonly(fixture.authority, false),
                AccountMeta::new_readonly(fixture.plan, false),
            ],
        );
        let result = build_and_send_transaction(
            &mut fixture.litesvm,
            &[&fixture.subscriber],
            &fixture.subscriber.pubkey(),
            &abandoned,
        );
        // The legacy recovery loader checks its frozen v1 minimum size (155
        // bytes) before checking the discriminator. The 116-byte Plan
        // Revision Registry and 148-byte Subscription Lifecycle Registry
        // therefore fail as InvalidAccountData; larger VNext accounts reach
        // the discriminator gate and fail as InvalidAccountDiscriminator.
        if target == fixture.plan_revision_registry || target == fixture.lifecycle_registry {
            result.assert_err(SubscriptionsError::InvalidAccountData);
        } else {
            result.assert_err(SubscriptionsError::InvalidAccountDiscriminator);
        }
        assert!(fixture.litesvm.get_account(&target).is_some(), "{label} must remain open");
    }

    // Unversioned legacy Authority Init/Close/Revoke selectors are fail-closed
    // at dispatch. They cannot revoke the live VNext source delegate or close
    // the tuple-bound Authority.
    let legacy_init = instruction(
        0,
        &[],
        vec![
            AccountMeta::new(fixture.subscriber.pubkey(), true),
            AccountMeta::new(fixture.authority, false),
            AccountMeta::new_readonly(fixture.mint, false),
            AccountMeta::new(fixture.source, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
        ],
    );
    build_and_send_transaction(
        &mut fixture.litesvm,
        &[&fixture.subscriber],
        &fixture.subscriber.pubkey(),
        &legacy_init,
    )
    .assert_err(SubscriptionsError::LegacyInstructionDisabled);

    let legacy_close = instruction(
        6,
        &[],
        vec![AccountMeta::new(fixture.subscriber.pubkey(), true), AccountMeta::new(fixture.authority, false)],
    );
    build_and_send_transaction(
        &mut fixture.litesvm,
        &[&fixture.subscriber],
        &fixture.subscriber.pubkey(),
        &legacy_close,
    )
    .assert_err(SubscriptionsError::LegacyInstructionDisabled);

    let legacy_revoke = instruction(
        14,
        &[],
        vec![
            AccountMeta::new(fixture.subscriber.pubkey(), true),
            AccountMeta::new(fixture.source, false),
            AccountMeta::new_readonly(fixture.mint, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
            AccountMeta::new(fixture.authority, false),
        ],
    );
    build_and_send_transaction(
        &mut fixture.litesvm,
        &[&fixture.subscriber],
        &fixture.subscriber.pubkey(),
        &legacy_revoke,
    )
    .assert_err(SubscriptionsError::LegacyInstructionDisabled);

    // The additive legacy migration handlers (28/29) are intentionally
    // available only for the canonical-ATA legacy Authority. Passing the
    // VNext non-ATA Authority/Registry tuple must not reinterpret it as legacy.
    let mut authority_action = Vec::with_capacity(24);
    authority_action.extend_from_slice(&1u64.to_le_bytes()); // expected generation
    authority_action.extend_from_slice(&0u64.to_le_bytes()); // action nonce
    authority_action.extend_from_slice(&(current_ts() + 3_600).to_le_bytes()); // on-chain deadline
    for discriminator in [28u8, 29u8] {
        let migration = instruction(
            discriminator,
            &authority_action,
            vec![
                AccountMeta::new(fixture.subscriber.pubkey(), true),
                AccountMeta::new(fixture.consent_registry, false),
                AccountMeta::new(fixture.authority, false),
                AccountMeta::new_readonly(fixture.mint, false),
                AccountMeta::new(fixture.source, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
                AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false),
            ],
        );
        build_and_send_transaction(
            &mut fixture.litesvm,
            &[&fixture.subscriber],
            &fixture.subscriber.pubkey(),
            &migration,
        )
        .assert_err(SubscriptionsError::InvalidSubscriptionAuthorityPda);
    }

    // All failed compatibility/recovery routes must be atomic: account bytes,
    // owners, lamports, token balances and the active delegate remain intact.
    for (label, address, data, lamports, owner) in snapshots {
        let after = fixture.litesvm.get_account(&address).expect("failed legacy route closed an account");
        assert_eq!(after.data, data, "{label} data changed");
        assert_eq!(after.lamports, lamports, "{label} lamports changed");
        assert_eq!(after.owner, owner, "{label} owner changed");
    }
    let source_after = fetch_account::<TokenAccount>(&fixture.litesvm, &fixture.source);
    assert_eq!(source_after.amount, 2_000_000);
    assert_eq!(source_after.delegate, Some(fixture.authority).into());
    assert_eq!(source_after.delegated_amount, u64::MAX);
    assert_eq!(get_ata_balance(&fixture.litesvm, &fixture.destination), 0);
}
