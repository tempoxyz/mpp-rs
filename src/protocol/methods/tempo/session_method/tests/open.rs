use super::*;
use crate::protocol::methods::tempo::session_method::state::Opening;
use crate::protocol::methods::tempo::voucher;

/// An `open` of `state`'s channel with a voucher for `cumulative_amount`.
fn opening(state: &ChannelState, cumulative_amount: u128) -> Opening {
    Opening {
        channel_id: state.channel_id.clone(),
        chain_id: state.chain_id,
        escrow_contract: state.escrow_contract,
        authorized_signer: state.authorized_signer,
        settlement_route: None,
        cumulative_amount,
        signature: vec![0xAA; 65],
        opening_commitment: None,
    }
}

/// Runs the `open` transition on a recorded channel, as `handle_open` does
/// when the channel is already known.
async fn reopen_channel(
    store: &std::sync::Arc<InMemoryChannelStore>,
    key: &str,
    on_chain_settled: u128,
    on_chain_deposit: u128,
    new_cumulative_amount: u128,
) -> ChannelState {
    let key_owned = key.to_string();
    store
        .update_channel(
            &key_owned,
            Box::new(move |existing| {
                let existing = existing.unwrap();
                let on_chain = on_chain_channel(&existing, on_chain_deposit, on_chain_settled);
                let opening = opening(&existing, new_cumulative_amount);
                Ok(Some(ChannelState::open(Some(existing), &on_chain, opening)))
            }),
        )
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn test_reopen_bumps_spent_to_settled_on_chain_higher_voucher() {
    let store = std::sync::Arc::new(InMemoryChannelStore::new());
    let mut state = test_channel_state("0xchannel_reopen");
    state.highest_voucher_amount = 5_000_000;
    state.spent = 0;
    state.settled_on_chain = 0;
    state.deposit = 10_000_000;
    store.insert("0xchannel_reopen", state);

    // Server settled 5M on-chain; client sends higher voucher of 7M.
    let result = reopen_channel(&store, "0xchannel_reopen", 5_000_000, 10_000_000, 7_000_000).await;

    assert_eq!(result.settled_on_chain, 5_000_000);
    assert_eq!(result.spent, 5_000_000);
    assert_eq!(result.highest_voucher_amount, 7_000_000);
    // Available = 7M - 5M = 2M
    assert_eq!(
        result.highest_voucher_amount.saturating_sub(result.spent),
        2_000_000
    );
}

#[tokio::test]
async fn test_reopen_bumps_spent_non_higher_voucher() {
    let store = std::sync::Arc::new(InMemoryChannelStore::new());
    let mut state = test_channel_state("0xchannel_reopen2");
    state.highest_voucher_amount = 5_000_000;
    state.spent = 0;
    state.settled_on_chain = 0;
    state.deposit = 10_000_000;
    store.insert("0xchannel_reopen2", state);

    // Server settled 5M on-chain; client sends same voucher (not higher).
    let result = reopen_channel(
        &store,
        "0xchannel_reopen2",
        5_000_000,
        10_000_000,
        3_000_000,
    )
    .await;

    assert_eq!(result.settled_on_chain, 5_000_000);
    assert_eq!(result.spent, 5_000_000);
    // Voucher stays at 5M (was higher than the 3M presented).
    assert_eq!(result.highest_voucher_amount, 5_000_000);
    // Available = 5M - 5M = 0
    assert_eq!(
        result.highest_voucher_amount.saturating_sub(result.spent),
        0
    );
}

#[tokio::test]
async fn test_reopen_spent_does_not_regress_when_spent_exceeds_settled() {
    let store = std::sync::Arc::new(InMemoryChannelStore::new());
    let mut state = test_channel_state("0xchannel_reopen3");
    state.highest_voucher_amount = 10_000_000;
    state.spent = 8_000_000;
    state.settled_on_chain = 0;
    state.deposit = 10_000_000;
    store.insert("0xchannel_reopen3", state);

    // Server settled only 3M on-chain, but we already spent 8M locally.
    // spent must stay at 8M (not regress to 3M).
    let result = reopen_channel(
        &store,
        "0xchannel_reopen3",
        3_000_000,
        10_000_000,
        10_000_000,
    )
    .await;

    assert_eq!(result.settled_on_chain, 3_000_000);
    assert_eq!(result.spent, 8_000_000);
    // Available = 10M - 8M = 2M
    assert_eq!(
        result.highest_voucher_amount.saturating_sub(result.spent),
        2_000_000
    );
}

#[tokio::test]
async fn test_new_channel_state_should_use_on_chain_settled() {
    // When no existing state is present, settled_on_chain and spent must be set
    // to on_chain.settled to prevent double-spending already-settled amounts.
    let store = Arc::new(InMemoryChannelStore::new());
    let channel_id = "0xchannel_reopened";

    let on_chain_settled: u128 = 5_000_000;
    let on_chain_deposit: u128 = 10_000_000;
    let cumulative_amount: u128 = 7_000_000;
    let channel = test_channel_state(channel_id);
    let on_chain = on_chain_channel(&channel, on_chain_deposit, on_chain_settled);
    let opening = opening(&channel, cumulative_amount);

    let result = store
        .update_channel(
            channel_id,
            Box::new(move |existing| {
                assert!(existing.is_none(), "should be new channel");
                Ok(Some(ChannelState::open(existing, &on_chain, opening)))
            }),
        )
        .await
        .unwrap();

    let state = result.unwrap();
    assert_eq!(state.settled_on_chain, on_chain_settled);
    assert_eq!(state.spent, on_chain_settled);
    assert_eq!(state.highest_voucher_amount, cumulative_amount);
    assert_eq!(state.deposit, on_chain_deposit);

    // Verify available balance reflects settled amount
    let available = state.highest_voucher_amount.saturating_sub(state.spent);
    assert_eq!(available, 2_000_000); // 7M - 5M

    // Verify deduct_from_channel also sees correct available balance
    let after_deduct = deduct_from_channel(&*store, channel_id, 1_000_000)
        .await
        .unwrap();
    assert_eq!(after_deduct.spent, on_chain_settled + 1_000_000); // 6M
}

#[test]
fn test_open_channel_id_binding_rejects_mismatch() {
    use alloy::eips::Encodable2718;
    use alloy::primitives::Bytes;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolCall;
    use tempo_alloy::primitives::transaction::Call;
    use tempo_alloy::primitives::TempoTransaction;

    alloy::sol! {
        interface IEscrowOpen {
            function open(address payee, address token, uint128 deposit, bytes32 salt, address authorizedSigner) external;
        }
    }

    let signer = PrivateKeySigner::random();
    let escrow: Address = "0x5555555555555555555555555555555555555555"
        .parse()
        .unwrap();
    let payee: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap();
    let token: Address = "0x3333333333333333333333333333333333333333"
        .parse()
        .unwrap();
    let salt = B256::from([0xABu8; 32]);
    let chain_id: u64 = 42431;

    let open_data =
        IEscrowOpen::openCall::new((payee, token, 1_000_000u128, salt, signer.address()))
            .abi_encode();

    let tx = TempoTransaction {
        chain_id,
        nonce: 0,
        gas_limit: 500_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        calls: vec![Call {
            to: alloy::primitives::TxKind::Call(escrow),
            value: alloy::primitives::U256::ZERO,
            input: Bytes::from(open_data),
        }],
        ..Default::default()
    };

    let sig_hash = tx.signature_hash();
    let signature = signer.sign_hash_sync(&sig_hash).unwrap();
    let signed_tx = tx.into_signed(signature.into());
    let tx_bytes = signed_tx.encoded_2718();

    // Compute the correct channel ID.
    let correct_id = voucher::compute_channel_id(
        signer.address(),
        payee,
        token,
        salt,
        signer.address(), // authorizedSigner == sender in this test
        escrow,
        chain_id,
    );

    // Should pass with correct channel ID, naming the sender as the payer
    // that a credential source must match.
    let (_, _, payer) =
        SessionMethod::<alloy::providers::RootProvider<TempoNetwork>>::verify_open_channel_id_binding(
            &tx_bytes,
            correct_id,
            escrow,
            chain_id,
            payee,
            token,
        )
        .unwrap();
    assert_eq!(payer, signer.address());

    // Should fail with a different channel ID.
    let fake_id = B256::from([0x01u8; 32]);
    let err = SessionMethod::<alloy::providers::RootProvider<TempoNetwork>>::verify_open_channel_id_binding(
        &tx_bytes,
        fake_id,
        escrow,
        chain_id,
        payee,
        token,
    )
    .unwrap_err();
    assert!(
        err.message.contains("does not match claimed channelId"),
        "unexpected error: {}",
        err.message
    );
}

#[test]
fn test_open_channel_id_binding_rejects_wrong_payee_or_token() {
    use alloy::eips::Encodable2718;
    use alloy::primitives::Bytes;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolCall;
    use tempo_alloy::primitives::transaction::Call;
    use tempo_alloy::primitives::TempoTransaction;

    alloy::sol! {
        interface IEscrowOpen {
            function open(address payee, address token, uint128 deposit, bytes32 salt, address authorizedSigner) external;
        }
    }

    let signer = PrivateKeySigner::random();
    let escrow: Address = "0x5555555555555555555555555555555555555555"
        .parse()
        .unwrap();
    let payee: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap();
    let token: Address = "0x3333333333333333333333333333333333333333"
        .parse()
        .unwrap();
    let wrong: Address = "0x9999999999999999999999999999999999999999"
        .parse()
        .unwrap();
    let salt = B256::from([0xABu8; 32]);
    let chain_id: u64 = 42431;

    let open_data =
        IEscrowOpen::openCall::new((payee, token, 1_000_000u128, salt, signer.address()))
            .abi_encode();

    let tx = TempoTransaction {
        chain_id,
        nonce: 0,
        gas_limit: 500_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        calls: vec![Call {
            to: alloy::primitives::TxKind::Call(escrow),
            value: alloy::primitives::U256::ZERO,
            input: Bytes::from(open_data),
        }],
        ..Default::default()
    };

    let sig_hash = tx.signature_hash();
    let signature = signer.sign_hash_sync(&sig_hash).unwrap();
    let signed_tx = tx.into_signed(signature.into());
    let tx_bytes = signed_tx.encoded_2718();

    let correct_id = voucher::compute_channel_id(
        signer.address(),
        payee,
        token,
        salt,
        signer.address(),
        escrow,
        chain_id,
    );

    let payee_err = SessionMethod::<alloy::providers::RootProvider<TempoNetwork>>::verify_open_channel_id_binding(
        &tx_bytes,
        correct_id,
        escrow,
        chain_id,
        wrong,
        token,
    )
    .unwrap_err();
    assert!(payee_err.message.contains("payee"));

    let token_err = SessionMethod::<alloy::providers::RootProvider<TempoNetwork>>::verify_open_channel_id_binding(
        &tx_bytes,
        correct_id,
        escrow,
        chain_id,
        payee,
        wrong,
    )
    .unwrap_err();
    assert!(token_err.message.contains("token"));
}

/// Builds an open credential whose transaction opens a channel with
/// `deposit` and whose voucher for `cumulative_amount` is signed by
/// `voucher_signer`.
async fn open_credential(
    payer: &alloy::signers::local::PrivateKeySigner,
    authorized_signer: Address,
    deposit: u128,
    voucher_signer: &alloy::signers::local::PrivateKeySigner,
    cumulative_amount: u128,
) -> (
    String,
    crate::protocol::intents::SessionRequest,
    crate::protocol::core::PaymentCredential,
) {
    use alloy::sol_types::SolCall;

    let salt = B256::repeat_byte(0xab);
    let transaction = signed_call_transaction(
        payer,
        TEST_ESCROW,
        ITestEscrow::openCall::new((TEST_PAYEE, TEST_TOKEN, deposit, salt, authorized_signer))
            .abi_encode(),
    );
    let channel_id = voucher::compute_channel_id(
        payer.address(),
        TEST_PAYEE,
        TEST_TOKEN,
        salt,
        authorized_signer,
        TEST_ESCROW,
        42431,
    );
    let signature = voucher::sign_voucher(
        voucher_signer,
        channel_id,
        cumulative_amount,
        TEST_ESCROW,
        42431,
    )
    .await
    .unwrap();
    let (request, credential) = build_session_credential(
        Some(&TEST_PAYEE.to_string()),
        &TEST_TOKEN.to_string(),
        SessionCredentialPayload::Open {
            payload_type: "transaction".to_string(),
            channel_id: channel_id.to_string(),
            transaction,
            descriptor: None,
            settlement_route: None,
            authorized_signer: None,
            cumulative_amount: cumulative_amount.to_string(),
            signature: alloy::hex::encode_prefixed(signature),
        },
    );
    (channel_id.to_string(), request, credential)
}

/// A voucher the opened channel could never honour must be rejected while
/// the open transaction is still unsent: broadcasting it first would lock
/// the deposit in a channel the server never records.
#[tokio::test]
async fn test_open_rejects_bad_voucher_before_broadcast() {
    let payer = alloy::signers::local::PrivateKeySigner::random();
    let stranger = alloy::signers::local::PrivateKeySigner::random();

    let wrong_signer = open_credential(&payer, payer.address(), 10_000, &stranger, 1_000).await;
    let exceeds_deposit = open_credential(&payer, payer.address(), 10_000, &payer, 10_001).await;
    // The session charges 1_000 per unit, which a deposit of 999 cannot pay.
    let below_amount = open_credential(&payer, payer.address(), 999, &payer, 0).await;

    for ((channel_id, request, credential), expected) in [
        (wrong_signer, ErrorCode::InvalidSignature),
        (exceeds_deposit, ErrorCode::AmountExceedsDeposit),
        (below_amount, ErrorCode::InsufficientBalance),
    ] {
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        push_mined_transaction(&asserter);
        let method = mocked_session_method(store.clone(), asserter.clone());

        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(expected), "{}", err.message);
        assert_eq!(asserter.read_q().len(), 3, "transaction was broadcast");
        assert!(store.get_channel_sync(&channel_id).is_none());
    }
}

/// Without an authorized signer in the open call, the payer signs vouchers.
#[tokio::test]
async fn test_open_stores_channel_after_broadcast() {
    let payer = alloy::signers::local::PrivateKeySigner::random();
    let (channel_id, request, credential) =
        open_credential(&payer, Address::ZERO, 10_000, &payer, 1_000).await;

    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    push_mined_transaction(&asserter);
    push_on_chain_channel(&asserter, payer.address(), Address::ZERO, 10_000);
    let method = mocked_session_method(store.clone(), asserter);

    method.verify_session(&credential, &request).await.unwrap();

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert_eq!(stored.authorized_signer, payer.address());
    assert_eq!(stored.deposit, 10_000);
    assert_eq!(stored.highest_voucher_amount, 1_000);
}

/// A TIP-1034 open credential for `salt` and `authorized_signer`, with a
/// voucher for 1_000 that `sign` signs from its digest.
fn precompile_open_credential(
    salt: B256,
    authorized_signer: Address,
    sign: impl FnOnce(B256) -> Vec<u8>,
) -> (
    String,
    crate::protocol::intents::SessionRequest,
    crate::protocol::core::PaymentCredential,
) {
    use crate::protocol::core::{Base64UrlJson, PaymentChallenge, PaymentCredential};
    use crate::protocol::intents::SessionRequest;
    use crate::protocol::methods::tempo::precompile_voucher::{
        compute_precompile_channel_id_with_escrow, precompile_voucher_signing_hash_with_escrow,
    };
    use alloy::consensus::SignableTransaction;
    use alloy::eips::Encodable2718;
    use alloy::primitives::aliases::U96;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolCall;
    use tempo_alloy::contracts::precompiles::{
        ITIP20ChannelReserve, TIP20_CHANNEL_RESERVE_ADDRESS as RESERVE,
    };
    use tempo_alloy::primitives::transaction::Call;
    use tempo_alloy::primitives::TempoTransaction;

    let payer = alloy::signers::local::PrivateKeySigner::random();
    let open = ITIP20ChannelReserve::openCall {
        payee: TEST_PAYEE,
        operator: Address::ZERO,
        token: TEST_TOKEN,
        deposit: U96::from(10_000u64),
        salt,
        authorizedSigner: authorized_signer,
    };
    let tx = TempoTransaction {
        chain_id: 42431,
        gas_limit: 500_000,
        max_fee_per_gas: 1_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        calls: vec![Call {
            to: alloy::primitives::TxKind::Call(RESERVE),
            value: alloy::primitives::U256::ZERO,
            input: Bytes::from(open.abi_encode()),
        }],
        ..Default::default()
    };
    let mut buf = Vec::new();
    tx.encode_for_signing(&mut buf);
    buf.extend_from_slice(payer.address().as_slice());
    let expiring_nonce_hash = alloy::primitives::keccak256(buf);
    let signature = payer.sign_hash_sync(&tx.signature_hash()).unwrap();
    let transaction = alloy::hex::encode_prefixed(tx.into_signed(signature.into()).encoded_2718());

    let channel_id = compute_precompile_channel_id_with_escrow(
        payer.address(),
        TEST_PAYEE,
        Address::ZERO,
        TEST_TOKEN,
        salt,
        authorized_signer,
        expiring_nonce_hash,
        RESERVE,
        42431,
    );
    let digest =
        precompile_voucher_signing_hash_with_escrow(channel_id, 1_000, RESERVE, 42431).unwrap();
    let voucher = sign(digest);

    let request = SessionRequest {
        amount: "1000".to_string(),
        currency: TEST_TOKEN.to_string(),
        recipient: Some(TEST_PAYEE.to_string()),
        method_details: Some(serde_json::json!({
            "escrowContract": RESERVE.to_string(),
            "chainId": 42431,
        })),
        ..Default::default()
    };
    let challenge = PaymentChallenge::new(
        "test-id",
        "api.example.com",
        METHOD_NAME,
        INTENT_SESSION,
        Base64UrlJson::from_typed(&request).unwrap(),
    );
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        SessionCredentialPayload::Open {
            payload_type: "transaction".to_string(),
            channel_id: channel_id.to_string(),
            transaction,
            descriptor: Some(
                crate::protocol::methods::tempo::session::ChannelDescriptor {
                    payer: payer.address().to_string(),
                    payee: TEST_PAYEE.to_string(),
                    operator: Address::ZERO.to_string(),
                    token: TEST_TOKEN.to_string(),
                    salt: salt.to_string(),
                    authorized_signer: authorized_signer.to_string(),
                    expiring_nonce_hash: expiring_nonce_hash.to_string(),
                },
            ),
            settlement_route: None,
            authorized_signer: None,
            cumulative_amount: "1000".to_string(),
            signature: alloy::hex::encode_prefixed(&voucher),
        },
    );
    (channel_id.to_string(), request, credential)
}

/// A `0x05` opening voucher for a configuration the payer chose as salt but
/// the account never registered: the open would record a zero opening
/// commitment, which that voucher does not satisfy, so it is rejected
/// before broadcast.
#[tokio::test]
async fn test_precompile_open_rejects_salt_voucher_signer_never_committed() {
    use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};

    let keys = owners(1);
    let mut cfg = config(&keys, 1);
    let account = cfg.account_address().unwrap();
    cfg.version = 1;
    let salt = cfg.commitment().unwrap();
    let (channel_id, request, credential) = precompile_open_credential(salt, account, |digest| {
        sign(&[&keys[0]], account, &cfg, digest).to_bytes().to_vec()
    });

    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&B256::ZERO); // getConfigCommitment
    push_mined_transaction(&asserter);
    let method =
        mocked_session_method(store.clone(), asserter.clone()).with_configurable_vouchers(true);

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(ErrorCode::InvalidSignature),
        "{}",
        err.message
    );
    assert_eq!(asserter.read_q().len(), 3, "transaction was broadcast");
    assert!(store.get_channel_sync(&channel_id).is_none());
}

/// A signer whose configuration commitment is the salt opens a channel with
/// that opening commitment, which a primitive voucher never settles: it is
/// rejected before the open is broadcast, not after funding.
#[tokio::test]
async fn test_precompile_open_rejects_primitive_voucher_under_signer_commitment() {
    use alloy::signers::SignerSync;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let commitment = B256::repeat_byte(0x5c);
    let (channel_id, request, credential) =
        precompile_open_credential(commitment, signer.address(), |digest| {
            signer.sign_hash_sync(&digest).unwrap().as_bytes().to_vec()
        });

    for configurable in [false, true] {
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&commitment); // getConfigCommitment
        push_mined_transaction(&asserter);
        let method = mocked_session_method(store.clone(), asserter.clone())
            .with_configurable_vouchers(configurable);

        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            Some(ErrorCode::InvalidSignature),
            "{}",
            err.message
        );
        assert_eq!(asserter.read_q().len(), 3, "transaction was broadcast");
        assert!(store.get_channel_sync(&channel_id).is_none());
    }
}

/// A salt that is neither random for a signer without a commitment nor the
/// signer's commitment would make the open revert: it is rejected first.
#[tokio::test]
async fn test_precompile_open_rejects_salt_other_than_signer_commitment() {
    use alloy::signers::SignerSync;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let (channel_id, request, credential) =
        precompile_open_credential(B256::repeat_byte(0xab), signer.address(), |digest| {
            signer.sign_hash_sync(&digest).unwrap().as_bytes().to_vec()
        });

    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&B256::repeat_byte(0x5c)); // getConfigCommitment
    push_mined_transaction(&asserter);
    let method = mocked_session_method(store.clone(), asserter.clone());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(ErrorCode::CredentialMismatch),
        "{}",
        err.message
    );
    assert_eq!(asserter.read_q().len(), 3, "transaction was broadcast");
    assert!(store.get_channel_sync(&channel_id).is_none());
}

/// With configurable vouchers on, a `0x05` opening voucher verifies before
/// broadcast against the signer's commitment, which is the salt. When the
/// open receipt then records no opening commitment, that voucher is invalid
/// for the channel and the open is rejected instead of stored.
#[tokio::test]
async fn test_precompile_open_rechecks_salt_voucher_against_receipt() {
    use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};
    use alloy::primitives::aliases::U96;
    use alloy::sol_types::SolValue;

    let keys = owners(1);
    let mut cfg = config(&keys, 1);
    let account = cfg.account_address().unwrap();
    cfg.version = 1;
    let salt = cfg.commitment().unwrap();
    let (channel_id, request, credential) = precompile_open_credential(salt, account, |digest| {
        sign(&[&keys[0]], account, &cfg, digest).to_bytes().to_vec()
    });

    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&salt); // getConfigCommitment
                                  // Mined, with no `OpeningCommitmentRecorded` log: the opening commitment is zero.
    push_mined_transaction(&asserter);
    asserter.push_success(&Bytes::from(
        (U96::ZERO, U96::from(10_000u64), 0u32).abi_encode_params(),
    ));
    let method =
        mocked_session_method(store.clone(), asserter.clone()).with_configurable_vouchers(true);

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(ErrorCode::InvalidSignature),
        "{}",
        err.message
    );
    assert!(store.get_channel_sync(&channel_id).is_none());
}

#[tokio::test]
async fn unsupported_store_rejects_open_before_transaction_processing() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::TempoNetwork;

    use crate::store::{
        AtomicStore, BoxFuture, MemoryStore, PutOptions, Store, StoreError, UpdateFn,
    };

    // A custom store whose backend has no atomic update.
    struct UnsupportedStore(MemoryStore);
    impl Store for UnsupportedStore {
        fn get(&self, key: &str) -> BoxFuture<'_, Result<Option<serde_json::Value>, StoreError>> {
            self.0.get(key)
        }
        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: PutOptions,
        ) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.put(key, value, options)
        }
        fn delete(&self, key: &str) -> BoxFuture<'_, Result<(), StoreError>> {
            self.0.delete(key)
        }
    }
    impl AtomicStore for UnsupportedStore {
        fn update_raw<'a>(
            &'a self,
            _key: &'a str,
            _f: &'a mut UpdateFn<'a>,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            Box::pin(async { Err(StoreError::AtomicUnsupported) })
        }
    }

    let store = Arc::new(crate::store::ChannelStoreAdapter::new(
        Arc::new(UnsupportedStore(MemoryStore::new())),
        "channels:",
    ));
    // Any RPC call would fail: store capability must be checked before funding.
    let provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(Asserter::new());
    let method = SessionMethod::new(
        provider,
        store,
        SessionMethodConfig {
            escrow_contract: Address::repeat_byte(0x55),
            chain_id: 42431,
            min_voucher_delta: 0,
        },
    );
    let (request, credential) = build_session_credential(
        Some("0x2222222222222222222222222222222222222222"),
        "0x3333333333333333333333333333333333333333",
        SessionCredentialPayload::Open {
            payload_type: "transaction".into(),
            channel_id: B256::repeat_byte(0x11).to_string(),
            transaction: "0x".into(),
            descriptor: None,
            settlement_route: None,
            authorized_signer: None,
            cumulative_amount: "1000".into(),
            signature: "0x".into(),
        },
    );
    let error = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("atomic operation"), "{error}");
}

/// An opening credential's source must be the payer its transaction's
/// signature authenticates (mppx "open source transaction authentication").
mod open_source {
    use super::*;
    use alloy::eips::Encodable2718;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolValue;
    use tempo_alloy::primitives::transaction::{
        KeyAuthorization, KeychainSignature, PrimitiveSignature, SignatureType, TempoSignature,
    };
    use tempo_alloy::primitives::TempoTransaction;

    const CHAIN_ID: u64 = 42431;

    fn tx() -> TempoTransaction {
        TempoTransaction {
            chain_id: CHAIN_ID,
            gas_limit: 500_000,
            calls: vec![tempo_alloy::primitives::transaction::Call {
                to: alloy::primitives::TxKind::Call(TEST_ESCROW),
                value: alloy::primitives::U256::ZERO,
                input: Bytes::new(),
            }],
            ..Default::default()
        }
    }

    fn encode(tx: TempoTransaction, signature: TempoSignature) -> Vec<u8> {
        tx.into_signed(signature).encoded_2718()
    }

    fn direct(signer: &PrivateKeySigner) -> Vec<u8> {
        let tx = tx();
        let signature = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
        encode(tx, signature.into())
    }

    fn keychain(tx: TempoTransaction, account: Address, key: &PrivateKeySigner) -> Vec<u8> {
        let hash = KeychainSignature::signing_hash(tx.signature_hash(), account);
        let inner = PrimitiveSignature::Secp256k1(key.sign_hash_sync(&hash).unwrap());
        encode(
            tx,
            TempoSignature::Keychain(KeychainSignature::new(account, inner)),
        )
    }

    fn inline(
        payer: &PrivateKeySigner,
        key: &PrivateKeySigner,
        chain_id: u64,
        expiry: Option<u64>,
    ) -> Vec<u8> {
        inline_signed_by(payer, payer.address(), key, key, chain_id, expiry)
    }

    /// A transaction signed by \`signer\` for \`account\`, carrying an inline
    /// authorization of \`authorized\` signed by \`authorizer\`.
    fn inline_signed_by(
        authorizer: &PrivateKeySigner,
        account: Address,
        authorized: &PrivateKeySigner,
        signer: &PrivateKeySigner,
        chain_id: u64,
        expiry: Option<u64>,
    ) -> Vec<u8> {
        inline_signed_for(
            authorizer, account, authorized, signer, chain_id, expiry, None,
        )
    }

    /// [`inline_signed_by`] with the authorization's target `account` set.
    fn inline_signed_for(
        authorizer: &PrivateKeySigner,
        account: Address,
        authorized: &PrivateKeySigner,
        signer: &PrivateKeySigner,
        chain_id: u64,
        expiry: Option<u64>,
        target: Option<Address>,
    ) -> Vec<u8> {
        let mut authorization = KeyAuthorization::unrestricted(
            chain_id,
            SignatureType::Secp256k1,
            authorized.address(),
        );
        if let Some(expiry) = expiry {
            authorization = authorization.with_expiry(expiry);
        }
        authorization.account = target;
        let signature = authorizer
            .sign_hash_sync(&authorization.signature_hash())
            .unwrap();
        let mut tx = tx();
        tx.key_authorization =
            Some(authorization.into_signed(PrimitiveSignature::Secp256k1(signature)));
        keychain(tx, account, signer)
    }

    fn source(address: Address) -> String {
        format!("did:pkh:eip155:{CHAIN_ID}:{}", address.to_checksum(None))
    }

    fn push_key(
        asserter: &alloy::providers::mock::Asserter,
        key: Address,
        expiry: u64,
        revoked: bool,
    ) {
        asserter.push_success(&Bytes::from(
            (alloy::primitives::U256::ZERO, key, expiry, false, revoked).abi_encode_params(),
        ));
    }

    async fn check(
        asserter: alloy::providers::mock::Asserter,
        source: Option<&str>,
        payer: Address,
        tx: &[u8],
    ) -> Result<(), VerificationError> {
        let provider = alloy::providers::ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter);
        precompile::verify_open_source(&provider, source, CHAIN_ID, payer, tx).await
    }

    const NOT_AUTHENTICATED: &str =
        "credential source is not authenticated by transaction signature";

    #[tokio::test]
    async fn accepts_authenticated_payers() {
        let payer = PrivateKeySigner::random();
        let key = PrivateKeySigner::random();
        let src = source(payer.address());
        let none = alloy::providers::mock::Asserter::new;

        check(none(), Some(&src), payer.address(), &direct(&payer))
            .await
            .unwrap();
        check(
            none(),
            Some(&src),
            payer.address(),
            &inline(&payer, &key, CHAIN_ID, None),
        )
        .await
        .unwrap();
        check(
            none(),
            Some(&src),
            payer.address(),
            &inline_signed_for(
                &payer,
                payer.address(),
                &key,
                &key,
                CHAIN_ID,
                None,
                Some(payer.address()),
            ),
        )
        .await
        .unwrap();
        let active = none();
        push_key(&active, key.address(), u64::MAX, false);
        check(
            active,
            Some(&src),
            payer.address(),
            &keychain(tx(), payer.address(), &key),
        )
        .await
        .unwrap();
        // Without a source there is nothing to bind.
        check(none(), None, payer.address(), &[]).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_unauthenticated_sources() {
        let payer = PrivateKeySigner::random();
        let key = PrivateKeySigner::random();
        let src = source(payer.address());
        let none = alloy::providers::mock::Asserter::new;
        let keyed = keychain(tx(), payer.address(), &key);

        let revoked = none();
        push_key(&revoked, key.address(), u64::MAX, true);
        let expired = none();
        push_key(&expired, key.address(), 1, false);
        // The keychain reports a key it does not hold as all zeroes.
        let missing = || {
            let asserter = none();
            push_key(&asserter, Address::ZERO, 0, false);
            asserter
        };
        let other = PrivateKeySigner::random();

        // An inline authorization that does not prove the signing key falls
        // back to the keychain, where these keys are not active.
        let cases: Vec<(&str, alloy::providers::mock::Asserter, Vec<u8>)> = vec![
            ("key signs directly", none(), direct(&key)),
            ("revoked key", revoked, keyed.clone()),
            ("expired key", expired, keyed.clone()),
            ("unknown key", missing(), keyed),
            ("wrong chain", missing(), inline(&payer, &key, 999, None)),
            (
                "expired authorization",
                missing(),
                inline(&payer, &key, CHAIN_ID, Some(1)),
            ),
            (
                "authorization signed by someone other than the payer",
                missing(),
                inline_signed_by(&other, payer.address(), &key, &key, CHAIN_ID, None),
            ),
            (
                "authorized by the signing key itself",
                missing(),
                inline_signed_by(&key, payer.address(), &key, &key, CHAIN_ID, None),
            ),
            (
                "authorization for another key",
                missing(),
                inline_signed_by(&payer, payer.address(), &other, &key, CHAIN_ID, None),
            ),
            (
                "authorization targeting another account",
                missing(),
                inline_signed_for(
                    &payer,
                    payer.address(),
                    &key,
                    &key,
                    CHAIN_ID,
                    None,
                    Some(other.address()),
                ),
            ),
            ("not a transaction", none(), vec![0x76, 0x01]),
        ];
        for (name, asserter, tx) in cases {
            let err = check(asserter, Some(&src), payer.address(), &tx)
                .await
                .unwrap_err();
            assert_eq!(err.message, NOT_AUTHENTICATED, "{name}");
        }
    }

    /// A key already active for the payer authenticates it even when the
    /// transaction's inline authorization does not prove that key (one an
    /// admin key signed, or one for another key).
    #[tokio::test]
    async fn inline_authorization_falls_back_to_the_keychain() {
        let payer = PrivateKeySigner::random();
        let key = PrivateKeySigner::random();
        let admin = PrivateKeySigner::random();
        let src = source(payer.address());
        for tx in [
            inline_signed_by(&admin, payer.address(), &key, &key, CHAIN_ID, None),
            inline_signed_by(&payer, payer.address(), &admin, &key, CHAIN_ID, None),
        ] {
            let active = alloy::providers::mock::Asserter::new();
            push_key(&active, key.address(), u64::MAX, false);
            check(active.clone(), Some(&src), payer.address(), &tx)
                .await
                .unwrap();
            assert!(active.read_q().is_empty(), "keychain was not consulted");
        }
    }

    /// A keychain lookup that fails says nothing about the key: the client
    /// may retry rather than being told it is unauthorized.
    #[tokio::test]
    async fn keychain_lookup_failure_is_retryable() {
        let payer = PrivateKeySigner::random();
        let key = PrivateKeySigner::random();
        let src = source(payer.address());
        for tx in [
            keychain(tx(), payer.address(), &key),
            inline_signed_by(&key, payer.address(), &key, &key, CHAIN_ID, None),
        ] {
            let unavailable = alloy::providers::mock::Asserter::new();
            unavailable.push_failure_msg("unavailable");
            let err = check(unavailable, Some(&src), payer.address(), &tx)
                .await
                .unwrap_err();
            assert_eq!(err.code, Some(ErrorCode::NetworkError), "{}", err.message);
            assert!(err.retryable);
        }
    }

    /// A TIP-1107 configurable account: `owners` sign with threshold 1, at
    /// `version`, and `account` is the address it claims. A version-0 account
    /// is its derived address unless `account` says otherwise.
    struct Configurable {
        account: Address,
        config: tempo_alloy::primitives::transaction::ConfigurableAccountConfig,
        owners: Vec<PrivateKeySigner>,
    }

    impl Configurable {
        fn new(owners: Vec<PrivateKeySigner>, version: u64) -> Self {
            use tempo_alloy::primitives::transaction::{
                ConfigurableAccountConfig, ConfigurableAccountOwner,
            };
            let mut owners = owners;
            owners.sort_by_key(|owner| owner.address());
            let config = ConfigurableAccountConfig {
                salt: B256::repeat_byte(7),
                version,
                threshold: 1,
                owners: owners
                    .iter()
                    .map(|owner| ConfigurableAccountOwner {
                        owner: owner.address(),
                        weight: 1,
                    })
                    .collect(),
            };
            let account = config.derive_account().unwrap();
            Self {
                account,
                config,
                owners,
            }
        }

        /// The commitment the chain stores once the account registered.
        fn commitment(&self) -> B256 {
            self.config.commitment().unwrap()
        }

        /// A transaction `signer` signs for `account`, carrying an inline
        /// authorization of `authorized` that this account's first owner
        /// approves in this account's name.
        fn inline(
            &self,
            account: Address,
            authorized: &PrivateKeySigner,
            signer: &PrivateKeySigner,
            chain_id: u64,
            expiry: Option<u64>,
        ) -> Vec<u8> {
            self.inline_for(account, authorized, signer, chain_id, expiry, None)
        }

        /// [`Self::inline`] with the authorization's target `account` set.
        fn inline_for(
            &self,
            account: Address,
            authorized: &PrivateKeySigner,
            signer: &PrivateKeySigner,
            chain_id: u64,
            expiry: Option<u64>,
            target: Option<Address>,
        ) -> Vec<u8> {
            let mut authorization = KeyAuthorization::unrestricted(
                chain_id,
                SignatureType::Secp256k1,
                authorized.address(),
            );
            if let Some(expiry) = expiry {
                authorization = authorization.with_expiry(expiry);
            }
            authorization.account = target;
            let signature = self.approve(authorization.signature_hash());
            let mut tx = tx();
            tx.key_authorization = Some(authorization.into_signed(signature));
            keychain(tx, account, signer)
        }
    }

    impl Configurable {
        /// This account's owner quorum approval of `digest` in its name.
        fn approve(
            &self,
            digest: B256,
        ) -> tempo_alloy::primitives::transaction::ConfigurableAccountSignature {
            use tempo_alloy::primitives::transaction::{
                configurable_account_digest, ConfigurableAccountSignature,
            };
            let digest = configurable_account_digest(digest, self.account, self.config.version);
            let approval = self.owners[0].sign_hash_sync(&digest).unwrap();
            ConfigurableAccountSignature::try_new(
                self.account,
                self.config.clone(),
                vec![PrimitiveSignature::Secp256k1(approval)],
            )
            .unwrap()
        }

        /// A transaction for `chain_id` this account signs directly.
        fn direct(&self, chain_id: u64) -> Vec<u8> {
            let mut tx = tx();
            tx.chain_id = chain_id;
            let signature = self.approve(tx.signature_hash());
            encode(tx, TempoSignature::ConfigurableAccount(signature))
        }
    }

    /// The only request was `getConfigCommitment(account)` on the
    /// configurable account precompile, at the pending block, so a
    /// registration the open's own batch makes counts.
    fn assert_reads_commitment_at_pending(
        asserter: &alloy::providers::mock::Asserter,
        account: Address,
    ) {
        let requests = asserter.take_requests();
        assert_eq!(requests.len(), 1);
        let request: serde_json::Value =
            serde_json::from_str(requests[0].serialized().get()).unwrap();
        assert_eq!(request["method"], "eth_call");
        assert_eq!(request["params"][1], "pending", "{request}");
        let call = &request["params"][0];
        assert_eq!(
            call["to"].as_str().unwrap().to_lowercase(),
            "0xaacc000000000000000000000000000000000000",
            "{request}"
        );
        let input = call["input"]
            .as_str()
            .or(call["data"].as_str())
            .unwrap()
            .to_lowercase();
        assert!(input.ends_with(&format!("{account:x}")), "{request}");
    }

    fn push_commitment(asserter: &alloy::providers::mock::Asserter, commitment: B256) {
        asserter.push_success(&Bytes::from(commitment.abi_encode()));
    }

    /// A Tempo ID access key, installed by the transaction that opens the
    /// channel with an authorization its configurable account signs,
    /// authenticates that account once the approvals match the account's
    /// on-chain commitment: one read, no keychain lookup.
    #[tokio::test]
    async fn accepts_a_key_a_configurable_payer_authorizes() {
        let key = PrivateKeySigner::random();
        // A registered account, whose config the stored commitment binds,
        // and an unregistered one, which the version-0 config derives.
        let registered = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unregistered = Configurable::new(vec![PrivateKeySigner::random()], 0);
        for (payer, stored) in [
            (&registered, registered.commitment()),
            (&unregistered, B256::ZERO),
        ] {
            let asserter = alloy::providers::mock::Asserter::new();
            push_commitment(&asserter, stored);
            let tx = payer.inline_for(
                payer.account,
                &key,
                &key,
                CHAIN_ID,
                Some(u64::MAX),
                Some(payer.account),
            );
            check(
                asserter.clone(),
                Some(&source(payer.account)),
                payer.account,
                &tx,
            )
            .await
            .unwrap();
            assert!(asserter.read_q().is_empty(), "unexpected RPC reads");
            assert_reads_commitment_at_pending(&asserter, payer.account);
        }

        // A configurable authorization that proves nothing (another
        // account's config) still leaves a key already active for the payer
        // authenticating it through the keychain.
        let asserter = alloy::providers::mock::Asserter::new();
        push_commitment(&asserter, registered.commitment());
        push_key(&asserter, key.address(), u64::MAX, false);
        let mut forged = Configurable::new(vec![PrivateKeySigner::random()], 3);
        forged.account = registered.account;
        check(
            asserter.clone(),
            Some(&source(registered.account)),
            registered.account,
            &forged.inline(registered.account, &key, &key, CHAIN_ID, None),
        )
        .await
        .unwrap();
        assert!(asserter.read_q().is_empty(), "keychain was not consulted");
    }

    /// Only the payer's own config, as its on-chain commitment binds it,
    /// authenticates a key in the payer's name. Every forgery here names the
    /// payer, so a check of `account == payer` alone accepts it.
    #[tokio::test]
    async fn rejects_configurable_authorizations_that_do_not_prove_the_payer() {
        let key = PrivateKeySigner::random();
        let payer = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unregistered = Configurable::new(vec![PrivateKeySigner::random()], 0);
        let attacker = PrivateKeySigner::random();
        // The attacker's own config, claiming the payer's address.
        let forged = |version| {
            let mut forged = Configurable::new(vec![attacker.clone()], version);
            forged.account = payer.account;
            forged
        };
        let forged_unregistered = {
            let mut forged = Configurable::new(vec![attacker.clone()], 0);
            forged.account = unregistered.account;
            forged
        };
        // The payer's config, approved by someone who is not its owner.
        let not_owner = Configurable {
            owners: vec![attacker.clone()],
            ..Configurable::new(payer.owners.clone(), 3)
        };

        let commitment = Some(payer.commitment());
        let cases: Vec<(&str, Address, Option<B256>, Vec<u8>)> = vec![
            (
                "attacker's config, payer's commitment",
                payer.account,
                commitment,
                forged(3).inline(payer.account, &key, &key, CHAIN_ID, None),
            ),
            (
                "attacker's version-0 config against a registered payer",
                payer.account,
                commitment,
                forged(0).inline(payer.account, &key, &key, CHAIN_ID, None),
            ),
            (
                "attacker's version-0 config for an unregistered payer",
                unregistered.account,
                Some(B256::ZERO),
                forged_unregistered.inline(unregistered.account, &key, &key, CHAIN_ID, None),
            ),
            (
                "the payer's config after its commitment changed",
                payer.account,
                Some(B256::repeat_byte(9)),
                payer.inline(payer.account, &key, &key, CHAIN_ID, None),
            ),
            (
                "approved by a non-owner",
                payer.account,
                None,
                not_owner.inline(payer.account, &key, &key, CHAIN_ID, None),
            ),
        ];
        for (name, account, stored, tx) in cases {
            let asserter = alloy::providers::mock::Asserter::new();
            if let Some(stored) = stored {
                push_commitment(&asserter, stored);
            }
            // The authorization proves nothing, so the key must already be
            // active, which it is not.
            push_key(&asserter, Address::ZERO, 0, false);
            let err = check(asserter.clone(), Some(&source(account)), account, &tx)
                .await
                .unwrap_err();
            assert_eq!(err.message, NOT_AUTHENTICATED, "{name}");
            assert!(asserter.read_q().is_empty(), "{name}: unread responses");
        }
    }

    /// A configurable authorization for the wrong chain, already expired,
    /// for another key, or by another account proves nothing about the
    /// signing key, without reading the payer's commitment.
    #[tokio::test]
    async fn rejects_configurable_authorizations_out_of_scope() {
        let key = PrivateKeySigner::random();
        let other = PrivateKeySigner::random();
        let payer = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let another_account = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let cases = [
            (
                "wrong chain",
                payer.inline(payer.account, &key, &key, 999, None),
            ),
            (
                "any chain",
                payer.inline(payer.account, &key, &key, 0, None),
            ),
            (
                "expired authorization",
                payer.inline(payer.account, &key, &key, CHAIN_ID, Some(1)),
            ),
            (
                "authorization for another key",
                payer.inline(payer.account, &other, &key, CHAIN_ID, None),
            ),
            (
                "authorization by another account",
                another_account.inline(payer.account, &key, &key, CHAIN_ID, None),
            ),
            (
                "authorization targeting another account",
                payer.inline_for(
                    payer.account,
                    &key,
                    &key,
                    CHAIN_ID,
                    None,
                    Some(another_account.account),
                ),
            ),
        ];
        for (name, tx) in cases {
            let asserter = alloy::providers::mock::Asserter::new();
            push_key(&asserter, Address::ZERO, 0, false);
            let err = check(
                asserter.clone(),
                Some(&source(payer.account)),
                payer.account,
                &tx,
            )
            .await
            .unwrap_err();
            assert_eq!(err.message, NOT_AUTHENTICATED, "{name}");
            assert!(asserter.read_q().is_empty(), "{name}: unread responses");
        }
    }

    /// A commitment read that fails says nothing about the payer: the open
    /// is retryable, and neither accepted nor settled by the keychain.
    #[tokio::test]
    async fn configurable_commitment_read_failure_is_retryable() {
        let key = PrivateKeySigner::random();
        let payer = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unavailable = alloy::providers::mock::Asserter::new();
        unavailable.push_failure_msg("unavailable");
        // An active key would authenticate the payer if the failed read
        // fell back to the keychain.
        push_key(&unavailable, key.address(), u64::MAX, false);
        let err = check(
            unavailable.clone(),
            Some(&source(payer.account)),
            payer.account,
            &payer.inline(payer.account, &key, &key, CHAIN_ID, None),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::NetworkError), "{}", err.message);
        assert!(err.retryable);
        assert_eq!(unavailable.read_q().len(), 1, "keychain was consulted");
    }

    /// A transaction a configurable payer signs directly authenticates it
    /// once the approvals match the payer's on-chain commitment, read at the
    /// pending block: a registration the open's own batch makes counts.
    #[tokio::test]
    async fn accepts_a_configurable_payer_signing_directly() {
        let registered = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unregistered = Configurable::new(vec![PrivateKeySigner::random()], 0);
        for (payer, stored) in [
            (&registered, registered.commitment()),
            (&unregistered, B256::ZERO),
        ] {
            let asserter = alloy::providers::mock::Asserter::new();
            push_commitment(&asserter, stored);
            check(
                asserter.clone(),
                Some(&source(payer.account)),
                payer.account,
                &payer.direct(CHAIN_ID),
            )
            .await
            .unwrap();
            assert!(asserter.read_q().is_empty(), "unexpected RPC reads");
            assert_reads_commitment_at_pending(&asserter, payer.account);
        }
    }

    /// Every forgery here names the payer, so a check of `account == payer`
    /// alone accepts it. Out-of-scope signatures are refused without a read.
    #[tokio::test]
    async fn rejects_direct_configurable_signatures_that_do_not_prove_the_payer() {
        let payer = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unregistered = Configurable::new(vec![PrivateKeySigner::random()], 0);
        let attacker = PrivateKeySigner::random();
        let forged = |claimed: Address, version| {
            let mut forged = Configurable::new(vec![attacker.clone()], version);
            forged.account = claimed;
            forged
        };
        let not_owner = Configurable {
            owners: vec![attacker.clone()],
            ..Configurable::new(payer.owners.clone(), 3)
        };
        let another_account = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let commitment = Some(payer.commitment());
        let cases: Vec<(&str, Address, Option<B256>, Vec<u8>)> = vec![
            (
                "attacker's config, payer's commitment",
                payer.account,
                commitment,
                forged(payer.account, 3).direct(CHAIN_ID),
            ),
            (
                "attacker's version-0 config against a registered payer",
                payer.account,
                commitment,
                forged(payer.account, 0).direct(CHAIN_ID),
            ),
            (
                "attacker's version-0 config for an unregistered payer",
                unregistered.account,
                Some(B256::ZERO),
                forged(unregistered.account, 0).direct(CHAIN_ID),
            ),
            (
                "the payer's config after its commitment changed",
                payer.account,
                Some(B256::repeat_byte(9)),
                payer.direct(CHAIN_ID),
            ),
            (
                "approved by a non-owner",
                payer.account,
                None,
                not_owner.direct(CHAIN_ID),
            ),
            ("wrong chain", payer.account, None, payer.direct(999)),
            (
                "another account",
                payer.account,
                None,
                another_account.direct(CHAIN_ID),
            ),
        ];
        for (name, account, stored, tx) in cases {
            let asserter = alloy::providers::mock::Asserter::new();
            if let Some(stored) = stored {
                push_commitment(&asserter, stored);
            }
            // A stray response a mutant could take for a zero commitment.
            push_commitment(&asserter, B256::ZERO);
            let err = check(asserter.clone(), Some(&source(account)), account, &tx)
                .await
                .unwrap_err();
            assert_eq!(err.message, NOT_AUTHENTICATED, "{name}");
            assert_eq!(asserter.read_q().len(), 1, "{name}: unexpected reads");
        }
    }

    /// A commitment read that fails says nothing about a directly signing
    /// configurable payer: the open is retryable, never accepted.
    #[tokio::test]
    async fn direct_configurable_commitment_read_failure_is_retryable() {
        let payer = Configurable::new(vec![PrivateKeySigner::random()], 3);
        let unavailable = alloy::providers::mock::Asserter::new();
        unavailable.push_failure_msg("unavailable");
        let err = check(
            unavailable,
            Some(&source(payer.account)),
            payer.account,
            &payer.direct(CHAIN_ID),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::NetworkError), "{}", err.message);
        assert!(err.retryable);
    }

    #[tokio::test]
    async fn rejects_a_source_that_is_not_the_payer() {
        let payer = PrivateKeySigner::random();
        let other = PrivateKeySigner::random();
        let err = check(
            alloy::providers::mock::Asserter::new(),
            Some(&source(other.address())),
            payer.address(),
            &direct(&payer),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.message,
            "credential source does not match transaction payer"
        );
    }
}

/// handle_open binds a sourced open credential to the payer its transaction
/// signature authenticates, before broadcasting anything.
#[tokio::test]
async fn test_open_binds_credential_source_before_broadcast() {
    let payer = alloy::signers::local::PrivateKeySigner::random();
    let other = alloy::signers::local::PrivateKeySigner::random();
    let did = |chain_id: u64, address: Address| {
        format!("did:pkh:eip155:{chain_id}:{}", address.to_checksum(None))
    };

    // The payer's own source opens the channel.
    let (channel_id, request, mut credential) =
        open_credential(&payer, Address::ZERO, 10_000, &payer, 1_000).await;
    credential.source = Some(did(42431, payer.address()));
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    push_mined_transaction(&asserter);
    push_on_chain_channel(&asserter, payer.address(), Address::ZERO, 10_000);
    let method = mocked_session_method(store.clone(), asserter);
    method.verify_session(&credential, &request).await.unwrap();
    assert!(store.get_channel_sync(&channel_id).is_some());

    for (source, expected) in [
        ("not-a-did".to_string(), "credential source is invalid"),
        (did(4217, payer.address()), "credential source is invalid"),
        (
            did(42431, other.address()),
            "credential source does not match transaction payer",
        ),
    ] {
        let (channel_id, request, mut credential) =
            open_credential(&payer, Address::ZERO, 10_000, &payer, 1_000).await;
        credential.source = Some(source.clone());
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        push_mined_transaction(&asserter);
        let queued = asserter.read_q().len();
        let method = mocked_session_method(store.clone(), asserter.clone());
        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(err.message, expected, "{source}");
        assert_eq!(asserter.read_q().len(), queued, "transaction was broadcast");
        assert!(store.get_channel_sync(&channel_id).is_none());
    }
}

/// The TIP-1034 branch of handle_open binds a sourced open credential to the
/// payer its transaction signature authenticates before broadcasting: a
/// malformed source, a source on another chain or one naming another account
/// is refused with the transaction unsent, while the payer's own source gets
/// past the check.
#[tokio::test]
async fn test_precompile_open_binds_credential_source_before_broadcast() {
    use alloy::eips::Encodable2718;
    use alloy::signers::local::PrivateKeySigner;
    use alloy::signers::SignerSync;
    use alloy::sol_types::SolCall;
    use tempo_alloy::contracts::precompiles::{
        ITIP20ChannelReserve, TIP20_CHANNEL_RESERVE_ADDRESS,
    };
    use tempo_alloy::primitives::transaction::Call;
    use tempo_alloy::primitives::TempoTransaction;

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let did = |chain_id: u64, address: Address| {
        format!("did:pkh:eip155:{chain_id}:{}", address.to_checksum(None))
    };
    // A TIP-1034 open of a 10_000 deposit, with a voucher for `cumulative`.
    let open = |payer: &PrivateKeySigner, cumulative: u128| {
        let salt = B256::repeat_byte(0xab);
        let tx = TempoTransaction {
            chain_id: 42431,
            gas_limit: 500_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            calls: vec![Call {
                to: alloy::primitives::TxKind::Call(escrow),
                value: alloy::primitives::U256::ZERO,
                input: ITIP20ChannelReserve::openCall::new((
                    TEST_PAYEE,
                    Address::ZERO,
                    TEST_TOKEN,
                    alloy::primitives::Uint::from(10_000u64),
                    salt,
                    Address::ZERO,
                ))
                .abi_encode()
                .into(),
            }],
            ..Default::default()
        };
        // The precompile's expiringNonceHash: the signing encoding, then the sender.
        let mut buf = Vec::new();
        alloy::consensus::SignableTransaction::encode_for_signing(&tx, &mut buf);
        buf.extend_from_slice(payer.address().as_slice());
        let nonce_hash = alloy::primitives::keccak256(buf);
        let channel_id = crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id_with_escrow(
            payer.address(),
            TEST_PAYEE,
            Address::ZERO,
            TEST_TOKEN,
            salt,
            Address::ZERO,
            nonce_hash,
            escrow,
            42431,
        );
        let signature = payer.sign_hash_sync(&tx.signature_hash()).unwrap();
        let transaction =
            alloy::hex::encode_prefixed(tx.into_signed(signature.into()).encoded_2718());
        let voucher_hash =
            crate::protocol::methods::tempo::precompile_voucher_signing_hash_with_escrow(
                channel_id, cumulative, escrow, 42431,
            )
            .unwrap();
        let voucher = payer.sign_hash_sync(&voucher_hash).unwrap();
        let request = crate::protocol::intents::SessionRequest {
            amount: "1000".to_string(),
            currency: TEST_TOKEN.to_string(),
            recipient: Some(TEST_PAYEE.to_string()),
            method_details: Some(serde_json::json!({
                "escrowContract": escrow.to_string(),
                "chainId": 42431,
            })),
            ..Default::default()
        };
        let challenge = crate::protocol::core::PaymentChallenge::new(
            "test-id",
            "api.example.com",
            METHOD_NAME,
            INTENT_SESSION,
            crate::protocol::core::Base64UrlJson::from_typed(&request).unwrap(),
        );
        let descriptor = crate::protocol::methods::tempo::session::ChannelDescriptor {
            payer: format!("{:#x}", payer.address()),
            payee: format!("{TEST_PAYEE:#x}"),
            operator: format!("{:#x}", Address::ZERO),
            token: format!("{TEST_TOKEN:#x}"),
            salt: format!("{salt:#x}"),
            authorized_signer: format!("{:#x}", Address::ZERO),
            expiring_nonce_hash: format!("{nonce_hash:#x}"),
        };
        let credential = crate::protocol::core::PaymentCredential::new(
            challenge.to_echo(),
            SessionCredentialPayload::Open {
                payload_type: "transaction".to_string(),
                channel_id: channel_id.to_string(),
                transaction,
                descriptor: Some(descriptor),
                settlement_route: None,
                authorized_signer: None,
                cumulative_amount: cumulative.to_string(),
                signature: alloy::hex::encode_prefixed(voucher.as_bytes()),
            },
        );
        (channel_id.to_string(), request, credential)
    };
    let payer = PrivateKeySigner::random();
    let other = PrivateKeySigner::random();

    let run = |source: String, cumulative: u128| {
        let (channel_id, request, mut credential) = open(&payer, cumulative);
        credential.source = Some(source);
        async move {
            let store = Arc::new(InMemoryChannelStore::new());
            let asserter = alloy::providers::mock::Asserter::new();
            push_mined_transaction(&asserter);
            let queued = asserter.read_q().len();
            let method = mocked_session_method(store.clone(), asserter.clone());
            let err = method
                .verify_session(&credential, &request)
                .await
                .unwrap_err();
            assert_eq!(asserter.read_q().len(), queued, "transaction was broadcast");
            assert!(store.get_channel_sync(&channel_id).is_none());
            err
        }
    };

    for (source, expected) in [
        ("not-a-did".to_string(), "credential source is invalid"),
        (did(4217, payer.address()), "credential source is invalid"),
        (
            did(42431, other.address()),
            "credential source does not match transaction payer",
        ),
    ] {
        let err = run(source.clone(), 1_000).await;
        assert_eq!(err.message, expected, "{source}");
    }

    // The payer's own source passes the binding and reaches the voucher check,
    // which still runs before any broadcast.
    let err = run(did(42431, payer.address()), 10_001).await;
    assert_eq!(
        err.code,
        Some(ErrorCode::AmountExceedsDeposit),
        "{}",
        err.message
    );
}
