//! Paying with precompile and legacy channels.

use super::*;

#[cfg(feature = "tempo")]
#[tokio::test]
async fn pay_branches_to_precompile_voucher_for_existing_precompile_channel() {
    use alloy::signers::local::PrivateKeySigner;
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::channel_ops::{build_channel_descriptor, ChannelEntry};
    use crate::protocol::core::{Base64UrlJson, PaymentChallenge};
    use crate::protocol::methods::tempo::precompile_voucher::{
        compute_precompile_channel_id, sign_precompile_voucher,
    };

    let signer = PrivateKeySigner::random();
    let payer = signer.address();
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let operator = Address::repeat_byte(0x33);
    let salt = B256::repeat_byte(0xab);
    let authorized_signer = payer;
    let chain_id = 42431u64;
    let expiring_nonce_hash = B256::repeat_byte(0xcd);

    let channel_id = compute_precompile_channel_id(
        payer,
        payee,
        operator,
        currency,
        salt,
        authorized_signer,
        expiring_nonce_hash,
        chain_id,
    );
    let descriptor = build_channel_descriptor(
        payer,
        payee,
        operator,
        currency,
        salt,
        authorized_signer,
        expiring_nonce_hash,
    );

    let mut provider =
        TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
    provider.rpc_chain_id.set(chain_id).unwrap();
    let unsettled = channel_state_response(10_000);
    mock_rpc(&mut provider, &[&unsettled, &unsettled, &unsettled]);

    // Pre-seed an open precompile channel under the registry key.
    let key = TempoSessionProvider::channel_key(
        &payee,
        &currency,
        &TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    );
    provider.channels.lock().unwrap().insert(
        key.clone(),
        ChannelEntry {
            channel_id,
            salt,
            cumulative_amount: 1_000,
            deposit: 10_000,
            descriptor: Some(descriptor.clone()),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
            opened: true,
        },
    );
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), key.clone());

    let req = SessionRequest {
        amount: "500".to_string(),
        currency: currency.to_string(),
        recipient: Some(payee.to_string()),
        method_details: Some(serde_json::json!({
            "chainId": chain_id,
            "escrowContract": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "operator": operator.to_string(),
        })),
        ..Default::default()
    };
    let challenge = PaymentChallenge::new(
        "test-challenge",
        "rpc.example.com",
        crate::protocol::methods::tempo::METHOD_NAME,
        crate::protocol::methods::tempo::INTENT_SESSION,
        Base64UrlJson::from_typed(&req).unwrap(),
    );

    // A cancelled open retains its descriptor and amount, but cannot authorize
    // a larger voucher until a receipt or recovery snapshot reconciles it.
    let entry = provider.channels.lock().unwrap().get(&key).unwrap().clone();
    provider.persist_channel(&entry).await.unwrap();
    let store_key = TempoSessionProvider::store_key(&entry).unwrap();
    provider.pending_opens.lock().unwrap().insert(
        channel_id.to_string(),
        PendingOpen {
            payload: None,
            challenge_id: challenge.id.clone(),
            store_key: store_key.clone(),
        },
    );
    let pending_credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash("0xpending"),
    );
    provider.persist_channel(&entry).await.unwrap();
    provider.abandon_payment(&challenge, &pending_credential);
    let error = provider
        .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 1500)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("settlement reconciliation"));
    let mut restarted = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com")
        .unwrap()
        .with_channel_store(provider.channel_store.clone());
    mock_rpc(&mut restarted, &["0xa5bf", &channel_state_response(10_000)]);
    let retry = restarted.pay(&challenge).await.unwrap();
    let payload: SessionCredentialPayload = serde_json::from_value(retry.payload.clone()).unwrap();
    assert!(
        matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "1000")
    );
    restarted.abandon_payment(&challenge, &retry);
    assert!(restarted
        .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 1500)
        .await
        .is_err());
    for _ in 0..2 {
        let retry = provider.pay(&challenge).await.unwrap();
        let payload: SessionCredentialPayload =
            serde_json::from_value(retry.payload.clone()).unwrap();
        assert!(
            matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "1000")
        );
        provider.abandon_payment(&challenge, &retry);
    }
    let mut forged_request = req.clone();
    let mut forged_descriptor = descriptor.clone();
    forged_descriptor.payer = Address::repeat_byte(0xee).to_string();
    forged_request.method_details.as_mut().unwrap()["sessionSnapshot"] = serde_json::json!({
        "acceptedCumulative": "1000", "chainId": chain_id, "channelId": channel_id.to_string(),
        "deposit": "10000", "descriptor": forged_descriptor, "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
        "requiredCumulative": "1500", "settled": "0", "spent": "1000"
    });
    let mut forged_challenge = challenge.clone();
    forged_challenge.request = Base64UrlJson::from_typed(&forged_request).unwrap();
    assert!(provider.pay(&forged_challenge).await.is_err());
    forged_request.method_details.as_mut().unwrap()["sessionSnapshot"]["descriptor"] =
        serde_json::to_value(&descriptor).unwrap();
    forged_request.method_details.as_mut().unwrap()["sessionSnapshot"]["channelId"] =
        serde_json::json!(B256::repeat_byte(0xef).to_string());
    forged_challenge.request = Base64UrlJson::from_typed(&forged_request).unwrap();
    assert!(provider
        .pay(&forged_challenge)
        .await
        .unwrap_err()
        .to_string()
        .contains("does not match pending channel"));
    assert!(provider
        .pending_opens
        .lock()
        .unwrap()
        .contains_key(&channel_id.to_string()));
    let retained = provider.channels.lock().unwrap().get(&key).unwrap().clone();
    assert_eq!(retained.cumulative_amount, 1_000);
    assert_eq!(retained.descriptor, Some(descriptor.clone()));
    let stored = provider
        .channel_store
        .get(&store_key.clone().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.cumulative_amount, 1_000);
    let retry = provider.pay(&challenge).await.unwrap();
    provider.commit_payment(&challenge, &retry).await.unwrap();
    assert!(provider
        .channel_store
        .get(&store_key.clone().unwrap())
        .await
        .unwrap()
        .unwrap()
        .pending_open
        .is_none());

    let credential = provider.pay(&challenge).await.expect("pay succeeds");
    assert_eq!(provider.pending_payment_leases.lock().unwrap().len(), 1);

    // Expected: precompile EIP-712 voucher signed over cumulative 1500.
    let expected_sig = sign_precompile_voucher(&signer, channel_id, 1_500, chain_id)
        .await
        .unwrap();
    let expected_hex = alloy::hex::encode_prefixed(&expected_sig);

    match credential
        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
        .unwrap()
    {
        crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
            signature,
            cumulative_amount,
            channel_id: cid,
            descriptor: actual_descriptor,
            ..
        } => {
            assert_eq!(cumulative_amount, "1500");
            assert_eq!(cid, channel_id.to_string());
            assert_eq!(
                serde_json::to_value(actual_descriptor).unwrap(),
                serde_json::to_value(Some(descriptor.clone())).unwrap()
            );
            assert_eq!(
                signature, expected_hex,
                "voucher must use precompile EIP-712 domain"
            );
        }
        other => panic!("expected voucher payload, got {other:?}"),
    }
    provider.abandon_payment(&challenge, &credential);
    assert!(provider.pending_payment_leases.lock().unwrap().is_empty());

    provider
        .channels
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .cumulative_amount = 9_500;
    let socket_credential = provider
        .application_websocket_credential(&challenge)
        .await
        .expect("socket authorization satisfies its opening challenge");
    match socket_credential
        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
        .unwrap()
    {
        crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
            cumulative_amount,
            ..
        } => assert_eq!(cumulative_amount, "10000"),
        other => panic!("expected voucher payload, got {other:?}"),
    }
    provider
        .commit_payment(&challenge, &socket_credential)
        .await
        .unwrap();

    let close_amount = 1_200;
    let expected_close_sig = sign_precompile_voucher(&signer, channel_id, close_amount, chain_id)
        .await
        .unwrap();
    let expected_close_hex = alloy::hex::encode_prefixed(&expected_close_sig);
    let close = provider
        .close_credential_at(&channel_id.to_string(), close_amount)
        .await
        .expect("close credential succeeds");
    match close
        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
        .unwrap()
    {
        crate::protocol::methods::tempo::session::SessionCredentialPayload::Close {
            channel_id: actual_channel_id,
            descriptor: actual_descriptor,
            cumulative_amount,
            signature,
            ..
        } => {
            assert_eq!(actual_channel_id, channel_id.to_string());
            assert_eq!(actual_descriptor, Some(descriptor));
            assert_eq!(cumulative_amount, close_amount.to_string());
            assert_eq!(signature, expected_close_hex);
        }
        other => panic!("expected close payload, got {other:?}"),
    }

    let error = provider
        .close_credential_at(&channel_id.to_string(), 10_001)
        .await
        .expect_err("close amount above the voucher ceiling must fail");
    assert!(error
        .to_string()
        .contains("exceeds locally authorized cumulative amount"));
}

#[tokio::test]
async fn pay_enforces_max_deposit_on_every_voucher() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider().with_max_deposit(1_200);
    // The channel holds a larger deposit than this provider may authorize.
    seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

    let err = provider.pay(&challenge).await.unwrap_err();

    assert!(
        err.to_string().contains("exceeds local max_deposit"),
        "{err}"
    );
    assert_eq!(provider.cumulative(), 1_000);
}

#[tokio::test]
async fn pay_enforces_max_deposit_on_a_recovered_legacy_channel() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use alloy::sol_types::SolValue;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = Address::repeat_byte(0x33);
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_max_deposit(1_200);
    let payer = provider.signer.address();
    let asserter = Asserter::new();
    let on_chain = (
        false,
        0u64,
        payer,
        payee,
        currency,
        Address::ZERO,
        10_000u128,
        1_000u128,
    );
    asserter.push_success(&alloy::primitives::Bytes::from(on_chain.abi_encode()));
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = PaymentChallenge::new(
        "test-id",
        "test-realm",
        "tempo",
        "session",
        crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1000",
            "currency": format!("{currency:#x}"),
            "recipient": format!("{payee:#x}"),
            "methodDetails": {
                "escrowContract": format!("{escrow:#x}"),
                "channelId": B256::repeat_byte(0x44).to_string(),
                "chainId": 42431
            }
        }))
        .unwrap(),
    );

    let err = provider.pay(&challenge).await.unwrap_err();

    assert!(
        err.to_string().contains("exceeds local max_deposit"),
        "{err}"
    );
    assert!(provider.channels().is_empty());
}

#[tokio::test]
async fn pay_does_not_resume_a_legacy_channel_that_cannot_cover_the_request() {
    use alloy::sol_types::SolValue;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = Address::repeat_byte(0x33);

    // 500 of the deposit are left; the amount of the second request does
    // not even fit the voucher type.
    for amount in [1_000, u128::MAX] {
        let mut provider = make_test_provider().with_allow_custom_escrow(true);
        let payer = provider.signer.address();
        let on_chain = (
            false,
            0u64,
            payer,
            payee,
            currency,
            Address::ZERO,
            1_500u128,
            1_000u128,
        );
        let on_chain = alloy::primitives::Bytes::from(on_chain.abi_encode()).to_string();
        mock_rpc(&mut provider, &[&on_chain]);
        let challenge = PaymentChallenge::new(
            "test-id",
            "test-realm",
            "tempo",
            "session",
            crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
                "amount": amount.to_string(),
                "currency": format!("{currency:#x}"),
                "recipient": format!("{payee:#x}"),
                "methodDetails": {
                    "escrowContract": format!("{escrow:#x}"),
                    "channelId": B256::repeat_byte(0x44).to_string(),
                    "chainId": 42431
                }
            }))
            .unwrap(),
        );

        // No deposit is configured, so falling through to a new channel
        // fails instead of signing a voucher above the deposit.
        let err = provider.pay(&challenge).await.unwrap_err();

        assert!(err.to_string().contains("No deposit amount"), "{err}");
        assert!(provider.channels().is_empty());
    }
}

#[tokio::test]
async fn abandoned_legacy_open_retries_without_increasing_authorization() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = Address::repeat_byte(0x33);
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000);
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    use alloy::sol_types::SolValue;
    let state = alloy::primitives::Bytes::from(
        (
            false,
            0u64,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
            Address::ZERO,
            0u128,
            0u128,
        )
            .abi_encode(),
    )
    .to_string();
    for _ in 0..3 {
        asserter.push_success(&state);
    }
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(payee, currency, escrow);

    let credential = provider.pay(&challenge).await.unwrap();

    assert!(matches!(
        credential.payload_as::<SessionCredentialPayload>().unwrap(),
        SessionCredentialPayload::Open { .. }
    ));
    assert_eq!(provider.channels().len(), 1);
    assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

    let channel = provider.channels().values().next().unwrap().clone();
    provider.abandon_payment(&challenge, &credential);
    for _ in 0..2 {
        let retry = provider.pay(&challenge).await.unwrap();
        assert_eq!(retry.payload, credential.payload);
        provider.abandon_payment(&challenge, &retry);
    }
    let retry = provider.pay(&challenge).await.unwrap();
    provider.commit_payment(&challenge, &retry).await.unwrap();
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    let next = provider.pay(&challenge).await.unwrap();
    assert!(
        matches!(next.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { cumulative_amount, .. }
            if cumulative_amount.parse::<u128>().unwrap() > channel.cumulative_amount)
    );
    provider.abandon_payment(&challenge, &next);
}

#[tokio::test]
async fn expired_open_is_replaced_only_after_chain_proves_it_unfunded() {
    use alloy::{
        providers::{mock::Asserter, ProviderBuilder},
        sol_types::SolValue,
    };
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    for native in [false, true] {
        for (timestamp, deposit, replace) in [(1, 0, false), (2, 10_000, false), (2, 0, true)] {
            let escrow = if native {
                TIP20_CHANNEL_RESERVE_ADDRESS
            } else {
                Address::repeat_byte(0x33)
            };
            let mut provider = make_test_provider()
                .with_allow_custom_escrow(true)
                .with_default_deposit(10_000);
            let asserter = Asserter::new();
            asserter.push_success(&"0x4a817c800");
            if native {
                asserter.push_success(&"0x5208");
            }
            provider.rpc_provider =
                ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
            let challenge = make_scoped_challenge(
                Address::repeat_byte(0x11),
                Address::repeat_byte(0x22),
                escrow,
            );
            let credential = provider.pay(&challenge).await.unwrap();
            provider.abandon_payment(&challenge, &credential);
            let (key, entry) = provider.channels().into_iter().next().unwrap();

            let unavailable = Asserter::new();
            unavailable.push_success(&serde_json::Value::Null);
            provider.rpc_provider =
                ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(unavailable);
            assert!(matches!(
                provider.reconcile_expired_open(&key, &entry, 1).await,
                Err(MppError::SessionPaymentOutcomeUnknown { .. })
            ));
            assert!(provider
                .pending_opens
                .lock()
                .unwrap()
                .contains_key(&entry.channel_id.to_string()));
            assert_eq!(provider.channels().len(), 1);

            let header = tempo_alloy::rpc::TempoHeaderResponse {
                inner: alloy::rpc::types::Header {
                    hash: B256::repeat_byte(0xee),
                    inner: tempo_alloy::primitives::TempoHeader {
                        inner: alloy::consensus::Header {
                            number: 100,
                            timestamp,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    total_difficulty: None,
                    size: None,
                },
                timestamp_millis: timestamp * 1000,
            };
            let block: alloy::rpc::types::Block<serde_json::Value, _> =
                alloy::rpc::types::Block::empty(header);
            let asserter = Asserter::new();
            asserter.push_success(&block);
            if timestamp > 1 {
                let state = if native {
                    channel_state_response(deposit)
                } else {
                    alloy::primitives::Bytes::from(
                        (
                            false,
                            0u64,
                            Address::ZERO,
                            Address::ZERO,
                            Address::ZERO,
                            Address::ZERO,
                            deposit,
                            0u128,
                        )
                            .abi_encode(),
                    )
                    .to_string()
                };
                asserter.push_success(&state);
            }
            if replace {
                asserter.push_success(&"0x4a817c800");
                if native {
                    asserter.push_success(&"0x5208");
                }
            }
            provider.rpc_provider =
                ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
            assert_eq!(
                provider
                    .reconcile_expired_open(&key, &entry, 1)
                    .await
                    .unwrap(),
                replace
            );
            if replace {
                assert!(provider.channels().is_empty());
                assert!(provider.pending_opens.lock().unwrap().is_empty());
                let retry = provider.pay(&challenge).await.unwrap();
                assert_ne!(
                    TempoSessionProvider::credential_channel_id(&retry),
                    TempoSessionProvider::credential_channel_id(&credential)
                );
                assert!(matches!(
                    retry.payload_as::<SessionCredentialPayload>().unwrap(),
                    SessionCredentialPayload::Open { .. }
                ));
                provider.abandon_payment(&challenge, &retry);
            } else {
                assert_eq!(provider.channels().len(), 1);
                let pending = provider.pending_opens.lock().unwrap();
                assert_eq!(
                    pending
                        .get(&entry.channel_id.to_string())
                        .unwrap()
                        .payload
                        .is_some(),
                    timestamp <= 1
                );
            }
        }
    }
}

#[tokio::test]
async fn abandoned_native_open_replays_the_signed_transaction() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000);
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas
    for _ in 0..4 {
        asserter.push_success(&channel_state_response(0));
    }
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(payee, currency, escrow);

    let credential = provider.pay(&challenge).await.unwrap();

    assert!(matches!(
        credential.payload_as::<SessionCredentialPayload>().unwrap(),
        SessionCredentialPayload::Open { .. }
    ));
    assert_eq!(provider.channels().len(), 1);
    assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

    let channel = provider.channels().values().next().unwrap().clone();
    provider.abandon_payment(&challenge, &credential);
    // The requested 1,000 fits, but the signed opening transaction funds 10,000.
    let limited = provider.clone().with_max_deposit(2_000);
    let err = limited.pay(&challenge).await.unwrap_err();
    assert!(err.to_string().contains("max_deposit"), "{err}");
    for _ in 0..2 {
        let retry = provider.pay(&challenge).await.unwrap();
        assert_eq!(retry.payload, credential.payload);
        provider.abandon_payment(&challenge, &retry);
    }
    let retry = provider.pay(&challenge).await.unwrap();
    provider.commit_payment(&challenge, &retry).await.unwrap();
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    let next = provider.pay(&challenge).await.unwrap();
    assert!(
        matches!(next.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { cumulative_amount, .. }
            if cumulative_amount.parse::<u128>().unwrap() > channel.cumulative_amount)
    );
    provider.abandon_payment(&challenge, &next);
}

#[tokio::test]
async fn clone_for_another_wallet_does_not_replay_a_pending_native_open() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000);
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas
    for _ in 0..3 {
        asserter.push_success(&channel_state_response(0));
    }
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let credential = provider.pay(&challenge).await.unwrap();
    provider.abandon_payment(&challenge, &credential);

    let mut other = provider.clone();
    other.signer = make_test_provider().signer;
    let error = other.pay(&challenge).await.unwrap_err();
    assert!(
        error.to_string().contains("belongs to another wallet"),
        "{error}"
    );
    assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

    // The wallet that signed it still replays its own open.
    let retry = provider.pay(&challenge).await.unwrap();
    assert_eq!(retry.payload, credential.payload);
    assert_eq!(retry.source, credential.source);
    provider.abandon_payment(&challenge, &retry);
}

/// A Challenge offered again may be paid again after its previous
/// credential was released: settling the previous credential leaves the
/// new one's payment lease held.
#[tokio::test]
async fn settling_a_replaced_credential_keeps_the_replacement_lease() {
    let provider = make_test_provider();
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        Address::repeat_byte(0x33),
    );
    let replaced = PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 1 }));
    let replacement = PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 2 }));
    provider.hold_test_lease(&challenge.id, None).await;
    provider
        .pending_payment_leases
        .lock()
        .unwrap()
        .get_mut(&challenge.id)
        .unwrap()
        .payload = Some(replacement.payload.clone());

    provider.abandon_payment(&challenge, &replaced);
    provider
        .rollback_payment(&challenge, &replaced)
        .await
        .unwrap();
    assert!(provider.has_pending_lease(&challenge.id));

    provider
        .commit_payment(&challenge, &replacement)
        .await
        .unwrap();
    assert!(!provider.has_pending_lease(&challenge.id));
}

#[tokio::test]
async fn pay_opens_a_legacy_channel_and_rolls_it_back() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = Address::repeat_byte(0x33);
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000);
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(payee, currency, escrow);

    let credential = provider.pay(&challenge).await.unwrap();

    assert!(matches!(
        credential.payload_as::<SessionCredentialPayload>().unwrap(),
        SessionCredentialPayload::Open { .. }
    ));
    assert_eq!(provider.channels().len(), 1);
    assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);

    provider
        .rollback_payment(&challenge, &credential)
        .await
        .unwrap();

    assert!(provider.channels().is_empty());
    assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failed_open_leaves_no_channel_behind() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::store::{ChannelStoreError, ChannelStoreResult};

    struct ReadOnlyStore;

    #[async_trait::async_trait]
    impl ChannelStore for ReadOnlyStore {
        async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
            Ok(None)
        }

        async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            Err(ChannelStoreError::Io("read-only".into()))
        }

        async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            Err(ChannelStoreError::Io("read-only".into()))
        }

        async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
            Ok(None)
        }

        async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
            Ok(())
        }
    }

    let mut provider = make_test_provider()
        .with_channel_store(Arc::new(ReadOnlyStore))
        .with_default_deposit(10_000);
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        TIP20_CHANNEL_RESERVE_ADDRESS,
    );

    let err = provider.pay(&challenge).await.unwrap_err();

    assert!(err.to_string().contains("channel store failed"), "{err}");
    assert!(provider.channels().is_empty());
    assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn pay_signs_native_voucher_with_accounts_sdk_p256_access_key() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::{
        session::channel_ops::{build_channel_descriptor, ChannelEntry},
        signing::{KeychainVersion, P256Jwk, TempoP256Signer, TempoSigningMode},
    };
    use crate::protocol::{
        core::{Base64UrlJson, PaymentChallenge},
        methods::tempo::precompile_voucher::{
            compute_precompile_channel_id, verify_precompile_voucher_signature,
        },
    };

    let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
        kty: "EC".into(),
        crv: "P-256".into(),
        x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
        y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
        d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
    })
    .unwrap();
    let payer = Address::repeat_byte(0x10);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let operator = Address::ZERO;
    let salt = B256::repeat_byte(0xab);
    let expiring_nonce_hash = B256::repeat_byte(0xcd);
    let chain_id = 4217;
    let channel_id = compute_precompile_channel_id(
        payer,
        payee,
        operator,
        currency,
        salt,
        signer.address(),
        expiring_nonce_hash,
        chain_id,
    );
    let descriptor = build_channel_descriptor(
        payer,
        payee,
        operator,
        currency,
        salt,
        signer.address(),
        expiring_nonce_hash,
    );
    let provider = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com")
        .unwrap()
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet: payer,
            key_authorization: None,
            version: KeychainVersion::V2,
        });
    provider.rpc_chain_id.set(chain_id).unwrap();
    let key = TempoSessionProvider::channel_key(
        &payee,
        &currency,
        &TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    );
    provider.channels.lock().unwrap().insert(
        key,
        ChannelEntry {
            channel_id,
            salt,
            cumulative_amount: 1_000,
            deposit: 10_000,
            descriptor: Some(descriptor),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id,
            opened: true,
        },
    );

    let request = SessionRequest {
        amount: "500".into(),
        currency: currency.to_string(),
        recipient: Some(payee.to_string()),
        method_details: Some(serde_json::json!({
            "chainId": chain_id,
            "escrowContract": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "operator": operator.to_string(),
        })),
        ..Default::default()
    };
    let challenge = PaymentChallenge::new(
        "p256-session",
        "rpc.example.com",
        crate::protocol::methods::tempo::METHOD_NAME,
        crate::protocol::methods::tempo::INTENT_SESSION,
        Base64UrlJson::from_typed(&request).unwrap(),
    );
    let credential = provider.pay(&challenge).await.unwrap();
    let payload = credential
        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
        .unwrap();
    let crate::protocol::methods::tempo::session::SessionCredentialPayload::Voucher {
        cumulative_amount,
        signature,
        ..
    } = payload
    else {
        panic!("expected voucher")
    };
    assert_eq!(cumulative_amount, "1500");
    let signature = alloy::hex::decode(signature.trim_start_matches("0x")).unwrap();
    assert!(verify_precompile_voucher_signature(
        &signature,
        signer.address(),
        channel_id,
        1_500,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    )
    .unwrap());
}
