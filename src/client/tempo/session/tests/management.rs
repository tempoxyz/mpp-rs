//! Settlement, vouchers, management requests and closes.

use super::*;

#[tokio::test]
async fn invalidation_requires_chain_confirmation_before_removing_recovery_data() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for deposit in [None, Some(10_000), Some(0)] {
        let mut provider = make_test_provider();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider
            .channels
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        let key = stored.key();
        provider.channel_store.set(&stored).await.unwrap();
        let responses = deposit
            .map(channel_state_response)
            .into_iter()
            .collect::<Vec<_>>();
        mock_rpc(
            &mut provider,
            &responses.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        // This path needs only the echoed channel ID, never a new signature.
        let credential = PaymentCredential::new(
            challenge.to_echo(),
            SessionCredentialPayload::Voucher {
                channel_id: channel_id.to_string(),
                descriptor: None,
                settlement_route: None,
                cumulative_amount: "1000".into(),
                signature: "0x00".into(),
            },
        );
        let result = provider.invalidate_payment(&challenge, &credential).await;
        let retained = deposit != Some(0);
        assert_eq!(result.is_err(), retained);
        assert_eq!(
            provider.channel_store.get(&key).await.unwrap().is_some(),
            retained
        );
        assert_eq!(!provider.channels().is_empty(), retained);
    }
}

#[tokio::test]
async fn rollback_forgets_pending_open_and_keeps_established_channel() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::protocol::methods::tempo::session::{ChannelDescriptor, SessionCredentialPayload};

    let store = Arc::new(MemoryChannelStore::default());
    let mut provider = make_test_provider().with_channel_store(store.clone());
    provider.rpc_chain_id = Arc::new(tokio::sync::OnceCell::new_with(Some(4217)));
    mock_rpc(
        &mut provider,
        &[&channel_state_response(0), &channel_state_response(0)],
    );
    let payer = provider.signer.address();
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = B256::repeat_byte(0x33);
    let descriptor = ChannelDescriptor {
        payer: payer.to_string(),
        payee: payee.to_string(),
        operator: Address::ZERO.to_string(),
        token: currency.to_string(),
        salt: B256::repeat_byte(0x44).to_string(),
        authorized_signer: payer.to_string(),
        expiring_nonce_hash: B256::repeat_byte(0x55).to_string(),
    };
    let entry = ChannelEntry {
        channel_id,
        salt: B256::repeat_byte(0x44),
        cumulative_amount: 100,
        deposit: 500_000,
        descriptor: Some(descriptor),
        settlement_route: None,
        escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id: 4217,
        opened: true,
    };
    let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
    let store_key = stored.key();
    let runtime_key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 4217);
    let challenge = make_test_challenge();

    store.set(&stored).await.unwrap();
    provider
        .channels
        .lock()
        .unwrap()
        .insert(runtime_key.clone(), entry.clone());
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), runtime_key.clone());
    provider.pending_opens.lock().unwrap().insert(
        channel_id.to_string(),
        PendingOpen {
            payload: None,
            challenge_id: challenge.id.clone(),
            store_key: Some(store_key.clone()),
        },
    );

    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        PaymentCredential::evm_did(4217, &payer.to_string()),
        SessionCredentialPayload::Voucher {
            channel_id: channel_id.to_string(),
            descriptor: None,
            settlement_route: None,
            cumulative_amount: "100".into(),
            signature: "0x00".into(),
        },
    );

    let mut concurrent_challenge = challenge.clone();
    concurrent_challenge.id = "concurrent-voucher".into();
    provider
        .rollback_payment(&concurrent_challenge, &credential)
        .await
        .unwrap();
    assert_eq!(provider.pending_opens.lock().unwrap().len(), 1);
    assert!(store.get(&store_key).await.unwrap().is_some());

    provider
        .rollback_payment(&challenge, &credential)
        .await
        .unwrap();

    assert!(provider.channels.lock().unwrap().is_empty());
    assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    assert!(store.get(&store_key).await.unwrap().is_none());

    store.set(&stored).await.unwrap();
    provider
        .channels
        .lock()
        .unwrap()
        .insert(runtime_key.clone(), entry);
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), runtime_key);
    provider.pending_opens.lock().unwrap().insert(
        channel_id.to_string(),
        PendingOpen {
            payload: None,
            challenge_id: challenge.id.clone(),
            store_key: Some(store_key.clone()),
        },
    );

    provider.commit_referenced_open(&channel_id.to_string());
    provider
        .rollback_payment(&challenge, &credential)
        .await
        .unwrap();

    assert_eq!(provider.channels.lock().unwrap().len(), 1);
    assert_eq!(provider.channel_id_to_key.lock().unwrap().len(), 1);
    assert!(store.get(&store_key).await.unwrap().is_some());

    provider
        .invalidate_payment(&challenge, &credential)
        .await
        .unwrap();

    assert!(provider.channels.lock().unwrap().is_empty());
    assert!(provider.channel_id_to_key.lock().unwrap().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    assert!(store.get(&store_key).await.unwrap().is_none());
}

#[tokio::test]
async fn on_chain_settlement_resolves_a_pending_open_before_the_next_voucher() {
    use alloy::sol_types::SolValue;
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let mut provider = make_test_provider();
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    provider.pending_opens.lock().unwrap().insert(
        channel_id.to_string(),
        PendingOpen {
            payload: None,
            challenge_id: "open".into(),
            store_key: None,
        },
    );
    let settled =
        alloy::primitives::Bytes::from((1_000u128, 10_000u128, 0u64).abi_encode()).to_string();
    mock_rpc(&mut provider, &[&settled]);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

    let credential = provider.pay(&challenge).await.unwrap();
    let payload: SessionCredentialPayload =
        serde_json::from_value(credential.payload.clone()).unwrap();
    assert!(
        matches!(payload, SessionCredentialPayload::Voucher { cumulative_amount, .. } if cumulative_amount == "2000")
    );
    assert!(provider.pending_opens.lock().unwrap().is_empty());
}

#[tokio::test]
async fn streamed_acceptance_resolves_a_covered_pending_open() {
    let provider = make_test_provider();
    let channel_id = seed_precompile_channel(
        &provider,
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        500,
        1_000,
    );
    let channel = channel_id.to_string();
    provider.pending_opens.lock().unwrap().insert(
        channel.clone(),
        PendingOpen {
            payload: None,
            challenge_id: "open".into(),
            store_key: None,
        },
    );

    assert!(!provider.acknowledge_accepted(&channel, 499).await.unwrap());
    assert!(provider
        .pending_opens
        .lock()
        .unwrap()
        .contains_key(&channel));
    assert!(provider
        .acknowledge_accepted(&channel.to_uppercase().replacen("0X", "0x", 1), 500)
        .await
        .unwrap());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    assert!(!provider.acknowledge_accepted(&channel, 900).await.unwrap());
}

// --- send_voucher error paths ---

#[tokio::test]
async fn test_voucher_credential_returns_signed_cumulative_voucher() {
    use crate::protocol::methods::tempo::session::SessionCredentialPayload;

    let provider = make_test_provider().with_allow_custom_escrow(true);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let escrow = Address::repeat_byte(0x33);
    let channel_id = B256::repeat_byte(0x44);
    let channel_id_hex = channel_id.to_string();

    *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(payee, currency, escrow));
    let key = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 42431);
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id_hex.clone(), key.clone());
    provider.channels.lock().unwrap().insert(
        key.clone(),
        ChannelEntry {
            channel_id,
            salt: B256::ZERO,
            cumulative_amount: 1000,
            deposit: 10_000,
            escrow_contract: escrow,
            chain_id: 42431,
            opened: true,
            descriptor: None,
            settlement_route: None,
        },
    );

    let credential = provider
        .voucher_credential(&channel_id_hex, 2000)
        .await
        .unwrap();

    match credential.payload_as::<SessionCredentialPayload>().unwrap() {
        SessionCredentialPayload::Voucher {
            channel_id,
            cumulative_amount,
            ..
        } => {
            assert_eq!(channel_id, channel_id_hex);
            assert_eq!(cumulative_amount, "2000");
        }
        other => panic!("expected voucher payload, got {other:?}"),
    }
    assert_eq!(provider.cumulative(), 2000);
}

#[tokio::test]
async fn test_send_voucher_missing_challenge() {
    let provider = make_test_provider();

    let client = reqwest::Client::new();
    let err = provider
        .send_voucher(&client, "https://example.com/pay", "0xdeadbeef", 1000)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        MppError::InvalidConfig(ref msg) if msg.contains("no challenge available")
    ));
}

#[tokio::test]
async fn test_send_voucher_missing_channel_id_mapping() {
    let provider = make_test_provider();
    *provider.last_challenge.lock().unwrap() = Some(make_test_challenge());

    let client = reqwest::Client::new();
    let err = provider
        .send_voucher(&client, "https://example.com/pay", "0xnosuchid", 1000)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        MppError::InvalidConfig(ref msg) if msg.contains("no channel found")
    ));
}

#[tokio::test]
async fn test_send_voucher_rejects_channel_from_different_session() {
    let provider = make_test_provider().with_allow_custom_escrow(true);
    let expected_payee = Address::repeat_byte(0x11);
    let other_payee = Address::repeat_byte(0x22);
    let currency = Address::repeat_byte(0x33);
    let escrow = Address::repeat_byte(0x44);
    let channel_id = B256::repeat_byte(0x55).to_string();

    *provider.last_challenge.lock().unwrap() =
        Some(make_scoped_challenge(expected_payee, currency, escrow));

    let other_key = TempoSessionProvider::channel_key(&other_payee, &currency, &escrow, 42431);
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.clone(), other_key.clone());
    provider.channels.lock().unwrap().insert(
        other_key,
        ChannelEntry {
            channel_id: B256::repeat_byte(0x55),
            salt: B256::ZERO,
            cumulative_amount: 1000,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: escrow,
            chain_id: 42431,
            opened: true,
        },
    );

    let client = reqwest::Client::new();
    let err = provider
        .send_voucher(&client, "https://example.com/pay", &channel_id, 2000)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        MppError::InvalidConfig(ref msg) if msg.contains("active session")
    ));
}

#[tokio::test]
async fn management_requests_answer_the_refreshed_challenge() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    mock_rpc(&mut provider, &[&channel_state_response(0)]);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let expired = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    *provider.last_challenge.lock().unwrap() = Some(expired.clone());
    let mut refreshed = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    refreshed.id = "refreshed-id".into();

    // The server no longer accepts the challenge the session started with.
    let (url, posted) = management_server(move |challenge_id, payload| {
        if challenge_id != "refreshed-id" {
            return (
                StatusCode::PAYMENT_REQUIRED,
                [("www-authenticate", refreshed.to_header().unwrap())],
            )
                .into_response();
        }
        if payload["action"] == "close" {
            let receipt = close_receipt(challenge_id, payload);
            return (StatusCode::OK, [("payment-receipt", receipt)]).into_response();
        }
        StatusCode::OK.into_response()
    })
    .await;
    let client = reqwest::Client::new();
    let attempts = |action: &str| -> Vec<String> {
        posted
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, payload)| payload["action"] == action)
            .map(|(challenge_id, _)| challenge_id.clone())
            .collect()
    };

    provider
        .send_voucher(&client, &url, &channel_id.to_string(), 2_000)
        .await
        .unwrap();
    assert_eq!(attempts("voucher"), ["test-id", "refreshed-id"]);

    // The accepted challenge is remembered, so the next voucher needs one request.
    provider
        .send_voucher(&client, &url, &channel_id.to_string(), 3_000)
        .await
        .unwrap();
    assert_eq!(attempts("voucher").len(), 3);

    *provider.last_challenge.lock().unwrap() = Some(expired);
    assert!(provider.close(&client, &url).await.unwrap().is_some());
    assert_eq!(attempts("close"), ["test-id", "refreshed-id"]);
    assert!(provider.channels().is_empty());
}

#[tokio::test]
async fn management_requests_answer_the_refreshed_challenge_in_the_channel_currency() {
    use axum::{
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
    };
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    mock_rpc(&mut provider, &[&channel_state_response(0)]);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let expired = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    *provider.last_challenge.lock().unwrap() = Some(expired.clone());
    // The server offers a session per currency, another currency first.
    let mut other_currency = make_scoped_challenge(
        payee,
        Address::repeat_byte(0x33),
        TIP20_CHANNEL_RESERVE_ADDRESS,
    );
    other_currency.id = "other-currency-id".into();
    let mut refreshed = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    refreshed.id = "refreshed-id".into();

    let (url, posted) = management_server(move |challenge_id, payload| {
        if challenge_id != "refreshed-id" {
            let mut headers = HeaderMap::new();
            for challenge in [&other_currency, &refreshed] {
                headers.append(
                    "www-authenticate",
                    challenge.to_header().unwrap().parse().unwrap(),
                );
            }
            return (StatusCode::PAYMENT_REQUIRED, headers).into_response();
        }
        if payload["action"] == "close" {
            let receipt = close_receipt(challenge_id, payload);
            return (StatusCode::OK, [("payment-receipt", receipt)]).into_response();
        }
        StatusCode::OK.into_response()
    })
    .await;
    let client = reqwest::Client::new();
    let attempts = |action: &str| -> Vec<String> {
        posted
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, payload)| payload["action"] == action)
            .map(|(challenge_id, _)| challenge_id.clone())
            .collect()
    };

    provider
        .send_voucher(&client, &url, &channel_id.to_string(), 2_000)
        .await
        .unwrap();
    assert_eq!(attempts("voucher"), ["test-id", "refreshed-id"]);

    *provider.last_challenge.lock().unwrap() = Some(expired);
    assert!(provider.close(&client, &url).await.unwrap().is_some());
    assert_eq!(attempts("close"), ["test-id", "refreshed-id"]);
    assert!(provider.channels().is_empty());
}

#[tokio::test]
async fn management_requests_refuse_a_refreshed_challenge_for_another_scope() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider();
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
        payee,
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    ));
    let other_payee = make_scoped_challenge(
        Address::repeat_byte(0x77),
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    );
    let (url, posted) = management_server(move |_, _| {
        (
            StatusCode::PAYMENT_REQUIRED,
            [("www-authenticate", other_payee.to_header().unwrap())],
        )
            .into_response()
    })
    .await;
    let client = reqwest::Client::new();

    let err = provider
        .send_voucher(&client, &url, &channel_id.to_string(), 2_000)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("active session"), "{err}");

    let err = provider.close(&client, &url).await.unwrap_err();
    assert!(err.to_string().contains("active session"), "{err}");

    // Nothing was signed for the other payee's challenge.
    assert_eq!(posted.lock().unwrap().len(), 2);
    assert_eq!(provider.channels().len(), 1);
}

#[tokio::test]
async fn send_voucher_tops_up_before_exceeding_the_deposit() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider().with_max_deposit(2_000);
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
        payee,
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    ));
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;

    provider
        .send_voucher(
            &reqwest::Client::new(),
            &url,
            &channel_id.to_string(),
            1_500,
        )
        .await
        .unwrap();

    let posted = posted.lock().unwrap();
    assert_eq!(posted.len(), 2);
    assert_eq!(posted[0].1["action"], "topUp");
    assert_eq!(posted[0].1["additionalDeposit"], "500");
    assert_eq!(posted[1].1["action"], "voucher");
    assert_eq!(posted[1].1["cumulativeAmount"], "1500");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_500);
}

/// Without `max_deposit` the deposit is the only limit on what a server
/// can ask for, so `send_voucher` does not raise it.
#[tokio::test]
async fn send_voucher_does_not_top_up_without_max_deposit() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider();
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
        payee,
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    ));
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;

    let err = provider
        .send_voucher(
            &reqwest::Client::new(),
            &url,
            &channel_id.to_string(),
            1_500,
        )
        .await
        .unwrap_err();

    assert!(err.to_string().contains("exceeds channel deposit"), "{err}");
    assert!(posted.lock().unwrap().is_empty());
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
}

// --- close early-return paths ---

#[tokio::test]
async fn test_close_no_challenge_returns_none() {
    let provider = make_test_provider();

    let client = reqwest::Client::new();
    let result = provider.close(&client, "https://example.com/pay").await;

    assert!(result.is_ok());
    assert!(result.unwrap().is_none());
}

#[tokio::test]
async fn test_close_no_open_channel_returns_none() {
    let provider = make_test_provider();
    *provider.last_challenge.lock().unwrap() = Some(make_test_challenge());

    let client = reqwest::Client::new();
    let result = provider.close(&client, "https://example.com/pay").await;

    assert!(result.is_ok());
    assert!(result.unwrap().is_none());
}

#[tokio::test]
async fn management_lease_preserves_a_fresh_challenges_queue_window() {
    let mut provider = make_test_provider();
    provider.management_timeout = Duration::from_millis(10);
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        Address::repeat_byte(0x33),
    )
    .with_expires(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    let held = provider.payment_lock.lock().await;
    let leases = provider.acquire_management_leases("scope", &challenge);
    tokio::pin!(leases);
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut leases)
        .await
        .is_err());
    drop(held);
    drop(leases.await.unwrap());
}

#[tokio::test]
async fn close_waits_for_leases_after_cached_challenge_expiry() {
    struct Unused;
    impl ManagementTransport for Unused {
        fn send<'a>(
            &'a self,
            _: &'a PaymentChallenge,
            _: &'a PaymentCredential,
        ) -> crate::client::ManagementFuture<'a> {
            panic!("no channel is open for this challenge")
        }
    }

    let provider = make_test_provider().with_allow_custom_escrow(true);
    let mut challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        Address::repeat_byte(0x33),
    );
    challenge.expires = Some("2020-01-01T00:00:00Z".into());
    let (key, _) = provider.expected_channel_key(&challenge).unwrap();
    *provider.last_challenge.lock().unwrap() = Some(challenge);
    let store = provider.channel_store.acquire(&key).await.unwrap();
    let process = provider.payment_lock.clone().lock_owned().await;
    let close = provider.close_with(&Unused);
    tokio::pin!(close);
    let wait = std::time::Duration::from_millis(25);
    assert!(tokio::time::timeout(wait, &mut close).await.is_err());
    drop(store);
    assert!(tokio::time::timeout(wait, &mut close).await.is_err());
    drop(process);
    assert!(close.await.unwrap().is_none());
}

#[tokio::test]
async fn test_close_ignores_unrelated_open_channel() {
    let provider = make_test_provider().with_allow_custom_escrow(true);
    let expected_payee = Address::repeat_byte(0x11);
    let other_payee = Address::repeat_byte(0x22);
    let currency = Address::repeat_byte(0x33);
    let escrow = Address::repeat_byte(0x44);

    *provider.last_challenge.lock().unwrap() =
        Some(make_scoped_challenge(expected_payee, currency, escrow));

    let other_key = TempoSessionProvider::channel_key(&other_payee, &currency, &escrow, 42431);
    provider.channels.lock().unwrap().insert(
        other_key,
        ChannelEntry {
            channel_id: B256::repeat_byte(0x66),
            salt: B256::ZERO,
            cumulative_amount: 1000,
            deposit: 0,
            descriptor: None,
            settlement_route: None,
            escrow_contract: escrow,
            chain_id: 42431,
            opened: true,
        },
    );

    let client = reqwest::Client::new();
    let result = provider.close(&client, "https://example.com/pay").await;

    assert!(result.is_ok());
    assert!(result.unwrap().is_none());
}

// --- cumulative() behavior ---
// Note: send_voucher's cumulative update cannot be integration-tested without
// a mock HTTP server because the update is written back to the registry only
// after payload creation, and the method then POSTs to a URL which would fail.

#[test]
fn test_cumulative_reflects_channel_state() {
    let provider = make_test_provider();
    provider
        .channels
        .lock()
        .unwrap()
        .insert("key".to_string(), make_channel_entry(0xAB, 1000, true));

    assert_eq!(provider.cumulative(), 1000);

    provider
        .channels
        .lock()
        .unwrap()
        .get_mut("key")
        .unwrap()
        .cumulative_amount = 2000;

    assert_eq!(provider.cumulative(), 2000);
}

#[test]
fn test_cumulative_does_not_decrease() {
    let provider = make_test_provider();
    provider
        .channels
        .lock()
        .unwrap()
        .insert("key".to_string(), make_channel_entry(0x01, 5000, true));

    assert_eq!(provider.cumulative(), 5000);

    // Lowering cumulative_amount in the entry still reflects the stored value;
    // the "never decrease" invariant is enforced by send_voucher (line 219),
    // not by cumulative() itself.
    provider
        .channels
        .lock()
        .unwrap()
        .get_mut("key")
        .unwrap()
        .cumulative_amount = 3000;

    assert_eq!(provider.cumulative(), 3000);
}

#[test]
fn test_cumulative_returns_first_opened_channel_only() {
    let provider = make_test_provider();
    {
        let mut channels = provider.channels.lock().unwrap();
        channels.insert("key-a".to_string(), make_channel_entry(0x01, 5000, true));
        channels.insert("key-b".to_string(), make_channel_entry(0x02, 9000, true));
    }

    let cum = provider.cumulative();
    // cumulative() returns the first opened channel it finds (HashMap iteration
    // order), not a sum. Verify it returns one of the two values.
    assert!(
        cum == 5000 || cum == 9000,
        "expected cumulative to be one channel's value, got: {cum}"
    );
}

#[test]
fn test_channel_registry_multiple_channels() {
    let provider = make_test_provider();
    {
        let mut channels = provider.channels.lock().unwrap();
        channels.insert("key-a".to_string(), make_channel_entry(0x01, 5000, true));
        channels.insert("key-b".to_string(), make_channel_entry(0x02, 3000, false));
    }

    assert_eq!(provider.channels().len(), 2);
    assert_eq!(
        provider.cumulative(),
        5000,
        "cumulative should only count the opened channel"
    );
}

#[test]
fn parse_operator_handles_missing_present_and_malformed() {
    // Missing methodDetails → ZERO.
    let req = SessionRequest::default();
    assert_eq!(
        TempoSessionProvider::parse_operator(&req).unwrap(),
        Address::ZERO
    );

    // Present → parsed.
    let op = Address::repeat_byte(0x42);
    let req = SessionRequest {
        method_details: Some(serde_json::json!({ "operator": op.to_string() })),
        ..Default::default()
    };
    assert_eq!(TempoSessionProvider::parse_operator(&req).unwrap(), op);

    // Malformed string and non-string → error.
    for v in [serde_json::json!("not-an-address"), serde_json::json!(42)] {
        let req = SessionRequest {
            method_details: Some(serde_json::json!({ "operator": v })),
            ..Default::default()
        };
        assert!(TempoSessionProvider::parse_operator(&req).is_err());
    }
}
