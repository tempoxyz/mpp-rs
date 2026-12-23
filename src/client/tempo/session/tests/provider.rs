//! Construction, deposits, channel keys and prepaid vouchers.

use super::*;

#[tokio::test]
async fn with_http_client_sends_rpc_requests_through_it() {
    use alloy::providers::Provider;

    let (url, seen, server) = crate::client::tempo::test_rpc::spawn().await;
    let provider = TempoSessionProvider::new(PrivateKeySigner::random(), url.as_str())
        .unwrap()
        .with_http_client(crate::client::tempo::test_rpc::api_key_client());

    assert_eq!(provider.rpc_provider.get_chain_id().await.unwrap(), 4217);
    crate::client::tempo::test_rpc::assert_api_key(&seen);
    server.abort();
}

#[test]
fn test_session_provider_new() {
    let signer = PrivateKeySigner::random();
    let provider =
        TempoSessionProvider::new(signer.clone(), "https://rpc.moderato.tempo.xyz").unwrap();

    assert_eq!(
        provider.rpc_url().as_str(),
        "https://rpc.moderato.tempo.xyz/"
    );
    assert_eq!(provider.signer().address(), signer.address());
}

#[test]
fn repeated_realm_pins_replace_prior_realm() {
    let origin = reqwest::Url::parse("https://api.example.test").unwrap();
    let request = reqwest::Url::parse("https://api.example.test/pay").unwrap();
    let provider = TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
        .unwrap()
        .with_trusted_tempo_proof_realm(origin.clone(), "old")
        .with_trusted_tempo_proof_realm(origin, "new");
    assert_eq!(provider.trusted_tempo_proof_realms.len(), 1);
    assert_eq!(provider.trusted_tempo_proof_realm(&request), Some("new"));
}

#[test]
fn test_session_provider_clones_share_rpc_client() {
    let provider =
        TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com").unwrap();
    let cloned = provider.clone();

    assert!(std::ptr::eq(
        provider.rpc_provider.client(),
        cloned.rpc_provider.client()
    ));
}

#[test]
fn test_session_provider_invalid_url() {
    let signer = PrivateKeySigner::random();
    let result = TempoSessionProvider::new(signer, "not a url");
    assert!(result.is_err());
}

#[tokio::test]
async fn test_direct_session_paths_refuse_a_legacy_escaped_challenge() {
    let provider =
        TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com").unwrap();
    let mut challenge = make_scoped_challenge(
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        Address::repeat_byte(3),
    );
    challenge.legacy_unicode_escape = true;
    let channel_id = format!("{:#x}", B256::repeat_byte(4));
    let errors = [
        provider
            .voucher_credential_for_challenge(&challenge, &channel_id, 100)
            .await
            .unwrap_err(),
        provider
            .close_credential_at_for_challenge(&challenge, &channel_id, 100)
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert!(error.is_legacy_unicode_escape(), "{error}");
    }
}

#[test]
fn test_session_provider_supports() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert!(provider.supports("tempo", "session"));
    assert!(!provider.supports("tempo", "charge"));
    assert!(!provider.supports("stripe", "session"));
}

#[tokio::test]
async fn test_pay_rejects_expired_challenge_before_state_mutation() {
    let provider = make_test_provider();
    let challenge = make_test_challenge().with_expires("2020-01-01T00:00:00Z");

    let err = provider.pay(&challenge).await.unwrap_err();

    assert!(matches!(err, MppError::PaymentExpired(_)));
    assert!(provider.last_challenge.lock().unwrap().is_none());
    assert!(provider.channels.lock().unwrap().is_empty());
}

#[tokio::test]
async fn test_pay_rejects_untrusted_escrow_from_challenge() {
    let provider = make_test_provider();
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        Address::repeat_byte(0x66),
    );

    let err = provider.pay(&challenge).await.unwrap_err();

    assert!(matches!(
        err,
        MppError::InvalidConfig(ref msg) if msg.contains("does not match client escrow")
    ));
    assert!(provider.channels.lock().unwrap().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
}

#[test]
fn test_session_provider_builder() {
    let signer = PrivateKeySigner::random();
    let escrow: Address = "0x1111111111111111111111111111111111111111"
        .parse()
        .unwrap();
    let auth_signer: Address = "0x2222222222222222222222222222222222222222"
        .parse()
        .unwrap();
    let swap_token = Address::repeat_byte(0x33);
    let autoswap = AutoswapConfig::new(swap_token, 100);

    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_escrow_contract(escrow)
        .with_authorized_signer(auth_signer)
        .with_max_deposit(1_000_000)
        .with_default_deposit(500_000)
        .with_autoswap(autoswap);

    assert_eq!(provider.escrow_contract, Some(escrow));
    assert_eq!(provider.authorized_signer, Some(auth_signer));
    assert_eq!(provider.max_deposit, Some(1_000_000));
    assert_eq!(provider.default_deposit, Some(500_000));
    assert_eq!(provider.autoswap().unwrap().token_in, swap_token);
    let currency = Address::repeat_byte(0x44);
    // Without a swap the session currency pays gas: token_in is only a
    // candidate the payer may not hold.
    assert_eq!(provider.fee_token(currency, None), currency);
    // After a swap that fell back to another token, that token pays gas.
    let usdc: Address = crate::protocol::methods::tempo::USDC.parse().unwrap();
    let route = AutoswapRoute {
        token_in: usdc,
        calls: Vec::new(),
    };
    assert_eq!(provider.fee_token(currency, Some(&route)), usdc);
    // An OUSD swap pays gas in OUSD.
    let ousd: Address = crate::protocol::methods::tempo::OUSD.parse().unwrap();
    let ousd_route = AutoswapRoute {
        token_in: ousd,
        calls: Vec::new(),
    };
    assert_eq!(provider.fee_token(currency, Some(&ousd_route)), ousd);
    let fee_token = Address::repeat_byte(0x55);
    assert_eq!(
        provider
            .with_fee_token(fee_token)
            .fee_token(currency, Some(&route)),
        fee_token
    );
}

#[test]
fn test_resolve_deposit_suggested_and_max() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000);

    // suggested < max → use suggested
    assert_eq!(provider.resolve_deposit(Some("3000")).unwrap(), 3000);
    // suggested > max → use max
    assert_eq!(provider.resolve_deposit(Some("8000")).unwrap(), 5000);
}

#[test]
fn test_resolve_deposit_suggested_only() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert_eq!(provider.resolve_deposit(Some("3000")).unwrap(), 3000);
}

#[test]
fn test_resolve_deposit_max_only() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000);

    assert_eq!(provider.resolve_deposit(None).unwrap(), 5000);
}

#[test]
fn test_resolve_deposit_default_only() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_default_deposit(2000);

    assert_eq!(provider.resolve_deposit(None).unwrap(), 2000);
}

#[test]
fn test_resolve_deposit_none() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert!(provider.resolve_deposit(None).is_err());
}

#[test]
fn need_voucher_requires_top_up_before_signing_beyond_deposit() {
    let provider = make_test_provider().with_max_deposit(1_000_000);

    assert_eq!(
        provider
            .required_top_up(12_000, 20_000, Some("500000"))
            .unwrap(),
        None
    );
    assert_eq!(
        provider
            .required_top_up(25_000, 20_000, Some("500000"))
            .unwrap(),
        Some(500_000)
    );
    assert_eq!(
        provider
            .required_top_up(900_001, 900_000, Some("500000"))
            .unwrap(),
        Some(100_000)
    );
    assert_eq!(
        provider.required_top_up(25_000, 20_000, None).unwrap(),
        Some(5_000)
    );
    assert!(provider
        .required_top_up(1_000_001, 20_000, Some("500000"))
        .is_err());
    assert!(provider
        .required_top_up(25_000, 20_000, Some("not-an-amount"))
        .is_err());
}

#[test]
fn configured_top_up_amount_batches_shortfalls() {
    let provider = make_test_provider()
        .with_max_deposit(10_000_000)
        .with_top_up_amount(5_000_000);

    assert_eq!(
        provider.required_top_up(5_001, 5_000, None).unwrap(),
        Some(5_000_000)
    );
    assert_eq!(
        provider
            .required_top_up(9_500_001, 9_500_000, None)
            .unwrap(),
        Some(500_000)
    );
}

#[test]
fn configured_top_up_amount_takes_precedence_over_suggested_deposit() {
    let provider = make_test_provider().with_top_up_amount(10_000);

    assert_eq!(
        provider
            .required_top_up(25_000, 20_000, Some("500000"))
            .unwrap(),
        Some(10_000)
    );
    // Never less than what the voucher needs.
    assert_eq!(
        provider
            .required_top_up(45_000, 20_000, Some("500000"))
            .unwrap(),
        Some(25_000)
    );
}

#[test]
fn machine_token_scope_key_is_lowercase_like_the_stored_entry_key() {
    let payee: Address = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        .parse()
        .unwrap();
    let escrow: Address = "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        .parse()
        .unwrap();
    let req = SessionRequest {
        amount: "1".into(),
        currency: "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
        method_details: Some(serde_json::json!({
            "chainId": 4217,
            "escrowContract": "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
            "machineTokenEnabled": true,
            "settlementRecipient": "0xDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
            "settlementToken": "0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
        })),
        ..Default::default()
    };
    let key = TempoSessionProvider::payment_scope_key(
        &req,
        payee,
        Address::ZERO,
        Address::ZERO,
        escrow,
        4217,
    )
    .unwrap();
    // The stored entry's key lowercases the adapter, so a checksummed
    // payee would put the provider's own channel in another namespace.
    assert_eq!(key, key.to_lowercase());
}

#[test]
fn test_channel_key_format() {
    let payee: Address = "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        .parse()
        .unwrap();
    let currency: Address = "0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        .parse()
        .unwrap();
    let escrow: Address = "0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
        .parse()
        .unwrap();

    let key = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 4217);
    assert_eq!(key, key.to_lowercase());
    assert_eq!(key.matches(':').count(), 3);

    let other_chain = TempoSessionProvider::channel_key(&payee, &currency, &escrow, 42431);
    assert_ne!(key, other_chain);
}

#[test]
fn test_channels_snapshot() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    // Initially empty
    assert!(provider.channels().is_empty());

    // Insert a channel
    let entry = ChannelEntry {
        channel_id: B256::repeat_byte(0xAB),
        salt: B256::ZERO,
        cumulative_amount: 1000,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: true,
    };
    provider
        .channels
        .lock()
        .unwrap()
        .insert("test-key".to_string(), entry);

    assert_eq!(provider.channels().len(), 1);
}

#[test]
fn test_on_channel_update_callback() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let signer = PrivateKeySigner::random();
    let counter = Arc::new(AtomicU32::new(0));
    let counter_clone = counter.clone();

    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_on_channel_update(move |_entry| {
            counter_clone.fetch_add(1, Ordering::SeqCst);
        });

    let entry = ChannelEntry {
        channel_id: B256::ZERO,
        salt: B256::ZERO,
        cumulative_amount: 0,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: true,
    };

    provider.notify_update(&entry);
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    provider.notify_update(&entry);
    assert_eq!(counter.load(Ordering::SeqCst), 2);
}

// --- cumulative() ---

#[test]
fn test_cumulative_empty_registry() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert_eq!(provider.cumulative(), 0);
}

#[test]
fn test_cumulative_with_opened_channel() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    let entry = ChannelEntry {
        channel_id: B256::ZERO,
        salt: B256::ZERO,
        cumulative_amount: 42_000,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: true,
    };
    provider
        .channels
        .lock()
        .unwrap()
        .insert("key".to_string(), entry);

    assert_eq!(provider.cumulative(), 42_000);
}

#[test]
fn test_cumulative_ignores_non_opened_channels() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    let entry = ChannelEntry {
        channel_id: B256::ZERO,
        salt: B256::ZERO,
        cumulative_amount: 99_000,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: false,
    };
    provider
        .channels
        .lock()
        .unwrap()
        .insert("key".to_string(), entry);

    assert_eq!(
        provider.cumulative(),
        0,
        "non-opened channels should not be counted"
    );
}

// --- with_signing_mode ---

#[test]
fn test_session_provider_with_signing_mode() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};

    let signer = PrivateKeySigner::random();
    let wallet: Address = "0x1111111111111111111111111111111111111111"
        .parse()
        .unwrap();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet,
            key_authorization: None,
            version: KeychainVersion::V1,
        });

    assert!(matches!(
        provider.signing_mode,
        TempoSigningMode::Keychain { .. }
    ));
}

#[test]
fn test_session_provider_default_signing_mode() {
    use crate::client::tempo::signing::TempoSigningMode;

    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert!(matches!(provider.signing_mode, TempoSigningMode::Direct));
}

// --- resolve_deposit edge cases ---

#[test]
fn test_resolve_deposit_invalid_suggested_falls_back() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_default_deposit(7000);

    // Non-numeric suggested should be ignored (parsed as None)
    assert_eq!(
        provider.resolve_deposit(Some("not-a-number")).unwrap(),
        7000,
        "invalid suggested should fall back to default"
    );
}

#[test]
fn test_resolve_deposit_suggested_zero() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    assert_eq!(provider.resolve_deposit(Some("0")).unwrap(), 0);
}

#[test]
fn test_resolve_deposit_suggested_equals_max() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000);

    assert_eq!(
        provider.resolve_deposit(Some("5000")).unwrap(),
        5000,
        "suggested == max should use that value"
    );
}

#[test]
fn test_resolve_deposit_max_caps_default_without_replacing_it() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000)
        .with_default_deposit(2000);

    assert_eq!(provider.resolve_deposit(None).unwrap(), 2000);
}

#[test]
fn test_resolve_deposit_max_caps_larger_default() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000)
        .with_default_deposit(8000);

    assert_eq!(provider.resolve_deposit(None).unwrap(), 5000);
}

// --- notify_update without callback ---

#[test]
fn test_notify_update_no_callback() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com").unwrap();

    let entry = ChannelEntry {
        channel_id: B256::ZERO,
        salt: B256::ZERO,
        cumulative_amount: 0,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: true,
    };

    // Should not panic when no callback is set
    provider.notify_update(&entry);
}

#[test]
fn test_session_provider_clone() {
    let signer = PrivateKeySigner::random();
    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_max_deposit(5000);

    let cloned = provider.clone();
    assert!(cloned.supports("tempo", "session"));
    assert_eq!(cloned.max_deposit, Some(5000));

    // Cloned provider shares the same channel registry (Arc)
    let entry = ChannelEntry {
        channel_id: B256::ZERO,
        salt: B256::ZERO,
        cumulative_amount: 0,
        deposit: 0,
        descriptor: None,
        settlement_route: None,
        escrow_contract: Address::ZERO,
        chain_id: 42431,
        opened: true,
    };
    provider
        .channels
        .lock()
        .unwrap()
        .insert("key".to_string(), entry);
    assert_eq!(cloned.channels().len(), 1);
}

#[tokio::test]
async fn a_prepaid_request_answers_payment_need_voucher() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let provider = make_test_provider().with_prepaid_requests(2);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    provider.bind_origin(&url).unwrap();
    let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    challenge.realm = "127.0.0.1".into();
    provider.prepaid.lock().unwrap().insert(
        url.clone(),
        PrepaidVoucher {
            challenge,
            channel_id: channel_id.to_string(),
            spent: 1_000,
            price: 1_000,
        },
    );
    assert!(provider
        .prepaid_credential(PaymentContext {
            url: url.parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        })
        .await
        .is_some());

    // An event asking for no more than the server has accepted sends nothing.
    for required in ["2000", "3000"] {
        let covered = serde_json::json!({
            "channelId": channel_id.to_string(),
            "requiredCumulative": required,
            "acceptedCumulative": "3000",
            "deposit": "10000",
        })
        .to_string();
        provider
            .stream_event(
                &reqwest::Client::new(),
                &url,
                "payment-need-voucher",
                &covered,
            )
            .unwrap()
            .await
            .unwrap();
    }
    assert!(posted.lock().unwrap().is_empty());

    let data = serde_json::json!({
        "channelId": channel_id.to_string(),
        "requiredCumulative": "4000",
        "acceptedCumulative": "3000",
        "deposit": "10000",
    })
    .to_string();
    provider
        .stream_event(&reqwest::Client::new(), &url, "payment-need-voucher", &data)
        .unwrap()
        .await
        .unwrap();
    assert_eq!(posted.lock().unwrap().len(), 1);
    assert_eq!(provider.cumulative(), 4_000);
}

#[tokio::test]
async fn prepaid_preferences_preserve_cumulative_authorization() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    for (preference, allowed) in [
        (Some("tempo/session;q=0"), false),
        (Some("*/*|tempo/session;q=0"), false),
        (Some("tempo/charge"), false),
        (Some("tempo/charge, tempo/session;q=0"), false),
        (Some("invalid"), false),
        (Some(""), false),
        (Some("tempo/session"), true),
        (Some("tempo/*"), true),
        (None, true),
    ] {
        let store = Arc::new(MemoryChannelStore::default());
        let updates = Arc::new(AtomicUsize::new(0));
        let observed = updates.clone();
        let provider = make_test_provider()
            .with_prepaid_requests(2)
            .with_channel_store(store.clone())
            .with_on_channel_update(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
            });
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        let stored = StoredChannelEntry {
            origin: Some("https://example.test".into()),
            ..TempoSessionProvider::stored_entry(&entry).unwrap()
        };
        let at = store::origin_channel_key(&stored.key(), "https://example.test");
        store.set_at(&at, &stored).await.unwrap();
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        challenge.realm = "example.test".into();
        let url = reqwest::Url::parse("https://example.test/paid").unwrap();
        // Priming binds the provider to the voucher's origin.
        provider.bind_origin(url.as_str()).unwrap();
        provider.prepaid.lock().unwrap().insert(
            url.to_string(),
            PrepaidVoucher {
                challenge,
                channel_id: channel_id.to_string(),
                spent: 1_000,
                price: 1_000,
            },
        );
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(preference) = preference {
            for value in preference.split('|') {
                headers.append("accept-payment", value.parse().unwrap());
            }
        }
        let credential = provider
            .prepaid_credential(PaymentContext {
                url,
                headers,
                http_client: None,
            })
            .await;
        assert_eq!(credential.is_some(), allowed, "{preference:?}");
        let expected = if allowed { 3_000 } else { 1_000 };
        assert_eq!(
            provider
                .channels()
                .values()
                .next()
                .unwrap()
                .cumulative_amount,
            expected
        );
        assert_eq!(
            store.get(&at).await.unwrap().unwrap().cumulative_amount,
            expected
        );
        assert_eq!(updates.load(Ordering::SeqCst), usize::from(allowed));
    }
}

#[tokio::test]
async fn receipts_cannot_prime_prepaid_above_local_authorization() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for (spent, baseline, accepted) in [
        (650, None, true),
        (9_000, None, false),
        (500, Some(600), false),
    ] {
        let provider = make_test_provider().with_prepaid_requests(2);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let context = PaymentContext {
            url: "https://api.example.com/data".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        };
        provider.bind_origin(context.url.as_str()).unwrap();
        if let Some(baseline) = baseline {
            provider
                .spend
                .lock()
                .unwrap()
                .channels
                .insert(channel_id.to_string(), baseline);
        }
        let mut receipt = Receipt::success("tempo", channel_id.to_string());
        receipt
            .extensions
            .insert("spent".into(), serde_json::json!(spent.to_string()));
        assert_eq!(
            provider
                .record_receipt(&context, &challenge, &receipt)
                .is_some(),
            accepted
        );
        assert_eq!(
            provider
                .prepaid
                .lock()
                .unwrap()
                .contains_key(context.url.as_str()),
            accepted
        );
        if !accepted {
            assert!(provider.prepaid_credential(context).await.is_none());
            assert_eq!(provider.cumulative(), 1_000);
        }
    }
}

#[tokio::test]
async fn prepaid_snapshot_requires_signed_spending_bound() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for (spent, signed, capped, accepted) in [
        (300, true, false, true),
        (500, true, false, false),
        (300, false, false, false),
        (300, true, true, false),
    ] {
        let mut provider = make_test_provider().with_prepaid_requests(2);
        if capped {
            provider = provider.with_max_atomic_amount(alloy::primitives::U256::from(200));
        }
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        if capped {
            provider
                .spend
                .lock()
                .unwrap()
                .channels
                .insert(channel_id.to_string(), 0);
        }
        let signature =
            crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher_primitive(
                &provider.signer,
                channel_id,
                400,
                42431,
            )
            .await
            .unwrap();
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let mut request: serde_json::Value = challenge.request.decode().unwrap();
        if capped {
            request["amount"] = serde_json::json!("100");
        }
        request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
            "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
            "deposit": "10000", "descriptor": entry.descriptor,
            "escrow": TIP20_CHANNEL_RESERVE_ADDRESS, "requiredCumulative": "1000",
            "settled": "0", "spent": spent.to_string(), "units": 1,
            "highestVoucher": {"channelId": channel_id.to_string(), "cumulativeAmount": "400", "signature": alloy::hex::encode_prefixed(signature)}
        });
        if !signed {
            request["methodDetails"]["sessionSnapshot"]["highestVoucher"] = serde_json::Value::Null;
        }
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
        assert_eq!(
            provider.prime_prepaid("https://api.example.com/data", &challenge),
            accepted
        );
    }
}

#[tokio::test]
async fn wrong_rpc_chain_rejects_open_and_preserves_recovery() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider =
        TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com").unwrap();
    mock_rpc(&mut provider, &["0x1079"]);
    provider.assert_rpc_chain(4217).await.unwrap();
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    assert!(provider
        .payment_credential_inner(&challenge, None)
        .await
        .unwrap_err()
        .to_string()
        .contains("chain does not match RPC"));
    assert!(provider.channels().is_empty());
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    provider.persist_channel(&entry).await.unwrap();
    let credential = PaymentCredential {
        challenge: challenge.to_echo(),
        payload: serde_json::json!({"action": "voucher", "channelId": channel_id.to_string(), "cumulativeAmount": "1000", "signature": "0x00"}),
        source: None,
    };
    assert!(provider
        .invalidate_credential(&challenge, &credential)
        .await
        .is_err());
    let (key, _) = provider.expected_channel_key(&challenge).unwrap();
    assert!(provider.forget_closed_channel(&entry, &key).await.is_err());
    assert!(provider
        .channels()
        .values()
        .any(|value| value.channel_id == channel_id));
}

// --- shared test helpers ---
