//! Switching wallets over shared channel state.

use super::*;

#[tokio::test]
async fn wallet_switch_via_signing_mode_does_not_spend_previous_wallet_deposit() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    for _ in 0..2 {
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
    }
    let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_authorized_signer(authorized)
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        });
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    // Wallet A opens and commits a TIP-1034 channel.
    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().clone();
    assert_eq!(channel_a.cumulative_amount, 1_000);

    // Switching the cloned provider to wallet B with the same access key
    // must isolate in-memory channel state and open wallet B's own channel
    // instead of signing a voucher against wallet A's deposit.
    let provider_b = provider_a
        .clone()
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet: wallet_b,
            key_authorization: None,
            version: KeychainVersion::V2,
        });
    assert!(provider_b.channels().is_empty());
    let open_b = provider_b.pay(&challenge).await.unwrap();
    match open_b.payload_as::<SessionCredentialPayload>().unwrap() {
        SessionCredentialPayload::Open {
            channel_id,
            descriptor,
            ..
        } => {
            let descriptor = descriptor.expect("TIP-1034 open carries descriptor");
            assert_eq!(descriptor.payer.parse::<Address>().unwrap(), wallet_b);
            assert_ne!(channel_id, channel_a.channel_id.to_string());
        }
        other => panic!("expected new Open for wallet B, got {other:?}"),
    }
    provider_b.abandon_payment(&challenge, &open_b);

    // Wallet A's cached channel stays intact and uncharged by wallet B.
    let cached_a = provider_a.channels().values().next().unwrap().clone();
    assert_eq!(cached_a.channel_id, channel_a.channel_id);
    assert_eq!(cached_a.cumulative_amount, 1_000);
}

#[tokio::test]
async fn shared_channel_cache_refuses_to_spend_another_wallets_tip1034_channel() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas
    let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_authorized_signer(authorized)
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet: wallet_a,
            key_authorization: None,
            version: KeychainVersion::V2,
        });
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().clone();
    let channel_id_hex = channel_a.channel_id.to_string();

    // Simulate two wallet contexts sharing the same channel registry Arc.
    let mut provider_b = provider_a.clone();
    provider_b.signing_mode = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let err = provider_b.pay(&challenge).await.unwrap_err();
    assert!(
        err.to_string().contains("belongs to another wallet"),
        "{err}"
    );

    let err = provider_b
        .voucher_credential_for_challenge(&challenge, &channel_id_hex, 2_000)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("belongs to another wallet"),
        "{err}"
    );

    let err = provider_b
        .close_credential_at_for_challenge(&challenge, &channel_id_hex, 1_000)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("belongs to another wallet"),
        "{err}"
    );

    assert_eq!(provider_b.restored_channel_id(&challenge), None);
    assert_eq!(
        provider_a
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        1_000
    );
}

#[tokio::test]
async fn direct_signing_with_zero_authorized_signer_reuses_and_closes_channel() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let signer = PrivateKeySigner::random();
    let payer = signer.address();

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas

    let mut provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_authorized_signer(Address::ZERO);
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let open = provider.pay(&challenge).await.unwrap();
    let channel_id_hex = match open.payload_as::<SessionCredentialPayload>().unwrap() {
        SessionCredentialPayload::Open {
            channel_id,
            descriptor,
            ..
        } => {
            let descriptor = descriptor.expect("TIP-1034 open carries descriptor");
            assert_eq!(descriptor.payer.parse::<Address>().unwrap(), payer);
            assert_eq!(
                descriptor.authorized_signer.parse::<Address>().unwrap(),
                Address::ZERO
            );
            channel_id
        }
        other => panic!("expected Open payload, got {other:?}"),
    };
    provider.commit_payment(&challenge, &open).await.unwrap();
    assert_eq!(
        provider.restored_channel_id(&challenge).as_deref(),
        Some(channel_id_hex.as_str())
    );

    let second = provider.pay(&challenge).await.unwrap();
    match second.payload_as::<SessionCredentialPayload>().unwrap() {
        SessionCredentialPayload::Voucher {
            channel_id,
            cumulative_amount,
            ..
        } => {
            assert_eq!(channel_id, channel_id_hex);
            assert_eq!(cumulative_amount, "2000");
        }
        other => panic!("expected Voucher payload on reuse, got {other:?}"),
    }
    provider.commit_payment(&challenge, &second).await.unwrap();

    let direct_voucher = provider
        .voucher_credential_for_challenge(&challenge, &channel_id_hex, 3_000)
        .await
        .unwrap();
    assert!(matches!(
        direct_voucher
            .payload_as::<SessionCredentialPayload>()
            .unwrap(),
        SessionCredentialPayload::Voucher { .. }
    ));

    let close = provider
        .close_credential_at_for_challenge(&challenge, &channel_id_hex, 3_000)
        .await
        .unwrap();
    assert!(matches!(
        close.payload_as::<SessionCredentialPayload>().unwrap(),
        SessionCredentialPayload::Close { .. }
    ));
}

#[tokio::test]
async fn wallet_switch_preserves_previous_wallet_channel_in_shared_store() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();
    let shared_store = Arc::new(MemoryChannelStore::default());

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    for _ in 0..2 {
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
    }

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(shared_store.clone())
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_a.clone());
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;

    // Switching the cloned provider to wallet B opens and persists wallet B's
    // channel without overwriting wallet A's record in the shared store.
    let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
    let open_b = provider_b.pay(&challenge).await.unwrap();
    provider_b
        .commit_payment(&challenge, &open_b)
        .await
        .unwrap();
    let channel_b = provider_b.channels().values().next().unwrap().channel_id;
    assert_ne!(channel_a, channel_b);

    // Fresh providers after a restart can each restore their own channel from
    // the shared durable store.
    let mut restarted_a = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_channel_store(shared_store.clone())
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_a);
    mock_rpc(
        &mut restarted_a,
        &["0xa5bf", &channel_state_response(10_000)],
    );
    assert!(restarted_a.restore(&challenge).await.unwrap());
    assert_eq!(
        restarted_a.restored_channel_id(&challenge).as_deref(),
        Some(channel_a.to_string().as_str())
    );

    let mut restarted_b = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_channel_store(shared_store.clone())
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_b);
    mock_rpc(
        &mut restarted_b,
        &["0xa5bf", &channel_state_response(10_000)],
    );
    assert!(restarted_b.restore(&challenge).await.unwrap());
    assert_eq!(
        restarted_b.restored_channel_id(&challenge).as_deref(),
        Some(channel_b.to_string().as_str())
    );

    // Forgetting wallet B's channel leaves wallet A's durable record intact.
    let store_key = restarted_b.expected_channel_key(&challenge).unwrap().0;
    restarted_b
        .channel_store
        .forget(&store_key, channel_b)
        .await
        .unwrap();
    assert!(restarted_b
        .channel_store
        .get(&store_key)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        restarted_a
            .channel_store
            .get(&store_key)
            .await
            .unwrap()
            .unwrap()
            .channel_id,
        channel_a
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn unbound_provider_commits_a_native_open_to_an_origin_stamping_store() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};

    let directory =
        std::env::temp_dir().join(format!("mpp-rs-unbound-open-{}", uuid::Uuid::new_v4()));
    // The SQLite store stamps its namespace origin on every entry it writes.
    let store = Arc::new(
        store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
            namespace: "https://api.example.com".into(),
            path: Some(directory.join("channels.db")),
            request_url: None,
        })
        .unwrap(),
    );
    let escrow = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(store.clone());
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
    assert!(matches!(
        credential.payload_as::<SessionCredentialPayload>().unwrap(),
        SessionCredentialPayload::Open { .. }
    ));
    provider
        .commit_payment(&challenge, &credential)
        .await
        .unwrap();
    assert!(provider.pending_opens.lock().unwrap().is_empty());

    // The provider adopted the stored origin, so it pays no other origin.
    let entry = provider.channels().into_values().next().unwrap();
    let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
    let stored = store.get(&key).await.unwrap().unwrap();
    assert!(stored.pending_open.is_none());
    assert_eq!(stored.origin.as_deref(), Some("https://api.example.com"));
    assert!(provider.bind_origin("https://evil.example/data").is_err());
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
    drop(provider);
    drop(store);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn unbound_provider_never_opens_over_a_channel_bound_under_the_scope_key() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let origin = Some("https://api.example.com".to_owned());
    let seeded = make_test_provider();
    seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
    let stored =
        TempoSessionProvider::stored_entry(&seeded.channels().into_values().next().unwrap())
            .unwrap();
    let key = stored.key();
    // An earlier release kept a bound provider's channel under the scope
    // key, the namespace of channels without an origin.
    let theirs = store::StoredChannelEntry { origin, ..stored };
    let inner = Arc::new(MemoryChannelStore::default());
    inner.set(&theirs).await.unwrap();

    let mut provider = make_test_provider()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(inner.clone());
    // No RPC responses: the refusal comes before any opening is built.
    mock_rpc(&mut provider, &[]);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let error = provider.pay(&challenge).await.unwrap_err();
    assert!(error.to_string().contains("origin mismatch"), "{error}");
    assert!(provider.channels().is_empty());
    assert!(provider.pending_opens.lock().unwrap().is_empty());
    assert_eq!(inner.get(&key).await.unwrap(), Some(theirs));
}

#[tokio::test]
async fn funded_native_open_retries_with_the_original_amount_voucher() {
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
    for _ in 0..3 {
        asserter.push_success(&channel_state_response(10_000));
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
        assert!(
            matches!(retry.payload_as::<SessionCredentialPayload>().unwrap(),
                SessionCredentialPayload::Voucher { cumulative_amount, .. }
                if cumulative_amount == channel.cumulative_amount.to_string())
        );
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

/// A switched clone shares payment leases and the payment lock, so a
/// credential issued by the original and settled through the clone
/// releases its lease and later payments proceed.
#[tokio::test]
async fn wallet_switch_shares_payment_leases() {
    let provider = make_test_provider();
    let switched = provider
        .clone()
        .with_authorized_signer(Address::repeat_byte(0x44));
    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        Address::repeat_byte(0x33),
    );
    let credential = PaymentCredential::new(challenge.to_echo(), serde_json::json!({ "n": 1 }));
    provider.hold_test_lease(&challenge.id, None).await;
    assert!(switched.has_pending_lease(&challenge.id));

    switched.abandon_payment(&challenge, &credential);
    assert!(!provider.has_pending_lease(&challenge.id));
    assert!(provider.payment_lock.try_lock().is_ok());
}

/// A credential settled through a wallet-switched clone settles against
/// the provider that issued it: rolling it back forgets the issuer's
/// pending open, not the clone's empty caches.
#[tokio::test]
async fn settling_through_a_wallet_switched_clone_updates_the_issuer() {
    let mut provider = make_test_provider();
    provider.rpc_chain_id = Arc::new(tokio::sync::OnceCell::new_with(Some(42431)));
    mock_rpc(
        &mut provider,
        &[&channel_state_response(0), &channel_state_response(0)],
    );
    let channel_id = seed_precompile_channel(
        &provider,
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        0,
        1_000,
    );
    let channel = channel_id.to_string();
    let challenge = make_test_challenge();
    provider.pending_opens.lock().unwrap().insert(
        channel.clone(),
        PendingOpen {
            payload: None,
            challenge_id: challenge.id.clone(),
            store_key: None,
        },
    );
    provider
        .hold_test_lease(&challenge.id, Some(&channel))
        .await;
    let switched = provider
        .clone()
        .with_authorized_signer(Address::repeat_byte(0x44));
    assert!(!switched.shares_state_with(&provider));
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        PaymentCredential::evm_did(42431, &provider.signer.address().to_string()),
        SessionCredentialPayload::Voucher {
            channel_id: channel.clone(),
            descriptor: None,
            settlement_route: None,
            cumulative_amount: "100".into(),
            signature: "0x00".into(),
        },
    );

    switched
        .rollback_payment(&challenge, &credential)
        .await
        .unwrap();

    assert!(provider.pending_opens.lock().unwrap().is_empty());
    assert!(provider.channels.lock().unwrap().is_empty());
    assert!(!provider.has_pending_lease(&challenge.id));
    assert!(provider.payment_lock.try_lock().is_ok());
}

/// Switching wallets and back keeps a channel's unreconciled top-up, so
/// it is not topped up again while the first outcome is unknown.
#[test]
fn wallet_switch_keeps_uncertain_top_ups() {
    let provider = make_test_provider();
    let channel_id = B256::repeat_byte(0x55);
    provider
        .uncertain_top_ups
        .lock()
        .unwrap()
        .insert(channel_id);
    let original = provider.signer.address();
    let switched_back = provider
        .clone()
        .with_authorized_signer(Address::repeat_byte(0x44))
        .with_authorized_signer(original);
    assert!(switched_back
        .uncertain_top_ups
        .lock()
        .unwrap()
        .contains(&channel_id));
}

/// Committing an issuing clone's credential through a wallet-switched clone
/// releases both the payment lock and durable-store lease so subsequent
/// payments on the switched clone proceed without blocking.
#[tokio::test]
async fn wallet_switch_commit_through_switched_clone_allows_next_payment() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();
    let shared_store = Arc::new(MemoryChannelStore::default());

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    for _ in 0..2 {
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
    }

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(shared_store)
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_a);
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge_a = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );
    let mut challenge_b = challenge_a.clone();
    challenge_b.id = "test-id-2".to_owned();
    assert!(challenge_b.expires.is_none());

    let open_a = provider_a.pay(&challenge_a).await.unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;
    let provider_b = provider_a.clone().with_signing_mode(mode_b);
    assert!(provider_b.has_pending_lease(&challenge_a.id));

    provider_b
        .commit_payment(&challenge_a, &open_a)
        .await
        .unwrap();
    assert!(!provider_a.has_pending_lease(&challenge_a.id));

    let open_b = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        provider_b.pay(&challenge_b),
    )
    .await
    .expect("switched clone payment must not block after committing issuing clone's credential")
    .unwrap();
    provider_b
        .commit_payment(&challenge_b, &open_b)
        .await
        .unwrap();
    let channel_b = provider_b.channels().values().next().unwrap().channel_id;
    assert_ne!(channel_a, channel_b);
}

/// Switching A -> B -> A restores wallet A's channel from the shared store
/// while preserving the unreconciled top-up guard, so the round-trip clone
/// refuses a second top-up on that channel.
#[tokio::test]
async fn wallet_round_trip_refuses_second_top_up_while_uncertain() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();
    let shared_store = Arc::new(MemoryChannelStore::default());

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(shared_store)
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_a.clone());
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );
    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;
    provider_a
        .uncertain_top_ups
        .lock()
        .unwrap()
        .insert(channel_a);

    let mut round_trip_a = provider_a
        .clone()
        .with_signing_mode(mode_b)
        .with_signing_mode(mode_a);
    mock_rpc(&mut round_trip_a, &[&channel_state_response(10_000)]);
    assert!(round_trip_a.restore(&challenge).await.unwrap());

    let err = round_trip_a
        .prepare_top_up(
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_a.to_string(),
            5_000,
        )
        .await
        .err()
        .expect("expected top-up refusal while funding outcome is unknown");
    assert!(
        err.to_string()
            .contains("session funding outcome is unknown"),
        "unexpected error: {err}"
    );
}

/// When a wallet round-trip clone A -> B -> A restores and advances wallet
/// A's native channel in the shared store, the original provider A merges
/// the stored cumulative amount before signing its close voucher.
#[tokio::test]
async fn wallet_round_trip_close_uses_latest_stored_cumulative() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized = access_key.address();
    let shared_store = Arc::new(MemoryChannelStore::default());

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(shared_store)
        .with_authorized_signer(authorized)
        .with_signing_mode(mode_a.clone());
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );
    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;
    assert_eq!(
        provider_a
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        1_000
    );

    let mut round_trip_a = provider_a
        .clone()
        .with_signing_mode(mode_b)
        .with_signing_mode(mode_a);
    mock_rpc(&mut round_trip_a, &[&channel_state_response(10_000)]);
    assert!(round_trip_a.restore(&challenge).await.unwrap());

    let mut second_challenge = challenge.clone();
    second_challenge.id = "test-id-2".to_owned();
    let voucher_a = round_trip_a.pay(&second_challenge).await.unwrap();
    round_trip_a
        .commit_payment(&second_challenge, &voucher_a)
        .await
        .unwrap();
    assert_eq!(
        round_trip_a
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        2_000
    );

    // Original provider A's detached cache still holds 1,000 before close.
    assert_eq!(
        provider_a
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        1_000
    );

    let close_cred = provider_a
        .close_credential(&channel_a.to_string())
        .await
        .unwrap();
    match close_cred.payload_as::<SessionCredentialPayload>().unwrap() {
        SessionCredentialPayload::Close {
            channel_id,
            cumulative_amount,
            ..
        } => {
            assert_eq!(channel_id, channel_a.to_string());
            assert_eq!(cumulative_amount, "2000");
        }
        other => panic!("expected close payload, got {other:?}"),
    }
    assert_eq!(
        provider_a
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        2_000
    );

    let exact_close = provider_a
        .close_credential_at_for_challenge(&challenge, &channel_a.to_string(), 2_000)
        .await
        .unwrap();
    match exact_close
        .payload_as::<SessionCredentialPayload>()
        .unwrap()
    {
        SessionCredentialPayload::Close {
            cumulative_amount, ..
        } => assert_eq!(cumulative_amount, "2000"),
        other => panic!("expected close payload, got {other:?}"),
    }
}

/// Wallet switches on an origin-bound in-memory store isolate rows by both
/// payer and voucher signer for the same (payee, token, escrow, chain, origin).
#[tokio::test]
async fn wallet_switch_isolates_origin_bound_memory_store_entries() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized_a = access_key.address();
    let authorized_c = Address::repeat_byte(0xCC);
    let shared_store = Arc::new(MemoryChannelStore::default());

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    for _ in 0..3 {
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
    }

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_origin(&reqwest::Url::parse("https://api.example.com").unwrap())
        .unwrap()
        .with_channel_store(shared_store.clone())
        .with_authorized_signer(authorized_a)
        .with_signing_mode(mode_a.clone());
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;

    let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
    let open_b = provider_b.pay(&challenge).await.unwrap();
    provider_b
        .commit_payment(&challenge, &open_b)
        .await
        .unwrap();
    let channel_b = provider_b.channels().values().next().unwrap().channel_id;

    let provider_c = provider_a.clone().with_authorized_signer(authorized_c);
    let open_c = provider_c.pay(&challenge).await.unwrap();
    provider_c
        .commit_payment(&challenge, &open_c)
        .await
        .unwrap();
    let channel_c = provider_c.channels().values().next().unwrap().channel_id;

    assert_ne!(channel_a, channel_b);
    assert_ne!(channel_a, channel_c);
    assert_ne!(channel_b, channel_c);

    let store_key = provider_a.expected_channel_key(&challenge).unwrap().0;
    assert_eq!(
        provider_a
            .channel_store
            .get(&store_key)
            .await
            .unwrap()
            .unwrap()
            .channel_id,
        channel_a
    );
    assert_eq!(
        provider_b
            .channel_store
            .get(&store_key)
            .await
            .unwrap()
            .unwrap()
            .channel_id,
        channel_b
    );
    assert_eq!(
        provider_c
            .channel_store
            .get(&store_key)
            .await
            .unwrap()
            .unwrap()
            .channel_id,
        channel_c
    );
}

/// Wallet switches on a shared SQLite channel store isolate rows by payer
/// and voucher signer for the same (payee, token, escrow, chain, origin)
/// and survive reopening the database from disk.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn wallet_switch_isolates_sqlite_store_entries_per_wallet() {
    use crate::client::tempo::signing::{KeychainVersion, TempoSigningMode};
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let directory = std::env::temp_dir().join(format!(
        "mpp-rs-wallet-switch-sqlite-{}",
        uuid::Uuid::new_v4()
    ));
    let db_path = directory.join("channels.db");
    let shared_store = Arc::new(
        store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
            namespace: "https://api.example.com".into(),
            path: Some(db_path.clone()),
            request_url: None,
        })
        .unwrap(),
    );

    let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;
    let wallet_a = Address::repeat_byte(0xAA);
    let wallet_b = Address::repeat_byte(0xBB);
    let access_key = PrivateKeySigner::random();
    let authorized_a = access_key.address();
    let authorized_c = Address::repeat_byte(0xCC);

    let asserter = Asserter::new();
    asserter.push_success(&"0xa5bf"); // eth_chainId = 42431
    for _ in 0..3 {
        asserter.push_success(&"0x4a817c800"); // eth_gasPrice
        asserter.push_success(&"0x5208"); // eth_estimateGas
    }

    let mode_a = TempoSigningMode::Keychain {
        wallet: wallet_a,
        key_authorization: None,
        version: KeychainVersion::V2,
    };
    let mode_b = TempoSigningMode::Keychain {
        wallet: wallet_b,
        key_authorization: None,
        version: KeychainVersion::V2,
    };

    let mut provider_a = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(shared_store.clone())
        .with_authorized_signer(authorized_a)
        .with_signing_mode(mode_a.clone());
    provider_a.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    let challenge = make_scoped_challenge(
        Address::repeat_byte(0x11),
        Address::repeat_byte(0x22),
        escrow,
    );

    let open_a = provider_a.pay(&challenge).await.unwrap();
    provider_a
        .commit_payment(&challenge, &open_a)
        .await
        .unwrap();
    let channel_a = provider_a.channels().values().next().unwrap().channel_id;

    let provider_b = provider_a.clone().with_signing_mode(mode_b.clone());
    let open_b = provider_b.pay(&challenge).await.unwrap();
    provider_b
        .commit_payment(&challenge, &open_b)
        .await
        .unwrap();
    let channel_b = provider_b.channels().values().next().unwrap().channel_id;

    let provider_c = provider_a.clone().with_authorized_signer(authorized_c);
    let open_c = provider_c.pay(&challenge).await.unwrap();
    provider_c
        .commit_payment(&challenge, &open_c)
        .await
        .unwrap();
    let channel_c = provider_c.channels().values().next().unwrap().channel_id;

    assert_ne!(channel_a, channel_b);
    assert_ne!(channel_a, channel_c);
    assert_ne!(channel_b, channel_c);

    drop(provider_c);
    drop(provider_b);
    drop(provider_a);
    drop(shared_store);

    let reopened = Arc::new(
        store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
            namespace: "https://api.example.com".into(),
            path: Some(db_path),
            request_url: None,
        })
        .unwrap(),
    );

    let mut restarted_a = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_channel_store(reopened.clone())
        .with_authorized_signer(authorized_a)
        .with_signing_mode(mode_a.clone());
    mock_rpc(
        &mut restarted_a,
        &["0xa5bf", &channel_state_response(10_000)],
    );
    assert!(restarted_a.restore(&challenge).await.unwrap());
    assert_eq!(
        restarted_a.restored_channel_id(&challenge).as_deref(),
        Some(channel_a.to_string().as_str())
    );

    let mut restarted_b = TempoSessionProvider::new(access_key.clone(), "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_channel_store(reopened.clone())
        .with_authorized_signer(authorized_a)
        .with_signing_mode(mode_b);
    mock_rpc(
        &mut restarted_b,
        &["0xa5bf", &channel_state_response(10_000)],
    );
    assert!(restarted_b.restore(&challenge).await.unwrap());
    assert_eq!(
        restarted_b.restored_channel_id(&challenge).as_deref(),
        Some(channel_b.to_string().as_str())
    );

    let mut restarted_c = TempoSessionProvider::new(access_key, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_channel_store(reopened.clone())
        .with_authorized_signer(authorized_c)
        .with_signing_mode(mode_a);
    mock_rpc(
        &mut restarted_c,
        &["0xa5bf", &channel_state_response(10_000)],
    );
    assert!(restarted_c.restore(&challenge).await.unwrap());
    assert_eq!(
        restarted_c.restored_channel_id(&challenge).as_deref(),
        Some(channel_c.to_string().as_str())
    );

    drop(restarted_c);
    drop(restarted_b);
    drop(restarted_a);
    drop(reopened);
    std::fs::remove_dir_all(directory).unwrap();
}
