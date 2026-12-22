//! Origin binding, custom credential headers and snapshot recovery.

use super::*;

#[tokio::test]
async fn custom_header_management_credential_is_rejected_before_send() {
    let challenge = make_test_challenge().with_header("Payment-Authorization");
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash("0x00"),
    );
    let error = make_test_provider()
        .post_credential(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            &challenge,
            &credential,
            "test",
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("redirect-safe client"));
}

#[tokio::test]
async fn custom_header_voucher_is_rejected_before_channel_update() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let updates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed_updates = updates.clone();
    let provider = make_test_provider().with_on_channel_update(move |_| {
        observed_updates.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    *provider.last_challenge.lock().unwrap() = Some(
        make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS)
            .with_header("Payment-Authorization"),
    );

    let error = provider
        .send_voucher(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            &channel_id.to_string(),
            2_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("redirect-safe client"));
    assert_eq!(updates.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        provider
            .channels()
            .values()
            .next()
            .unwrap()
            .cumulative_amount,
        1_000
    );
}

#[tokio::test]
async fn session_payments_are_bound_to_their_first_origin() {
    let provider = make_test_provider();
    provider
        .bind_origin("https://API.example.com:443/data")
        .unwrap();
    for url in [
        "https://evil.example/data",
        "http://api.example.com/data",
        "https://api.example.com:8443/data",
    ] {
        let error = provider.bind_origin(url).unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{url}");
        let error = provider
            .send_voucher(&reqwest::Client::new(), url, "0xdeadbeef", 1_000)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("origin mismatch"), "{url}");
    }
    provider
        .bind_origin("https://api.example.com/another")
        .unwrap();
    // Clones are the same session and share its origin.
    assert!(provider
        .clone()
        .bind_origin("https://evil.example/data")
        .is_err());
}

#[test]
fn session_payments_require_an_http_origin() {
    let provider = make_test_provider();
    for url in [
        "app://trusted/data",
        "ipfs://content/data",
        "data:text/plain,hello",
        "file:///tmp/data",
        "not a url",
    ] {
        let error = provider.bind_origin(url).unwrap_err();
        assert!(
            error.to_string().contains("require an HTTP origin"),
            "{url}"
        );
    }
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
}

#[tokio::test]
async fn persisted_channel_is_not_authorized_for_another_origin() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let seeded = make_test_provider();
    seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
    let entry = seeded.channels().into_values().next().unwrap();
    seeded.channels.lock().unwrap().clear();
    let stored = StoredChannelEntry {
        origin: Some("https://trusted.example".into()),
        ..TempoSessionProvider::stored_entry(&entry).unwrap()
    };
    let at = store::origin_channel_key(&stored.key(), "https://trusted.example");
    let inner = Arc::new(MemoryChannelStore::default());
    inner.set_at(&at, &stored).await.unwrap();
    let provider = seeded.with_channel_store(inner.clone());
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();

    // Another origin's namespace is never read, nor its channel copied.
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    assert!(!provider.restore(&challenge).await.unwrap());
    assert!(provider.restored_channel_id(&challenge).is_none());
    let error = provider
        .channel_store
        .set(&TempoSessionProvider::stored_entry(&entry).unwrap())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    assert_eq!(inner.get(&at).await.unwrap(), Some(stored));
    assert!(inner
        .get(&TempoSessionProvider::store_key(&entry).unwrap().unwrap())
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn originless_stored_channel_is_kept_not_reused() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let seeded = make_test_provider();
    seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
    let entry = seeded.channels().into_values().next().unwrap();
    seeded.channels.lock().unwrap().clear();
    let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
    assert!(stored.origin.is_none());
    let inner = Arc::new(MemoryChannelStore::default());
    inner.set(&stored).await.unwrap();
    let provider = seeded.with_channel_store(inner.clone());
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();

    // A bound provider never reuses a legacy entry: it reads as absent,
    // so nothing is restored or signed for it.
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    assert!(provider
        .channel_store
        .get(&stored.key())
        .await
        .unwrap()
        .is_none());
    assert!(!provider.restore(&challenge).await.unwrap());
    assert!(provider.restored_channel_id(&challenge).is_none());
    // Nor does it rebind or overwrite it: the channel it opens is kept
    // under its own key, and the legacy channel stays recoverable.
    let mut replacement = stored.clone();
    replacement.channel_id = B256::repeat_byte(0x77);
    provider.channel_store.set(&replacement).await.unwrap();
    assert_eq!(
        inner.get(&stored.key()).await.unwrap(),
        Some(stored.clone())
    );
    let own = store::origin_channel_key(&stored.key(), "https://api.example.com");
    let written = inner.get(&own).await.unwrap().unwrap();
    assert_eq!(written.channel_id, replacement.channel_id);
    assert_eq!(written.origin.as_deref(), Some("https://api.example.com"));
    assert_eq!(
        provider.channel_store.get(&stored.key()).await.unwrap(),
        Some(written)
    );
}

#[tokio::test]
async fn restore_preserves_authorized_close_without_allowing_over_cap_payments() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for limit in [300, 400, 2_000] {
        let mut provider = make_test_provider()
            .with_channel_store(Arc::new(MemoryChannelStore::default()))
            .with_max_deposit(limit);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 400, 10_000);
        let entry = provider.channels().into_values().next().unwrap();
        provider.channels.lock().unwrap().clear();
        provider.channel_id_to_key.lock().unwrap().clear();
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
        request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
            "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
            "deposit": "10000", "descriptor": entry.descriptor,
            "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "highestVoucher": {
                "channelId": channel_id.to_string(), "cumulativeAmount": "400",
                "signature": alloy::hex::encode_prefixed(signature)
            },
            "requiredCumulative": "1300", "settled": "0", "spent": "300"
        });
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
        if limit <= 400 {
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            let error = provider.pay(&challenge).await.unwrap_err();
            assert!(error.to_string().contains("max_deposit"));
            assert!(provider.channels().is_empty());
            let key = provider.expected_channel_key(&challenge).unwrap().0;
            assert!(provider.channel_store.get(&key).await.unwrap().is_none());
        }
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        let result = provider.restore(&challenge).await;
        assert!(result.unwrap());
        assert_eq!(provider.cumulative(), 400);
        assert!(provider.restore(&challenge).await.unwrap());
        assert_eq!(provider.cumulative(), 400);
        provider.channels.lock().unwrap().clear();
        provider.channel_id_to_key.lock().unwrap().clear();
        let stored_challenge =
            make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider.restore(&stored_challenge).await.unwrap());
        assert_eq!(provider.cumulative(), 400);
        if limit < 400 {
            let error = provider
                .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 100)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("max_deposit"));
        }
        provider
            .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
            .await
            .unwrap();
        if limit == 2_000 {
            provider.pay(&challenge).await.unwrap();
            assert_eq!(provider.cumulative(), 1_400);
        } else {
            let error = provider.pay(&challenge).await.unwrap_err();
            assert!(error.to_string().contains("max_deposit"));
            assert_eq!(provider.cumulative(), 400);
        }
    }
}

#[tokio::test]
async fn close_settles_a_cached_authorization_above_a_lowered_cap() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let provider = make_test_provider().with_max_deposit(300);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 400, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    provider
        .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
        .await
        .unwrap();
    let error = provider
        .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), Some(401))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("exceeds locally authorized"));
}

#[tokio::test]
async fn management_error_bodies_are_byte_bounded() {
    use tokio::io::AsyncWriteExt;
    for chunked in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let headers = if chunked {
                "HTTP/1.1 500 Internal Server Error\r\ntransfer-encoding: chunked\r\n\r\n20000\r\n"
            } else {
                "HTTP/1.1 500 Internal Server Error\r\ncontent-length: 131072\r\n\r\n"
            };
            socket.write_all(headers.as_bytes()).await.unwrap();
            let _ = socket.write_all(&vec![b'x'; 131_072]).await;
            // The client must stop at the byte limit without waiting for EOF.
            std::future::pending::<()>().await;
        });
        let provider = make_test_provider();
        let response = reqwest::get(url).await.unwrap();
        let body = tokio::time::timeout(Duration::from_secs(2), provider.management_body(response))
            .await
            .unwrap();
        assert_eq!(body, "x".repeat(64 * 1024));
        server.abort();
    }
}

#[tokio::test]
async fn snapshot_recovery_requires_a_configured_origin() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let url = reqwest::Url::parse("https://api.example.com/data").unwrap();
    for configured in [false, true] {
        let signer = PrivateKeySigner::random();
        let seeded = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
        let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let entry = seeded.channels().into_values().next().unwrap();
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let signature =
            crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher(
                &signer, channel_id, 400, 42431,
            )
            .await
            .unwrap();
        let mut request: serde_json::Value = challenge.request.decode().unwrap();
        request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
            "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
            "deposit": "10000", "descriptor": entry.descriptor,
            "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            "highestVoucher": {
                "channelId": channel_id.to_string(), "cumulativeAmount": "400",
                "signature": alloy::hex::encode_prefixed(&signature)
            },
            "requiredCumulative": "400", "settled": "0", "spent": "300"
        });
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();

        let store = Arc::new(MemoryChannelStore::default());
        let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
            .unwrap()
            .with_channel_store(store.clone());
        provider.rpc_chain_id.set(42431).unwrap();
        let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
        if !configured {
            // A request binds the origin, which alone does not trust a snapshot.
            provider.bind_origin(url.as_str()).unwrap();
            let error = provider.pay(&challenge).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("requires an explicitly configured origin"),
                "{error}"
            );
            assert!(store.get(&key).await.unwrap().is_none());
            assert!(provider.channels().is_empty());

            // Nor does a stored entry for the scope that holds another channel.
            let at = store::origin_channel_key(&key, "https://api.example.com");
            let mut other = TempoSessionProvider::stored_entry(&entry).unwrap();
            other.channel_id = B256::repeat_byte(0x77);
            other.origin = Some("https://api.example.com".into());
            store.set_at(&at, &other).await.unwrap();
            let error = provider.pay(&challenge).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("requires an explicitly configured origin"),
                "{error}"
            );
            assert_eq!(store.get(&at).await.unwrap(), Some(other));
            assert!(provider.channels().is_empty());

            // A stored entry for the snapshot's own channel still recovers.
            let mut own = TempoSessionProvider::stored_entry(&entry).unwrap();
            own.origin = Some("https://api.example.com".into());
            store.set_at(&at, &own).await.unwrap();
            let mut provider = provider;
            mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
            let credential = provider.pay(&challenge).await.unwrap();
            assert!(matches!(
                credential.payload_as::<SessionCredentialPayload>().unwrap(),
                SessionCredentialPayload::Voucher { .. }
            ));
            continue;
        }
        let mut provider = provider.with_origin(&url).unwrap();
        assert!(provider.bind_origin("https://evil.example/data").is_err());
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        let credential = provider.pay(&challenge).await.unwrap();
        assert!(matches!(
            credential.payload_as::<SessionCredentialPayload>().unwrap(),
            SessionCredentialPayload::Voucher { .. }
        ));
        assert!(store.get(&key).await.unwrap().is_none());
        let at = store::origin_channel_key(&key, "https://api.example.com");
        assert_eq!(
            store.get(&at).await.unwrap().unwrap().origin.as_deref(),
            Some("https://api.example.com")
        );
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn a_store_bound_to_an_origin_pins_the_provider_to_it() {
    let directory = std::env::temp_dir().join(format!("mpp-rs-store-{}", uuid::Uuid::new_v4()));
    let open = || -> Arc<dyn ChannelStore> {
        Arc::new(
            store::SqliteChannelStore::open(store::SqliteChannelStoreOptions {
                namespace: "https://api.example.com".into(),
                path: Some(directory.join("channels.db")),
                request_url: None,
            })
            .unwrap(),
        )
    };
    let provider = |store: Arc<dyn ChannelStore>| {
        TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.example.com")
            .unwrap()
            .with_channel_store(store)
    };
    assert!(provider(open()).origin_configured());
    assert!(!provider(Arc::new(MemoryChannelStore::default())).origin_configured());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[tokio::test]
async fn snapshot_naming_another_namespaces_channel_opens_a_new_one() {
    use alloy::providers::{mock::Asserter, ProviderBuilder};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let url = reqwest::Url::parse("https://api.example.com/data").unwrap();
    let signer = PrivateKeySigner::random();
    let seeded = TempoSessionProvider::new(signer.clone(), "https://rpc.example.com").unwrap();
    let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
    let entry = seeded.channels().into_values().next().unwrap();
    let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let mut request: serde_json::Value = challenge.request.decode().unwrap();
    request["methodDetails"]["sessionSnapshot"] = serde_json::json!({
        "acceptedCumulative": "400", "chainId": 42431, "channelId": channel_id.to_string(),
        "deposit": "10000", "descriptor": entry.descriptor,
        "escrow": TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
        "requiredCumulative": "400", "settled": "0", "spent": "300"
    });
    challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();

    // The snapshot's channel is a legacy entry without an origin.
    let legacy = TempoSessionProvider::stored_entry(&entry).unwrap();
    let inner = Arc::new(MemoryChannelStore::default());
    inner.set(&legacy).await.unwrap();
    let mut provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_allow_custom_escrow(true)
        .with_default_deposit(10_000)
        .with_channel_store(inner.clone())
        .with_origin(&url)
        .unwrap();
    provider.rpc_chain_id.set(42431).unwrap();
    let asserter = Asserter::new();
    asserter.push_success(&"0x4a817c800"); // eth_gasPrice
    asserter.push_success(&"0x5208"); // eth_estimateGas
    provider.rpc_provider =
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter);

    // Recovery is skipped rather than failing or copying the channel: the
    // provider opens its own in its origin's namespace.
    let credential = provider.pay(&challenge).await.unwrap();
    let SessionCredentialPayload::Open {
        channel_id: opened, ..
    } = credential.payload_as::<SessionCredentialPayload>().unwrap()
    else {
        panic!("expected an opening");
    };
    assert_ne!(opened, channel_id.to_string());
    let key = legacy.key();
    assert_eq!(inner.get(&key).await.unwrap(), Some(legacy));
    let own = inner
        .get(&store::origin_channel_key(&key, "https://api.example.com"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(own.channel_id.to_string(), opened);
}

#[tokio::test]
async fn binding_leaves_a_channel_used_without_an_origin_behind() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let inner = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider().with_channel_store(inner.clone());
    seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    // Written while the provider had no origin, as through a bare pay.
    let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
    provider.channel_store.set(&stored).await.unwrap();
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    *provider.last_challenge.lock().unwrap() = Some(challenge.clone());

    // Closing over HTTP binds the provider, which then refuses to sign
    // for the channel before anything is sent: nothing listens there.
    let error = provider
        .close(&reqwest::Client::new(), "https://api.example.com/manage")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"), "{error}");
    let error = provider
        .voucher_credential_for_challenge(&challenge, &entry.channel_id.to_string(), 2_000)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"), "{error}");
    // The channel stays in the namespace without an origin.
    assert_eq!(
        inner.get(&stored.key()).await.unwrap(),
        Some(stored.clone())
    );
    assert!(inner
        .get(&store::origin_channel_key(
            &stored.key(),
            "https://api.example.com"
        ))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn restored_channel_costs_its_first_receipt_from_the_stored_spent() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let context = PaymentContext {
        url: "https://api.example.com/data".parse().unwrap(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };
    let receipt = |channel_id: B256, spent: u128| {
        let mut receipt = Receipt::success("tempo", channel_id.to_string());
        receipt
            .extensions
            .insert("spent".into(), serde_json::json!(spent.to_string()));
        receipt
    };

    // Without a recorded spent the first receipt costs the quoted 1000;
    // with one it costs the change from it.
    for (stored_spent, cost) in [(None, 1_000), (Some(600), 50)] {
        let seeded = make_test_provider();
        let channel_id = seed_precompile_channel(&seeded, payee, currency, 1_000, 10_000);
        let entry = seeded.channels().into_values().next().unwrap();
        seeded.channels.lock().unwrap().clear();
        let store = Arc::new(MemoryChannelStore::default());
        let stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        store.set(&stored).await.unwrap();
        if let Some(spent) = stored_spent {
            store
                .set_server_spent(&stored.key(), channel_id, spent)
                .await
                .unwrap();
        }
        let mut provider = seeded.with_channel_store(store.clone());
        mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
        assert!(provider.restore(&challenge).await.unwrap());

        assert_eq!(
            provider.record_receipt(&context, &challenge, &receipt(channel_id, 650)),
            Some(cost)
        );
        let data = format!(
            r#"{{"method":"tempo","intent":"session","status":"success","timestamp":"2026-01-01T00:00:00Z","reference":"{channel_id}","challengeId":"test-id","channelId":"{channel_id}","acceptedCumulative":"1000","spent":"700"}}"#
        );
        provider
            .stream_event(
                &reqwest::Client::new(),
                "https://api.example.com/data",
                "payment-receipt",
                &data,
            )
            .unwrap()
            .await
            .unwrap();
        assert_eq!(provider.spend().spent, cost + 50);
        assert_eq!(
            store.server_spent(&stored.key(), channel_id).await.unwrap(),
            Some(700)
        );
    }
}

#[tokio::test]
async fn bootstrapped_channel_costs_its_first_receipt_from_the_snapshot_spent() {
    use axum::{http::StatusCode, routing::head, Router};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::protocol::methods::tempo::precompile_voucher::sign_precompile_voucher_primitive;
    use crate::protocol::methods::tempo::session::{SessionSnapshot, SnapshotVoucher};

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider =
        make_test_provider().with_channel_store(Arc::new(MemoryChannelStore::default()));
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let descriptor = provider
        .channels()
        .into_values()
        .next()
        .unwrap()
        .descriptor
        .unwrap();
    provider.channels.lock().unwrap().clear();
    provider.channel_id_to_key.lock().unwrap().clear();
    let signature = sign_precompile_voucher_primitive(&provider.signer, channel_id, 1_000, 42431)
        .await
        .unwrap();
    let snapshot = SessionSnapshot {
        accepted_cumulative: "1000".into(),
        chain_id: 42431,
        channel_id: format!("{channel_id:#x}"),
        close_requested_at: None,
        deposit: "10000".into(),
        descriptor,
        settlement_route: None,
        escrow: format!("{TIP20_CHANNEL_RESERVE_ADDRESS:#x}"),
        highest_voucher: Some(SnapshotVoucher {
            channel_id: format!("{channel_id:#x}"),
            cumulative_amount: "1000".into(),
            signature: alloy::hex::encode_prefixed(signature),
        }),
        required_cumulative: "9000".into(),
        settled: "0".into(),
        spent: "600".into(),
        units: None,
    };
    let header = STANDARD.encode(serde_json::to_vec(&snapshot).unwrap());
    let app = Router::new().route(
        "/v1/responses",
        head(move || {
            let header = header.clone();
            async move { (StatusCode::OK, [("payment-session-snapshot", header)]) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/responses", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
    assert!(provider
        .bootstrap(&reqwest::Client::new(), &url)
        .await
        .unwrap()
        .is_none());
    assert!(provider.channels().is_empty());
    provider = provider.with_origin(&url.parse().unwrap()).unwrap();
    provider.max_deposit = Some(300);
    mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
    assert!(provider
        .bootstrap(&reqwest::Client::new(), &url)
        .await
        .unwrap()
        .is_some());
    assert_eq!(provider.cumulative(), 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let key = provider.expected_channel_key(&challenge).unwrap().0;
    assert!(provider.channel_store.get(&key).await.unwrap().is_some());
    let error = provider
        .voucher_credential_for_challenge(&challenge, &channel_id.to_string(), 100)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("max_deposit"));
    let error = provider.pay(&challenge).await.unwrap_err();
    assert!(error.to_string().contains("max_deposit"));
    assert_eq!(provider.cumulative(), 1_000);
    assert_eq!(provider.channels().len(), 1);
    provider
        .close_credential_for_challenge_inner(&challenge, &channel_id.to_string(), None)
        .await
        .unwrap();
    provider.max_deposit = Some(1_000);
    mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
    assert!(provider
        .bootstrap(&reqwest::Client::new(), &url)
        .await
        .unwrap()
        .is_some());

    assert_eq!(provider.cumulative(), 1_000);
    // Once persisted in this origin, the same channel no longer needs a pin.
    provider.origin_configured = false;
    mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
    assert!(provider
        .bootstrap(&reqwest::Client::new(), &url)
        .await
        .unwrap()
        .is_some());
    assert_eq!(provider.cumulative(), 1_000);

    let mut receipt = Receipt::success("tempo", channel_id.to_string());
    receipt
        .extensions
        .insert("spent".into(), serde_json::json!("650"));
    let context = PaymentContext {
        url: url.parse().unwrap(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    assert_eq!(
        provider.record_receipt(&context, &challenge, &receipt),
        Some(50)
    );
}

#[tokio::test]
async fn persisted_channels_take_the_providers_origin() {
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let inner = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider().with_channel_store(inner.clone());
    seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
    provider.persist_channel(&entry).await.unwrap();
    let key = TempoSessionProvider::store_key(&entry).unwrap().unwrap();
    // It goes to the origin's namespace, not the scope key.
    assert!(inner.get(&key).await.unwrap().is_none());
    assert_eq!(
        inner
            .get(&store::origin_channel_key(&key, "https://api.example.com"))
            .await
            .unwrap()
            .unwrap()
            .origin
            .as_deref(),
        Some("https://api.example.com")
    );

    // A provider without an origin, or bound to another one, neither
    // sees nor binds to it.
    let other = make_test_provider().with_channel_store(inner.clone());
    assert!(other.channel_store.get(&key).await.unwrap().is_none());
    assert!(other.origin.lock().unwrap().is_none());
    other.bind_origin("https://evil.example/data").unwrap();
    assert!(other.channel_store.get(&key).await.unwrap().is_none());
    let error = other
        .channel_store
        .set(&TempoSessionProvider::stored_entry(&entry).unwrap())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
}

#[tokio::test]
async fn reading_state_never_binds_the_origin() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider().with_prepaid_requests(1);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let context = |url: &str| PaymentContext {
        url: url.parse().unwrap(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };

    // A request with no prepaid voucher, or with one the provider was
    // never bound for, neither signs nor binds.
    assert!(provider
        .prepaid_credential(context("https://evil.example/data"))
        .await
        .is_none());
    provider.prepaid.lock().unwrap().insert(
        "https://evil.example/data".into(),
        PrepaidVoucher {
            challenge,
            channel_id: channel_id.to_string(),
            spent: 0,
            price: 1_000,
        },
    );
    assert!(provider
        .prepaid_credential(context("https://evil.example/data"))
        .await
        .is_none());
    assert_eq!(provider.cumulative(), 1_000);

    // Events that carry no payment state don't bind either.
    for name in ["message", "payment-close-ready", "ping"] {
        assert!(provider
            .stream_event(
                &reqwest::Client::new(),
                "https://evil.example/stream",
                name,
                "{}",
            )
            .is_none());
    }

    // Malformed payment events, and payment events for a channel this
    // provider does not hold, fail or do nothing without binding.
    let unknown = format!("{:#x}", B256::repeat_byte(0x99));
    let unknown_voucher = format!(
        r#"{{"channelId":"{unknown}","requiredCumulative":"2000","acceptedCumulative":"1000"}}"#
    );
    let unknown_receipt = format!(
        r#"{{"method":"tempo","intent":"session","status":"success","timestamp":"2026-01-01T00:00:00Z","reference":"{unknown}","challengeId":"c","channelId":"{unknown}","acceptedCumulative":"1000","spent":"1000"}}"#
    );
    for (name, data) in [
        ("payment-need-voucher", "not json".to_owned()),
        ("payment-receipt", "not json".to_owned()),
        ("payment-need-voucher", unknown_voucher),
        ("payment-receipt", unknown_receipt),
    ] {
        let future = provider
            .stream_event(
                &reqwest::Client::new(),
                "https://evil.example/stream",
                name,
                &data,
            )
            .expect("payment events are handled");
        let _ = future.await;
        assert!(
            !provider.is_bound_to("https://evil.example/stream"),
            "{name} {data} bound the origin"
        );
    }

    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
    assert!(provider
        .prepaid_credential(context("https://evil.example/data"))
        .await
        .is_none());
}

#[tokio::test]
async fn management_requests_to_another_origin_are_refused_before_signing() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider().with_max_deposit(100_000);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    *provider.last_challenge.lock().unwrap() = Some(challenge.clone());
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
    let client = reqwest::Client::new();
    let foreign = "https://evil.example/manage";

    let error = provider.close(&client, foreign).await.unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    let error = provider
        .top_up_with_headers_for_challenge(
            &client,
            foreign,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    let error = provider
        .top_up_with_headers(
            &client,
            foreign,
            reqwest::header::HeaderMap::new(),
            &channel_id.to_string(),
            1_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    let error = provider
        .voucher_credential_with_top_up_for_challenge(
            &client,
            foreign,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            20_000,
            10_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));

    let entry = provider.channels().into_values().next().unwrap();
    assert_eq!((entry.cumulative_amount, entry.deposit), (1_000, 10_000));
    assert!(provider.channels().values().all(|entry| entry.opened));
}

#[tokio::test]
async fn close_refuses_a_channel_stored_for_another_origin_before_signing() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let inner = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider().with_channel_store(inner.clone());
    seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    // The store keeps this channel for https://api.example.com, while
    // the provider holding it in memory is not bound to any origin.
    let mut stored = TempoSessionProvider::stored_entry(&entry).unwrap();
    stored.origin = Some("https://api.example.com".into());
    let at = store::origin_channel_key(&stored.key(), "https://api.example.com");
    inner.set_at(&at, &stored).await.unwrap();
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    *provider.last_challenge.lock().unwrap() = Some(challenge);
    let client = reqwest::Client::new();

    // Nothing listens there: the close is refused before it is signed or sent.
    let error = provider
        .close(&client, "https://evil.example/manage")
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"), "{error}");
    assert_eq!(inner.get(&at).await.unwrap(), Some(stored));
}

#[tokio::test]
async fn channel_hint_never_follows_a_redirect() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;
    fn record(seen: &Seen, method: &str, headers: &axum::http::HeaderMap) {
        seen.lock().unwrap().push((
            method.to_owned(),
            headers
                .get("payment-session")
                .map(|value| value.to_str().unwrap().to_owned()),
        ));
    }

    let elsewhere = Seen::default();
    let app = axum::Router::new().fallback({
        let seen = elsewhere.clone();
        move |method: axum::http::Method, headers: axum::http::HeaderMap| {
            record(&seen, method.as_str(), &headers);
            async { "ok" }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let service = Seen::default();
    let app = axum::Router::new().fallback({
        let seen = service.clone();
        move |method: axum::http::Method, headers: axum::http::HeaderMap| {
            record(&seen, method.as_str(), &headers);
            let target = target.clone();
            async move {
                (
                    axum::http::StatusCode::TEMPORARY_REDIRECT,
                    [(axum::http::header::LOCATION, target)],
                )
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ws", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider();
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    // The caller's client follows redirects.
    let recovered = provider
        .recover_application_websocket_challenge_with_headers(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
        )
        .await
        .unwrap();
    assert_eq!(recovered.id, challenge.id);

    let hinted = service.lock().unwrap().clone();
    assert!(hinted.iter().any(|(method, hint)| method == "GET"
        && hint.as_deref() == Some(channel_id.to_string().as_str())));
    let leaked = elsewhere.lock().unwrap().clone();
    assert!(leaked.iter().all(|(_, hint)| hint.is_none()), "{leaked:?}");
}

#[tokio::test]
async fn channel_hint_uses_the_configured_hint_client_within_the_management_timeout() {
    let seen = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let app = axum::Router::new().fallback({
        let seen = seen.clone();
        move |headers: axum::http::HeaderMap| {
            let header = |name: &str| {
                headers
                    .get(name)
                    .map(|value| value.to_str().unwrap().to_owned())
            };
            seen.lock()
                .unwrap()
                .push((header("x-hint-client"), header("payment-session")));
            async {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                "late"
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/pay", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-hint-client", "configured".parse().unwrap());
    let client = reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut provider = make_test_provider().with_hint_client(client);
    provider.management_timeout = std::time::Duration::from_millis(200);

    let started = std::time::Instant::now();
    let error = provider
        .send_hint(
            |client| client.get(&url).header("payment-session", "0xabc"),
            "hint request failed",
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(Some("configured".to_owned()), Some("0xabc".to_owned()))]
    );
}

#[tokio::test]
async fn non_http_payment_contexts_leave_the_provider_unbound() {
    struct Unused;
    impl ManagementTransport for Unused {
        fn send<'a>(
            &'a self,
            _challenge: &'a PaymentChallenge,
            _credential: &'a PaymentCredential,
        ) -> crate::client::ManagementFuture<'a> {
            Box::pin(async { Err(MppError::Http("unused".into())) })
        }
    }

    let provider = make_test_provider();
    let context = |http_client| PaymentContext {
        url: "mcp://tool".parse().unwrap(),
        headers: reqwest::header::HeaderMap::new(),
        http_client,
    };
    let challenge = make_test_challenge();
    for result in [
        provider.pay_with_context(&challenge, context(None)).await,
        provider
            .pay_with_management(&challenge, context(None), &Unused)
            .await,
    ] {
        let error = result.unwrap_err();
        assert!(!error.to_string().contains("HTTP origin"), "{error}");
    }
    // HTTP management to a non-HTTP URL is still refused.
    let error = provider
        .pay_with_context(&challenge, context(Some(reqwest::Client::new())))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("require an HTTP origin"));

    // Nothing was bound, so the first HTTP payment still binds.
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();
    assert!(provider.bind_origin("https://evil.example/data").is_err());
    // An HTTP context binds and is checked like any request.
    let error = provider
        .pay_with_context(
            &challenge,
            PaymentContext {
                url: "https://evil.example/data".parse().unwrap(),
                headers: reqwest::header::HeaderMap::new(),
                http_client: None,
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
}

#[tokio::test]
async fn foreign_sse_is_rejected_before_signing_or_disclosing_a_channel() {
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
    provider
        .bind_origin("https://api.example.com/data")
        .unwrap();

    let data = serde_json::json!({
        "channelId": channel_id.to_string(),
        "requiredCumulative": "2000",
        "acceptedCumulative": "1000",
        "deposit": "10000",
    })
    .to_string();
    let error = provider
        .stream_event(
            &reqwest::Client::new(),
            "https://evil.example/stream",
            "payment-need-voucher",
            &data,
        )
        .unwrap()
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    assert_eq!(provider.cumulative(), 1_000);

    // Restored channels are not hinted to, or primed for, another origin.
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let error = provider
        .recover_application_websocket_challenge_with_headers(
            &reqwest::Client::new(),
            "https://evil.example/ws",
            reqwest::header::HeaderMap::new(),
            &challenge,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("origin mismatch"));
    assert!(!provider
        .clone()
        .with_prepaid_requests(1)
        .prime_prepaid("https://evil.example/data", &challenge));
}
