//! Server bootstrap and channel lifecycle against a live server.

use super::*;

#[cfg(feature = "axum")]
#[tokio::test]
async fn challenge_recovery_bootstraps_before_using_durable_channel_hint() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::protocol::methods::tempo::session::{
        ChannelDescriptor, SessionSnapshot, TempoSessionMethodDetails,
    };

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let store = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider().with_channel_store(store.clone());
    let payer = provider.signer.address();
    let channel_id = B256::repeat_byte(0x33);
    let descriptor = ChannelDescriptor {
        authorized_signer: payer.to_string(),
        expiring_nonce_hash: B256::repeat_byte(0x44).to_string(),
        operator: Address::ZERO.to_string(),
        payee: payee.to_string(),
        payer: payer.to_string(),
        salt: B256::repeat_byte(0x55).to_string(),
        token: currency.to_string(),
    };
    store
        .set(&StoredChannelEntry {
            channel_id,
            cumulative_amount: 1_000,
            deposit: 10_000,
            descriptor: descriptor.clone(),
            settlement_route: None,
            escrow: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 42431,
            opened: true,
            pending_open: None,
            origin: None,
        })
        .await
        .unwrap();

    let mut refreshed_request: SessionRequest = challenge.request.decode().unwrap();
    refreshed_request.method_details = Some(
        serde_json::to_value(TempoSessionMethodDetails {
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
            channel_id: Some(channel_id.to_string()),
            min_voucher_delta: None,
            chain_id: Some(42431),
            fee_payer: Some(true),
            machine_token_enabled: None,
            fee_token: None,
            settlement_adapter: None,
            settlement_recipient: None,
            settlement_token: None,
            operator: Some(Address::ZERO.to_string()),
            session_protocol: Some("v2".into()),
            session_snapshot: Some(SessionSnapshot {
                accepted_cumulative: "2000".into(),
                chain_id: 42431,
                channel_id: channel_id.to_string(),
                close_requested_at: None,
                deposit: "10000".into(),
                descriptor: descriptor.clone(),
                settlement_route: None,
                escrow: TIP20_CHANNEL_RESERVE_ADDRESS.to_string(),
                highest_voucher: None,
                required_cumulative: "3000".into(),
                settled: "0".into(),
                spent: "2000".into(),
                units: Some(2),
            }),
        })
        .unwrap(),
    );
    let refreshed_challenge = PaymentChallenge::new(
        "refreshed-id",
        challenge.realm.clone(),
        crate::protocol::methods::tempo::METHOD_NAME,
        crate::protocol::methods::tempo::INTENT_SESSION,
        crate::protocol::core::Base64UrlJson::from_typed(&refreshed_request).unwrap(),
    );
    let refreshed_header = refreshed_challenge.to_header().unwrap();
    // A session offer in another currency comes first; its snapshot is
    // another channel's, so it isn't the one to recover from.
    let mut other_request = refreshed_request.clone();
    other_request.currency = Address::repeat_byte(0x66).to_string();
    let mut other_details = other_request.method_details.clone().unwrap();
    other_details["sessionSnapshot"]["channelId"] =
        serde_json::json!(B256::repeat_byte(0x77).to_string());
    other_request.method_details = Some(other_details);
    let other_header = PaymentChallenge::new(
        "other-currency-id",
        challenge.realm.clone(),
        crate::protocol::methods::tempo::METHOD_NAME,
        crate::protocol::methods::tempo::INTENT_SESSION,
        crate::protocol::core::Base64UrlJson::from_typed(&other_request).unwrap(),
    )
    .to_header()
    .unwrap();
    let get_calls = Arc::new(AtomicUsize::new(0));
    let head_calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/v1/responses",
        get({
            let get_calls = Arc::clone(&get_calls);
            move |headers: HeaderMap| {
                let get_calls = Arc::clone(&get_calls);
                let refreshed_header = refreshed_header.clone();
                let other_header = other_header.clone();
                async move {
                    get_calls.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        headers
                            .get("payment-session")
                            .and_then(|value| value.to_str().ok()),
                        Some(channel_id.to_string().as_str())
                    );
                    let mut challenges = HeaderMap::new();
                    for header in [other_header, refreshed_header] {
                        challenges.append("www-authenticate", header.parse().unwrap());
                    }
                    (StatusCode::PAYMENT_REQUIRED, challenges).into_response()
                }
            }
        })
        .head({
            let head_calls = Arc::clone(&head_calls);
            move || {
                let head_calls = Arc::clone(&head_calls);
                async move {
                    head_calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://{address}/v1/responses");

    let result = provider
        .recover_application_websocket_challenge_with_headers(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
        )
        .await
        .unwrap();

    assert_eq!(result.id, "test-id");
    assert_eq!(get_calls.load(Ordering::SeqCst), 0);
    assert_eq!(head_calls.load(Ordering::SeqCst), 1);

    let key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 42431);
    provider.channels.lock().unwrap().insert(
        key.clone(),
        ChannelEntry {
            channel_id,
            salt: B256::repeat_byte(0x55),
            cumulative_amount: 1_000,
            deposit: 10_000,
            descriptor: Some(descriptor),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 42431,
            opened: true,
        },
    );
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), key);

    let result = provider
        .recover_application_websocket_challenge_with_headers(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
        )
        .await
        .unwrap();

    assert_eq!(result.id, "refreshed-id");
    assert_eq!(get_calls.load(Ordering::SeqCst), 1);
    assert_eq!(head_calls.load(Ordering::SeqCst), 1);

    let empty_provider = make_test_provider();
    let result = empty_provider
        .recover_application_websocket_challenge_with_headers(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
        )
        .await
        .unwrap();

    assert_eq!(result.id, "test-id");
    assert_eq!(get_calls.load(Ordering::SeqCst), 1);
    assert_eq!(head_calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn bootstrap_authenticates_with_wallet_bound_p256_proof() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::{
        http::{header::AUTHORIZATION, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::head,
        Router,
    };

    use crate::client::tempo::signing::{
        KeychainVersion, P256Jwk, TempoP256Signer, TempoSigningMode,
    };
    use crate::protocol::{
        core::{Base64UrlJson, PaymentChallenge, PaymentCredential},
        methods::tempo::proof::recover_proof_signer,
    };

    let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
        kty: "EC".into(),
        crv: "P-256".into(),
        x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
        y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
        d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
    })
    .unwrap();
    let root = Address::repeat_byte(0x44);
    let chain_id = 4217;
    let challenge = PaymentChallenge::new(
        "bootstrap-proof",
        "127.0.0.1",
        crate::protocol::methods::tempo::METHOD_NAME,
        crate::protocol::methods::tempo::INTENT_CHARGE,
        Base64UrlJson::from_value(&serde_json::json!({
            "amount": "0",
            "currency": Address::repeat_byte(0x20).to_string(),
            "recipient": Address::repeat_byte(0x30).to_string(),
            "methodDetails": { "chainId": chain_id }
        }))
        .unwrap(),
    );
    let challenge_header = challenge.to_header().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let proof_valid = Arc::new(AtomicBool::new(false));
    let access_key = signer.address();
    let app = Router::new().route(
        "/v1/responses",
        head({
            let calls = calls.clone();
            let proof_valid = proof_valid.clone();
            move |headers: HeaderMap| {
                let calls = calls.clone();
                let proof_valid = proof_valid.clone();
                let challenge_header = challenge_header.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let Some(authorization) = headers.get(AUTHORIZATION) else {
                        return (
                            StatusCode::PAYMENT_REQUIRED,
                            [("www-authenticate", challenge_header)],
                        )
                            .into_response();
                    };
                    let valid = authorization
                        .to_str()
                        .ok()
                        .and_then(|value| PaymentCredential::from_header(value).ok())
                        .and_then(|credential| {
                            let payload = credential.charge_payload().ok()?;
                            let source = credential.source?;
                            let recovered = recover_proof_signer(
                                root,
                                chain_id,
                                "bootstrap-proof",
                                "127.0.0.1",
                                payload.proof_signature()?,
                            )
                            .ok()?;
                            Some(
                                source == PaymentCredential::evm_did(chain_id, &root.to_string())
                                    && recovered == access_key,
                            )
                        })
                        .unwrap_or(false);
                    proof_valid.store(valid, Ordering::SeqCst);
                    if valid {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let provider = TempoSessionProvider::new(signer, "https://rpc.example.com")
        .unwrap()
        .with_signing_mode(TempoSigningMode::Keychain {
            wallet: root,
            key_authorization: None,
            version: KeychainVersion::V2,
        });
    let result = provider
        .bootstrap(
            &reqwest::Client::new(),
            &format!("http://{address}/v1/responses"),
        )
        .await
        .unwrap();

    assert!(
        result.is_none(),
        "server intentionally returned no snapshot"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(proof_valid.load(Ordering::SeqCst));
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn bootstrap_checks_snapshot_response_origin_before_importing() {
    use crate::protocol::core::Base64UrlJson;
    use axum::{
        http::{header::AUTHORIZATION, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::head,
        Router,
    };

    for authenticated in [false, true] {
        for cross_origin in [false, true] {
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_address = target.local_addr().unwrap();
            let target_task = tokio::spawn(async move {
                axum::serve(
                    target,
                    Router::new().route("/snapshot", head(|| async { StatusCode::NO_CONTENT })),
                )
                .await
                .unwrap();
            });
            let source = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = source.local_addr().unwrap();
            let destination = if cross_origin {
                target_address
            } else {
                address
            };
            let challenge = PaymentChallenge::new(
                "bootstrap-proof",
                "127.0.0.1",
                "tempo",
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({
                    "amount": "0",
                    "currency": Address::repeat_byte(0x20).to_string(),
                    "recipient": Address::repeat_byte(0x30).to_string(),
                    "methodDetails": { "chainId": 4217 }
                }))
                .unwrap(),
            )
            .to_header()
            .unwrap();
            let app = Router::new()
                .route(
                    "/bootstrap",
                    head(move |headers: HeaderMap| {
                        let challenge = challenge.clone();
                        async move {
                            if authenticated && !headers.contains_key(AUTHORIZATION) {
                                (
                                    StatusCode::PAYMENT_REQUIRED,
                                    [("www-authenticate", challenge)],
                                )
                                    .into_response()
                            } else {
                                (
                                    StatusCode::TEMPORARY_REDIRECT,
                                    [("location", format!("http://{destination}/snapshot"))],
                                )
                                    .into_response()
                            }
                        }
                    }),
                )
                .route("/snapshot", head(|| async { StatusCode::NO_CONTENT }));
            let source_task = tokio::spawn(async move { axum::serve(source, app).await.unwrap() });
            let url = format!("http://{address}/bootstrap");
            let provider = make_test_provider()
                .with_origin(&url.parse().unwrap())
                .unwrap();
            let result = provider
                .try_bootstrap_with_headers(
                    &reqwest::Client::new(),
                    &url,
                    reqwest::header::HeaderMap::new(),
                )
                .await;
            if cross_origin {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("different HTTP origin"));
            } else {
                assert!(result.unwrap().is_none());
            }
            assert!(provider.channels.lock().unwrap().is_empty());
            source_task.abort();
            target_task.abort();
        }
    }
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn bootstrap_treats_an_invalid_snapshot_as_a_cache_miss() {
    use axum::{http::StatusCode, routing::head, Router};

    let app = Router::new().route(
        "/v1/responses",
        head(|| async {
            (
                StatusCode::NO_CONTENT,
                [("payment-session-snapshot", "not-base64")],
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let provider = make_test_provider();
    let result = provider
        .bootstrap(
            &reqwest::Client::new(),
            &format!("http://{address}/v1/responses"),
        )
        .await
        .unwrap();

    assert!(result.is_none());
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn rejected_voucher_keeps_established_channel() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{
        http::{HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::channel_ops::build_channel_descriptor;
    use crate::client::Fetch;
    use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let salt = B256::repeat_byte(0x44);
    let nonce_hash = B256::repeat_byte(0x55);
    let key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 42431);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

    for (rejection, kept) in [
        (StatusCode::PAYMENT_REQUIRED, true),
        (StatusCode::INTERNAL_SERVER_ERROR, true),
        (StatusCode::TOO_MANY_REQUESTS, true),
        (StatusCode::GONE, true),
    ] {
        let store = Arc::new(MemoryChannelStore::default());
        let mut provider = make_test_provider().with_channel_store(store.clone());
        mock_rpc(&mut provider, &[&channel_state_response(100_000)]);
        let payer = provider.signer.address();
        let channel_id = compute_precompile_channel_id(
            payer,
            payee,
            Address::ZERO,
            currency,
            salt,
            payer,
            nonce_hash,
            42431,
        );
        let entry = ChannelEntry {
            channel_id,
            salt,
            cumulative_amount: 1_000,
            deposit: 100_000,
            descriptor: Some(build_channel_descriptor(
                payer,
                payee,
                Address::ZERO,
                currency,
                salt,
                payer,
                nonce_hash,
            )),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 42431,
            opened: true,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = format!("http://{address}");
        let at = store::origin_channel_key(&key, &origin);
        store
            .set_at(
                &at,
                &StoredChannelEntry {
                    origin: Some(origin),
                    ..TempoSessionProvider::stored_entry(&entry).unwrap()
                },
            )
            .await
            .unwrap();
        provider.channels.lock().unwrap().insert(key.clone(), entry);
        provider
            .channel_id_to_key
            .lock()
            .unwrap()
            .insert(channel_id.to_string(), key.clone());

        let mut challenge = challenge.clone();
        challenge.realm = "127.0.0.1".into();
        let challenges = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let challenge = challenge.clone();
                move |headers: HeaderMap| {
                    let mut challenge = challenge.clone();
                    let challenges = challenges.clone();
                    async move {
                        let paid = headers.contains_key("authorization");
                        if paid && rejection != StatusCode::PAYMENT_REQUIRED {
                            return rejection.into_response();
                        }
                        challenge.id =
                            format!("challenge-{}", challenges.fetch_add(1, Ordering::SeqCst));
                        (
                            StatusCode::PAYMENT_REQUIRED,
                            [("www-authenticate", challenge.to_header().unwrap())],
                        )
                            .into_response()
                    }
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let result = reqwest::Client::new()
            .get(format!("http://{address}/paid"))
            .header("Accept-Payment", "tempo/session")
            .send_with_payment(&provider)
            .await;

        if !kept {
            // The retry found no channel and went on to open a new one.
            let err = result.unwrap_err().to_string();
            assert!(err.contains("No deposit amount available"), "{err}");
            assert!(provider.channels.lock().unwrap().is_empty());
            assert!(store.get(&at).await.unwrap().is_none());
            continue;
        }

        if rejection == StatusCode::GONE {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("retained descriptor"));
        } else {
            assert_eq!(result.unwrap().status(), rejection);
        }
        assert_eq!(
            store.get(&at).await.unwrap().map(|entry| entry.channel_id),
            Some(channel_id),
            "{rejection}"
        );
        let credential = provider.pay(&challenge).await.unwrap();
        assert!(
            matches!(
                credential.payload_as::<SessionCredentialPayload>().unwrap(),
                SessionCredentialPayload::Voucher { channel_id: reused, .. }
                    if reused == channel_id.to_string()
            ),
            "{rejection}"
        );
    }
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn close_keeps_channel_until_chain_confirms_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{http::StatusCode, response::IntoResponse, routing::post, Router};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::channel_ops::build_channel_descriptor;
    use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let salt = B256::repeat_byte(0x44);
    let nonce_hash = B256::repeat_byte(0x55);
    let store = Arc::new(MemoryChannelStore::default());
    let mut provider = make_test_provider().with_channel_store(store.clone());
    mock_rpc(
        &mut provider,
        &[&channel_state_response(100_000), &channel_state_response(0)],
    );
    let payer = provider.signer.address();
    let channel_id = compute_precompile_channel_id(
        payer,
        payee,
        Address::ZERO,
        currency,
        salt,
        payer,
        nonce_hash,
        42431,
    );
    let entry = ChannelEntry {
        channel_id,
        salt,
        cumulative_amount: 1_000,
        deposit: 100_000,
        descriptor: Some(build_channel_descriptor(
            payer,
            payee,
            Address::ZERO,
            currency,
            salt,
            payer,
            nonce_hash,
        )),
        settlement_route: None,
        escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id: 42431,
        opened: true,
    };
    let key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 42431);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // The channel is stored in the namespace of the origin closing it.
    let origin = format!("http://{address}");
    let at = store::origin_channel_key(&key, &origin);
    store
        .set_at(
            &at,
            &StoredChannelEntry {
                origin: Some(origin),
                ..TempoSessionProvider::stored_entry(&entry).unwrap()
            },
        )
        .await
        .unwrap();
    provider.channels.lock().unwrap().insert(key.clone(), entry);
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), key.clone());
    *provider.last_challenge.lock().unwrap() = Some(make_scoped_challenge(
        payee,
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    ));

    // The first close is answered without a receipt, the second one with it.
    let closes = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/close",
        post(move || {
            let closes = closes.clone();
            async move {
                let attempt = closes.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    return StatusCode::OK.into_response();
                }
                if attempt >= 3 {
                    return StatusCode::GONE.into_response();
                }
                let receipt = Receipt::success("tempo", B256::repeat_byte(0x99).to_string());
                (
                    StatusCode::OK,
                    [("payment-receipt", receipt.to_header().unwrap())],
                )
                    .into_response()
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://{address}/close");
    let client = reqwest::Client::new();

    assert!(provider.close(&client, &url).await.unwrap().is_none());
    assert!(provider.channels.lock().unwrap().contains_key(&key));
    assert!(store.get(&at).await.unwrap().is_some());

    assert!(provider.close(&client, &url).await.unwrap().is_some());
    assert!(provider.channels.lock().unwrap().contains_key(&key));
    assert!(store.get(&at).await.unwrap().is_some());
    mock_rpc(&mut provider, &[]);
    assert!(provider.close(&client, &url).await.unwrap().is_some());
    assert!(store.get(&at).await.unwrap().is_some());
    mock_rpc(&mut provider, &[&channel_state_response(0)]);
    assert!(provider.close(&client, &url).await.unwrap().is_none());
    assert!(provider.channels.lock().unwrap().is_empty());
    assert!(store.get(&at).await.unwrap().is_none());
}
