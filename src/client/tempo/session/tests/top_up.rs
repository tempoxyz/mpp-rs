//! Need-voucher events, top-ups and payment leases.

use super::*;

#[tokio::test]
async fn need_voucher_skips_the_top_up_a_confirmed_deposit_already_covers() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    // The chain confirms the 2000 the server reports.
    mock_rpc(&mut provider, &[&channel_state_response(2_000)]);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

    // Someone else raised the deposit to 2000. No top-up may be sent, and
    // nothing listens on the management URL to accept one.
    let credential = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_500,
            2_000,
        )
        .await
        .unwrap();

    assert_eq!(credential.payload["cumulativeAmount"], "1500");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 2_000);
}

#[tokio::test]
async fn need_voucher_tops_up_from_the_deposit_the_server_reports() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    mock_rpc(
        &mut provider,
        &[
            &channel_state_response(2_000),
            &channel_state_response(2_000),
            "0x4a817c800",
            "0x5208",
        ],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    // The provider holds the channel from a payment to this origin.
    provider.bind_origin(&url).unwrap();

    let credential = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            2_500,
            2_000,
        )
        .await
        .unwrap();

    // 2500 needs 500 on top of the 2000 the server holds.
    let posted = posted.lock().unwrap();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0].1["action"], "topUp");
    assert_eq!(posted[0].1["additionalDeposit"], "500");
    assert_eq!(credential.payload["cumulativeAmount"], "2500");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 2_500);
}

#[tokio::test]
async fn need_voucher_ignores_a_server_deposit_the_chain_does_not_confirm() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    // The server reports 5000; the chain holds only the 1000 already
    // known, read before and after the payment lock and for the top-up.
    mock_rpc(
        &mut provider,
        &[
            &channel_state_response(1_000),
            &channel_state_response(1_000),
            &channel_state_response(1_000),
            "0x4a817c800",
            "0x5208",
        ],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    provider.bind_origin(&url).unwrap();

    let credential = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_500,
            5_000,
        )
        .await
        .unwrap();

    // The 1500 voucher tops up 500 from the confirmed 1000; the reported
    // 5000 is never used or stored.
    let posted = posted.lock().unwrap();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0].1["action"], "topUp");
    assert_eq!(posted[0].1["additionalDeposit"], "500");
    assert_eq!(credential.payload["cumulativeAmount"], "1500");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_500);
}

#[tokio::test]
async fn need_voucher_the_known_deposit_covers_does_not_read_the_chain() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    // No RPC responses: a chain read would fail the voucher.
    let mut provider = make_test_provider();
    mock_rpc(&mut provider, &[]);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 500, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);

    // The server reports more than the 1000 known, which covers 900.
    let credential = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            900,
            1_001,
        )
        .await
        .unwrap();

    assert_eq!(credential.payload["cumulativeAmount"], "900");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
}

#[tokio::test]
async fn need_voucher_checks_limits_and_session_before_reading_server_deposit() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    // No RPC responses: any chain read would fail the call differently.
    let mut provider = make_test_provider().with_max_deposit(1_200);
    mock_rpc(&mut provider, &[]);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);

    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let err = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_500,
            5_000,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("max_deposit"), "{err}");

    let other = make_scoped_challenge(
        Address::repeat_byte(0x99),
        currency,
        TIP20_CHANNEL_RESERVE_ADDRESS,
    );
    let err = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &other,
            &channel_id.to_string(),
            1_100,
            5_000,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("active session"), "{err}");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
}

#[tokio::test]
async fn top_up_retry_reuses_the_signed_transaction() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    for sponsored in [false, true] {
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let mut provider = make_test_provider().with_max_deposit(11_000);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let mut request: serde_json::Value = challenge.request.decode().unwrap();
        request["methodDetails"]["feePayer"] = serde_json::json!(sponsored);
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
        let mut refreshed = challenge.clone();
        refreshed.id = "refreshed-id".into();
        // Only one signing pass may consume gas-price and gas-estimate RPCs.
        mock_rpc(
            &mut provider,
            &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
        );
        let (url, posted) = management_server(move |id, _| {
            if id != "refreshed-id" {
                return (
                    StatusCode::PAYMENT_REQUIRED,
                    [("www-authenticate", refreshed.to_header().unwrap())],
                )
                    .into_response();
            }
            StatusCode::OK.into_response()
        })
        .await;
        // A cached challenge can expire before the management request.
        // Contend the lease so even a memory store needs more than one poll.
        challenge.expires = Some("2020-01-01T00:00:00Z".into());
        provider.bind_origin(&url).unwrap();
        let (key, _) = provider.expected_channel_key(&challenge).unwrap();
        let held = provider.channel_store.acquire(&key).await.unwrap();
        let client = reqwest::Client::new();
        let channel = channel_id.to_string();
        let top_up = provider.top_up_with_headers_for_challenge(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel,
            1_000,
        );
        tokio::pin!(top_up);
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut top_up)
            .await
            .is_err());
        drop(held);
        top_up.await.unwrap();
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].0, "test-id");
        assert_eq!(posted[1].0, "refreshed-id");
        assert_eq!(posted[0].1, posted[1].1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 11_000);
    }
}

#[tokio::test]
async fn stalled_top_up_times_out_and_blocks_another_top_up() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider().with_max_deposit(12_000);
    provider.management_timeout = std::time::Duration::from_millis(200);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    // One signing pass: the top-up after the stalled one is never signed.
    mock_rpc(
        &mut provider,
        &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
    );
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stalled = axum::Router::new().route(
        "/",
        axum::routing::post({
            let received = received.clone();
            move || {
                received.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::pending::<axum::response::Response>()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stalled).await.unwrap() });

    let error = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        provider.top_up_with_headers_for_challenge(
            &reqwest::Client::new(),
            &stalled_url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_000,
        ),
    )
    .await
    .expect("top-up must fail within its deadline")
    .unwrap_err();
    assert!(matches!(
        error,
        MppError::SessionPaymentOutcomeUnknown { .. }
    ));
    assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);

    // The server may still apply the stalled top-up, so the released
    // payment lock does not let another deposit be signed.
    let error = provider
        .top_up_with_headers_for_challenge(
            &reqwest::Client::new(),
            &stalled_url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("reconcile the pending payment"));
    assert_eq!(received.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
}

#[tokio::test]
async fn failed_management_top_up_blocks_another_top_up() {
    failed_management_top_up_blocks_another_top_up_on(|| {
        MppError::Http("MCP payment management call failed".into())
    })
    .await;
    failed_management_top_up_blocks_another_top_up_on(|| MppError::UnknownPaymentOutcome {
        reference: Some("req-1".into()),
    })
    .await;
}

async fn failed_management_top_up_blocks_another_top_up_on(fail: fn() -> MppError) {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    struct Failing(Arc<Mutex<usize>>, fn() -> MppError);
    impl ManagementTransport for Failing {
        fn send<'a>(
            &'a self,
            _challenge: &'a PaymentChallenge,
            _credential: &'a PaymentCredential,
        ) -> crate::client::ManagementFuture<'a> {
            *self.0.lock().unwrap() += 1;
            let error = (self.1)();
            Box::pin(async move { Err(error) })
        }
    }

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider().with_max_deposit(12_000);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    // One signing pass: the top-up after the failed one is never signed.
    mock_rpc(
        &mut provider,
        &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
    );
    let sends = Arc::new(Mutex::new(0));
    let transport = Failing(sends.clone(), fail);

    let error = provider
        .top_up_with_management(
            &transport,
            "mcp://tool",
            &challenge,
            &channel_id.to_string(),
            1_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("management call failed"));

    // The server may have received the credential, so no second deposit is signed.
    let error = provider
        .top_up_with_management(
            &transport,
            "mcp://tool",
            &challenge,
            &channel_id.to_string(),
            1_000,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("reconcile the pending payment"));
    assert_eq!(*sends.lock().unwrap(), 1);
    assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
}

#[tokio::test]
async fn unrecorded_top_up_stops_mcp_offer_fallback() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::store::{ChannelStoreError, ChannelStoreResult};
    use crate::mcp::client::McpPayment;

    /// Reads nothing back and refuses every write, so an accepted top-up
    /// cannot be recorded.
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

    /// Accepts every management credential, as a server that applied the top-up.
    struct Accepting(Arc<Mutex<usize>>);
    impl ManagementTransport for Accepting {
        fn send<'a>(
            &'a self,
            _challenge: &'a PaymentChallenge,
            _credential: &'a PaymentCredential,
        ) -> crate::client::ManagementFuture<'a> {
            *self.0.lock().unwrap() += 1;
            Box::pin(async { Ok(None) })
        }
    }

    /// The fallback charge offer's provider, which must never be asked to pay.
    #[derive(Clone)]
    struct Charge(Arc<Mutex<usize>>);
    impl PaymentProvider for Charge {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && intent == "charge"
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            *self.0.lock().unwrap() += 1;
            Err(MppError::InvalidConfig("fallback offer was paid".into()))
        }
    }

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut session = make_test_provider().with_channel_store(Arc::new(ReadOnlyStore));
    // The channel's deposit is spent, so the call needs a top-up first.
    let channel_id = seed_precompile_channel(&session, payee, currency, 1_000, 1_000);
    mock_rpc(
        &mut session,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let offer = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let charge_offer = PaymentChallenge::new(
        "charge-offer",
        "test-realm",
        "tempo",
        "charge",
        crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({
            "amount": "1000",
            "currency": format!("{:#x}", currency),
            "recipient": format!("{:#x}", payee),
            "methodDetails": { "chainId": 42431 }
        }))
        .unwrap(),
    );
    let sends = Arc::new(Mutex::new(0));
    let charges = Arc::new(Mutex::new(0));
    let payment = McpPayment::new(
        crate::client::MultiProvider::new()
            .with(session.clone())
            .with(Charge(charges.clone())),
        PaymentContext {
            // The offers' realm, so the session offer is not refused as cross-realm.
            url: "https://test-realm/mcp".parse().unwrap(),
            headers: reqwest::header::HeaderMap::new(),
            http_client: None,
        },
    );

    let error = payment
        .prepare_with_management(&[offer, charge_offer], &Accepting(sends.clone()))
        .await
        .err()
        .unwrap();

    assert!(
        matches!(error, MppError::SessionPaymentOutcomeUnknown { .. }),
        "{error}"
    );
    assert!(
        error.to_string().contains("could not be recorded"),
        "{error}"
    );
    assert_eq!(*sends.lock().unwrap(), 1);
    assert_eq!(*charges.lock().unwrap(), 0);
    // The accepted deposit is kept in memory, so the channel stays usable
    // and later top-ups are not blocked by the failed store write.
    assert!(!session
        .uncertain_top_ups
        .lock()
        .unwrap()
        .contains(&channel_id));
    let entry = session
        .channels()
        .into_values()
        .find(|entry| entry.channel_id == channel_id)
        .unwrap();
    assert!(entry.deposit > 1_000, "deposit {}", entry.deposit);
}

#[tokio::test]
async fn top_up_error_body_read_is_bounded_by_the_management_deadline() {
    stalled_top_up_error_body(false).await;
}

#[tokio::test]
async fn background_top_up_skips_stalled_error_body() {
    stalled_top_up_error_body(true).await;
}

async fn stalled_top_up_error_body(background: bool) {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    use tokio::io::AsyncWriteExt;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    provider.management_timeout = if background {
        Duration::from_secs(60)
    } else {
        Duration::from_millis(200)
    };
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    mock_rpc(
        &mut provider,
        &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
    );
    // Sends error headers promptly, then never sends the body.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket
            .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 100000\r\n\r\n")
            .await
            .unwrap();
        std::future::pending::<()>().await;
        drop(socket);
    });

    let error = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let client = reqwest::Client::new();
        let headers = reqwest::header::HeaderMap::new();
        let id = channel_id.to_string();
        if background {
            provider
                .top_up_in_background(&client, &url, headers, &challenge, &id, 1_000, 10_000)
                .await
        } else {
            provider
                .top_up_with_headers_for_challenge(&client, &url, headers, &challenge, &id, 1_000)
                .await
                .map(|_| ())
        }
    })
    .await
    .expect("the error body read must end within the deadline")
    .unwrap_err();
    assert!(
        error.to_string().contains("top-up POST returned 500"),
        "{error}"
    );
    assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
}

#[tokio::test]
async fn top_up_rejects_deposits_above_the_local_cap_before_signing() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider = make_test_provider().with_max_deposit(10_000);
    mock_rpc(&mut provider, &[&channel_state_response(10_000)]);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let err = provider
        .top_up_with_headers_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("max_deposit"), "{err}");
    assert_eq!(provider.channels().values().next().unwrap().deposit, 10_000);
}

#[tokio::test]
async fn concurrent_top_ups_share_the_deposit_cap() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for independent_provider in [false, true] {
        let mut provider = make_test_provider().with_max_deposit(11_000);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id =
            seed_precompile_channel(&provider, payee, currency, 1_000, 10_000).to_string();
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        mock_rpc(
            &mut provider,
            &[
                &channel_state_response(10_000),
                "0x4a817c800",
                "0x5208",
                &channel_state_response(10_000),
            ],
        );
        let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
        let client = reqwest::Client::new();
        let mut second_provider = provider.clone();
        if independent_provider {
            second_provider.payment_lock = Arc::new(tokio::sync::Mutex::new(()));
            second_provider.channels =
                Arc::new(Mutex::new(provider.channels.lock().unwrap().clone()));
        }
        let (first, second) = tokio::join!(
            provider.top_up_with_headers_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_000
            ),
            second_provider.top_up_with_headers_for_challenge(
                &client,
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id,
                1_000
            ),
        );
        assert!(first.is_ok());
        assert!(second.unwrap_err().to_string().contains("max_deposit"));
        assert_eq!(posted.lock().unwrap().len(), 1);
        assert_eq!(provider.channels().values().next().unwrap().deposit, 11_000);
    }
}

#[tokio::test]
async fn concurrent_need_vouchers_fund_the_channel_once() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider().with_max_deposit(2_000);
    // Only one signing pass is answered: a second top-up would fail.
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    let client = reqwest::Client::new();
    let channel_id = channel_id.to_string();
    let second = provider.clone();

    let (first, second) = tokio::join!(
        provider.voucher_credential_with_top_up_for_challenge(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_500,
            1_000,
        ),
        second.voucher_credential_with_top_up_for_challenge(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_500,
            1_000,
        ),
    );

    assert_eq!(first.unwrap().payload["cumulativeAmount"], "1500");
    assert_eq!(second.unwrap().payload["cumulativeAmount"], "1500");
    let posted = posted.lock().unwrap();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0].1["action"], "topUp");
    let deposit = provider.channels().values().next().unwrap().deposit;
    assert!((1_500..=2_000).contains(&deposit), "{deposit}");
}

#[tokio::test]
async fn slow_free_store_keeps_its_turn_on_handoff() {
    use crate::client::tempo::session::store::ChannelStoreResult;
    struct SlowStore(std::sync::atomic::AtomicUsize);
    #[async_trait::async_trait]
    impl ChannelStore for SlowStore {
        async fn acquire(&self, _: &str) -> ChannelStoreResult<Box<dyn ChannelStoreLease>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(Box::new(()))
        }
        async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
            Ok(None)
        }
        async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            unreachable!()
        }
        async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            unreachable!()
        }
        async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
            Ok(None)
        }
        async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
            unreachable!()
        }
    }
    let store = Arc::new(SlowStore(Default::default()));
    let provider = make_test_provider().with_channel_store(store.clone());
    let held = provider.payment_lock.lock().await;
    let first = provider.acquire_leases("first");
    tokio::pin!(first);
    assert!(tokio::time::timeout(Duration::from_millis(100), &mut first)
        .await
        .is_err());
    drop(held);
    drop(first.await.unwrap());
    assert_eq!(store.0.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn queued_payment_keeps_its_turn_when_scope_is_free() {
    let provider = make_test_provider();
    let held = provider.payment_lock.lock().await;
    let first = provider.acquire_leases("first");
    tokio::pin!(first);
    assert!(tokio::time::timeout(Duration::from_millis(20), &mut first)
        .await
        .is_err());
    drop(held);
    // A later request must not overtake the waiter on the handoff poll.
    let later = provider.acquire_leases("later");
    tokio::pin!(later);
    tokio::select! {
        biased;
        lease = &mut first => drop(lease.unwrap()),
        _ = &mut later => panic!("later payment overtook the queued payment"),
    }
    drop(later.await.unwrap());
}

#[tokio::test]
async fn queued_payments_on_distinct_scopes_both_progress() {
    let provider = make_test_provider();
    let process = provider.payment_lock.lock().await;
    let provider = &provider;
    let acquire = |key| async move {
        drop(provider.acquire_leases(key).await.unwrap());
    };
    let release = async {
        tokio::task::yield_now().await;
        drop(process);
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(acquire("first"), acquire("second"), release);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn queued_payment_does_not_reserve_an_idle_store_scope() {
    let provider = make_test_provider();
    let process = provider.payment_lock.lock().await;
    let payment = provider.acquire_leases("idle");
    tokio::pin!(payment);
    let wait = std::time::Duration::from_millis(100);
    assert!(tokio::time::timeout(wait, &mut payment).await.is_err());
    let other = tokio::time::timeout(wait, provider.channel_store.acquire("idle"))
        .await
        .unwrap()
        .unwrap();
    drop(process);
    assert!(tokio::time::timeout(wait, &mut payment).await.is_err());
    assert!(provider.payment_lock.try_lock().is_ok());
    drop(other);
    assert!(tokio::time::timeout(wait, payment).await.unwrap().is_ok());
}

#[tokio::test]
async fn stalled_background_read_releases_the_channel_lease() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = TempoSessionProvider::new(
        PrivateKeySigner::random(),
        format!("http://{}", listener.local_addr().unwrap()),
    )
    .unwrap()
    .with_top_up_amount(1_000);
    provider.rpc_chain_id.set(42431).unwrap();
    assert_background_timeout_releases_lease(provider).await;
}

#[tokio::test]
async fn stalled_store_read_releases_the_background_lease() {
    use crate::client::tempo::session::store::ChannelStoreResult;

    struct StalledRead(MemoryChannelStore);
    #[async_trait::async_trait]
    impl ChannelStore for StalledRead {
        async fn acquire(&self, key: &str) -> ChannelStoreResult<Box<dyn ChannelStoreLease>> {
            self.0.acquire(key).await
        }
        async fn get(&self, _: &str) -> ChannelStoreResult<Option<StoredChannelEntry>> {
            std::future::pending().await
        }
        async fn set(&self, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            unreachable!()
        }
        async fn set_at(&self, _: &str, _: &StoredChannelEntry) -> ChannelStoreResult<()> {
            unreachable!()
        }
        async fn find_channel(&self, _: B256) -> ChannelStoreResult<Option<String>> {
            Ok(None)
        }
        async fn delete(&self, _: &str) -> ChannelStoreResult<()> {
            unreachable!()
        }
    }
    let provider = make_test_provider()
        .with_top_up_amount(1_000)
        .with_channel_store(Arc::new(StalledRead(MemoryChannelStore::default())));
    assert_background_timeout_releases_lease(provider).await;
}

async fn assert_background_timeout_releases_lease(mut provider: TempoSessionProvider) {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    provider.management_timeout = Duration::from_millis(200);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (key, _) = provider.expected_channel_key(&challenge).unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(3),
        provider.top_up_in_background(
            &reqwest::Client::new(),
            "https://api.example.com",
            reqwest::header::HeaderMap::new(),
            &challenge,
            &id.to_string(),
            1_000,
            500,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(error, MppError::Http(message) if message.contains("timed out preparing")));
    let _lease = tokio::time::timeout(Duration::from_secs(1), provider.channel_store.acquire(&key))
        .await
        .unwrap()
        .unwrap();
    assert!(provider.uncertain_top_ups.lock().unwrap().is_empty());
}

#[tokio::test]
async fn background_top_up_rechecks_a_shared_stores_reserve_under_lease() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider().with_top_up_amount(1_000);
    let id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (key, _) = provider.expected_channel_key(&challenge).unwrap();
    let lease = provider
        .channel_store
        .acquire(&top_up_lease_key(&key))
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let channel_id = id.to_string();
    let background = provider.top_up_in_background(
        &client,
        "https://api.example.com",
        reqwest::header::HeaderMap::new(),
        &challenge,
        &channel_id,
        1_000,
        500,
    );
    tokio::pin!(background);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut background)
            .await
            .is_err()
    );
    // A queued background top-up leaves the scope's payments free: its
    // payment lease and the process lock stay available.
    drop(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            provider.channel_store.acquire(&key),
        )
        .await
        .expect("payment lease must stay free while a top-up waits")
        .unwrap(),
    );
    assert!(provider.payment_lock.try_lock().is_ok());
    let mut entry = provider.channels.lock().unwrap().get(&key).unwrap().clone();
    entry.deposit = 2_000;
    provider.persist_channel(&entry).await.unwrap();
    drop(lease);
    tokio::time::timeout(std::time::Duration::from_secs(2), background)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn background_and_foreground_top_ups_fund_the_channel_once() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider().with_top_up_amount(1_000);
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    let client = reqwest::Client::new();
    let channel_id = channel_id.to_string();

    let (background, foreground) = tokio::join!(
        provider.top_up_in_background(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_000,
            500,
        ),
        provider.voucher_credential_with_top_up_for_challenge(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_500,
            1_000,
        ),
    );

    background.unwrap();
    assert_eq!(foreground.unwrap().payload["cumulativeAmount"], "1500");
    assert_eq!(posted.lock().unwrap().len(), 1);
    assert_eq!(provider.channels().values().next().unwrap().deposit, 2_000);
}

#[tokio::test]
async fn failed_need_voucher_top_up_is_not_retried() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (url, posted) =
        management_server(|_, _| StatusCode::INTERNAL_SERVER_ERROR.into_response()).await;

    let result = provider
        .voucher_credential_with_top_up_for_challenge(
            &reqwest::Client::new(),
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id.to_string(),
            1_500,
            1_000,
        )
        .await;

    assert!(result.is_err());
    assert_eq!(posted.lock().unwrap().len(), 1);
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
}

#[tokio::test]
async fn background_top_up_reports_only_its_own_deposit_increase() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::{ClientEvent, ClientEventKind, ClientEvents};

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let events = ClientEvents::default();
    let amounts = Arc::new(Mutex::new(Vec::new()));
    let seen = amounts.clone();
    let _subscription = events.on(ClientEventKind::Deposit, move |event| {
        if let ClientEvent::Deposit(context) = event {
            seen.lock().unwrap().push((context.amount, context.deposit));
        }
        async {}
    });
    let mut provider = make_test_provider().with_events(events);
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let channel_id = channel_id.to_string();
    let prepared = provider
        .prepare_top_up(
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_000,
        )
        .await
        .unwrap();
    assert_eq!(prepared.new_deposit, 2_000);
    let previous = provider.raise_local_deposit(&prepared, &channel_id);
    assert_eq!(previous, Some(1_000));
    // A foreground top-up of 1000 lands while the background one waits to
    // record, and reports its own increase.
    provider
        .channels
        .lock()
        .unwrap()
        .get_mut(&prepared.key)
        .unwrap()
        .deposit = 3_000;

    provider
        .record_top_up("https://api.example.com/", &prepared, previous)
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(*amounts.lock().unwrap(), vec![(1_000, 3_000)]);
}

#[tokio::test]
async fn background_top_up_leaves_a_replacement_channel_deposit_alone() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let mut provider = make_test_provider();
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let channel_id = channel_id.to_string();
    let prepared = provider
        .prepare_top_up(
            reqwest::header::HeaderMap::new(),
            &challenge,
            &channel_id,
            1_000,
        )
        .await
        .unwrap();
    // Another channel replaced the funded one in the same scope.
    provider
        .channels
        .lock()
        .unwrap()
        .get_mut(&prepared.key)
        .unwrap()
        .channel_id = B256::repeat_byte(0x99);

    assert_eq!(provider.raise_local_deposit(&prepared, &channel_id), None);
    assert_eq!(provider.channels().values().next().unwrap().deposit, 1_000);
}

#[tokio::test]
async fn funding_wait_ends_at_challenge_expiry_and_is_per_scope() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let provider = make_test_provider();
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let (key, _) = provider.expected_channel_key(&challenge).unwrap();
    // A stalled top-up, such as a background one, holds this scope's funding lock.
    let _stalled = provider
        .acquire_funding_lock(&key, &challenge)
        .await
        .unwrap();

    // Other payment scopes still fund.
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        provider.acquire_funding_lock("other-scope", &challenge),
    )
    .await
    .expect("another scope's funding lock must be free")
    .unwrap();

    let expires = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(300))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let expiring = challenge.clone().with_expires(expires);
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        provider.top_up_with_headers_for_challenge(
            &reqwest::Client::new(),
            "http://127.0.0.1:1/",
            reqwest::header::HeaderMap::new(),
            &expiring,
            &channel_id.to_string(),
            1_000,
        ),
    )
    .await
    .expect("the funding wait must end when the challenge expires")
    .unwrap_err();
    assert!(matches!(error, MppError::PaymentExpired(_)), "{error}");
}

#[tokio::test]
async fn top_up_reconciles_stored_and_on_chain_deposits() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for (stored_deposit, chain_deposit) in [(10_900, 10_000), (10_000, 10_900)] {
        let mut provider = make_test_provider().with_max_deposit(11_000);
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
        let mut stored = TempoSessionProvider::stored_entry(&entry).unwrap();
        stored.deposit = stored_deposit;
        provider.bind_origin("http://127.0.0.1:1/").unwrap();
        provider.channel_store.set(&stored).await.unwrap();
        mock_rpc(&mut provider, &[&channel_state_response(chain_deposit)]);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let error = provider
            .top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                "http://127.0.0.1:1/",
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                200,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("max_deposit"), "{error}");
    }
}

#[tokio::test]
async fn top_up_rejects_a_refreshed_signing_mode() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    for sponsored in [false, true] {
        let mut provider = make_test_provider();
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        let mut request: serde_json::Value = challenge.request.decode().unwrap();
        request["methodDetails"]["feePayer"] = serde_json::json!(sponsored);
        challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
        let mut refreshed = challenge.clone();
        request["methodDetails"]["feePayer"] = serde_json::json!(!sponsored);
        refreshed.request = crate::protocol::core::Base64UrlJson::from_value(&request).unwrap();
        mock_rpc(
            &mut provider,
            &[&channel_state_response(10_000), "0x4a817c800", "0x5208"],
        );
        let (url, posted) = management_server(move |_, _| {
            (
                StatusCode::PAYMENT_REQUIRED,
                [("www-authenticate", refreshed.to_header().unwrap())],
            )
                .into_response()
        })
        .await;
        let error = provider
            .top_up_with_headers_for_challenge(
                &reqwest::Client::new(),
                &url,
                reqwest::header::HeaderMap::new(),
                &challenge,
                &channel_id.to_string(),
                1_000,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("signing mode"), "{error}");
        assert_eq!(posted.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn contextual_top_up_preserves_redirect_policy_and_strips_connection_headers() {
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::post,
        Router,
    };
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/",
            post({
                let received = received.clone();
                move |headers: HeaderMap| {
                    received.lock().unwrap().push(headers);
                    async { (StatusCode::TEMPORARY_REDIRECT, [("location", "/internal")]) }
                }
            }),
        )
        .route(
            "/internal",
            post(|| async {
                panic!("management redirect must not be followed");
                #[allow(unreachable_code)]
                StatusCode::OK
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for configured in [false, true] {
        let mut provider = make_test_provider().with_max_deposit(2_000);
        let payee = Address::repeat_byte(0x11);
        let currency = Address::repeat_byte(0x22);
        seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
        let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        mock_rpc(
            &mut provider,
            &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
        );
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("proxy-authorization", "private"),
            ("connection", "x-hop"),
            ("x-hop", "private"),
            ("x-routing", "preserved"),
            ("host", "paid.example.test"),
        ] {
            headers.insert(
                reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let error = provider
            .pay_with_context(
                &challenge,
                PaymentContext {
                    url: url.parse().unwrap(),
                    headers,
                    http_client: configured.then_some(client),
                },
            )
            .await
            .unwrap_err();
        if configured {
            assert!(error.to_string().contains("307"), "{error}");
            let received = received.lock().unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0]["x-routing"], "preserved");
            assert_eq!(received[0]["host"], "paid.example.test");
            for name in ["proxy-authorization", "connection", "x-hop"] {
                assert!(!received[0].contains_key(name));
            }
        } else {
            assert!(
                error.to_string().contains("exceeds channel deposit"),
                "{error}"
            );
            assert!(received.lock().unwrap().is_empty());
        }
    }
    server.abort();
}

#[tokio::test]
async fn application_top_up_reuses_its_existing_channel_lease() {
    use axum::{http::StatusCode, response::IntoResponse};
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    let mut provider = make_test_provider().with_max_deposit(2_000);
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    seed_precompile_channel(&provider, payee, currency, 1_000, 1_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    mock_rpc(
        &mut provider,
        &[&channel_state_response(1_000), "0x4a817c800", "0x5208"],
    );
    let (url, posted) = management_server(|_, _| StatusCode::OK.into_response()).await;
    let client = reqwest::Client::new();
    let credential = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        provider.application_websocket_credential_with_top_up(
            &client,
            &url,
            reqwest::header::HeaderMap::new(),
            &challenge,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(credential.payload["cumulativeAmount"], "2000");
    assert_eq!(posted.lock().unwrap().len(), 1);
}
