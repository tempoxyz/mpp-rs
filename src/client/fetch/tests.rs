use super::*;

#[test]
fn test_payment_ext_trait_exists() {
    fn assert_payment_ext<T: PaymentExt>() {}
    assert_payment_ext::<RequestBuilder>();
}

#[cfg(all(feature = "client", feature = "utils"))]
mod integration {
    use super::*;
    use crate::client::{ClientEvent, ClientEventKind, PaymentContext, PaymentFailureReason};
    use crate::error::MppError;
    use crate::protocol::core::{
        format_www_authenticate, Base64UrlJson, PaymentChallenge, PaymentCredential, PaymentPayload,
    };
    use reqwest::header::AUTHORIZATION;
    use reqwest::StatusCode;

    use axum::http::header::WWW_AUTHENTICATE as WWW_AUTH_NAME;
    use axum::http::StatusCode as AxumStatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    /// Mock provider that records calls and returns a fixed credential.
    #[derive(Clone)]
    struct MockProvider {
        pay_count: Arc<AtomicU32>,
        commit_count: Arc<AtomicU32>,
        rollback_count: Arc<AtomicU32>,
        abandon_count: Arc<AtomicU32>,
        challenge_ids: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }

    impl MockProvider {
        fn new() -> Self {
            Self {
                pay_count: Arc::new(AtomicU32::new(0)),
                commit_count: Arc::new(AtomicU32::new(0)),
                rollback_count: Arc::new(AtomicU32::new(0)),
                abandon_count: Arc::new(AtomicU32::new(0)),
                challenge_ids: Arc::new(Mutex::new(Vec::new())),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                pay_count: Arc::new(AtomicU32::new(0)),
                commit_count: Arc::new(AtomicU32::new(0)),
                rollback_count: Arc::new(AtomicU32::new(0)),
                abandon_count: Arc::new(AtomicU32::new(0)),
                challenge_ids: Arc::new(Mutex::new(Vec::new())),
                fail: true,
            }
        }

        fn call_count(&self) -> u32 {
            self.pay_count.load(Ordering::SeqCst)
        }

        fn challenge_ids(&self) -> Vec<String> {
            self.challenge_ids.lock().unwrap().clone()
        }

        fn commit_count(&self) -> u32 {
            self.commit_count.load(Ordering::SeqCst)
        }

        fn rollback_count(&self) -> u32 {
            self.rollback_count.load(Ordering::SeqCst)
        }

        fn abandon_count(&self) -> u32 {
            self.abandon_count.load(Ordering::SeqCst)
        }
    }

    impl super::PaymentProvider for MockProvider {
        fn supports(&self, _method: &str, _intent: &str) -> bool {
            true
        }

        async fn pay(
            &self,
            challenge: &crate::protocol::core::PaymentChallenge,
        ) -> Result<PaymentCredential, MppError> {
            self.pay_count.fetch_add(1, Ordering::SeqCst);
            self.challenge_ids
                .lock()
                .unwrap()
                .push(challenge.id.clone());
            if self.fail {
                return Err(MppError::Http("mock provider failure".into()));
            }
            let echo = challenge.to_echo();
            Ok(PaymentCredential::new(
                echo,
                PaymentPayload::transaction("0xmocktx"),
            ))
        }

        async fn commit_payment(
            &self,
            _challenge: &PaymentChallenge,
            _credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.commit_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn rollback_payment(
            &self,
            _challenge: &PaymentChallenge,
            _credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.rollback_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn abandon_payment(&self, _challenge: &PaymentChallenge, _credential: &PaymentCredential) {
            self.abandon_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Build a test challenge and its formatted WWW-Authenticate header value.
    fn test_challenge() -> (PaymentChallenge, String) {
        test_challenge_with_id("test-id-123")
    }

    fn test_challenge_with_id(id: &str) -> (PaymentChallenge, String) {
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        let challenge = PaymentChallenge::new(id, "test.example.com", "tempo", "charge", request);
        let header = format_www_authenticate(&challenge).unwrap();
        (challenge, header)
    }

    /// Spawn an axum server and return its base URL.
    async fn spawn_server(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn custom_credential_header_is_rejected_before_payment() {
        for manual in [false, true] {
            let contacted = Arc::new(AtomicU32::new(0));
            let target_contacted = contacted.clone();
            let target = spawn_server(Router::new().route(
                "/",
                get(move || {
                    let contacted = target_contacted.clone();
                    async move {
                        contacted.fetch_add(1, Ordering::SeqCst);
                        "ok"
                    }
                }),
            ))
            .await;
            let (challenge, _) = test_challenge();
            let header =
                format_www_authenticate(&challenge.with_header("Payment-Authorization")).unwrap();
            let origin = spawn_server(Router::new().route(
                "/",
                get(move |headers: axum::http::HeaderMap| {
                    let target = target.clone();
                    let header = header.clone();
                    async move {
                        if headers.contains_key("payment-authorization") {
                            (AxumStatusCode::TEMPORARY_REDIRECT, [("location", target)])
                                .into_response()
                        } else {
                            (
                                AxumStatusCode::PAYMENT_REQUIRED,
                                [("www-authenticate", header)],
                            )
                                .into_response()
                        }
                    }
                }),
            ))
            .await;
            let builder = reqwest::Client::builder();
            let client = if manual {
                builder.redirect(reqwest::redirect::Policy::none())
            } else {
                builder
            }
            .build()
            .unwrap();
            let provider = MockProvider::new();
            let error = client
                .get(origin)
                .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
                .await
                .unwrap_err();
            assert!(matches!(error, HttpError::UnsafeCredentialHeader));
            assert_eq!(provider.call_count(), 0);
            assert_eq!(contacted.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn test_happy_path_402_then_200() {
        let (_, www_auth) = test_challenge();
        let call_count = Arc::new(AtomicU32::new(0));
        let counter = call_count.clone();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
        assert_eq!(call_count.load(Ordering::SeqCst), 2); // initial 402 + retry
    }

    /// mppx servers put Latin-1 text on the wire as single raw bytes.
    #[tokio::test]
    async fn pays_challenge_with_raw_latin1_bytes() {
        const SECRET: &str = "latin1-test-secret";
        const REALM: &str = "caf\u{e9}.example";
        const DESCRIPTION: &str = "cr\u{e8}me br\u{fb}l\u{e9}e \u{a3}5";
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        let challenge =
            PaymentChallenge::with_secret_key(SECRET, REALM, "tempo", "charge", request);
        let www_auth: Vec<u8> = format!(
                r#"Payment id="{}", realm="{REALM}", method="tempo", intent="charge", request="{}", description="{DESCRIPTION}""#,
                challenge.id,
                challenge.request.raw(),
            )
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect();
        let www_auth = axum::http::HeaderValue::from_bytes(&www_auth).unwrap();
        assert!(www_auth.to_str().is_err());

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    let Some(authorization) = req.headers().get("authorization") else {
                        return (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response();
                    };
                    let echo =
                        crate::protocol::core::parse_authorization(authorization.to_str().unwrap())
                            .unwrap()
                            .challenge;
                    let expected_id = crate::protocol::core::compute_challenge_id(
                        SECRET,
                        &echo.realm,
                        echo.method.as_str(),
                        echo.intent.as_str(),
                        echo.request.raw(),
                        None,
                        None,
                        None,
                    );
                    if echo.realm == REALM
                        && crate::protocol::core::challenge::constant_time_eq(
                            &echo.id,
                            &expected_id,
                        )
                    {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (AxumStatusCode::FORBIDDEN, "challenge binding mismatch").into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let resp = reqwest::Client::new()
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn cross_origin_redirect_before_402_is_rejected() {
        let (_, www_auth) = test_challenge();
        let authorization_observed = Arc::new(AtomicU32::new(0));
        let observed = authorization_observed.clone();
        let target = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                let observed = observed.clone();
                async move {
                    if req.headers().contains_key("authorization") {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                        "pay up",
                    )
                }
            }),
        );
        let target_url = spawn_server(target).await;
        let source = Router::new().route(
            "/paid",
            get(move || {
                let target_url = target_url.clone();
                async move {
                    (
                        AxumStatusCode::TEMPORARY_REDIRECT,
                        [(axum::http::header::LOCATION, format!("{target_url}/paid"))],
                        "redirect",
                    )
                }
            }),
        );
        let source_url = spawn_server(source).await;
        let provider = MockProvider::new();
        let events = ClientEvents::default();
        let failed_count = Arc::new(AtomicU32::new(0));
        let _failed_sub = events.on(ClientEventKind::PaymentFailed, {
            let failed_count = failed_count.clone();
            move |event| {
                let ClientEvent::PaymentFailed(ctx) = event else {
                    unreachable!()
                };
                failed_count.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(ctx.challenge.is_none());
                    assert_eq!(
                        ctx.error,
                        "Refusing to send payment credential across redirect"
                    );
                }
            }
        });

        let err = reqwest::Client::new()
            .get(format!("{source_url}/paid"))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::CrossOriginRedirect));
        assert_eq!(
            err.to_string(),
            "Refusing to send payment credential across redirect"
        );
        assert_eq!(provider.call_count(), 0);
        assert_eq!(authorization_observed.load(Ordering::SeqCst), 0);
        assert_eq!(failed_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn relayed_zero_amount_proof_is_rejected_before_payment() {
        let challenge = PaymentChallenge::new(
            "proof-id",
            "target.example",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "0",
                "currency": "0x3333333333333333333333333333333333333333"
            }))
            .unwrap(),
        );
        let header = format_www_authenticate(&challenge).unwrap();
        let app = Router::new().route(
            "/paid",
            get(move || {
                let header = header.clone();
                async move {
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, header)],
                        "pay up",
                    )
                }
            }),
        );
        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let err = reqwest::Client::new()
            .get(format!("{base_url}/paid"))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::CrossRealmProof));
        assert_eq!(provider.call_count(), 0);
    }

    #[tokio::test]
    async fn paid_retry_targets_final_same_origin_url() {
        let (_, www_auth) = test_challenge();
        let app = Router::new()
            .route(
                "/start",
                get(|req: axum::http::Request<axum::body::Body>| async move {
                    if req.headers().contains_key("authorization") {
                        return AxumStatusCode::BAD_REQUEST.into_response();
                    }
                    (
                        AxumStatusCode::TEMPORARY_REDIRECT,
                        [(axum::http::header::LOCATION, "/paid")],
                        "redirect",
                    )
                        .into_response()
                }),
            )
            .route(
                "/paid",
                get(move |req: axum::http::Request<axum::body::Body>| {
                    let www_auth = www_auth.clone();
                    async move {
                        if req.headers().contains_key("authorization") {
                            AxumStatusCode::OK.into_response()
                        } else {
                            (
                                AxumStatusCode::PAYMENT_REQUIRED,
                                [(WWW_AUTH_NAME, www_auth)],
                                "pay up",
                            )
                                .into_response()
                        }
                    }
                }),
            );
        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();

        let resp = reqwest::Client::new()
            .get(format!("{base_url}/start"))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.url().path(), "/paid");
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn redirected_non_get_request_is_rejected_before_payment() {
        for status in [
            AxumStatusCode::MOVED_PERMANENTLY,
            AxumStatusCode::FOUND,
            AxumStatusCode::SEE_OTHER,
            AxumStatusCode::TEMPORARY_REDIRECT,
            AxumStatusCode::PERMANENT_REDIRECT,
        ] {
            let (_, www_auth) = test_challenge();
            let paid = Arc::new(AtomicU32::new(0));
            let observed = paid.clone();
            let app = Router::new()
                .route(
                    "/start",
                    axum::routing::any(move || async move {
                        (
                            status,
                            [(axum::http::header::LOCATION, "/final")],
                            "redirect",
                        )
                    }),
                )
                .route(
                    "/final",
                    axum::routing::any(move |req: axum::http::Request<axum::body::Body>| {
                        let www_auth = www_auth.clone();
                        let observed = observed.clone();
                        async move {
                            if req.headers().contains_key("authorization") {
                                observed.fetch_add(1, Ordering::SeqCst);
                                return AxumStatusCode::OK.into_response();
                            }
                            (
                                AxumStatusCode::PAYMENT_REQUIRED,
                                [(WWW_AUTH_NAME, www_auth)],
                                "pay up",
                            )
                                .into_response()
                        }
                    }),
                );
            let base_url = spawn_server(app).await;
            let provider = MockProvider::new();

            let err = reqwest::Client::new()
                .post(format!("{base_url}/start"))
                .body("original")
                .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
                .await
                .unwrap_err();

            assert!(
                matches!(&err, HttpError::RedirectedRequest(method) if method == "POST"),
                "{status}: {err}"
            );
            assert_eq!(
                err.to_string(),
                "Cannot automatically pay a redirected POST request"
            );
            assert_eq!(provider.call_count(), 0, "{status}");
            assert_eq!(paid.load(Ordering::SeqCst), 0, "{status}");
        }
    }

    #[tokio::test]
    async fn redirected_402_after_paid_retry_is_returned() {
        let (_, www_auth) = test_challenge();
        let posts = Arc::new(AtomicU32::new(0));
        let observed = posts.clone();
        let app = Router::new()
            .route(
                "/jobs",
                axum::routing::any(move |req: axum::http::Request<axum::body::Body>| {
                    let www_auth = www_auth.clone();
                    let observed = observed.clone();
                    async move {
                        if req.headers().contains_key("authorization") {
                            observed.fetch_add(1, Ordering::SeqCst);
                            return (
                                AxumStatusCode::SEE_OTHER,
                                [(axum::http::header::LOCATION, "/result")],
                                "",
                            )
                                .into_response();
                        }
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/result",
                get(|| async { (AxumStatusCode::PAYMENT_REQUIRED, "pay up").into_response() }),
            );
        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();

        let resp = reqwest::Client::new()
            .post(format!("{base_url}/jobs"))
            .body("original")
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(resp.url().path(), "/result");
        assert_eq!(provider.call_count(), 1);
        assert_eq!(posts.load(Ordering::SeqCst), 1);
    }

    /// Exchange that knows its redirect history through a recording policy.
    struct RecordingExchange {
        client: reqwest::Client,
        hops: Arc<AtomicU32>,
        before: u32,
    }

    impl Exchange for RecordingExchange {
        type Error = HttpError;

        fn redirected(&self, _request_url: &reqwest::Url, _response: &reqwest::Response) -> bool {
            self.hops.load(Ordering::SeqCst) > self.before
        }

        async fn send(&mut self, request: Request) -> Result<reqwest::Response, HttpError> {
            self.before = self.hops.load(Ordering::SeqCst);
            self.client
                .execute(request)
                .await
                .map_err(HttpError::request)
        }
    }

    #[tokio::test]
    async fn transport_reported_same_url_redirect_is_rejected_before_payment() {
        let (_, www_auth) = test_challenge();
        let paid = Arc::new(AtomicU32::new(0));
        let observed = paid.clone();
        let app = Router::new().route(
            "/jobs",
            axum::routing::any(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                let observed = observed.clone();
                async move {
                    if req.headers().contains_key("authorization") {
                        observed.fetch_add(1, Ordering::SeqCst);
                        return AxumStatusCode::OK.into_response();
                    }
                    if req.method() == axum::http::Method::POST {
                        return (
                            AxumStatusCode::SEE_OTHER,
                            [(axum::http::header::LOCATION, "/jobs")],
                            "",
                        )
                            .into_response();
                    }
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                        "pay up",
                    )
                        .into_response()
                }
            }),
        );
        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let hops = Arc::new(AtomicU32::new(0));
        let recorded = hops.clone();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                recorded.fetch_add(1, Ordering::SeqCst);
                attempt.follow()
            }))
            .build()
            .unwrap();
        let mut exchange = RecordingExchange {
            client: client.clone(),
            hops,
            before: 0,
        };
        let request = client
            .post(format!("{base_url}/jobs"))
            .body("original")
            .build()
            .unwrap();

        let err = crate::client::send_with_exchange(
            &mut exchange,
            request,
            &provider,
            &AcceptPaymentPolicy::Always,
            &ClientEvents::default(),
            crate::client::DEFAULT_MAX_PAYMENT_RETRIES,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(&err, FlowError::Payment(HttpError::RedirectedRequest(method)) if method == "POST"),
            "unexpected error"
        );
        assert_eq!(provider.call_count(), 0);
        assert_eq!(paid.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn paid_retry_preserves_method_and_body() {
        for method in [reqwest::Method::POST, reqwest::Method::PUT] {
            let (_, www_auth) = test_challenge();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let recorded = seen.clone();
            let app = Router::new().route(
                "/jobs",
                axum::routing::any(move |req: axum::http::Request<axum::body::Body>| {
                    let www_auth = www_auth.clone();
                    let recorded = recorded.clone();
                    async move {
                        let paid = req.headers().contains_key("authorization");
                        let method = req.method().to_string();
                        let body = axum::body::to_bytes(req.into_body(), usize::MAX)
                            .await
                            .unwrap();
                        recorded
                            .lock()
                            .unwrap()
                            .push((method, String::from_utf8(body.to_vec()).unwrap()));
                        if paid {
                            return AxumStatusCode::OK.into_response();
                        }
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }),
            );
            let base_url = spawn_server(app).await;
            let provider = MockProvider::new();

            let resp = reqwest::Client::new()
                .request(method.clone(), format!("{base_url}/jobs"))
                .body(r#"{"job":"compute"}"#)
                .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(provider.call_count(), 1);
            let expected = (method.to_string(), r#"{"job":"compute"}"#.to_string());
            assert_eq!(*seen.lock().unwrap(), vec![expected.clone(), expected]);
        }
    }

    #[tokio::test]
    async fn dropped_paid_request_abandons_transient_provider_state() {
        let (_, www_auth) = test_challenge();
        let retry_started = Arc::new(Notify::new());
        let handler_notify = retry_started.clone();
        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                let handler_notify = handler_notify.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        handler_notify.notify_one();
                        std::future::pending::<axum::response::Response>().await
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "payment required",
                        )
                            .into_response()
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = MockProvider::new();
        let task_provider = provider.clone();
        let task = tokio::spawn(async move {
            reqwest::Client::new()
                .get(format!("{url}/paid"))
                .send_with_payment_policy(&task_provider, &AcceptPaymentPolicy::Always)
                .await
        });

        retry_started.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(provider.call_count(), 1);
        assert_eq!(provider.commit_count(), 0);
        assert_eq!(provider.rollback_count(), 0);
        assert_eq!(provider.abandon_count(), 1);
    }

    #[tokio::test]
    async fn test_paid_retry_replaces_caller_authorization() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    let authorization = req
                        .headers()
                        .get_all("authorization")
                        .iter()
                        .filter_map(|value| value.to_str().ok())
                        .collect::<Vec<_>>();
                    match authorization.as_slice() {
                        [value] if value.starts_with("Payment ") => {
                            (AxumStatusCode::OK, "ok").into_response()
                        }
                        ["Bearer upstream-token"] => (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response(),
                        _ => {
                            (AxumStatusCode::BAD_REQUEST, "duplicate authorization").into_response()
                        }
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .bearer_auth("upstream-token")
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_payment_events_fire_on_success() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let challenge_count = Arc::new(AtomicU32::new(0));
        let credential_count = Arc::new(AtomicU32::new(0));
        let response_count = Arc::new(AtomicU32::new(0));

        let _challenge_sub = events.on_challenge_received({
            let challenge_count = challenge_count.clone();
            move |ctx| {
                challenge_count.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(ctx.challenge.method.as_str(), "tempo");
                    None
                }
            }
        });
        let _credential_sub = events.on(ClientEventKind::CredentialCreated, {
            let credential_count = credential_count.clone();
            move |event| {
                let ClientEvent::CredentialCreated(ctx) = event else {
                    unreachable!()
                };
                credential_count.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(ctx.credential.challenge.method.as_str(), "tempo");
                }
            }
        });
        let _response_sub = events.on(ClientEventKind::PaymentResponse, {
            let response_count = response_count.clone();
            move |event| {
                let ClientEvent::PaymentResponse(ctx) = event else {
                    unreachable!()
                };
                response_count.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(ctx.status, StatusCode::OK);
                }
            }
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
        assert_eq!(provider.commit_count(), 1);
        assert_eq!(provider.rollback_count(), 0);
        assert_eq!(challenge_count.load(Ordering::SeqCst), 1);
        assert_eq!(credential_count.load(Ordering::SeqCst), 1);
        assert_eq!(response_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_unsuccessful_paid_retry_emits_no_payment_outcome() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        AxumStatusCode::FORBIDDEN.into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let response_count = Arc::new(AtomicU32::new(0));
        let failed_count = Arc::new(AtomicU32::new(0));

        let _response_sub = events.on(ClientEventKind::PaymentResponse, {
            let response_count = response_count.clone();
            move |_| {
                response_count.fetch_add(1, Ordering::SeqCst);
                async {}
            }
        });
        let _failed_sub = events.on(ClientEventKind::PaymentFailed, {
            let failed_count = failed_count.clone();
            move |_| {
                failed_count.fetch_add(1, Ordering::SeqCst);
                async {}
            }
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(provider.call_count(), 1);
        assert_eq!(provider.commit_count(), 0);
        assert_eq!(provider.rollback_count(), 1);
        assert_eq!(response_count.load(Ordering::SeqCst), 0);
        assert_eq!(failed_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_incremental_402_retries_stop_at_default_cap() {
        let headers = Arc::new(
            (0..DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|i| test_challenge_with_id(&format!("cap-{i}")).1)
                .collect::<Vec<_>>(),
        );
        let request_count = Arc::new(AtomicU32::new(0));
        let counter = request_count.clone();

        let app = Router::new().route(
            "/paid",
            get(move || {
                let headers = headers.clone();
                let counter = counter.clone();
                async move {
                    let index = counter.fetch_add(1, Ordering::SeqCst) as usize;
                    let www_auth = headers
                        .get(index)
                        .unwrap_or_else(|| headers.last().unwrap())
                        .clone();
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                        "pay up",
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let failed_count = Arc::new(AtomicU32::new(0));

        let _failed_sub = events.on(ClientEventKind::PaymentFailed, {
            let failed_count = failed_count.clone();
            move |_| {
                failed_count.fetch_add(1, Ordering::SeqCst);
                async {}
            }
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(provider.call_count(), DEFAULT_MAX_PAYMENT_RETRIES as u32);
        assert_eq!(
            request_count.load(Ordering::SeqCst),
            DEFAULT_MAX_PAYMENT_RETRIES as u32 + 1
        );
        assert_eq!(failed_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_incremental_402_retries_resend_repeated_challenge_credential() {
        let (_, www_auth) = test_challenge();
        let request_count = Arc::new(AtomicU32::new(0));
        let counter = request_count.clone();

        let app = Router::new().route(
            "/paid",
            get(move || {
                let www_auth = www_auth.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                        "pay up",
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let failed_count = Arc::new(AtomicU32::new(0));

        let _failed_sub = events.on(ClientEventKind::PaymentFailed, {
            let failed_count = failed_count.clone();
            move |_| {
                failed_count.fetch_add(1, Ordering::SeqCst);
                async move {}
            }
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        // Signed once and resent each round, as mppx does; the final 402 is
        // the server's answer, not a payment failure.
        assert_eq!(provider.call_count(), 1);
        assert_eq!(
            request_count.load(Ordering::SeqCst),
            crate::client::DEFAULT_MAX_PAYMENT_RETRIES as u32 + 1
        );
        assert_eq!(failed_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_incremental_402_retries_use_configured_cap() {
        let (_, www_auth) = test_challenge();
        let request_count = Arc::new(AtomicU32::new(0));
        let counter = request_count.clone();

        let app = Router::new().route(
            "/paid",
            get(move || {
                let www_auth = www_auth.clone();
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                        "pay up",
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .header("Accept-Payment", "tempo/charge")
            .send_with_payment_max_retries(&provider, 1)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(provider.call_count(), 1);
        assert_eq!(request_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_incremental_402_retries_pay_replacement_challenges() {
        let (_, first_header) = test_challenge_with_id("first");
        let (_, second_header) = test_challenge_with_id("second");
        let (_, third_header) = test_challenge_with_id("third");
        let headers = Arc::new([first_header, second_header, third_header]);
        let request_count = Arc::new(AtomicU32::new(0));
        let counter = request_count.clone();

        let app = Router::new().route(
            "/paid",
            get(move || {
                let headers = headers.clone();
                let counter = counter.clone();
                async move {
                    let index = counter.fetch_add(1, Ordering::SeqCst) as usize;
                    if let Some(www_auth) = headers.get(index) {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth.clone())],
                            "pay up",
                        )
                            .into_response()
                    } else {
                        (AxumStatusCode::OK, "ok").into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            provider.challenge_ids(),
            vec![
                "first".to_string(),
                "second".to_string(),
                "third".to_string()
            ]
        );
        assert_eq!(request_count.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn test_challenge_received_can_override_credential() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let _sub = events.on(ClientEventKind::ChallengeReceived, |event| async move {
            match event {
                ClientEvent::ChallengeReceived(ctx) => Some(PaymentCredential::new(
                    ctx.challenge.to_echo(),
                    PaymentPayload::hash("0xoverride"),
                )),
                _ => None,
            }
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 0);
    }

    #[tokio::test]
    async fn test_payment_event_panic_does_not_fail_request() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();
        let events = ClientEvents::default();
        let _sub = events.on::<_, _, ()>(ClientEventKind::ChallengeReceived, |_| async move {
            panic!("hook panic should be isolated");
            #[allow(unreachable_code)]
            ()
        });

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_non_402_passthrough() {
        let app = Router::new().route("/free", get(|| async { "free content" }));

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/free", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 0);
    }

    #[tokio::test]
    async fn test_invalid_request_reports_the_builder_error() {
        let err = reqwest::Client::new()
            .get("not a url")
            .send_with_payment(&MockProvider::new())
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::Request(err) if err.is_builder()));
    }

    #[tokio::test]
    async fn test_402_missing_www_authenticate() {
        let app = Router::new().route(
            "/no-header",
            get(|| async { AxumStatusCode::PAYMENT_REQUIRED }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/no-header", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::MissingChallenge));
    }

    #[tokio::test]
    async fn test_authenticated_402_without_challenge_is_application_response() {
        let (_, www_auth) = test_challenge();
        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let www_auth = www_auth.clone();
                async move {
                    if req.headers().contains_key(AUTHORIZATION) {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            r#"{"type":"https://paymentauth.org/problems/insufficient-balance"}"#,
                        )
                            .into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, www_auth)],
                            "payment required",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let response = reqwest::Client::new()
            .get(format!("{base_url}/paid"))
            .header("Accept-Payment", "tempo/charge")
            .send_with_payment_max_retries(&provider, 1)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(response
            .text()
            .await
            .unwrap()
            .contains("insufficient-balance"));
        assert_eq!(provider.commit_count(), 0);
        assert_eq!(provider.rollback_count(), 1);
    }

    #[tokio::test]
    async fn test_provider_setup_refreshes_challenge_before_payment() {
        #[derive(Clone)]
        struct RefreshingProvider {
            preparation_count: Arc<AtomicU32>,
            paid_challenges: Arc<Mutex<Vec<String>>>,
        }

        impl PaymentProvider for RefreshingProvider {
            fn supports(&self, method: &str, intent: &str) -> bool {
                method == "tempo" && intent == "charge"
            }

            async fn prepare_http_payment_challenge(
                &self,
                challenge: &PaymentChallenge,
                _context: PaymentContext,
            ) -> Result<Option<PaymentChallenge>, MppError> {
                if self.preparation_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(None)
                } else {
                    Ok(Some(challenge.clone()))
                }
            }

            async fn pay(
                &self,
                challenge: &PaymentChallenge,
            ) -> Result<PaymentCredential, MppError> {
                self.paid_challenges
                    .lock()
                    .unwrap()
                    .push(challenge.id.clone());
                Ok(PaymentCredential::new(
                    challenge.to_echo(),
                    PaymentPayload::hash("0xfresh"),
                ))
            }
        }

        let request_count = Arc::new(AtomicU32::new(0));
        let observed = request_count.clone();
        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let count = observed.fetch_add(1, Ordering::SeqCst);
                async move {
                    if req.headers().contains_key(AUTHORIZATION) {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        let (_, challenge) = test_challenge_with_id(if count == 0 {
                            "before-setup"
                        } else {
                            "after-setup"
                        });
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, challenge)],
                            "payment required",
                        )
                            .into_response()
                    }
                }
            }),
        );
        let provider = RefreshingProvider {
            preparation_count: Arc::new(AtomicU32::new(0)),
            paid_challenges: Arc::new(Mutex::new(Vec::new())),
        };

        let base_url = spawn_server(app).await;
        let response = reqwest::Client::new()
            .get(format!("{base_url}/paid"))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(request_count.load(Ordering::SeqCst), 3);
        assert_eq!(
            provider.paid_challenges.lock().unwrap().as_slice(),
            ["after-setup"]
        );
    }

    #[tokio::test]
    async fn test_402_malformed_www_authenticate() {
        let app = Router::new().route(
            "/bad-header",
            get(|| async {
                (
                    AxumStatusCode::PAYMENT_REQUIRED,
                    [(WWW_AUTH_NAME, "garbage-not-a-valid-challenge")],
                )
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/bad-header", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::NoSupportedChallenge(_)));
    }

    #[tokio::test]
    async fn test_402_unsupported_credential_header_is_not_paid() {
        let app = Router::new().route(
                "/paid",
                get(|req: axum::http::Request<axum::body::Body>| async move {
                    let paid = req
                        .headers()
                        .get("cookie")
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|value| value.starts_with("Payment "));
                    if paid {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(
                                WWW_AUTH_NAME,
                                r#"Payment id="cookie-1", realm="test.example.com", method="tempo", intent="charge", request="e30", header="Cookie""#,
                            )],
                        )
                            .into_response()
                    }
                }),
            );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/paid", base_url))
            .header("cookie", "session=user-secret")
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::NoSupportedChallenge(_)));
        assert_eq!(provider.call_count(), 0);
    }

    #[tokio::test]
    async fn test_provider_failure_bubbles_up() {
        let (_, www_auth) = test_challenge();

        let app = Router::new().route(
            "/paid",
            get(move || {
                let www_auth = www_auth.clone();
                async move {
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::failing();
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::Payment(_)));
    }

    #[tokio::test]
    async fn stale_session_channel_is_invalidated_and_reopened_once() {
        let www_auth = challenge_header("session-1", "tempo", "session");
        let requests = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let requests = requests.clone();
                move |request: axum::http::Request<axum::body::Body>| {
                    let www_auth = www_auth.clone();
                    let requests = requests.clone();
                    async move {
                        let attempt = requests.fetch_add(1, Ordering::SeqCst);
                        let paid = request.headers().contains_key("authorization");
                        match (attempt, paid) {
                            (0 | 2, false) => (
                                AxumStatusCode::PAYMENT_REQUIRED,
                                [(WWW_AUTH_NAME, www_auth)],
                            )
                                .into_response(),
                            (1, true) => AxumStatusCode::GONE.into_response(),
                            (3, true) => AxumStatusCode::OK.into_response(),
                            _ => AxumStatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        }
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let response = reqwest::Client::new()
            .get(format!("{base_url}/paid"))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(requests.load(Ordering::SeqCst), 4);
        assert_eq!(provider.call_count(), 2);
        assert_eq!(provider.rollback_count(), 1);
        assert_eq!(provider.commit_count(), 0);
        assert_eq!(provider.abandon_count(), 1);
    }

    #[tokio::test]
    async fn test_fetch_rejects_expired_challenge_with_pre_signing_reason() {
        let www_auth =
            challenge_header_with_expires("exp", "tempo", "charge", Some("2020-01-01T00:00:00Z"));

        let app = Router::new().route(
            "/paid",
            get(move || {
                let www_auth = www_auth.clone();
                async move {
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, www_auth)],
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = MockProvider::new();
        let events = ClientEvents::default();
        let failed_count = Arc::new(AtomicU32::new(0));
        let captured_reason: Arc<std::sync::Mutex<Option<PaymentFailureReason>>> =
            Arc::new(Default::default());

        let _failed_sub = events.on(ClientEventKind::PaymentFailed, {
            let failed_count = failed_count.clone();
            let captured_reason = captured_reason.clone();
            move |event| {
                let ClientEvent::PaymentFailed(ctx) = event else {
                    unreachable!()
                };
                failed_count.fetch_add(1, Ordering::SeqCst);
                *captured_reason.lock().unwrap() = ctx.reason.clone();
                async {}
            }
        });

        let err = reqwest::Client::new()
            .get(format!("{}/paid", base_url))
            .send_with_payment_options(&provider, &AcceptPaymentPolicy::Always, events)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            HttpError::Payment(MppError::PaymentExpired(_))
        ));
        assert_eq!(provider.call_count(), 0);
        assert_eq!(failed_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            captured_reason.lock().unwrap().clone(),
            Some(PaymentFailureReason::PreSigningExpired {
                expires: Some("2020-01-01T00:00:00Z".to_string()),
            }),
        );
    }

    /// Provider that only supports specific method/intent pairs.
    #[derive(Clone)]
    struct SelectiveProvider {
        supported: Vec<(&'static str, &'static str)>,
        pay_count: Arc<AtomicU32>,
        accept: Option<&'static str>,
    }

    impl SelectiveProvider {
        fn new(supported: Vec<(&'static str, &'static str)>) -> Self {
            Self {
                supported,
                pay_count: Arc::new(AtomicU32::new(0)),
                accept: None,
            }
        }

        fn advertising(mut self, accept: &'static str) -> Self {
            self.accept = Some(accept);
            self
        }

        fn call_count(&self) -> u32 {
            self.pay_count.load(Ordering::SeqCst)
        }
    }

    impl super::PaymentProvider for SelectiveProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            self.supported
                .iter()
                .any(|(m, i)| *m == method && *i == intent)
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.pay_count.fetch_add(1, Ordering::SeqCst);
            let echo = challenge.to_echo();
            Ok(PaymentCredential::new(
                echo,
                PaymentPayload::transaction("0xmocktx"),
            ))
        }

        fn accept_payment_header(&self) -> Option<String> {
            self.accept.map(str::to_owned)
        }
    }

    /// Build a challenge header for a specific method and intent.
    fn challenge_header(id: &str, method: &str, intent: &str) -> String {
        challenge_header_with_expires(id, method, intent, None)
    }

    fn challenge_header_with_expires(
        id: &str,
        method: &str,
        intent: &str,
        expires: Option<&str>,
    ) -> String {
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        let mut challenge = PaymentChallenge::new(id, "127.0.0.1", method, intent, request);
        if let Some(expires) = expires {
            challenge = challenge.with_expires(expires);
        }
        format_www_authenticate(&challenge).unwrap()
    }

    #[tokio::test]
    async fn test_multi_challenge_selects_supported_method() {
        // Server offers both stripe and tempo; provider only supports tempo.
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let tempo_header = challenge_header("t1", "tempo", "charge");
        let combined = format!("{}, {}", stripe_header, tempo_header);

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let combined = combined.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, combined)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge")]);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_multi_challenge_picks_first_supported() {
        // Server offers tempo then stripe; provider supports both.
        // Should pick tempo (first match).
        let tempo_header = challenge_header("t1", "tempo", "charge");
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let combined = format!("{}, {}", tempo_header, stripe_header);

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let combined = combined.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, combined)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge"), ("stripe", "charge")]);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_multi_challenge_skips_expired_preferred_supported() {
        // Caller prefers tempo, but that challenge is expired; stripe is
        // still supported and valid, so the request should continue.
        let tempo_header =
            challenge_header_with_expires("t1", "tempo", "charge", Some("2020-01-01T00:00:00Z"));
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let combined = format!("{}, {}", tempo_header, stripe_header);

        let picked: Arc<std::sync::Mutex<Option<String>>> = Arc::new(Default::default());
        let picked_clone = picked.clone();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let combined = combined.clone();
                let picked = picked_clone.clone();
                async move {
                    if let Some(auth) = req.headers().get("authorization") {
                        *picked.lock().unwrap() =
                            Some(auth.to_str().unwrap_or_default().to_string());
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, combined)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge"), ("stripe", "charge")]);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .header("Accept-Payment", "tempo/charge, stripe/charge;q=0.5")
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
        let used = picked.lock().unwrap().clone().unwrap_or_default();
        let cred = crate::protocol::core::parse_authorization(&used).unwrap();
        assert_eq!(cred.challenge.id, "s1");
    }

    #[tokio::test]
    async fn test_multi_challenge_skips_malformed_expiry_first_supported() {
        // A bad expires value fails closed for that challenge, but should
        // not block a later valid challenge for the same method/intent.
        let bad_header =
            challenge_header_with_expires("bad", "tempo", "charge", Some("2099-01-01T00:00:00Z"))
                .replace("2099-01-01T00:00:00Z", "not-a-date");
        let valid_header = challenge_header("valid", "tempo", "charge");
        let combined = format!("{}, {}", bad_header, valid_header);

        let picked: Arc<std::sync::Mutex<Option<String>>> = Arc::new(Default::default());
        let picked_clone = picked.clone();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let combined = combined.clone();
                let picked = picked_clone.clone();
                async move {
                    if let Some(auth) = req.headers().get("authorization") {
                        *picked.lock().unwrap() =
                            Some(auth.to_str().unwrap_or_default().to_string());
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, combined)],
                            "pay up",
                        )
                            .into_response()
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge")]);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
        let used = picked.lock().unwrap().clone().unwrap_or_default();
        let cred = crate::protocol::core::parse_authorization(&used).unwrap();
        assert_eq!(cred.challenge.id, "valid");
    }

    #[tokio::test]
    async fn test_no_supported_challenge_error() {
        // Server offers stripe only; provider only supports tempo.
        let stripe_header = challenge_header("s1", "stripe", "charge");

        let app = Router::new().route(
            "/paid",
            get(move || {
                let stripe_header = stripe_header.clone();
                async move {
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, stripe_header)],
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge")]);
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::NoSupportedChallenge(_)));
    }

    #[tokio::test]
    async fn test_multiple_www_authenticate_headers() {
        // Challenges split across separate WWW-Authenticate header instances.
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let tempo_header = challenge_header("t1", "tempo", "charge");

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let stripe_header = stripe_header.clone();
                let tempo_header = tempo_header.clone();
                async move {
                    if req.headers().get("authorization").is_some() {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        let mut resp = (AxumStatusCode::PAYMENT_REQUIRED, "pay up").into_response();
                        let headers = resp.headers_mut();
                        headers.append(WWW_AUTH_NAME, stripe_header.parse().unwrap());
                        headers.append(WWW_AUTH_NAME, tempo_header.parse().unwrap());
                        resp
                    }
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge")]);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_intent_matching() {
        // Server offers tempo/session; provider only supports tempo/charge.
        let session_header = challenge_header("t1", "tempo", "session");

        let app = Router::new().route(
            "/paid",
            get(move || {
                let session_header = session_header.clone();
                async move {
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, session_header)],
                    )
                }
            }),
        );

        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge")]);
        let client = reqwest::Client::new();

        let err = client
            .get(format!("{}/paid", base_url))
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::NoSupportedChallenge(_)));
    }

    /// Provider that exposes a known Accept-Payment header value so the
    /// test can observe whether it was injected.
    #[derive(Clone)]
    struct AdvertisingProvider;

    impl super::PaymentProvider for AdvertisingProvider {
        fn supports(&self, _method: &str, _intent: &str) -> bool {
            true
        }
        async fn pay(&self, _challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            unimplemented!("not used in policy test")
        }
        fn accept_payment_header(&self) -> Option<String> {
            Some("tempo/charge".to_string())
        }
    }

    async fn spawn_header_capture() -> (String, Arc<std::sync::Mutex<Option<String>>>) {
        let captured: Arc<std::sync::Mutex<Option<String>>> = Arc::new(Default::default());
        let captured_clone = captured.clone();
        let app = Router::new().route(
            "/probe",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let captured = captured_clone.clone();
                async move {
                    let v = req
                        .headers()
                        .get("accept-payment")
                        .and_then(|h| h.to_str().ok())
                        .map(|s| s.to_string());
                    *captured.lock().unwrap() = v;
                    AxumStatusCode::OK
                }
            }),
        );
        let url = spawn_server(app).await;
        (url, captured)
    }

    #[tokio::test]
    async fn test_send_with_payment_default_advertises_provider_methods() {
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .send_with_payment(&AdvertisingProvider)
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), Some("tempo/charge"));
    }

    #[tokio::test]
    async fn test_send_with_payment_max_retries_default_advertises_provider_methods() {
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .send_with_payment_max_retries(&AdvertisingProvider, 1)
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), Some("tempo/charge"));
    }

    #[tokio::test]
    async fn test_send_with_payment_policy_explicit_requires_request_preference() {
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .send_with_payment_policy(&AdvertisingProvider, &AcceptPaymentPolicy::Explicit)
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), None);
    }

    #[tokio::test]
    async fn test_send_with_payment_default_pays_without_request_header() {
        let header = challenge_header("t1", "tempo", "charge");
        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let header = header.clone();
                async move {
                    if req.headers().contains_key("authorization") {
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, header)],
                            "pay",
                        )
                            .into_response()
                    }
                }
            }),
        );
        let base_url = spawn_server(app).await;
        let provider =
            SelectiveProvider::new(vec![("tempo", "charge")]).advertising("tempo/charge");
        let resp = reqwest::Client::new()
            .get(format!("{}/paid", base_url))
            .send_with_payment(&provider)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(provider.call_count(), 1);
    }

    #[tokio::test]
    async fn test_send_with_payment_policy_never_blocks() {
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .send_with_payment_policy(&AdvertisingProvider, &AcceptPaymentPolicy::Never)
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), None);
    }

    #[tokio::test]
    async fn test_caller_header_not_overwritten() {
        // Caller sets Accept-Payment: stripe/charge → must not be replaced.
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .header("Accept-Payment", "stripe/charge")
            .send_with_payment(&AdvertisingProvider)
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), Some("stripe/charge"));
    }

    #[tokio::test]
    async fn test_caller_header_drives_ranking() {
        // Server offers tempo/charge AND stripe/charge.
        // Provider supports both. Caller header prefers stripe;
        // retry must select the stripe challenge.
        let tempo_header = challenge_header("t1", "tempo", "charge");
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let combined = format!("{}, {}", tempo_header, stripe_header);

        let picked: Arc<std::sync::Mutex<Option<String>>> = Arc::new(Default::default());
        let picked_clone = picked.clone();

        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let combined = combined.clone();
                let picked = picked_clone.clone();
                async move {
                    if let Some(auth) = req.headers().get("authorization") {
                        let v = auth.to_str().unwrap_or("").to_string();
                        // Capture which challenge id was used (s1 vs t1).
                        *picked.lock().unwrap() = Some(v);
                        (AxumStatusCode::OK, "ok").into_response()
                    } else {
                        (
                            AxumStatusCode::PAYMENT_REQUIRED,
                            [(WWW_AUTH_NAME, combined)],
                            "pay",
                        )
                            .into_response()
                    }
                }
            }),
        );
        let base_url = spawn_server(app).await;
        let provider = SelectiveProvider::new(vec![("tempo", "charge"), ("stripe", "charge")]);
        reqwest::Client::new()
            .get(format!("{}/paid", base_url))
            .header("Accept-Payment", "stripe/charge, tempo/charge;q=0.1")
            .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();
        let used = picked.lock().unwrap().clone().unwrap_or_default();
        let cred = crate::protocol::core::parse_authorization(&used).unwrap();
        assert_eq!(
            cred.challenge.id, "s1",
            "expected stripe challenge (id s1) to be picked, got id: {}",
            cred.challenge.id
        );
    }

    #[tokio::test]
    async fn multi_provider_pays_challenge_for_non_advertising_child() {
        let stripe_header = challenge_header("s1", "stripe", "charge");
        let advertised: Arc<Mutex<Option<String>>> = Arc::new(Default::default());
        let captured = advertised.clone();
        let app = Router::new().route(
            "/paid",
            get(move |req: axum::http::Request<axum::body::Body>| {
                let stripe_header = stripe_header.clone();
                let captured = captured.clone();
                async move {
                    if req.headers().contains_key("authorization") {
                        return (AxumStatusCode::OK, "ok").into_response();
                    }
                    *captured.lock().unwrap() = req
                        .headers()
                        .get("accept-payment")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    (
                        AxumStatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTH_NAME, stripe_header)],
                        "pay",
                    )
                        .into_response()
                }
            }),
        );
        let base_url = spawn_server(app).await;
        let tempo = SelectiveProvider::new(vec![("tempo", "charge")]).advertising("tempo/charge");
        let stripe = SelectiveProvider::new(vec![("stripe", "charge")]);
        let multi = crate::client::MultiProvider::new()
            .with(tempo.clone())
            .with(stripe.clone());

        let resp = reqwest::Client::new()
            .get(format!("{base_url}/paid"))
            .send_with_payment_policy(&multi, &AcceptPaymentPolicy::Always)
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(stripe.call_count(), 1);
        assert_eq!(tempo.call_count(), 0);
        assert_eq!(advertised.lock().unwrap().as_deref(), None);
    }

    #[tokio::test]
    async fn test_send_with_payment_policy_same_origin_mismatch() {
        let (base_url, captured) = spawn_header_capture().await;
        reqwest::Client::new()
            .get(format!("{}/probe", base_url))
            .send_with_payment_policy(
                &AdvertisingProvider,
                &AcceptPaymentPolicy::SameOrigin {
                    same_origin: "https://app.example.com".to_string(),
                },
            )
            .await
            .unwrap();
        assert_eq!(captured.lock().unwrap().as_deref(), None);
    }

    /// A Tempo charge in a currency the client doesn't pin, or over its cap,
    /// fails with an error naming the Challenge and why it was declined.
    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn test_no_supported_challenge_names_rejection_reasons() {
        use crate::client::TempoProvider;
        use crate::protocol::methods::tempo::{OUSD, PATH_USD};

        fn tempo_charge(currency: &str, amount: &str) -> String {
            let request = Base64UrlJson::from_value(&serde_json::json!({
                "amount": amount,
                "currency": currency,
                "recipient": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
            }))
            .unwrap();
            format_www_authenticate(&PaymentChallenge::new(
                "t1",
                "127.0.0.1",
                "tempo",
                "charge",
                request,
            ))
            .unwrap()
        }

        let provider = TempoProvider::new(
            alloy::signers::local::PrivateKeySigner::random(),
            "https://rpc.example.com",
        )
        .unwrap()
        .with_currencies([OUSD])
        .with_max_charge(crate::Amount::parse_units("0.01", 6).unwrap());

        for (header, reason) in [
            (
                tempo_charge(PATH_USD, "10000"),
                format!(
                    "currency {PATH_USD} (pathUSD) is not one of the client's currencies: {OUSD} (OUSD)"
                ),
            ),
            (
                tempo_charge(OUSD, "100000"),
                "amount 0.1 exceeds the client's max amount 0.01".to_owned(),
            ),
        ] {
            let app = Router::new().route(
                "/paid",
                get(move || {
                    let header = header.clone();
                    async move { (AxumStatusCode::PAYMENT_REQUIRED, [(WWW_AUTH_NAME, header)]) }
                }),
            );
            let base_url = spawn_server(app).await;
            let err = reqwest::Client::new()
                .get(format!("{base_url}/paid"))
                .send_with_payment_policy(&provider, &AcceptPaymentPolicy::Always)
                .await
                .unwrap_err();
            let HttpError::NoSupportedChallenge(message) = err else {
                panic!("expected NoSupportedChallenge, got {err:?}");
            };
            assert_eq!(
                message,
                format!(
                    "No method found for challenges: tempo.charge. Available: tempo.charge. \
                     Rejected: tempo.charge: {reason}"
                )
            );
        }
    }
}
