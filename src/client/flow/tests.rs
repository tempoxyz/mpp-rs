//! Behaviour that `Fetch` and `PaymentMiddleware` must share.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use reqwest::header::{HeaderMap, HeaderValue, HOST};
use reqwest_middleware::ClientBuilder;
use tokio::net::TcpListener;

use crate::client::flow::{send_with_exchange, Exchange, FlowError};
use crate::client::{
    AcceptPaymentPolicy, ClientEvent, ClientEventKind, ClientEvents, Fetch, HttpError,
    PaymentContext, PaymentFailureReason, PaymentMiddleware, PaymentProvider,
};
use crate::error::MppError;
use crate::protocol::core::{
    format_www_authenticate, Base64UrlJson, PaymentChallenge, PaymentCredential, PaymentPayload,
};

const ACCEPT_PAYMENT: &str = "tempo/charge, tempo/session";

/// The two entry points into the payment flow.
#[derive(Clone, Copy, Debug)]
enum Via {
    Fetch,
    Middleware,
}

const BOTH: [Via; 2] = [Via::Fetch, Via::Middleware];

#[test]
fn payment_credential_needs_a_payment_scheme_with_a_token() {
    for (name, value, expected) in [
        ("authorization", "Payment abc", true),
        ("authorization", "Bearer t, Payment abc", true),
        ("payment-authorization", "Payment abc", true),
        ("payment-authorization", "", false),
        ("authorization", "Bearer t", false),
        ("authorization", r#"Custom realm="a, Payment b""#, false),
        ("authorization", r#"Custom realm="a", Payment = "b""#, false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_static(value));
        assert_eq!(
            super::carries_payment_credential(&headers),
            expected,
            "{name}: {value}"
        );
    }
}

#[test]
fn caller_host_header_binds_proof_realm() {
    let challenge = PaymentChallenge::new(
        "proof-id",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({
            "amount": "0",
            "currency": "0x3333333333333333333333333333333333333333"
        }))
        .unwrap(),
    );
    let url = reqwest::Url::parse("http://127.0.0.1:8080/paid").unwrap();
    assert!(super::is_cross_realm_proof(
        &challenge,
        &url,
        &HeaderMap::new()
    ));

    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_static("api.example.com"));
    assert!(!super::is_cross_realm_proof(&challenge, &url, &headers));
    assert!(!super::is_cross_realm_proof_with_trust(
        &challenge,
        &url,
        &HeaderMap::new(),
        Some("api.example.com")
    ));
    assert!(super::is_cross_realm_proof_with_trust(
        &challenge,
        &url,
        &HeaderMap::new(),
        Some("API.example.com")
    ));
}

#[test]
fn websocket_urls_bind_their_host() {
    let socket = reqwest::Url::parse("ws://target.example:8546/rpc").unwrap();
    let secure = reqwest::Url::parse("wss://target.example/rpc").unwrap();
    for (intent, amount) in [("session", "100"), ("charge", "0")] {
        let challenge = PaymentChallenge::new(
            "ws-id",
            "target.example",
            "tempo",
            intent,
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": amount,
                "currency": "0x3333333333333333333333333333333333333333"
            }))
            .unwrap(),
        );
        for url in [&socket, &secure] {
            assert!(
                !super::is_cross_realm_proof(&challenge, url, &HeaderMap::new()),
                "{intent} {url}"
            );
        }
        let other = reqwest::Url::parse("wss://relay.example/rpc").unwrap();
        assert!(super::is_cross_realm_proof(
            &challenge,
            &other,
            &HeaderMap::new()
        ));
    }
}

#[test]
fn session_challenges_bind_their_realm() {
    let relay = reqwest::Url::parse("https://relay.example/data").unwrap();
    let target = reqwest::Url::parse("https://target.example/data").unwrap();
    // A transport without an HTTP origin, such as an MCP resource.
    let opaque = reqwest::Url::parse("mcp://target.example/tool").unwrap();
    for amount in ["0", "100"] {
        let challenge = PaymentChallenge::new(
            "session-id",
            "target.example",
            "tempo",
            "session",
            Base64UrlJson::from_value(&serde_json::json!({ "amount": amount })).unwrap(),
        );
        assert!(super::is_cross_realm_proof(
            &challenge,
            &relay,
            &HeaderMap::new()
        ));
        assert!(!super::is_cross_realm_proof(
            &challenge,
            &target,
            &HeaderMap::new()
        ));
        assert!(!super::is_cross_realm_proof_with_trust(
            &challenge,
            &relay,
            &HeaderMap::new(),
            Some("target.example")
        ));
        assert!(super::is_cross_realm_proof(
            &challenge,
            &opaque,
            &HeaderMap::new()
        ));
        assert!(!super::is_cross_realm_proof_with_trust(
            &challenge,
            &opaque,
            &HeaderMap::new(),
            Some("target.example")
        ));
    }
    let subscription = PaymentChallenge::new(
        "subscription-id",
        "target.example",
        "tempo",
        "subscription",
        Base64UrlJson::from_value(&serde_json::json!({ "amount": "0" })).unwrap(),
    );
    assert!(!super::is_cross_realm_proof(
        &subscription,
        &relay,
        &HeaderMap::new()
    ));
}

#[tokio::test]
async fn foreign_session_realm_is_refused_before_signing() {
    for via in BOTH {
        let requests = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let requests = requests.clone();
                move || async move {
                    requests.fetch_add(1, Ordering::SeqCst);
                    let request =
                        Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
                    let challenge = PaymentChallenge::new(
                        "foreign",
                        "target.example",
                        "tempo",
                        "session",
                        request,
                    );
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [(
                            WWW_AUTHENTICATE,
                            format_www_authenticate(&challenge).unwrap(),
                        )],
                    )
                        .into_response()
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();

        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let err = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_err();

        assert!(matches!(err, HttpError::CrossRealmProof), "{via:?}: {err}");
        assert!(
            err.to_string().contains("session payment"),
            "{via:?}: {err}"
        );
        assert!(provider.paid().is_empty(), "{via:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "{via:?}");
    }
}

impl Via {
    async fn send(
        self,
        request: reqwest::RequestBuilder,
        provider: &TestProvider,
        events: ClientEvents,
    ) -> Result<reqwest::Response, HttpError> {
        self.send_max_retries(
            request,
            provider,
            events,
            crate::client::DEFAULT_MAX_PAYMENT_RETRIES,
        )
        .await
    }

    async fn send_max_retries(
        self,
        request: reqwest::RequestBuilder,
        provider: &TestProvider,
        events: ClientEvents,
        max_retries: usize,
    ) -> Result<reqwest::Response, HttpError> {
        match self {
            Self::Fetch => {
                request
                    .send_with_payment_options_max_retries(
                        provider,
                        &AcceptPaymentPolicy::Always,
                        events,
                        max_retries,
                    )
                    .await
            }
            Self::Middleware => {
                let (client, request) = request.build_split();
                ClientBuilder::new(client.clone())
                    .with(
                        PaymentMiddleware::new(provider.clone())
                            .with_accept_payment_policy(AcceptPaymentPolicy::Always)
                            .with_http_client(client)
                            .with_events(events)
                            .with_max_payment_retries(max_retries),
                    )
                    .build()
                    .execute(request.unwrap())
                    .await
                    .map_err(|err| match err {
                        reqwest_middleware::Error::Middleware(err) => err.downcast().unwrap(),
                        reqwest_middleware::Error::Reqwest(err) => HttpError::Request(err),
                    })
            }
        }
    }
}

#[derive(Clone, Default)]
struct TestProvider {
    /// Ask for a fresh challenge the first time one is prepared.
    refresh_first_challenge: bool,
    check_management_client: bool,
    prepared: Arc<AtomicU32>,
    paid: Arc<Mutex<Vec<String>>>,
    committed: Arc<AtomicU32>,
    rolled_back: Arc<AtomicU32>,
    invalidated: Arc<AtomicU32>,
    abandoned: Arc<AtomicU32>,
    /// Send a session voucher before the server asks for payment.
    prepaid: bool,
    /// The realm of the prepaid voucher's cached Challenge, when not the request's host.
    prepaid_realm: Option<&'static str>,
    /// The realm this caller pins for every origin.
    trusted_realm: Option<&'static str>,
    /// Payments that fail as a Zone withdrawal still settling before one succeeds.
    settling: Arc<AtomicU32>,
    /// Pay charges with a `zone` Credential instead of a hash.
    zone: bool,
    /// Pay sessions with a channel open instead of a voucher.
    open: bool,
    /// The digest the preparation hook puts on the Challenge it returns.
    prepared_digest: Option<String>,
}

impl TestProvider {
    fn paid(&self) -> Vec<String> {
        self.paid.lock().unwrap().clone()
    }
}

impl PaymentProvider for TestProvider {
    fn supports(&self, method: &str, _intent: &str) -> bool {
        method == "tempo"
    }

    fn trusted_tempo_proof_realm(&self, _url: &reqwest::Url) -> Option<&str> {
        self.trusted_realm
    }

    async fn prepare_http_payment_challenge(
        &self,
        challenge: &PaymentChallenge,
        _context: PaymentContext,
    ) -> Result<Option<PaymentChallenge>, MppError> {
        let first = self.prepared.fetch_add(1, Ordering::SeqCst) == 0;
        let mut challenge = challenge.clone();
        if let Some(digest) = &self.prepared_digest {
            challenge.digest = Some(digest.clone());
        }
        Ok((!(first && self.refresh_first_challenge)).then_some(challenge))
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.paid.lock().unwrap().push(challenge.id.clone());
        if self.settling.load(Ordering::SeqCst) > 0 {
            self.settling.fetch_sub(1, Ordering::SeqCst);
            return Err(MppError::ZoneSettlementPending {
                challenge: Box::new(challenge.clone()),
                challenge_id: challenge.id.clone(),
                sender_tag: String::new(),
                sender_tags: Vec::new(),
                zone_id: 3,
            });
        }
        if challenge.intent.as_str() == "session" && self.open {
            return Ok(PaymentCredential::new(
                challenge.to_echo(),
                serde_json::json!({"action": "open", "type": "transaction", "channelId": "0xsession", "cumulativeAmount": "1000"}),
            ));
        }
        if challenge.intent.as_str() == "session" {
            return Ok(PaymentCredential::new(
                challenge.to_echo(),
                serde_json::json!({"type": "voucher", "channelId": "0xsession", "cumulativeAmount": "1000"}),
            ));
        }
        if self.zone {
            return Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::zone(
                    format!("0x{}", "ab".repeat(32)),
                    format!("0x{}", "a1".repeat(32)),
                    3,
                ),
            ));
        }
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xproof"),
        ))
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        if self.check_management_client {
            let response = context
                .http_client
                .expect("configured client")
                .get(context.url.join("/management").unwrap())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        }
        self.pay(challenge).await
    }

    async fn commit_payment(
        &self,
        _: &PaymentChallenge,
        _: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.committed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn rollback_payment(
        &self,
        _: &PaymentChallenge,
        _: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.rolled_back.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn invalidate_payment(
        &self,
        _: &PaymentChallenge,
        _: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.invalidated.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
        self.abandoned.fetch_add(1, Ordering::SeqCst);
    }

    async fn prepaid_credential(
        &self,
        _context: PaymentContext,
    ) -> Option<(PaymentChallenge, PaymentCredential)> {
        if !self.prepaid {
            return None;
        }
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        let realm = self.prepaid_realm.unwrap_or("127.0.0.1");
        let challenge = PaymentChallenge::new("prepaid-1", realm, "tempo", "session", request);
        let credential = PaymentCredential::new(
            challenge.to_echo(),
            serde_json::json!({"type": "voucher", "channelId": "0xsession", "cumulativeAmount": "1000"}),
        );
        Some((challenge, credential))
    }

    fn accept_payment_header(&self) -> Option<String> {
        Some(ACCEPT_PAYMENT.to_owned())
    }
}

fn www_authenticate(id: &str, method: &str, intent: &str) -> String {
    let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
    let challenge = PaymentChallenge::new(id, "127.0.0.1", method, intent, request);
    format_www_authenticate(&challenge).unwrap()
}

fn payment_required(id: &str, intent: &str) -> axum::response::Response {
    (
        StatusCode::PAYMENT_REQUIRED,
        [(WWW_AUTHENTICATE, www_authenticate(id, "tempo", intent))],
    )
        .into_response()
}

fn is_paid(request: &Request<Body>) -> bool {
    request.headers().contains_key("authorization")
}

async fn spawn_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// A body that cannot be cloned for a retry.
fn streaming_body(content: &'static str) -> reqwest::Body {
    reqwest::Response::from(http_types::Response::new(content)).into()
}

#[tokio::test]
async fn custom_header_offer_falls_back_to_safe_challenge() {
    let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
    let unsafe_challenge =
        PaymentChallenge::new("unsafe", "flow.example.com", "tempo", "charge", request)
            .with_header("Payment-Authorization");
    let combined = format!(
        "{}, {}",
        format_www_authenticate(&unsafe_challenge).unwrap(),
        www_authenticate("safe", "tempo", "charge"),
    );
    let app = Router::new().route(
        "/paid",
        get(move |request: Request<Body>| {
            let combined = combined.clone();
            async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, combined)]).into_response()
                }
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(provider.paid(), ["safe"], "{via:?}");
    }
}

/// Serves a 402 with `challenges` until a request carries a credential.
async fn spawn_challenging_server(challenges: String) -> String {
    let app = Router::new().route(
        "/paid",
        get(move |request: Request<Body>| {
            let challenges = challenges.clone();
            async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTHENTICATE, challenges)],
                    )
                        .into_response()
                }
            }
        }),
    );
    spawn_server(app).await
}

/// A challenge whose raw `header` auth-param selects `name`.
fn www_authenticate_with_header(id: &str, name: &str) -> String {
    format!(
        r#"{}, header="{name}""#,
        www_authenticate(id, "tempo", "charge")
    )
}

#[tokio::test]
async fn unsupported_credential_header_offer_is_skipped_for_valid_challenge() {
    for name in ["Authorization", "X-Payment"] {
        let url = spawn_challenging_server(format!(
            "{}, {}",
            www_authenticate_with_header("unsupported", name),
            www_authenticate("valid", "tempo", "charge"),
        ))
        .await;
        for via in BOTH {
            let provider = TestProvider::default();
            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let response = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_or_else(|err| panic!("{name} {via:?}: {err}"));
            assert_eq!(response.status(), StatusCode::OK, "{name} {via:?}");
            assert_eq!(provider.paid(), ["valid"], "{name} {via:?}");
        }
    }
}

#[tokio::test]
async fn only_unsupported_credential_header_offer_is_never_paid() {
    for name in ["Authorization", "X-Payment"] {
        let url = spawn_challenging_server(www_authenticate_with_header("unsupported", name)).await;
        for via in BOTH {
            let provider = TestProvider::default();
            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, ClientEvents::default()).await;
            assert!(
                matches!(result, Err(HttpError::NoSupportedChallenge(_))),
                "{name} {via:?}: {result:?}"
            );
            assert!(provider.paid().is_empty(), "{name} {via:?}");
        }
    }
}

/// A challenge whose `realm` an older server escaped as `\uXXXX`.
fn www_authenticate_legacy_escape(id: &str, escape: &str) -> String {
    www_authenticate(id, "tempo", "charge").replace(
        r#"realm="127.0.0.1""#,
        &format!(r#"realm="shop{escape}.127.0.0.1""#),
    )
}

#[tokio::test]
async fn legacy_unicode_escaped_challenge_is_never_paid() {
    for escape in [r"\u00e9", r"\u2014"] {
        let url = spawn_challenging_server(www_authenticate_legacy_escape("legacy", escape)).await;
        for via in BOTH {
            let provider = TestProvider::default();
            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, ClientEvents::default()).await;
            assert!(
                matches!(&result, Err(HttpError::InvalidChallenge(message)) if message.contains("Legacy unicode-escaped challenge")),
                "{escape} {via:?}: {result:?}"
            );
            assert!(provider.paid().is_empty(), "{escape} {via:?}");
        }
    }
}

#[tokio::test]
async fn legacy_unicode_escaped_offer_is_skipped_for_valid_challenge() {
    let url = spawn_challenging_server(format!(
        "{}, {}",
        www_authenticate_legacy_escape("legacy", r"\u00e9"),
        www_authenticate("valid", "tempo", "charge"),
    ))
    .await;
    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));
        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(provider.paid(), ["valid"], "{via:?}");
    }
}

#[tokio::test]
async fn quoted_pairs_without_unicode_escapes_are_paid() {
    for (realm, description) in [
        (r#"a\"b"#, "plain"),
        (r"a\\b", "plain"),
        ("127.0.0.1", r"em dash \u2014"),
    ] {
        let header = www_authenticate("quoted", "tempo", "charge")
            .replace(r#"realm="127.0.0.1""#, &format!(r#"realm="{realm}""#));
        let header = format!(r#"{header}, description="{description}""#);
        let url = spawn_challenging_server(header).await;
        for via in BOTH {
            let provider = TestProvider::default();
            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, ClientEvents::default()).await;
            assert!(
                provider.paid() == ["quoted"],
                "{realm} {description} {via:?}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn unchallenged_402_after_payment_is_returned() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                (StatusCode::PAYMENT_REQUIRED, "insufficient-balance").into_response()
            } else {
                payment_required("charge-1", "charge")
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
        assert_eq!(response.text().await.unwrap(), "insufficient-balance");
        assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
        assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 1, "{via:?}");
        assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
    }
}

#[tokio::test]
async fn unpayable_402_after_payment_is_returned() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                (
                    StatusCode::PAYMENT_REQUIRED,
                    [(
                        WWW_AUTHENTICATE,
                        www_authenticate("stripe-1", "stripe", "charge"),
                    )],
                    "method-unsupported",
                )
                    .into_response()
            } else {
                payment_required("charge-1", "charge")
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
        assert_eq!(response.text().await.unwrap(), "method-unsupported");
        assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
        assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 1, "{via:?}");
    }
}

#[tokio::test]
async fn provider_can_ask_for_a_fresh_challenge() {
    for via in BOTH {
        let requests = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let requests = requests.clone();
                move |request: Request<Body>| async move {
                    let count = requests.fetch_add(1, Ordering::SeqCst);
                    if is_paid(&request) {
                        StatusCode::OK.into_response()
                    } else if count == 0 {
                        payment_required("before-setup", "charge")
                    } else {
                        payment_required("after-setup", "charge")
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider {
            refresh_first_challenge: true,
            ..Default::default()
        };

        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 3, "{via:?}");
        assert_eq!(provider.paid(), ["after-setup"], "{via:?}");
    }
}

#[tokio::test]
async fn stale_session_is_reopened_once() {
    for via in BOTH {
        let requests = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let requests = requests.clone();
                move |request: Request<Body>| async move {
                    match (requests.fetch_add(1, Ordering::SeqCst), is_paid(&request)) {
                        (0 | 2, false) => payment_required("session-1", "session"),
                        (1, true) => StatusCode::GONE.into_response(),
                        (3, true) => StatusCode::OK.into_response(),
                        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();

        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 4, "{via:?}");
        assert_eq!(provider.paid().len(), 2, "{via:?}");
        assert_eq!(provider.invalidated.load(Ordering::SeqCst), 1, "{via:?}");
        assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
        assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
    }
}

#[tokio::test]
async fn session_credential_answered_with_a_new_challenge_is_final() {
    for next_intent in ["session", "charge"] {
        for via in BOTH {
            let requests = Arc::new(AtomicU32::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let requests = requests.clone();
                    move || async move {
                        match requests.fetch_add(1, Ordering::SeqCst) {
                            0 => payment_required("session-0", "session"),
                            n => payment_required(&format!("next-{n}"), next_intent),
                        }
                    }
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider::default();

            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let response = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(provider.paid(), ["session-0"], "{via:?} {next_intent}");
            assert_eq!(requests.load(Ordering::SeqCst), 2, "{via:?} {next_intent}");
            assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 1, "{via:?}");
            assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
        }
    }
}

#[tokio::test]
async fn session_responses_redirected_to_another_origin_are_rejected() {
    let foreign = spawn_server(
        Router::new().route("/landing", get(|| async { StatusCode::OK.into_response() })),
    )
    .await;
    for prepaid in [false, true] {
        let app = Router::new().route(
            "/paid",
            get({
                let foreign = foreign.clone();
                move |request: Request<Body>| async move {
                    if is_paid(&request) {
                        axum::response::Redirect::temporary(&format!("{foreign}/landing"))
                            .into_response()
                    } else {
                        payment_required("session-1", "session")
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        for via in BOTH {
            let provider = TestProvider {
                prepaid,
                ..TestProvider::default()
            };
            // The caller's client follows redirects.
            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let error = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("session response origin mismatch"),
                "{via:?} prepaid={prepaid}: {error}"
            );
            assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
        }
    }
}

#[tokio::test]
async fn session_that_stays_gone_is_returned() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                StatusCode::GONE.into_response()
            } else {
                payment_required("session-1", "session")
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::GONE, "{via:?}");
        assert_eq!(provider.paid().len(), 2, "{via:?}");
        assert_eq!(provider.invalidated.load(Ordering::SeqCst), 2, "{via:?}");
        assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
    }
}

#[tokio::test]
async fn retries_repeat_accept_payment() {
    for via in BOTH {
        let advertised = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route(
            "/paid",
            get({
                let advertised = advertised.clone();
                move |request: Request<Body>| async move {
                    advertised.lock().unwrap().push(
                        request
                            .headers()
                            .get("accept-payment")
                            .map(|value| value.to_str().unwrap().to_owned()),
                    );
                    if is_paid(&request) {
                        StatusCode::OK.into_response()
                    } else {
                        payment_required("charge-1", "charge")
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();

        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(
            *advertised.lock().unwrap(),
            [
                Some(ACCEPT_PAYMENT.to_owned()),
                Some(ACCEPT_PAYMENT.to_owned())
            ],
            "{via:?}"
        );
    }
}

#[tokio::test]
async fn request_that_cannot_be_cloned_fails_only_when_challenged() {
    let app = Router::new()
        .route("/free", post(|body: String| async move { body }))
        .route(
            "/paid",
            post(|| async { payment_required("charge-1", "charge") }),
        );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new()
            .post(format!("{url}/free"))
            .body(streaming_body("payload"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));
        assert_eq!(response.text().await.unwrap(), "payload", "{via:?}");

        let events = ClientEvents::default();
        let failed = Arc::new(AtomicU32::new(0));
        let _subscription = events.on(ClientEventKind::PaymentFailed, {
            let failed = failed.clone();
            move |_| {
                failed.fetch_add(1, Ordering::SeqCst);
                async {}
            }
        });
        let request = reqwest::Client::new()
            .post(format!("{url}/paid"))
            .body(streaming_body("payload"));
        let err = via.send(request, &provider, events).await.unwrap_err();

        assert!(matches!(err, HttpError::CloneFailed), "{via:?}: {err}");
        assert_eq!(failed.load(Ordering::SeqCst), 1, "{via:?}");
        assert!(provider.paid().is_empty(), "{via:?}");
    }
}

#[tokio::test]
async fn management_context_uses_the_callers_redirect_policy() {
    for via in BOTH {
        let challenge = www_authenticate("context", "tempo", "charge");
        let app = Router::new()
            .route(
                "/management",
                get(|| async {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [("location", "/destination")],
                    )
                }),
            )
            .route("/destination", get(|| async { StatusCode::OK }))
            .route(
                "/paid",
                get(move |headers: axum::http::HeaderMap| {
                    let challenge = challenge.clone();
                    async move {
                        if headers.contains_key("authorization") {
                            StatusCode::OK.into_response()
                        } else {
                            (
                                StatusCode::PAYMENT_REQUIRED,
                                [("www-authenticate", challenge)],
                            )
                                .into_response()
                        }
                    }
                }),
            );
        let url = spawn_server(app).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let provider = TestProvider {
            check_management_client: true,
            ..Default::default()
        };
        assert_eq!(
            via.send(
                client.get(format!("{url}/paid")),
                &provider,
                ClientEvents::default()
            )
            .await
            .unwrap()
            .status(),
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn opaque_client_defaults_cannot_authorize_payment() {
    for via in BOTH {
        for explicit in [true, false] {
            for default in ["tempo/charge;q=0", "tempo/charge"] {
                for preference in [
                    None,
                    Some("tempo/charge;q=0"),
                    Some("tempo/charge"),
                    Some("garbage"),
                    Some("tempo/charge;q=invalid"),
                ] {
                    let app = Router::new().route(
                        "/",
                        get(|request: Request<Body>| async move {
                            if request.headers().contains_key("authorization") {
                                StatusCode::OK.into_response()
                            } else {
                                payment_required("default-header", "charge")
                            }
                        }),
                    );
                    let url = spawn_server(app).await;
                    let mut defaults = reqwest::header::HeaderMap::new();
                    defaults.insert("Accept-Payment", default.parse().unwrap());
                    let client = reqwest::Client::builder()
                        .default_headers(defaults)
                        .build()
                        .unwrap();
                    let mut request = client.get(&url);
                    if let Some(preference) = preference {
                        request = request.header("Accept-Payment", preference);
                    }
                    let provider = TestProvider::default();
                    // The default policy sends the provider's preferences over an
                    // opaque client default; `Explicit` pays only on a request preference.
                    let policy = if explicit {
                        AcceptPaymentPolicy::Explicit
                    } else {
                        AcceptPaymentPolicy::default()
                    };
                    let result = match via {
                        Via::Fetch => request
                            .send_with_payment_policy(&provider, &policy)
                            .await
                            .map(|r| r.status())
                            .map_err(|e| e.to_string()),
                        Via::Middleware => ClientBuilder::new(client)
                            .with(
                                PaymentMiddleware::new(provider.clone())
                                    .with_accept_payment_policy(policy),
                            )
                            .build()
                            .execute(request.build().unwrap())
                            .await
                            .map(|r| r.status())
                            .map_err(|e| e.to_string()),
                    };
                    let permitted =
                        preference == Some("tempo/charge") || (!explicit && preference.is_none());
                    assert_eq!(
                        provider.paid().len(),
                        usize::from(permitted),
                        "{via:?}, explicit: {explicit}, {default}, {preference:?}: {result:?}"
                    );
                    if permitted {
                        assert_eq!(result.unwrap(), StatusCode::OK);
                    }
                }
            }
        }
    }
}

/// With the default policy, `send_with_payment` and the middleware pay a request
/// that sets no `Accept-Payment` header, as mppx does.
#[tokio::test]
async fn default_policy_pays_without_a_request_header() {
    for via in BOTH {
        let app = Router::new().route(
            "/",
            get(|request: Request<Body>| async move {
                if request.headers().contains_key("authorization") {
                    StatusCode::OK.into_response()
                } else {
                    payment_required("no-header", "charge")
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();
        let client = reqwest::Client::new();
        let status = match via {
            Via::Fetch => client
                .get(&url)
                .send_with_payment(&provider)
                .await
                .unwrap()
                .status(),
            Via::Middleware => ClientBuilder::new(client.clone())
                .with(PaymentMiddleware::new(provider.clone()))
                .build()
                .get(&url)
                .send()
                .await
                .unwrap()
                .status(),
        };
        assert_eq!(status, StatusCode::OK, "{via:?}");
        assert_eq!(provider.paid().len(), 1, "{via:?}");
    }
}

#[tokio::test]
async fn session_commit_requires_a_matching_receipt() {
    for via in BOTH {
        for variant in ["missing", "malformed", "wrong-challenge", "valid"] {
            let app = Router::new().route(
                "/",
                get(move |request: Request<Body>| async move {
                    if !is_paid(&request) {
                        return payment_required("receipt-check", "session");
                    }
                    if variant == "missing" {
                        return StatusCode::OK.into_response();
                    }
                    let mut receipt = crate::protocol::core::Receipt::success("tempo", "0xsession");
                    receipt.extensions.insert(
                        "challengeId".into(),
                        serde_json::json!(if variant == "wrong-challenge" {
                            "other"
                        } else {
                            "receipt-check"
                        }),
                    );
                    let header = if variant == "malformed" {
                        "bad".to_owned()
                    } else {
                        receipt.to_header().unwrap()
                    };
                    (StatusCode::OK, [("payment-receipt", header)]).into_response()
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider::default();
            let _response = via
                .send(
                    reqwest::Client::new().get(&url),
                    &provider,
                    ClientEvents::default(),
                )
                .await
                .unwrap();
            #[cfg(feature = "forward-proxy")]
            assert!(
                matches!(_response.extensions().get::<super::PaidStream>(), Some(super::PaidStream::TempoSession(channel)) if channel == "0xsession")
            );
            assert_eq!(
                provider.committed.load(Ordering::SeqCst),
                u32::from(variant == "valid"),
                "{via:?}: {variant}"
            );
        }
    }
}

/// A session Challenge whose snapshot reports `accepted` for channel `0xsession`.
fn session_snapshot_required(id: &str, accepted: &str) -> axum::response::Response {
    let request = Base64UrlJson::from_value(&serde_json::json!({
        "amount": "1000",
        "methodDetails": {
            "sessionSnapshot": {"channelId": "0xSESSION", "acceptedCumulative": accepted},
        },
    }))
    .unwrap();
    let challenge = PaymentChallenge::new(id, "127.0.0.1", "tempo", "session", request);
    (
        StatusCode::PAYMENT_REQUIRED,
        [(
            WWW_AUTHENTICATE,
            format_www_authenticate(&challenge).unwrap(),
        )],
    )
        .into_response()
}

/// A server's `detail` is cleaned before it goes into an error: no escape
/// sequences or line breaks reach the caller's output, and it is capped.
#[test]
fn printable_detail_cleans_and_caps_server_text() {
    use crate::client::flow::printable_detail;

    // ANSI colour, a cursor move and a bare escape are dropped.
    assert_eq!(
        printable_detail("\u{1b}[31mrefused\u{1b}[0m \u{1b}[2Kby \u{1b}cserver").as_deref(),
        Some("refused by server")
    );
    // Line breaks become one space; a forged second log line stays inline.
    assert_eq!(
        printable_detail("  not\r\nauthenticated\n\n[ERROR] forged\tline \u{2028}x ").as_deref(),
        Some("not authenticated [ERROR] forged line x")
    );
    // A stray CSI with no final byte drops no text.
    assert_eq!(
        printable_detail("refused \u{1b}[ 認証されていません").as_deref(),
        Some("refused 認証されていません")
    );
    // Bidi overrides and other format characters are dropped.
    assert_eq!(
        printable_detail("ab\u{202e}cd\u{200b}e").as_deref(),
        Some("abcde")
    );
    // Over-long multi-byte text is cut on a character boundary.
    let long = "é€😀".repeat(100);
    let cut = printable_detail(&long).unwrap();
    assert_eq!(cut.chars().count(), 201);
    assert!(cut.ends_with('…'));
    assert_eq!(
        cut.trim_end_matches('…'),
        long.chars().take(200).collect::<String>()
    );
    // No space before the ellipsis when the cut falls after one.
    let spaced = format!("{} yyyy", "x".repeat(199));
    assert_eq!(
        printable_detail(&spaced),
        Some(format!("{}…", "x".repeat(199)))
    );
    // Exactly at the cap: kept whole.
    let exact = "x".repeat(200);
    assert_eq!(printable_detail(&exact).as_deref(), Some(exact.as_str()));
    // Nothing printable left.
    for empty in ["", "  \r\n\t ", "\u{1b}[0m\u{7}\u{200b}", "\u{0}\u{1b}"] {
        assert_eq!(printable_detail(empty), None, "{empty:?}");
    }
}

/// `response` with a problem+json body: verification-failed with `detail`.
fn with_problem_detail(
    mut response: axum::response::Response,
    detail: &str,
) -> axum::response::Response {
    *response.body_mut() = Body::from(
        serde_json::json!({
            "type": "https://paymentauth.org/problems/verification-failed",
            "status": 402,
            "detail": detail,
        })
        .to_string(),
    );
    response.headers_mut().insert(
        reqwest::header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

/// The error for a channel open the server did not acknowledge carries the
/// `detail` of its answer, when it has one, so the caller learns why; the
/// flow itself is unchanged.
#[tokio::test]
async fn unacknowledged_open_reports_the_server_detail() {
    const REASON: &str = "credential source is not authenticated by transaction signature";
    for detail in [
        Some(REASON),
        Some("\u{1b}[31mcredential source\r\nis not authenticated by transaction signature"),
        None,
        Some("  "),
        Some("\u{1b}[0m\n"),
    ] {
        for via in BOTH {
            let requests = Arc::new(AtomicU32::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let requests = requests.clone();
                    move || async move {
                        if requests.fetch_add(1, Ordering::SeqCst) == 0 {
                            return payment_required("session-0", "session");
                        }
                        let mut response = payment_required("next", "session");
                        let mut problem = serde_json::json!({
                            "type": "https://paymentauth.org/problems/verification-failed",
                            "status": 402,
                        });
                        if let Some(detail) = detail {
                            problem["detail"] = detail.into();
                        }
                        *response.body_mut() = Body::from(problem.to_string());
                        response.headers_mut().insert(
                            reqwest::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/problem+json"),
                        );
                        response
                    }
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider {
                open: true,
                ..Default::default()
            };

            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, ClientEvents::default()).await;

            let Err(HttpError::Payment(MppError::SessionPaymentOutcomeUnknown { context })) =
                result
            else {
                panic!("{via:?} {detail:?}: {result:?}");
            };
            let expected = match detail {
                Some(detail) if detail.contains("signature") => {
                    format!("the server did not acknowledge the channel open: {REASON}")
                }
                _ => "the server did not acknowledge the channel open".to_owned(),
            };
            assert_eq!(context, expected, "{via:?} {detail:?}");
            assert_eq!(provider.paid(), ["session-0"], "{via:?}");
            assert_eq!(requests.load(Ordering::SeqCst), 2, "{via:?}");
            assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
            assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
        }
    }
}

/// As mppx does, a channel open answered with a new Challenge that does not
/// acknowledge it stops with an unknown outcome and keeps the open pending
/// rather than dropping it; one the new Challenge's snapshot acknowledges is
/// committed. So it is when the answer says a transaction reverted, which
/// only ends charge Credentials.
#[tokio::test]
async fn session_open_answered_with_a_new_challenge_is_not_dropped() {
    let cases = [(None, false), (Some("999"), false), (Some("1000"), true)];
    for ((accepted, acknowledged), reverted) in cases
        .into_iter()
        .flat_map(|case| [(case, false), (case, true)])
    {
        for via in BOTH {
            let requests = Arc::new(AtomicU32::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let requests = requests.clone();
                    move || async move {
                        let mut response = match (requests.fetch_add(1, Ordering::SeqCst), accepted)
                        {
                            (0, _) => return payment_required("session-0", "session"),
                            (_, Some(accepted)) => session_snapshot_required("next", accepted),
                            (_, None) => payment_required("next", "session"),
                        };
                        if reverted {
                            *response.body_mut() = Body::from(
                                serde_json::json!({
                                    "type": "https://paymentauth.org/problems/verification-failed",
                                    "status": 402,
                                    "details": {"revertedTransaction": "0x11de"},
                                })
                                .to_string(),
                            );
                            response.headers_mut().insert(
                                reqwest::header::CONTENT_TYPE,
                                HeaderValue::from_static("application/problem+json"),
                            );
                        }
                        response
                    }
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider {
                open: true,
                ..Default::default()
            };
            let events = ClientEvents::default();
            let failed = Arc::new(Mutex::new(Vec::new()));
            let _subscription = events.on(ClientEventKind::PaymentFailed, {
                let failed = failed.clone();
                move |event| {
                    let ClientEvent::PaymentFailed(ctx) = event else {
                        unreachable!()
                    };
                    failed.lock().unwrap().push(ctx);
                    async {}
                }
            });

            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, events).await;

            assert_eq!(provider.paid(), ["session-0"], "{via:?} {accepted:?}");
            assert_eq!(requests.load(Ordering::SeqCst), 2, "{via:?} {accepted:?}");
            assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
            if acknowledged {
                let response = result.unwrap_or_else(|err| panic!("{via:?}: {err}"));
                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                assert_eq!(provider.committed.load(Ordering::SeqCst), 1, "{via:?}");
                assert!(failed.lock().unwrap().is_empty(), "{via:?}");
                continue;
            }
            assert!(
                matches!(
                    result,
                    Err(HttpError::Payment(
                        MppError::SessionPaymentOutcomeUnknown { .. }
                    ))
                ),
                "{via:?} {accepted:?}: {result:?}"
            );
            assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
            let failed = failed.lock().unwrap().clone();
            assert_eq!(failed.len(), 1, "{via:?}");
            assert_eq!(failed[0].challenge.as_ref().unwrap().id, "session-0");
            let Some(PaymentFailureReason::OutcomeUnknown {
                status, credential, ..
            }) = &failed[0].reason
            else {
                panic!("{via:?}: {:?}", failed[0].reason);
            };
            assert_eq!(*status, Some(402), "{via:?}");
            assert!(credential.starts_with("Payment "), "{via:?}");
        }
    }
}

/// As mppx does, a `challenge.received` handler's own Credential does not
/// replace a channel open the server has not acknowledged: the open is kept
/// pending and the flow stops with an unknown outcome.
#[tokio::test]
async fn session_open_is_not_replaced_by_a_handler_credential() {
    // The channel the handler pays on, and the replacements rolled back.
    for (channel, rolled_back) in [("0xother", 1), ("0xSESSION", 0)] {
        for via in BOTH {
            let paid_requests = Arc::new(AtomicU32::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let paid_requests = paid_requests.clone();
                    move |request: Request<Body>| async move {
                        if !is_paid(&request) {
                            return payment_required("session-0", "session");
                        }
                        match paid_requests.fetch_add(1, Ordering::SeqCst) {
                            0 => with_problem_detail(
                                payment_required("session-0", "session"),
                                "\u{1b}[1mopen pending",
                            ),
                            _ => (StatusCode::OK, "paid").into_response(),
                        }
                    }
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider {
                open: true,
                ..Default::default()
            };
            let events = ClientEvents::default();
            let rounds = Arc::new(AtomicU32::new(0));
            let _subscription = events.on_challenge_received({
                let rounds = rounds.clone();
                move |ctx| {
                    let first = rounds.fetch_add(1, Ordering::SeqCst) == 0;
                    async move {
                        (!first).then(|| {
                            PaymentCredential::new(
                                ctx.challenge.to_echo(),
                                serde_json::json!({"action": "voucher", "channelId": channel}),
                            )
                        })
                    }
                }
            });

            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, events).await;

            let Err(HttpError::Payment(MppError::SessionPaymentOutcomeUnknown { context })) =
                result
            else {
                panic!("{via:?}: {result:?}");
            };
            assert!(context.ends_with(": open pending"), "{via:?}: {context}");
            assert_eq!(provider.paid(), ["session-0"], "{via:?}");
            assert_eq!(paid_requests.load(Ordering::SeqCst), 1, "{via:?}");
            // Only an unsent replacement on another channel is rolled back; the open
            // stays pending.
            assert_eq!(
                provider.rolled_back.load(Ordering::SeqCst),
                rolled_back,
                "{via:?} {channel}"
            );
            assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
        }
    }
}

/// A charge Challenge `id` that binds `digest`, if any.
fn www_authenticate_with_digest(id: &str, digest: Option<String>) -> String {
    let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
    let mut challenge = PaymentChallenge::new(id, "127.0.0.1", "tempo", "charge", request);
    challenge.digest = digest;
    format_www_authenticate(&challenge).unwrap()
}

/// A server that answers an unpaid request with a `402` offering
/// `challenges` and a paid one with `200`.
async fn spawn_digest_server(challenges: Vec<String>) -> (String, Arc<AtomicU32>) {
    let requests = Arc::new(AtomicU32::new(0));
    let app = Router::new().route(
        "/paid",
        post({
            let requests = requests.clone();
            move |request: Request<Body>| async move {
                requests.fetch_add(1, Ordering::SeqCst);
                if is_paid(&request) {
                    return (StatusCode::OK, "paid").into_response();
                }
                let mut response = StatusCode::PAYMENT_REQUIRED.into_response();
                for challenge in &challenges {
                    response
                        .headers_mut()
                        .append(WWW_AUTHENTICATE, challenge.parse().unwrap());
                }
                response
            }
        }),
    );
    (spawn_server(app).await, requests)
}

/// As mppx does, a Challenge whose `digest` binds another body is skipped
/// before anything is signed, and a later offer that binds this request's
/// body (in either digest form) is paid.
#[tokio::test]
async fn challenge_binding_another_body_is_skipped_for_one_that_matches() {
    let body = br#"{"op":"read"}"#;
    let other = crate::body_digest::compute(br#"{"op":"delete"}"#);
    let matching = crate::body_digest::compute(body);
    let bare = matching
        .trim_start_matches("sha-256=:")
        .trim_end_matches(':')
        .to_owned();
    for digest in [matching.clone(), format!("sha-256={bare}")] {
        let (url, _) = spawn_digest_server(vec![
            www_authenticate_with_digest("other", Some(other.clone())),
            www_authenticate_with_digest("matching", Some(digest)),
        ])
        .await;
        for via in BOTH {
            let provider = TestProvider::default();
            let request = reqwest::Client::new()
                .post(format!("{url}/paid"))
                .body(body.to_vec());
            let response = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));
            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["matching"], "{via:?}");
        }
    }
}

/// An open the server acknowledged is committed, not rolled back, when a
/// `challenge.received` handler's own Credential is sent after it.
#[tokio::test]
async fn acknowledged_session_open_is_kept_when_a_handler_pays_next() {
    for via in BOTH {
        let paid_requests = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let paid_requests = paid_requests.clone();
                move |request: Request<Body>| async move {
                    if !is_paid(&request) {
                        return session_snapshot_required("session-0", "0");
                    }
                    match paid_requests.fetch_add(1, Ordering::SeqCst) {
                        0 => session_snapshot_required("session-0", "1000"),
                        _ => (StatusCode::OK, "paid").into_response(),
                    }
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider {
            open: true,
            ..Default::default()
        };
        let events = ClientEvents::default();
        let rounds = Arc::new(AtomicU32::new(0));
        let _subscription = events.on_challenge_received({
            let rounds = rounds.clone();
            move |ctx| {
                let first = rounds.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    (!first).then(|| {
                        PaymentCredential::new(
                            ctx.challenge.to_echo(),
                            serde_json::json!({"action": "voucher", "channelId": "0xsession"}),
                        )
                    })
                }
            }
        });

        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let _ = via.send(request, &provider, events).await;

        assert_eq!(paid_requests.load(Ordering::SeqCst), 2, "{via:?}");
        assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
        assert!(provider.committed.load(Ordering::SeqCst) >= 1, "{via:?}");
    }
}

/// A Challenge the provider's preparation hook returns is checked against
/// the request's body like the one the server offered.
#[tokio::test]
async fn prepared_challenge_binding_another_body_is_never_paid() {
    let body = br#"{"op":"read"}"#;
    let matching = crate::body_digest::compute(body);
    let (url, _) = spawn_digest_server(vec![www_authenticate_with_digest(
        "offered",
        Some(matching.clone()),
    )])
    .await;
    for via in BOTH {
        for (digest, pays) in [
            (matching.clone(), true),
            (crate::body_digest::compute(br#"{"op":"delete"}"#), false),
        ] {
            let provider = TestProvider {
                prepared_digest: Some(digest),
                ..TestProvider::default()
            };
            let request = reqwest::Client::new()
                .post(format!("{url}/paid"))
                .body(body.to_vec());
            let result = via.send(request, &provider, ClientEvents::default()).await;
            if pays {
                assert_eq!(result.unwrap().status(), StatusCode::OK, "{via:?}");
                assert_eq!(provider.paid(), ["offered"], "{via:?}");
            } else {
                let error = result.unwrap_err();
                assert!(
                    matches!(&error, HttpError::InvalidChallenge(message)
                        if message == "Refusing to pay a Challenge whose digest does not match the request body."),
                    "{via:?}: {error}"
                );
                assert!(provider.paid().is_empty(), "{via:?}");
            }
        }
    }
}

/// As mppx does, a request whose every offer binds another body's digest
/// (including a request without a body, which binds the empty body) is
/// refused before anything is signed.
#[tokio::test]
async fn challenge_binding_another_body_is_never_paid() {
    let body = br#"{"op":"read"}"#;
    let cases: [(Option<&[u8]>, String); 2] = [
        (
            Some(body),
            crate::body_digest::compute(br#"{"op":"delete"}"#),
        ),
        (None, crate::body_digest::compute(body)),
    ];
    for (sent, digest) in cases {
        let (url, requests) =
            spawn_digest_server(vec![www_authenticate_with_digest("other", Some(digest))]).await;
        for via in BOTH {
            requests.store(0, Ordering::SeqCst);
            let provider = TestProvider::default();
            let mut request = reqwest::Client::new().post(format!("{url}/paid"));
            if let Some(sent) = sent {
                request = request.body(sent.to_vec());
            }
            let error = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_err();
            assert!(
                matches!(&error, HttpError::InvalidChallenge(message)
                    if message == "Refusing to pay a Challenge whose digest does not match the request body."),
                "{via:?}: {error}"
            );
            assert!(provider.paid().is_empty(), "{via:?}");
            assert_eq!(requests.load(Ordering::SeqCst), 1, "{via:?}");
        }
    }

    // The empty body's digest binds a request without one.
    let (url, _) = spawn_digest_server(vec![www_authenticate_with_digest(
        "empty",
        Some(crate::body_digest::compute(b"")),
    )])
    .await;
    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new().post(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));
        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(provider.paid(), ["empty"], "{via:?}");
    }
}

#[tokio::test]
async fn paid_server_error_reports_unknown_outcome() {
    let app = Router::new().route(
        "/paid/{status}",
        get(
            |axum::extract::Path(status): axum::extract::Path<u16>,
             request: Request<Body>| async move {
                if is_paid(&request) {
                    (StatusCode::from_u16(status).unwrap(), "answer").into_response()
                } else {
                    payment_required("charge-1", "charge")
                }
            },
        ),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        for status in [500u16, 503, 400, 200] {
            let provider = TestProvider::default();
            let events = ClientEvents::default();
            let failed = Arc::new(Mutex::new(Vec::new()));
            let _subscription = events.on(ClientEventKind::PaymentFailed, {
                let failed = failed.clone();
                move |event| {
                    let ClientEvent::PaymentFailed(ctx) = event else {
                        unreachable!()
                    };
                    failed.lock().unwrap().push(ctx);
                    async {}
                }
            });
            let request = reqwest::Client::new().get(format!("{url}/paid/{status}"));
            let response = via
                .send(request, &provider, events)
                .await
                .unwrap_or_else(|err| panic!("{via:?} {status}: {err}"));

            assert_eq!(response.status().as_u16(), status, "{via:?}");
            assert_eq!(response.text().await.unwrap(), "answer", "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?} {status}");
            // An unknown outcome keeps optimistic state, like a lost response.
            assert_eq!(
                provider.rolled_back.load(Ordering::SeqCst),
                u32::from(status == 400),
                "{via:?} {status}"
            );
            let failed = failed.lock().unwrap().clone();
            if status < 500 {
                assert!(failed.is_empty(), "{via:?} {status}: {failed:?}");
                continue;
            }
            assert_eq!(failed.len(), 1, "{via:?} {status}");
            assert_eq!(failed[0].challenge.as_ref().unwrap().id, "charge-1");
            let Some(PaymentFailureReason::OutcomeUnknown {
                status: reported,
                credential,
                transaction_hash,
            }) = &failed[0].reason
            else {
                panic!("{via:?} {status}: {:?}", failed[0].reason);
            };
            assert_eq!(*reported, Some(status), "{via:?}");
            assert!(credential.starts_with("Payment "), "{via:?}: {credential}");
            assert_eq!(transaction_hash.as_deref(), Some("0xproof"), "{via:?}");
        }
    }
}

#[tokio::test]
async fn prepaid_server_error_reports_unknown_outcome() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                (StatusCode::SERVICE_UNAVAILABLE, "answer").into_response()
            } else {
                payment_required("charge-1", "charge")
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        let provider = TestProvider {
            prepaid: true,
            ..TestProvider::default()
        };
        let events = ClientEvents::default();
        let failed = Arc::new(Mutex::new(Vec::new()));
        let _subscription = events.on(ClientEventKind::PaymentFailed, {
            let failed = failed.clone();
            move |event| {
                let ClientEvent::PaymentFailed(ctx) = event else {
                    unreachable!()
                };
                failed.lock().unwrap().push(ctx);
                async {}
            }
        });
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, events)
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{via:?}"
        );
        assert!(provider.paid().is_empty(), "{via:?}");
        let failed = failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{via:?}");
        assert_eq!(failed[0].challenge.as_ref().unwrap().id, "prepaid-1");
        let Some(PaymentFailureReason::OutcomeUnknown {
            status,
            transaction_hash,
            ..
        }) = &failed[0].reason
        else {
            panic!("{via:?}: {:?}", failed[0].reason);
        };
        assert_eq!(*status, Some(503), "{via:?}");
        assert_eq!(*transaction_hash, None, "{via:?}");
    }
}

/// payment-outcome-unknown answering a prepaid Credential: the payment may
/// still settle, so the request is not sent again unpaid, which could pay a
/// fresh Challenge too, and the Credential is reported.
#[tokio::test]
async fn prepaid_outcome_unknown_is_final_and_reported() {
    let requests = Arc::new(AtomicU32::new(0));
    let app = Router::new().route(
        "/paid",
        get({
            let requests = requests.clone();
            move |request: Request<Body>| async move {
                requests.fetch_add(1, Ordering::SeqCst);
                if is_paid(&request) {
                    outcome_unknown()
                } else {
                    payment_required("session-1", "session")
                }
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        requests.store(0, Ordering::SeqCst);
        let provider = TestProvider {
            prepaid: true,
            ..TestProvider::default()
        };
        let events = ClientEvents::default();
        let (failed, _subscription) = failed_events(&events);
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, events)
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));

        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
        assert!(provider.paid().is_empty(), "{via:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "{via:?}");
        let failed = failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{via:?}");
        assert_eq!(failed[0].challenge.as_ref().unwrap().id, "prepaid-1");
        let Some(PaymentFailureReason::OutcomeUnknown { status, .. }) = &failed[0].reason else {
            panic!("{via:?}: {:?}", failed[0].reason);
        };
        assert_eq!(*status, Some(402), "{via:?}");
    }
}

#[tokio::test]
async fn prepaid_credentials_respect_request_preferences() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                StatusCode::OK.into_response()
            } else {
                payment_required("session-1", "session")
            }
        }),
    );
    let url = spawn_server(app).await;
    for via in BOTH {
        for warm in [false, true] {
            for (preference, allowed) in [
                ("tempo/session;q=0", false),
                ("tempo/charge", false),
                ("tempo/charge, tempo/session;q=0", false),
                ("tempo/session", true),
                ("tempo/*", true),
            ] {
                let provider = TestProvider {
                    prepaid: warm,
                    ..TestProvider::default()
                };
                let response = via
                    .send(
                        reqwest::Client::new()
                            .get(format!("{url}/paid"))
                            .header("Accept-Payment", preference),
                        &provider,
                        ClientEvents::default(),
                    )
                    .await;
                assert_eq!(
                    response.is_ok(),
                    allowed,
                    "{via:?} warm={warm} {preference}: {response:?}"
                );
                if let Ok(response) = response {
                    assert_eq!(response.status(), StatusCode::OK);
                }
                if !allowed {
                    assert!(provider.paid().is_empty());
                    assert_eq!(provider.abandoned.load(Ordering::SeqCst), u32::from(warm));
                }
            }
        }
    }
}

/// A cached Challenge for another realm is sent prepaid only to a caller
/// that pins that realm; any other caller pays a fresh Challenge instead.
#[tokio::test]
async fn prepaid_credentials_respect_the_callers_realm_pins() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                StatusCode::OK.into_response()
            } else {
                payment_required("session-1", "session")
            }
        }),
    );
    let url = spawn_server(app).await;
    for via in BOTH {
        for trusted_realm in [None, Some("realm.example")] {
            let provider = TestProvider {
                prepaid: true,
                prepaid_realm: Some("realm.example"),
                trusted_realm,
                ..TestProvider::default()
            };
            let response = via
                .send(
                    reqwest::Client::new().get(format!("{url}/paid")),
                    &provider,
                    ClientEvents::default(),
                )
                .await
                .unwrap_or_else(|err| panic!("{via:?} {trusted_realm:?}: {err}"));
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{via:?} {trusted_realm:?}"
            );
            // Had the unpinned caller sent the cached voucher, the server would
            // have accepted it without asking for the fresh Challenge.
            let fresh: &[&str] = if trusted_realm.is_some() {
                &[]
            } else {
                &["session-1"]
            };
            assert_eq!(provider.paid(), fresh, "{via:?} {trusted_realm:?}");
        }
    }
}

#[tokio::test]
async fn repeated_preferences_exclude_sessions_on_direct_responses() {
    let url = spawn_server(Router::new().route("/", get(|| async { StatusCode::OK }))).await;
    for via in BOTH {
        let provider = TestProvider {
            prepaid: true,
            ..TestProvider::default()
        };
        let _response = via
            .send(
                reqwest::Client::new()
                    .get(&url)
                    .header("Accept-Payment", "*/*")
                    .header("Accept-Payment", "tempo/session;q=0"),
                &provider,
                ClientEvents::default(),
            )
            .await
            .unwrap();
        assert_eq!(provider.abandoned.load(Ordering::SeqCst), 1);
        #[cfg(feature = "forward-proxy")]
        assert!(_response.extensions().get::<super::PaidStream>().is_none());
    }
}

#[tokio::test]
async fn excluded_prepaid_session_falls_back_to_allowed_charge() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                StatusCode::OK.into_response()
            } else {
                payment_required("charge-1", "charge")
            }
        }),
    );
    let url = spawn_server(app).await;
    for via in BOTH {
        let provider = TestProvider {
            prepaid: true,
            ..TestProvider::default()
        };
        let response = via
            .send(
                reqwest::Client::new()
                    .get(format!("{url}/paid"))
                    .header("Accept-Payment", "tempo/charge, tempo/session;q=0"),
                &provider,
                ClientEvents::default(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(provider.paid(), vec!["charge-1"]);
        assert_eq!(provider.abandoned.load(Ordering::SeqCst), 1);
    }
}

/// A hash credential's transfer is already on chain: a 402 answering it with
/// a new Challenge is not paid, as in mppx, and the error carries the
/// transaction hash to reconcile; a 402 without one is returned as is
/// (`unchallenged_402_after_payment_is_returned`).
#[tokio::test]
async fn refused_hash_credential_is_not_paid_again() {
    for via in BOTH {
        let calls = Arc::new(AtomicU32::new(0));
        let app = Router::new().route(
            "/paid",
            get({
                let calls = calls.clone();
                move || async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    payment_required(&format!("charge-{n}"), "charge")
                }
            }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();

        let events = ClientEvents::default();
        let failed = Arc::new(Mutex::new(Vec::new()));
        let _subscription = events.on(ClientEventKind::PaymentFailed, {
            let failed = failed.clone();
            move |event| {
                let ClientEvent::PaymentFailed(ctx) = event else {
                    unreachable!()
                };
                failed.lock().unwrap().push(ctx);
                async {}
            }
        });
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let error = via.send(request, &provider, events).await.unwrap_err();

        match error {
            HttpError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash }) => {
                assert_eq!(transaction_hash, "0xproof", "{via:?}");
            }
            other => panic!("{via:?}: {other}"),
        }
        assert_eq!(provider.paid(), ["charge-0"], "{via:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "{via:?}");
        calls.store(0, Ordering::SeqCst);
        let failed = failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{via:?}");
        assert_eq!(
            failed[0].challenge.as_ref().map(|c| c.id.as_str()),
            Some("charge-0"),
            "{via:?}"
        );
        match &failed[0].reason {
            Some(PaymentFailureReason::OutcomeUnknown {
                status,
                transaction_hash,
                ..
            }) => {
                assert_eq!(*status, Some(402), "{via:?}");
                assert_eq!(transaction_hash.as_deref(), Some("0xproof"), "{via:?}");
            }
            other => panic!("{via:?}: {other:?}"),
        }
    }
}

/// A hash credential the caller attached itself moved funds before the
/// server answered: a 402 with a new Challenge is not paid, as in mppx, and
/// the error carries the attached credential's transaction hash.
#[tokio::test]
async fn caller_attached_hash_credential_is_not_paid_again() {
    let challenge = PaymentChallenge::new(
        "attached",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap(),
    );
    let credential = PaymentCredential {
        challenge: challenge.to_echo(),
        payload: serde_json::json!({"type": "hash", "hash": "0xattached"}),
        source: None,
    };
    let header = crate::protocol::core::format_authorization(&credential).unwrap();
    for (name, prepaid, header) in [
        ("Authorization", false, header.clone()),
        ("Payment-Authorization", false, header.clone()),
        ("Authorization", true, header.clone()),
        ("Authorization", false, header.replacen(' ', "\t", 1)),
        ("Payment-Authorization", true, header.replacen(' ', "\t", 1)),
    ] {
        for via in BOTH {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let recorded = seen.clone();
            let app = Router::new().route(
                "/paid",
                get(move |headers: axum::http::HeaderMap| {
                    let value = headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    recorded.lock().unwrap().push(value);
                    async { payment_required("charge-0", "charge") }
                }),
            );
            let url = spawn_server(app).await;
            // A warm prepaid voucher never replaces the attached Credential.
            let provider = TestProvider {
                prepaid,
                ..Default::default()
            };
            let request = reqwest::Client::new()
                .get(format!("{url}/paid"))
                .header(name, header.as_str());
            let error = via
                .send(request, &provider, ClientEvents::default())
                .await
                .unwrap_err();
            match error {
                HttpError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash }) => {
                    assert_eq!(transaction_hash, "0xattached", "{name} {via:?}");
                }
                other => panic!("{name} {via:?}: {other}"),
            }
            assert!(provider.paid().is_empty(), "{name} {via:?}");
            assert_eq!(
                *seen.lock().unwrap(),
                std::slice::from_ref(&header),
                "{name} {via:?}"
            );
        }
    }
}

/// A payment-outcome-unknown 402, which offers no Challenge.
fn outcome_unknown() -> axum::response::Response {
    (
        StatusCode::PAYMENT_REQUIRED,
        [(axum::http::header::CONTENT_TYPE, "application/problem+json")],
        serde_json::json!({
            "type": "https://paymentauth.org/problems/payment-outcome-unknown",
            "title": "Payment Outcome Unknown",
            "status": 402,
        })
        .to_string(),
    )
        .into_response()
}

/// The `PaymentFailed` events `events` emits while the subscription lives.
fn failed_events(
    events: &ClientEvents,
) -> (
    Arc<Mutex<Vec<crate::client::PaymentFailedContext>>>,
    crate::client::ClientEventSubscription,
) {
    let failed = Arc::new(Mutex::new(Vec::new()));
    let subscription = events.on(ClientEventKind::PaymentFailed, {
        let failed = failed.clone();
        move |event| {
            let ClientEvent::PaymentFailed(ctx) = event else {
                unreachable!()
            };
            failed.lock().unwrap().push(ctx);
            async {}
        }
    });
    (failed, subscription)
}

/// As in mppx, payment-outcome-unknown answering a push payment offers no
/// Challenge, but the payment moved funds: it is not sent again, and the
/// error carries its transaction hash, as for a 402 that offers one
/// (`refused_hash_credential_is_not_paid_again`), including in the last
/// round. A 402 with a Receipt is still returned as is.
#[tokio::test]
async fn outcome_unknown_answering_a_push_payment_reports_its_hash() {
    let zone_hash = format!("0x{}", "ab".repeat(32));
    for (zone, hash) in [(false, "0xproof"), (true, zone_hash.as_str())] {
        for receipt in [false, true] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let app = Router::new().route(
                "/paid",
                get({
                    let seen = seen.clone();
                    move |request: Request<Body>| async move {
                        let paid = is_paid(&request);
                        seen.lock().unwrap().push(paid);
                        match (paid, receipt) {
                            (false, _) => payment_required("charge-1", "charge"),
                            (true, false) => outcome_unknown(),
                            (true, true) => (
                                StatusCode::PAYMENT_REQUIRED,
                                [("payment-receipt", "receipt")],
                                "settled",
                            )
                                .into_response(),
                        }
                    }
                }),
            );
            let url = spawn_server(app).await;
            for (via, max_retries) in BOTH
                .into_iter()
                .flat_map(|via| [(via, crate::client::DEFAULT_MAX_PAYMENT_RETRIES), (via, 1)])
            {
                seen.lock().unwrap().clear();
                let provider = TestProvider {
                    zone,
                    ..TestProvider::default()
                };
                let events = ClientEvents::default();
                let (failed, _subscription) = failed_events(&events);
                let request = reqwest::Client::new().get(format!("{url}/paid"));
                let result = via
                    .send_max_retries(request, &provider, events, max_retries)
                    .await;
                let via = (via, max_retries);

                assert_eq!(provider.paid(), ["charge-1"], "{zone} {via:?}");
                assert_eq!(*seen.lock().unwrap(), [false, true], "{zone} {via:?}");
                if receipt {
                    let response = result.unwrap_or_else(|err| panic!("{zone} {via:?}: {err}"));
                    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
                    assert_eq!(response.text().await.unwrap(), "settled");
                    continue;
                }
                match result {
                    Err(HttpError::Payment(MppError::PaymentOutcomeUnknown {
                        transaction_hash,
                    })) => assert_eq!(transaction_hash, hash, "{zone} {via:?}"),
                    other => panic!("{zone} {via:?}: {other:?}"),
                }
                let failed = failed.lock().unwrap().clone();
                assert_eq!(failed.len(), 1, "{zone} {via:?}");
                assert_eq!(
                    failed[0].challenge.as_ref().map(|c| c.id.as_str()),
                    Some("charge-1"),
                    "{zone} {via:?}"
                );
                match &failed[0].reason {
                    Some(PaymentFailureReason::OutcomeUnknown {
                        status, credential, ..
                    }) => {
                        assert_eq!(*status, Some(402), "{zone} {via:?}");
                        assert!(credential.starts_with("Payment "), "{zone} {via:?}");
                    }
                    other => panic!("{zone} {via:?}: {other:?}"),
                }
            }
        }
    }
}

/// payment-outcome-unknown answering a push payment the caller attached
/// offers no Challenge either: as in mppx, the error carries the attached
/// credential's transaction hash
/// (`caller_attached_hash_credential_is_not_paid_again`).
#[tokio::test]
async fn outcome_unknown_answering_a_caller_attached_push_payment_reports_its_hash() {
    let challenge = PaymentChallenge::new(
        "attached",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap(),
    );
    let header = crate::protocol::core::format_authorization(&PaymentCredential {
        challenge: challenge.to_echo(),
        payload: serde_json::json!({"type": "hash", "hash": "0xattached"}),
        source: None,
    })
    .unwrap();
    let requests = Arc::new(AtomicU32::new(0));
    let app = Router::new().route(
        "/paid",
        get({
            let requests = requests.clone();
            move || async move {
                requests.fetch_add(1, Ordering::SeqCst);
                outcome_unknown()
            }
        }),
    );
    let url = spawn_server(app).await;
    for via in BOTH {
        requests.store(0, Ordering::SeqCst);
        let provider = TestProvider::default();
        let events = ClientEvents::default();
        let (failed, _subscription) = failed_events(&events);
        let request = reqwest::Client::new()
            .get(format!("{url}/paid"))
            .header("Authorization", header.as_str());
        match via.send(request, &provider, events).await {
            Err(HttpError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash })) => {
                assert_eq!(transaction_hash, "0xattached", "{via:?}");
            }
            other => panic!("{via:?}: {other:?}"),
        }
        assert!(provider.paid().is_empty(), "{via:?}");
        assert_eq!(requests.load(Ordering::SeqCst), 1, "{via:?}");
        let failed = failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{via:?}");
        assert_eq!(
            failed[0].challenge.as_ref().map(|c| c.id.as_str()),
            Some("attached"),
            "{via:?}"
        );
        match &failed[0].reason {
            Some(PaymentFailureReason::OutcomeUnknown {
                status,
                credential,
                transaction_hash,
            }) => {
                assert_eq!(*status, Some(402), "{via:?}");
                assert_eq!(credential, &header, "{via:?}");
                assert_eq!(transaction_hash.as_deref(), Some("0xattached"), "{via:?}");
            }
            other => panic!("{via:?}: {other:?}"),
        }
    }
}

/// The 402 answering a Credential the caller attached is never paid, so an
/// offer that binds another body does not hide that payment's outcome.
#[tokio::test]
async fn caller_attached_credential_is_reported_when_the_offer_binds_another_body() {
    let challenge = PaymentChallenge::new(
        "attached",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap(),
    );
    let attached = |payload: serde_json::Value| {
        crate::protocol::core::format_authorization(&PaymentCredential {
            challenge: challenge.to_echo(),
            payload,
            source: None,
        })
        .unwrap()
    };
    let hash = attached(serde_json::json!({"type": "hash", "hash": "0xattached"}));
    let transaction = attached(serde_json::json!({"type": "transaction", "signature": "0x01"}));
    let app = Router::new().route(
        "/paid",
        axum::routing::any(|| async {
            let mut response = StatusCode::PAYMENT_REQUIRED.into_response();
            let digest = crate::body_digest::compute(b"another body");
            response.headers_mut().insert(
                WWW_AUTHENTICATE,
                www_authenticate_with_digest("other", Some(digest))
                    .parse()
                    .unwrap(),
            );
            response
        }),
    );
    let url = spawn_server(app).await;
    for via in BOTH {
        let provider = TestProvider::default();
        let send = |method: reqwest::Method, header: &str| {
            let request = reqwest::Client::new()
                .request(method, format!("{url}/paid"))
                .header("Authorization", header);
            via.send(request, &provider, ClientEvents::default())
        };
        match send(reqwest::Method::POST, &hash).await {
            Err(HttpError::Payment(MppError::PaymentOutcomeUnknown { transaction_hash })) => {
                assert_eq!(transaction_hash, "0xattached", "{via:?}");
            }
            other => panic!("{via:?}: {other:?}"),
        }
        let unreadable = send(reqwest::Method::POST, "Payment !!!not-a-credential!!!").await;
        assert_eq!(unreadable.unwrap().status(), 402, "{via:?}");
        let head = send(reqwest::Method::HEAD, &transaction).await;
        assert_eq!(head.unwrap().status(), 402, "{via:?}");
        assert!(provider.paid().is_empty(), "{via:?}");
    }
}

/// A Payment credential the caller attached that can't be read (too large,
/// or not decodable) may carry a payment already made: as in mppx, the 402
/// answering it is returned unpaid.
#[tokio::test]
async fn caller_attached_unreadable_credential_is_not_paid_again() {
    let too_large = format!("Payment {}", "A".repeat(70 * 1024));
    for value in [too_large.as_str(), "Payment !!!not-a-credential!!!"] {
        for (name, prepaid) in [
            ("Authorization", false),
            ("Payment-Authorization", false),
            ("Authorization", true),
        ] {
            for via in BOTH {
                let seen = Arc::new(Mutex::new(0usize));
                let recorded = seen.clone();
                let app = Router::new().route(
                    "/paid",
                    get(move || {
                        *recorded.lock().unwrap() += 1;
                        async { payment_required("charge-0", "charge") }
                    }),
                );
                let url = spawn_server(app).await;
                let provider = TestProvider {
                    prepaid,
                    ..Default::default()
                };
                let request = reqwest::Client::new()
                    .get(format!("{url}/paid"))
                    .header(name, value);
                let response = via
                    .send(request, &provider, ClientEvents::default())
                    .await
                    .unwrap();
                assert_eq!(response.status(), 402, "{name} {via:?}");
                assert!(provider.paid().is_empty(), "{name} {via:?}");
                assert_eq!(*seen.lock().unwrap(), 1, "{name} {via:?}");
            }
        }
    }
}

#[test]
fn credential_in_a_field_the_server_skips_counts_as_unreadable() {
    let challenge = PaymentChallenge::new(
        "attached",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap(),
    );
    let credential = PaymentCredential {
        challenge: challenge.to_echo(),
        payload: serde_json::json!({"type": "hash", "hash": "0xattached"}),
        source: None,
    };
    let header = crate::protocol::core::format_authorization(&credential).unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("authorization", header.parse().unwrap());
    assert!(!super::attached_unreadable_credential(&headers));
    // With another scheme's token, the field is over the limit, though the
    // Credential alone is not.
    let joined = format!("Bearer {}, {header}", "a".repeat(70 * 1024));
    headers.insert("authorization", joined.parse().unwrap());
    assert!(super::attached_unreadable_credential(&headers));
    // A byte other than visible ASCII elsewhere in the field.
    let bytes = format!("Bearer caf\u{e9}, {header}").into_bytes();
    headers.insert(
        "authorization",
        reqwest::header::HeaderValue::from_bytes(&bytes).unwrap(),
    );
    assert!(super::attached_unreadable_credential(&headers));
}

#[test]
fn payment_schemes_skips_quoted_commas_and_auth_params() {
    assert_eq!(
        super::payment_schemes(r#"Bearer a, Basic realm="x, Payment y", Payment = z, Payment t"#),
        ["Payment t"]
    );
    assert_eq!(
        super::payment_schemes(&format!("Payment {}", "A".repeat(70 * 1024))).len(),
        1
    );
}

#[test]
fn session_receipt_spending_is_bounded_by_the_sent_voucher() {
    let challenge = PaymentChallenge::new(
        "test",
        "api.example.com",
        "tempo",
        "session",
        Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
    );
    let credential = PaymentCredential {
        challenge: challenge.to_echo(),
        payload: serde_json::json!({"channelId": "channel", "cumulativeAmount": "1000"}),
        source: None,
    };
    for (spent, accepted, valid) in [
        ("500", "1000", true),
        ("1001", "1001", false),
        ("500", "1001", false),
        ("500", "499", false),
        ("invalid", "1000", false),
    ] {
        let mut receipt = crate::protocol::core::Receipt::success("tempo", "channel");
        receipt
            .extensions
            .insert("spent".into(), serde_json::json!(spent));
        receipt
            .extensions
            .insert("acceptedCumulative".into(), serde_json::json!(accepted));
        assert_eq!(
            super::session_receipt_within_authorization(&receipt, &credential),
            valid
        );
    }
}

/// Refuses every paid attempt before it leaves, as an identity prover can.
struct RefusesPaid {
    client: reqwest::Client,
    unsent: bool,
}

impl Exchange for RefusesPaid {
    type Error = HttpError;

    fn unsent(&self) -> bool {
        self.unsent
    }

    async fn send(&mut self, request: reqwest::Request) -> Result<reqwest::Response, HttpError> {
        self.unsent = request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION);
        if self.unsent {
            return Err(HttpError::Payment(MppError::InvalidConfig(
                "refused".into(),
            )));
        }
        self.client
            .execute(request)
            .await
            .map_err(HttpError::request)
    }
}

/// An unsent voucher is released, but an unsent hash Credential's transfer is
/// already on chain: it is kept and reported with an unknown outcome.
#[tokio::test]
async fn unsent_paid_attempt_releases_only_unsettled_credentials() {
    for intent in ["session", "charge"] {
        let app = Router::new().route(
            "/paid",
            get(move || async move { payment_required("challenge-1", intent) }),
        );
        let url = spawn_server(app).await;
        let provider = TestProvider::default();
        let events = ClientEvents::default();
        let failed = Arc::new(Mutex::new(Vec::new()));
        let _subscription = events.on(ClientEventKind::PaymentFailed, {
            let failed = failed.clone();
            move |event| {
                let ClientEvent::PaymentFailed(ctx) = event else {
                    unreachable!()
                };
                failed.lock().unwrap().push(ctx);
                async {}
            }
        });
        let client = reqwest::Client::new();
        let request = client.get(format!("{url}/paid")).build().unwrap();
        let mut exchange = RefusesPaid {
            client,
            unsent: false,
        };

        let result = send_with_exchange(
            &mut exchange,
            request,
            &provider,
            &AcceptPaymentPolicy::Always,
            &events,
            1,
        )
        .await;

        assert!(result.is_err(), "{intent}");
        assert_eq!(provider.paid(), ["challenge-1"], "{intent}");
        let settled = intent == "charge";
        assert_eq!(
            provider.rolled_back.load(Ordering::SeqCst),
            u32::from(!settled),
            "{intent}"
        );
        let failed = failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{intent}");
        match &failed[0].reason {
            Some(PaymentFailureReason::OutcomeUnknown {
                transaction_hash, ..
            }) => {
                assert!(settled, "{intent}");
                assert_eq!(transaction_hash.as_deref(), Some("0xproof"));
            }
            None => assert!(!settled, "{intent}"),
            other => panic!("{intent}: {other:?}"),
        }
    }
}

/// An unsent Zone Credential's withdrawal is already on chain too: it is kept
/// and reported with an unknown outcome, so a retry does not withdraw again.
#[tokio::test]
async fn unsent_zone_credential_is_not_released() {
    let app = Router::new().route(
        "/paid",
        get(|| async { payment_required("challenge-1", "charge") }),
    );
    let url = spawn_server(app).await;
    let provider = TestProvider {
        zone: true,
        ..Default::default()
    };
    let events = ClientEvents::default();
    let failed = Arc::new(Mutex::new(Vec::new()));
    let _subscription = events.on(ClientEventKind::PaymentFailed, {
        let failed = failed.clone();
        move |event| {
            let ClientEvent::PaymentFailed(ctx) = event else {
                unreachable!()
            };
            failed.lock().unwrap().push(ctx);
            async {}
        }
    });
    let client = reqwest::Client::new();
    let request = client.get(format!("{url}/paid")).build().unwrap();
    let mut exchange = RefusesPaid {
        client,
        unsent: false,
    };

    let result = send_with_exchange(
        &mut exchange,
        request,
        &provider,
        &AcceptPaymentPolicy::Always,
        &events,
        1,
    )
    .await;

    assert!(result.is_err());
    assert_eq!(provider.paid(), ["challenge-1"]);
    assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0);
    let failed = failed.lock().unwrap().clone();
    assert_eq!(failed.len(), 1);
    match &failed[0].reason {
        Some(PaymentFailureReason::OutcomeUnknown {
            transaction_hash, ..
        }) => assert_eq!(transaction_hash, &None),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn settling_zone_withdrawal_is_resumed_for_the_same_challenge() {
    let challenged = Arc::new(AtomicU32::new(0));
    let app = Router::new().route(
        "/paid",
        get({
            let challenged = challenged.clone();
            move |request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    challenged.fetch_add(1, Ordering::SeqCst);
                    payment_required("charge-1", "charge")
                }
            }
        }),
    );
    let url = spawn_server(app).await;

    for via in BOTH {
        challenged.store(0, Ordering::SeqCst);
        // Settles on the third attempt, within the retry limit, without
        // asking the server for a new challenge.
        let provider = TestProvider {
            settling: Arc::new(AtomicU32::new(2)),
            ..Default::default()
        };
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let response = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_or_else(|err| panic!("{via:?}: {err}"));
        assert_eq!(response.status(), StatusCode::OK, "{via:?}");
        assert_eq!(provider.paid(), ["charge-1"; 3], "{via:?}");
        assert_eq!(challenged.load(Ordering::SeqCst), 1, "{via:?}");

        // Past the limit, the error is returned.
        challenged.store(0, Ordering::SeqCst);
        let provider = TestProvider {
            settling: Arc::new(AtomicU32::new(10)),
            ..Default::default()
        };
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let error = via
            .send(request, &provider, ClientEvents::default())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("has not settled"),
            "{via:?}: {error}"
        );
        assert_eq!(provider.paid(), ["charge-1"; 3], "{via:?}");
        assert_eq!(challenged.load(Ordering::SeqCst), 1, "{via:?}");
    }
}

/// A zero-amount Tempo proof refused with a `credit_insufficient` 402 that
/// offers only the real charge starts a new challenge round, as mppx's client
/// does. These use the real [`TempoProvider`](crate::client::TempoProvider) to
/// sign proofs and apply its spending policy.
#[cfg(feature = "tempo")]
mod new_challenge_rounds {
    use axum::http::header::CONTENT_TYPE;
    use axum::routing::any;

    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::client::{TempoProvider, DEFAULT_MAX_PAYMENT_RETRIES};
    use crate::protocol::core::parse_authorization;

    const CURRENCY: &str = "0x20c0000000000000000000000000000000000000";
    const RECIPIENT: &str = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2";
    const CHAIN_ID: u64 = 42431;
    const REALM: &str = "127.0.0.1";

    /// Signs zero-amount proofs with a real `TempoProvider` and its policy,
    /// and pays any other charge with a pull-mode transaction credential (no
    /// RPC), recording every challenge it creates a credential for.
    #[derive(Clone)]
    struct CreditProvider {
        tempo: TempoProvider,
        paid: Arc<Mutex<Vec<String>>>,
        /// Pays charges with a hash credential, settled on chain, instead.
        hash: bool,
        /// Preparation replaces the ID of a Challenge `charge-1` with this one.
        prepared_id: Option<&'static str>,
        /// Also pays Stripe charges, preferring a Tempo offer.
        stripe: bool,
        commits: Arc<AtomicUsize>,
        rollbacks: Arc<AtomicUsize>,
    }

    impl CreditProvider {
        /// Charges are capped at 10000 base units of `CURRENCY`.
        fn new() -> Self {
            let signer = alloy::signers::local::PrivateKeySigner::random();
            let tempo = TempoProvider::new(signer, "https://rpc.example.com")
                .unwrap()
                .with_expected_chain_id(CHAIN_ID)
                .with_currencies([CURRENCY])
                .with_max_atomic_amount(alloy::primitives::U256::from(10_000));
            Self {
                tempo,
                paid: Arc::default(),
                hash: false,
                prepared_id: None,
                stripe: false,
                commits: Arc::default(),
                rollbacks: Arc::default(),
            }
        }

        fn paid(&self) -> Vec<String> {
            self.paid.lock().unwrap().clone()
        }

        fn settled(&self) -> (usize, usize) {
            (
                self.commits.load(Ordering::SeqCst),
                self.rollbacks.load(Ordering::SeqCst),
            )
        }
    }

    impl PaymentProvider for CreditProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            self.tempo.supports(method, intent)
                || (self.stripe && method == "stripe" && intent == "charge")
        }

        fn select_challenge<'a>(
            &self,
            challenges: &[&'a PaymentChallenge],
        ) -> Option<&'a PaymentChallenge> {
            self.tempo.select_challenge(challenges).or_else(|| {
                challenges
                    .iter()
                    .copied()
                    .find(|challenge| self.stripe && challenge.method.as_str() == "stripe")
            })
        }

        fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
            self.tempo.trusted_tempo_proof_realm(url)
        }

        fn accept_payment_header(&self) -> Option<String> {
            // No preference, so a Stripe offer is never ranked out.
            (!self.stripe)
                .then(|| self.tempo.accept_payment_header())
                .flatten()
        }

        async fn prepare_http_payment_challenge(
            &self,
            challenge: &PaymentChallenge,
            _context: PaymentContext,
        ) -> Result<Option<PaymentChallenge>, MppError> {
            let mut challenge = challenge.clone();
            if let Some(id) = self.prepared_id.filter(|_| challenge.id == "charge-1") {
                challenge.id = id.to_owned();
            }
            Ok(Some(challenge))
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.paid.lock().unwrap().push(challenge.id.clone());
            if challenge.method.as_str() == "stripe" {
                return Ok(PaymentCredential::new(
                    challenge.to_echo(),
                    serde_json::json!({"spt": "spt_test"}),
                ));
            }
            let request: crate::protocol::intents::ChargeRequest = challenge.request.decode()?;
            if request.amount == "0" {
                return self.tempo.pay(challenge).await;
            }
            let payload = if self.hash {
                PaymentPayload::hash("0xsettled")
            } else {
                PaymentPayload::transaction("0x76signed")
            };
            Ok(PaymentCredential::new(challenge.to_echo(), payload))
        }

        async fn commit_payment(
            &self,
            _: &PaymentChallenge,
            _: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn rollback_payment(
            &self,
            _: &PaymentChallenge,
            _: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn charge_in(id: &str, realm: &str, amount: &str) -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({
            "amount": amount,
            "currency": CURRENCY,
            "recipient": RECIPIENT,
            "methodDetails": { "chainId": CHAIN_ID }
        }))
        .unwrap();
        PaymentChallenge::new(id, realm, "tempo", "charge", request)
    }

    fn charge(id: &str, amount: &str) -> PaymentChallenge {
        charge_in(id, REALM, amount)
    }

    /// The server's offer before payment: a zero-amount proof, then the real charge.
    fn proof_then_charge() -> axum::response::Response {
        challenged(&[charge("proof-1", "0"), charge("charge-1", "10000")], None)
    }

    fn challenged(
        challenges: &[PaymentChallenge],
        reason: Option<&str>,
    ) -> axum::response::Response {
        let body = reason.map_or_else(String::new, |reason| {
            serde_json::json!({
                "type": format!("https://paymentauth.org/problems/{reason}"),
                "title": "Payment Required",
                "status": 402,
            })
            .to_string()
        });
        let mut response = (
            StatusCode::PAYMENT_REQUIRED,
            [(CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        for challenge in challenges {
            response.headers_mut().append(
                WWW_AUTHENTICATE,
                format_www_authenticate(challenge).unwrap().parse().unwrap(),
            );
        }
        response
    }

    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        body: String,
        marker: Option<String>,
        credential: Option<PaymentCredential>,
    }

    /// Serves `respond` for every request, recording each one.
    async fn spawn_credit_server<F>(respond: F) -> (String, Arc<Mutex<Vec<Seen>>>)
    where
        F: Fn(Option<&PaymentCredential>) -> axum::response::Response
            + Clone
            + Send
            + Sync
            + 'static,
    {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().route(
            "/paid",
            any({
                let seen = seen.clone();
                move |request: Request<Body>| async move {
                    let (parts, body) = request.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    let credential = parts
                        .headers
                        .get("authorization")
                        .map(|value| parse_authorization(value.to_str().unwrap()).unwrap());
                    let response = respond(credential.as_ref());
                    seen.lock().unwrap().push(Seen {
                        method: parts.method.to_string(),
                        body: String::from_utf8(body.to_vec()).unwrap(),
                        marker: parts
                            .headers
                            .get("x-marker")
                            .map(|value| value.to_str().unwrap().to_owned()),
                        credential,
                    });
                    response
                }
            }),
        );
        (spawn_server(app).await, seen)
    }

    fn paid_id(credential: Option<&PaymentCredential>) -> Option<String> {
        credential.map(|credential| credential.challenge.id.clone())
    }

    fn credential_ids(seen: &Mutex<Vec<Seen>>) -> Vec<String> {
        seen.lock()
            .unwrap()
            .iter()
            .filter_map(|seen| paid_id(seen.credential.as_ref()))
            .collect()
    }

    async fn send(
        via: Via,
        request: reqwest::RequestBuilder,
        provider: &CreditProvider,
    ) -> Result<reqwest::Response, HttpError> {
        match via {
            Via::Fetch => {
                request
                    .send_with_payment_options(
                        provider,
                        &AcceptPaymentPolicy::Always,
                        ClientEvents::default(),
                    )
                    .await
            }
            Via::Middleware => {
                let (client, request) = request.build_split();
                ClientBuilder::new(client.clone())
                    .with(
                        PaymentMiddleware::new(provider.clone())
                            .with_accept_payment_policy(AcceptPaymentPolicy::Always),
                    )
                    .build()
                    .execute(request.unwrap())
                    .await
                    .map_err(|err| match err {
                        reqwest_middleware::Error::Middleware(err) => err.downcast().unwrap(),
                        reqwest_middleware::Error::Reqwest(err) => HttpError::Request(err),
                    })
            }
        }
    }

    async fn get(
        via: Via,
        url: &str,
        provider: &CreditProvider,
    ) -> Result<reqwest::Response, HttpError> {
        send(
            via,
            reqwest::Client::new().get(format!("{url}/paid")),
            provider,
        )
        .await
    }

    #[tokio::test]
    async fn refused_proof_then_real_charge_is_paid() {
        let (url, seen) = spawn_credit_server(|credential| match paid_id(credential).as_deref() {
            None => proof_then_charge(),
            Some("proof-1") => {
                challenged(&[charge("charge-2", "10000")], Some("credit_insufficient"))
            }
            Some("charge-2") => (StatusCode::OK, "paid").into_response(),
            Some(other) => panic!("unexpected credential for {other}"),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let request = reqwest::Client::new()
                .post(format!("{url}/paid"))
                .header("x-marker", "kept")
                .body("request-body");
            let response = send(via, request, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(response.text().await.unwrap(), "paid", "{via:?}");
            assert_eq!(provider.paid(), ["proof-1", "charge-2"], "{via:?}");
            let seen = seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 3, "{via:?}");
            // Exactly two credentials: the proof, then the new real charge.
            let credentials: Vec<_> = seen.iter().filter_map(|s| s.credential.clone()).collect();
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0].challenge.id, "proof-1", "{via:?}");
            assert!(
                credentials[0].charge_payload().unwrap().is_proof(),
                "{via:?}"
            );
            assert_eq!(credentials[1].challenge.id, "charge-2", "{via:?}");
            assert!(
                !credentials[1].charge_payload().unwrap().is_proof(),
                "{via:?}"
            );
            // Every retry repeats the original method, body and headers.
            for request in &seen {
                assert_eq!(request.method, "POST", "{via:?}");
                assert_eq!(request.body, "request-body", "{via:?}");
                assert_eq!(request.marker.as_deref(), Some("kept"), "{via:?}");
            }
        }
    }

    #[tokio::test]
    async fn accepted_proof_never_pays_the_real_charge() {
        let (url, seen) = spawn_credit_server(|credential| match paid_id(credential).as_deref() {
            None => proof_then_charge(),
            Some("proof-1") => (StatusCode::OK, "credit").into_response(),
            Some(other) => panic!("unexpected credential for {other}"),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["proof-1"], "{via:?}");
            assert_eq!(credential_ids(&seen), ["proof-1"], "{via:?}");
        }
    }

    /// Every Credential sent, as JSON so resent ones compare equal.
    fn credentials(seen: &Mutex<Vec<Seen>>) -> Vec<serde_json::Value> {
        seen.lock()
            .unwrap()
            .iter()
            .filter_map(|seen| seen.credential.as_ref())
            .map(|credential| serde_json::to_value(credential).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn reoffered_challenge_resends_the_same_credential() {
        for reoffered in [charge("proof-1", "0"), charge("charge-1", "10000")] {
            let id = reoffered.id.clone();
            let (url, seen) = spawn_credit_server(move |credential| match credential {
                None => challenged(std::slice::from_ref(&reoffered), None),
                // The same Challenge is identified by its id, not by display
                // fields such as its description.
                Some(_) => challenged(
                    &[reoffered.clone().with_description("try again")],
                    Some("verification-failed"),
                ),
            })
            .await;

            for via in BOTH {
                seen.lock().unwrap().clear();
                let provider = CreditProvider::new();
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                // The last 402 is the final answer.
                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                // Signed once, then that Credential resent each round, at most
                // DEFAULT_MAX_PAYMENT_RETRIES times in all.
                assert_eq!(provider.paid(), std::slice::from_ref(&id), "{via:?}");
                let credentials = credentials(&seen);
                assert_eq!(credentials.len(), DEFAULT_MAX_PAYMENT_RETRIES, "{via:?}");
                assert!(
                    credentials.iter().all(|sent| *sent == credentials[0]),
                    "{via:?}"
                );
                assert_eq!(
                    seen.lock().unwrap().len(),
                    DEFAULT_MAX_PAYMENT_RETRIES + 1,
                    "{via:?}"
                );
                assert_eq!(provider.settled(), (0, 1), "{via:?}");
            }
        }
    }

    #[tokio::test]
    async fn resent_credential_accepted_is_committed_once() {
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match credential {
                None => challenged(&[charge("charge-1", "10000")], None),
                Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                    challenged(&[charge("charge-1", "10000")], Some("verification-failed"))
                }
                Some(_) => (StatusCode::OK, "paid").into_response(),
            }
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
        }
    }

    #[tokio::test]
    async fn settled_hash_credential_is_not_resent_or_paid_again() {
        let (url, seen) = spawn_credit_server(|credential| match credential {
            None => challenged(&[charge("charge-1", "10000")], None),
            Some(_) => challenged(&[charge("charge-1", "10000")], Some("verification-failed")),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider {
                hash: true,
                ..CreditProvider::new()
            };
            // As in mppx, the push payment's hash comes back to reconcile.
            let error = get(via, &url, &provider).await.unwrap_err();

            assert!(
                matches!(
                    error,
                    HttpError::Payment(MppError::PaymentOutcomeUnknown { .. })
                ),
                "{via:?}: {error}"
            );
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(credentials(&seen).len(), 1, "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
        }
    }

    async fn head(
        via: Via,
        url: &str,
        authorization: Option<&str>,
        provider: &CreditProvider,
    ) -> Result<reqwest::Response, HttpError> {
        let mut request = reqwest::Client::new().head(format!("{url}/paid"));
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        send(via, request, provider).await
    }

    #[tokio::test]
    async fn paid_head_retry_does_not_pay_a_new_challenge() {
        // A HEAD response has no body, so a replay cannot say invalid-challenge.
        let (url, seen) = spawn_credit_server(|credential| match paid_id(credential).as_deref() {
            None => challenged(&[charge("charge-1", "100")], None),
            Some("charge-1") => challenged(&[charge("charge-2", "100")], None),
            Some(other) => panic!("unexpected credential for {other}"),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = head(via, &url, None, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
            assert!(
                seen.lock()
                    .unwrap()
                    .iter()
                    .all(|seen| seen.method == "HEAD"),
                "{via:?}"
            );
            // Its payment may still settle: the provider state is kept.
            assert_eq!(provider.settled(), (0, 0), "{via:?}");
        }
    }

    #[tokio::test]
    async fn paid_head_retry_resends_the_credential_for_the_same_challenge() {
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match credential {
                None => challenged(&[charge("charge-1", "100")], None),
                Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                    challenged(&[charge("charge-1", "100")], None)
                }
                Some(_) => (StatusCode::OK, "").into_response(),
            }
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = CreditProvider::new();
            let response = head(via, &url, None, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
        }
    }

    #[tokio::test]
    async fn retry_resends_the_credential_for_a_prepared_challenge_offered_again() {
        // Preparation gave the Challenge a new ID: the Credential answers that
        // one, so the same Credential is resent when it is offered again.
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match paid_id(credential).as_deref() {
                None => challenged(&[charge("charge-1", "100")], None),
                Some("charge-2") if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                    challenged(&[charge("charge-2", "100")], None)
                }
                Some("charge-2") => (StatusCode::OK, "").into_response(),
                Some(other) => panic!("unexpected credential for {other}"),
            }
        })
        .await;

        for head_request in [false, true] {
            for via in BOTH {
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
                let provider = CreditProvider {
                    prepared_id: Some("charge-2"),
                    ..CreditProvider::new()
                };
                let response = if head_request {
                    head(via, &url, None, &provider).await
                } else {
                    get(via, &url, &provider).await
                }
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::OK, "{via:?}");
                assert_eq!(provider.paid(), ["charge-2"], "{via:?}");
                let credentials = credentials(&seen);
                assert_eq!(credentials.len(), 2, "{via:?}");
                assert_eq!(credentials[0], credentials[1], "{via:?}");
                assert_eq!(provider.settled(), (1, 0), "{via:?}");
            }
        }
    }

    #[tokio::test]
    async fn paid_head_retry_after_a_receipt_does_not_pay_again() {
        // The attempt settled on its receipt, so even the same Challenge is
        // not answered with a new Credential.
        let (url, seen) = spawn_credit_server(|credential| {
            let mut response = challenged(&[charge("charge-1", "100")], None);
            if credential.is_some() {
                response
                    .headers_mut()
                    .insert("payment-receipt", "receipt".parse().unwrap());
            }
            response
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = head(via, &url, None, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
        }
    }

    #[tokio::test]
    async fn head_with_a_caller_credential_does_not_pay() {
        let attached = PaymentCredential::new(
            charge("earlier", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        let (url, seen) =
            spawn_credit_server(|_| challenged(&[charge("charge-1", "100")], None)).await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = head(via, &url, Some(&authorization), &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert!(provider.paid().is_empty(), "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 1, "{via:?}");
        }
    }

    #[tokio::test]
    async fn earlier_refused_challenge_offered_again_is_a_new_attempt() {
        // Only the Challenge just answered is resent: A, then B, then A again
        // gets a new Credential for A.
        let (url, seen) = spawn_credit_server(|credential| match paid_id(credential).as_deref() {
            None => challenged(&[charge("charge-a", "100")], None),
            Some("charge-a") => {
                challenged(&[charge("charge-b", "100")], Some("verification-failed"))
            }
            Some("charge-b") => {
                challenged(&[charge("charge-a", "100")], Some("verification-failed"))
            }
            Some(other) => panic!("unexpected credential for {other}"),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(
                provider.paid(),
                ["charge-a", "charge-b", "charge-a"],
                "{via:?}"
            );
            assert_eq!(
                credential_ids(&seen),
                ["charge-a", "charge-b", "charge-a"],
                "{via:?}"
            );
        }
    }

    #[tokio::test]
    async fn refusal_without_payable_challenge_is_final() {
        let stripe = PaymentChallenge::new(
            "stripe-1",
            REALM,
            "stripe",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({"amount": "100"})).unwrap(),
        );
        for offers in [vec![], vec![stripe]] {
            let (url, seen) = spawn_credit_server(move |credential| match credential {
                None => proof_then_charge(),
                Some(_) => challenged(&offers, Some("credit_insufficient")),
            })
            .await;

            for via in BOTH {
                seen.lock().unwrap().clear();
                let provider = CreditProvider::new();
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                assert_eq!(provider.paid(), ["proof-1"], "{via:?}");
                assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
            }
        }
    }

    #[tokio::test]
    async fn endless_new_challenges_stop_at_the_retry_limit() {
        let (url, seen) = spawn_credit_server(|credential| {
            let next = match paid_id(credential) {
                None => 0,
                Some(id) => id.trim_start_matches("charge-").parse::<u32>().unwrap() + 1,
            };
            challenged(
                &[charge(&format!("charge-{next}"), "100")],
                Some("credit_insufficient"),
            )
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            let expected: Vec<_> = (0..DEFAULT_MAX_PAYMENT_RETRIES)
                .map(|n| format!("charge-{n}"))
                .collect();
            assert_eq!(provider.paid(), expected, "{via:?}");
            assert_eq!(credential_ids(&seen), expected, "{via:?}");
            assert_eq!(
                seen.lock().unwrap().len(),
                DEFAULT_MAX_PAYMENT_RETRIES + 1,
                "{via:?}"
            );
        }
    }

    #[tokio::test]
    async fn new_round_challenge_over_the_spending_cap_is_not_paid() {
        let (url, seen) = spawn_credit_server(|credential| match credential {
            None => proof_then_charge(),
            Some(_) => challenged(&[charge("charge-2", "20000")], Some("credit_insufficient")),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(provider.paid(), ["proof-1"], "{via:?}");
            assert_eq!(credential_ids(&seen), ["proof-1"], "{via:?}");
            // The refused proof is rolled back once; nothing is committed.
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    #[tokio::test]
    async fn new_round_proof_for_another_realm_is_not_signed() {
        let (url, seen) = spawn_credit_server(|credential| match credential {
            None => proof_then_charge(),
            Some(_) => challenged(
                &[charge_in("proof-2", "other.example.com", "0")],
                Some("credit_insufficient"),
            ),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let result = get(via, &url, &provider).await;

            assert!(
                result.is_err() || result.unwrap().status() == StatusCode::PAYMENT_REQUIRED,
                "{via:?}"
            );
            assert_eq!(provider.paid(), ["proof-1"], "{via:?}");
            assert_eq!(credential_ids(&seen), ["proof-1"], "{via:?}");
            // The refused proof is rolled back once; nothing is committed.
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    #[tokio::test]
    async fn expired_new_round_challenge_is_not_paid() {
        let (url, seen) = spawn_credit_server(|credential| match credential {
            None => proof_then_charge(),
            Some(_) => {
                let mut expired = charge("charge-2", "10000");
                expired.expires = Some("2020-01-01T00:00:00Z".to_owned());
                challenged(&[expired], Some("credit_insufficient"))
            }
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let result = get(via, &url, &provider).await;

            assert!(
                result.is_err() || result.unwrap().status() == StatusCode::PAYMENT_REQUIRED,
                "{via:?}"
            );
            assert_eq!(provider.paid(), ["proof-1"], "{via:?}");
            assert_eq!(credential_ids(&seen), ["proof-1"], "{via:?}");
            // The refused proof is rolled back once; nothing is committed.
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    /// Holds one payment lock from `pay` until the payment is settled or
    /// released, as `TempoSessionProvider` holds its payment lease until the
    /// server's answer is reconciled. Leases are keyed by Credential, so
    /// settling a replaced Credential leaves its replacement's lease held.
    #[derive(Clone, Default)]
    struct LeasingProvider {
        lock: Arc<tokio::sync::Mutex<()>>,
        leases: Arc<Mutex<HashMap<String, tokio::sync::OwnedMutexGuard<()>>>>,
        paid: Arc<Mutex<Vec<String>>>,
        commits: Arc<AtomicUsize>,
        rollbacks: Arc<AtomicUsize>,
        /// Credentials (by signature) whose rollback fails after releasing
        /// their lease.
        failing_rollbacks: Arc<Mutex<Vec<String>>>,
    }

    impl LeasingProvider {
        fn paid(&self) -> Vec<String> {
            self.paid.lock().unwrap().clone()
        }

        fn settled(&self) -> (usize, usize) {
            (
                self.commits.load(Ordering::SeqCst),
                self.rollbacks.load(Ordering::SeqCst),
            )
        }

        fn leases(&self) -> usize {
            self.leases.lock().unwrap().len()
        }

        /// Whether the Credential signed `signature` holds its lease.
        fn holds(&self, signature: &str) -> bool {
            self.leases.lock().unwrap().contains_key(signature)
        }
    }

    impl PaymentProvider for LeasingProvider {
        fn supports(&self, method: &str, _intent: &str) -> bool {
            method == "tempo"
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            let lease = self.lock.clone().lock_owned().await;
            let count = {
                let mut paid = self.paid.lock().unwrap();
                paid.push(challenge.id.clone());
                paid.len()
            };
            let signature = format!("0x76{count:02}");
            self.leases.lock().unwrap().insert(signature.clone(), lease);
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::transaction(signature),
            ))
        }

        async fn commit_payment(
            &self,
            _: &PaymentChallenge,
            credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.leases.lock().unwrap().remove(&lease_key(credential));
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn rollback_payment(
            &self,
            _: &PaymentChallenge,
            credential: &PaymentCredential,
        ) -> Result<(), MppError> {
            let key = lease_key(credential);
            self.leases.lock().unwrap().remove(&key);
            if self.failing_rollbacks.lock().unwrap().contains(&key) {
                return Err(MppError::InvalidConfig("rollback failed".into()));
            }
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn abandon_payment(&self, _: &PaymentChallenge, credential: &PaymentCredential) {
            self.leases.lock().unwrap().remove(&lease_key(credential));
        }
    }

    fn lease_key(credential: &PaymentCredential) -> String {
        credential.payload["signature"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    async fn get_with_events(
        via: Via,
        url: &str,
        provider: &LeasingProvider,
        events: ClientEvents,
    ) -> Result<reqwest::Response, HttpError> {
        let request = reqwest::Client::new().get(format!("{url}/paid"));
        let send = async {
            match via {
                Via::Fetch => {
                    request
                        .send_with_payment_options(provider, &AcceptPaymentPolicy::Always, events)
                        .await
                }
                Via::Middleware => {
                    let (client, request) = request.build_split();
                    ClientBuilder::new(client.clone())
                        .with(
                            PaymentMiddleware::new(provider.clone())
                                .with_accept_payment_policy(AcceptPaymentPolicy::Always)
                                .with_events(events),
                        )
                        .build()
                        .execute(request.unwrap())
                        .await
                        .map_err(|err| match err {
                            reqwest_middleware::Error::Middleware(err) => err.downcast().unwrap(),
                            reqwest_middleware::Error::Reqwest(err) => HttpError::Request(err),
                        })
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), send)
            .await
            .unwrap_or_else(|_| panic!("{via:?}: payment flow stalled"))
    }

    /// Refuses the first Credential by offering its Challenge again, then
    /// accepts the next one.
    async fn spawn_reoffering_server() -> (String, Arc<Mutex<Vec<Seen>>>, Arc<AtomicUsize>) {
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match credential {
                None => challenged(&[charge("charge-1", "10000")], None),
                Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                    challenged(&[charge("charge-1", "10000")], Some("verification-failed"))
                }
                Some(_) => (StatusCode::OK, "paid").into_response(),
            }
        })
        .await;
        (url, seen, answered)
    }

    /// A `challenge.received` handler that pays through the provider, like
    /// mppx's `createCredential(overrideContext)`, is not left waiting on the
    /// lease of the Credential it replaces: that Credential is released
    /// before the handler runs, then rolled back once the replacement exists.
    #[tokio::test]
    async fn reoffered_challenge_override_paid_through_the_provider_completes() {
        let (url, seen, answered) = spawn_reoffering_server().await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = LeasingProvider::default();
            let events = ClientEvents::default();
            let leases_seen = Arc::new(Mutex::new(Vec::new()));
            let _sub = events.on_challenge_received({
                let provider = provider.clone();
                let leases_seen = leases_seen.clone();
                move |ctx| {
                    let provider = provider.clone();
                    let leases_seen = leases_seen.clone();
                    async move {
                        leases_seen.lock().unwrap().push(provider.leases());
                        provider.pay(&ctx.challenge).await.ok()
                    }
                }
            });

            let response = get_with_events(via, &url, &provider, events)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1", "charge-1"], "{via:?}");
            // Called on the first 402 and on the re-offer, after the refused
            // Credential's lease was released.
            assert_eq!(*leases_seen.lock().unwrap(), [0, 0], "{via:?}");
            // The first 402's handler pays once (a Credential the flow sends);
            // on the re-offer the handler's replacement is sent and the
            // refused Credential is rolled back once.
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_ne!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(credentials[1]["payload"]["signature"], "0x7602", "{via:?}");
            assert_eq!(provider.settled(), (1, 1), "{via:?}");
            assert_eq!(provider.leases(), 0, "{via:?}");
        }
    }

    /// With no handler, or only an `on_any` observer (even one whose return
    /// type could carry a Credential), a Challenge offered again gets the same
    /// Credential resent, never a second payment.
    #[tokio::test]
    async fn reoffered_challenge_without_override_handler_resends_the_credential() {
        let (url, seen, answered) = spawn_reoffering_server().await;

        // 0: no handler; 1: `on_any` returning `()`; 2: `on_any` returning
        // `Option<PaymentCredential>`, always `None`.
        for observer in 0..3 {
            let observe = observer > 0;
            for via in BOTH {
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
                let provider = LeasingProvider::default();
                let events = ClientEvents::default();
                let observed = Arc::new(AtomicUsize::new(0));
                let observed_by = observed.clone();
                let _sub = match observer {
                    1 => Some(events.on_any(move |_| {
                        observed_by.fetch_add(1, Ordering::SeqCst);
                        async {}
                    })),
                    2 => Some(events.on_any(move |_| {
                        observed_by.fetch_add(1, Ordering::SeqCst);
                        async { None::<PaymentCredential> }
                    })),
                    _ => None,
                };

                let response = get_with_events(via, &url, &provider, events)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::OK, "{via:?}");
                assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
                let credentials = credentials(&seen);
                assert_eq!(credentials.len(), 2, "{via:?}");
                assert_eq!(credentials[0], credentials[1], "{via:?}");
                assert_eq!(provider.settled(), (1, 0), "{via:?}");
                assert_eq!(provider.leases(), 0, "{via:?}");
                assert_eq!(observed.load(Ordering::SeqCst) > 0, observe, "{via:?}");
            }
        }
    }

    /// A handler that returns the Credential already sent (as a session
    /// provider replays a released open) resends it rather than voiding it.
    #[tokio::test]
    async fn reoffered_challenge_handler_returning_the_sent_credential_resends_it() {
        let (url, seen, answered) = spawn_reoffering_server().await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = LeasingProvider::default();
            let events = ClientEvents::default();
            let _sub = events.on_challenge_received(|ctx| async move {
                Some(PaymentCredential::new(
                    ctx.challenge.to_echo(),
                    PaymentPayload::transaction("0x7699"),
                ))
            });

            let response = get_with_events(via, &url, &provider, events)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert!(provider.paid().is_empty(), "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
        }
    }

    /// A handler that declines (returns `None`) on a Challenge offered again
    /// gets the same Credential resent, as mppx resends the previous
    /// Credential, rather than a second payment for the same Challenge.
    #[tokio::test]
    async fn reoffered_challenge_declined_by_handler_resends_the_credential() {
        let (url, seen, answered) = spawn_reoffering_server().await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = LeasingProvider::default();
            let events = ClientEvents::default();
            let leases_seen = Arc::new(Mutex::new(Vec::new()));
            let _sub = events.on_challenge_received({
                let provider = provider.clone();
                let leases_seen = leases_seen.clone();
                move |_| {
                    leases_seen.lock().unwrap().push(provider.leases());
                    async { None }
                }
            });

            let response = get_with_events(via, &url, &provider, events)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            // The handler ran on the re-offer with the lease released.
            assert_eq!(*leases_seen.lock().unwrap(), [0, 0], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
            assert_eq!(provider.leases(), 0, "{via:?}");
        }
    }

    /// Without a callback that can return a Credential, a Challenge offered
    /// again gets its Credential resent under the provider's lease, so a
    /// concurrent request on the same provider pays only once the resend is
    /// settled, as `TempoSessionProvider` keeps vouchers ordered.
    #[tokio::test]
    async fn reoffered_challenge_resend_keeps_the_lease_for_concurrent_requests() {
        // 0: no handler; 1: an `on_any` observer returning `()`.
        for observer in 0..2 {
            for via in BOTH {
                let provider = LeasingProvider::default();
                let answered = Arc::new(AtomicUsize::new(0));
                // (signature, its lease held, payments made) per Credential
                // the server receives.
                let arrivals = Arc::new(Mutex::new(Vec::new()));
                let (url, seen) = spawn_credit_server({
                    let provider = provider.clone();
                    let answered = answered.clone();
                    let arrivals = arrivals.clone();
                    move |credential| match credential {
                        None => challenged(&[charge("charge-1", "10000")], None),
                        Some(credential) => {
                            let signature = lease_key(credential);
                            arrivals.lock().unwrap().push((
                                signature.clone(),
                                provider.holds(&signature),
                                provider.paid().len(),
                            ));
                            if answered.fetch_add(1, Ordering::SeqCst) == 0 {
                                challenged(
                                    &[charge("charge-1", "10000")],
                                    Some("verification-failed"),
                                )
                            } else {
                                (StatusCode::OK, "paid").into_response()
                            }
                        }
                    }
                })
                .await;
                let events = ClientEvents::default();
                let _sub = (observer == 1).then(|| events.on_any(|_| async {}));

                let (first, second) = tokio::join!(
                    get_with_events(via, &url, &provider, events.clone()),
                    get_with_events(via, &url, &provider, events.clone()),
                );

                for response in [first, second] {
                    let response = response.unwrap_or_else(|err| panic!("{via:?}: {err}"));
                    assert_eq!(response.status(), StatusCode::OK, "{via:?}");
                }
                // The resend arrives under the first Credential's lease,
                // before the concurrent request could pay.
                assert_eq!(
                    *arrivals.lock().unwrap(),
                    [
                        ("0x7601".to_owned(), true, 1),
                        ("0x7601".to_owned(), true, 1),
                        ("0x7602".to_owned(), true, 2),
                    ],
                    "{via:?} observer {observer}"
                );
                assert_eq!(credentials(&seen).len(), 3, "{via:?}");
                assert_eq!(provider.paid(), ["charge-1", "charge-1"], "{via:?}");
                assert_eq!(provider.settled(), (2, 0), "{via:?}");
                assert_eq!(provider.leases(), 0, "{via:?}");
            }
        }
    }

    /// When the Credential a callback's replacement refuses cannot be rolled
    /// back, the flow fails without sending the replacement and leaves no
    /// provider lease held, so later payments do not wait forever.
    #[tokio::test]
    async fn failed_rollback_of_a_replaced_credential_frees_the_replacement() {
        let (url, seen, answered) = spawn_reoffering_server().await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = LeasingProvider::default();
            provider
                .failing_rollbacks
                .lock()
                .unwrap()
                .push("0x7601".to_owned());
            let events = ClientEvents::default();
            let _sub = events.on_challenge_received({
                let provider = provider.clone();
                move |ctx| {
                    let provider = provider.clone();
                    async move { provider.pay(&ctx.challenge).await.ok() }
                }
            });

            let result = get_with_events(via, &url, &provider, events).await;

            assert!(
                matches!(result, Err(HttpError::Payment(_))),
                "{via:?}: {result:?}"
            );
            assert_eq!(provider.paid(), ["charge-1", "charge-1"], "{via:?}");
            // Only the refused Credential was sent; the unsent replacement is
            // rolled back and its lease freed.
            assert_eq!(credentials(&seen).len(), 1, "{via:?}");
            assert_eq!(provider.leases(), 0, "{via:?}");
            assert!(provider.lock.try_lock().is_ok(), "{via:?}");
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    // A paid request sent again after its Challenge expired gets the same
    // answer, so payment-expired doesn't say whether the Credential settled:
    // paying a fresh Challenge could pay twice.

    /// Answers the first Credential with payment-expired offering `offers`,
    /// and any later one with OK.
    async fn spawn_expiring_server(
        offers: Vec<PaymentChallenge>,
    ) -> (String, Arc<Mutex<Vec<Seen>>>, Arc<AtomicUsize>) {
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match credential {
                None => challenged(&[charge("charge-1", "100")], None),
                Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                    challenged(&offers, Some("payment-expired"))
                }
                Some(_) => (StatusCode::OK, "paid").into_response(),
            }
        })
        .await;
        (url, seen, answered)
    }

    #[tokio::test]
    async fn payment_expired_does_not_pay_a_fresh_challenge() {
        for offers in [
            vec![charge("fresh", "100")],
            vec![charge("fresh", "100"), charge("charge-1", "100")],
        ] {
            let (url, seen, answered) = spawn_expiring_server(offers).await;

            for via in BOTH {
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
                let provider = CreditProvider::new();
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                let problem: serde_json::Value = response.json().await.unwrap();
                assert_eq!(
                    problem["type"], "https://paymentauth.org/problems/payment-expired",
                    "{via:?}"
                );
                assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
                assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
                assert_eq!(provider.settled(), (0, 1), "{via:?}");
            }
        }
    }

    #[tokio::test]
    async fn payment_expired_resends_the_same_credential_after_its_challenge_expired() {
        // Offered again with an expiry that has since passed.
        let reoffered = charge("charge-1", "100").with_expires("2020-01-01T00:00:00Z");
        let (url, seen, answered) = spawn_expiring_server(vec![reoffered]).await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
        }
    }

    /// A Credential resent after payment-expired goes as it is: no
    /// `challenge.received` handler is asked for another one.
    #[tokio::test]
    async fn payment_expired_resends_the_same_credential_without_asking_handlers() {
        let (url, seen, answered) =
            spawn_expiring_server(vec![charge("charge-1", "10000"), charge("fresh", "100")]).await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = LeasingProvider::default();
            let events = ClientEvents::default();
            let asked = Arc::new(AtomicUsize::new(0));
            let _sub = events.on_challenge_received({
                let provider = provider.clone();
                let asked = asked.clone();
                move |ctx| {
                    let provider = provider.clone();
                    asked.fetch_add(1, Ordering::SeqCst);
                    async move { provider.pay(&ctx.challenge).await.ok() }
                }
            });

            let response = get_with_events(via, &url, &provider, events)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(asked.load(Ordering::SeqCst), 1, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(provider.settled(), (1, 0), "{via:?}");
            assert_eq!(provider.leases(), 0, "{via:?}");
        }
    }

    #[tokio::test]
    async fn payment_expired_later_402_does_not_pay_a_fresh_challenge() {
        // After the Credential is resent, a 402 without the problem still
        // doesn't say it failed.
        let answered = Arc::new(AtomicUsize::new(0));
        let (url, seen) = spawn_credit_server({
            let answered = answered.clone();
            move |credential| match credential {
                None => challenged(&[charge("charge-1", "100")], None),
                Some(_) => match answered.fetch_add(1, Ordering::SeqCst) {
                    0 => challenged(&[charge("charge-1", "100")], Some("payment-expired")),
                    1 => challenged(&[charge("fresh", "100")], None),
                    _ => (StatusCode::OK, "paid twice").into_response(),
                },
            }
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            answered.store(0, Ordering::SeqCst);
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            let credentials = credentials(&seen);
            assert_eq!(credentials.len(), 2, "{via:?}");
            assert_eq!(credentials[0], credentials[1], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 3, "{via:?}");
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    #[tokio::test]
    async fn payment_expired_answering_a_caller_credential_is_paid_as_before() {
        // A Credential the caller attached is the caller's: this client
        // doesn't know whether it can send it again.
        let attached = PaymentCredential::new(
            charge("attached", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        let (url, seen) = spawn_credit_server(|credential| match paid_id(credential).as_deref() {
            Some("attached") => challenged(&[charge("fresh", "100")], Some("payment-expired")),
            Some("fresh") => (StatusCode::OK, "paid").into_response(),
            other => panic!("unexpected credential for {other:?}"),
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let request = reqwest::Client::new()
                .get(format!("{url}/paid"))
                .header("authorization", &authorization);
            let response = send(via, request, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::OK, "{via:?}");
            assert_eq!(provider.paid(), ["fresh"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
        }
    }

    /// A verification-failed 402 offering `offers`, as mppx's charge server
    /// answers a transaction that reverted on chain when `reverted` is set
    /// (`details.revertedTransaction`), and as any other verification
    /// failure otherwise.
    fn verification_failed(
        offers: &[PaymentChallenge],
        reverted: bool,
    ) -> axum::response::Response {
        let mut problem = serde_json::json!({
            "type": "https://paymentauth.org/problems/verification-failed",
            "title": "Verification Failed",
            "status": 402,
            "code": "verification_failed",
            "detail": "Payment verification failed: transaction reverted.",
        });
        if reverted {
            problem["details"] = serde_json::json!({ "revertedTransaction": "0x11de" });
        }
        let mut response = challenged(offers, None);
        *response.body_mut() = Body::from(problem.to_string());
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        response
    }

    /// A transaction that reverted on chain never settles, and a fresh
    /// payment from the same payer would most likely revert too, spending the
    /// sponsor's gas again: neither the Credential nor a new one is sent, and
    /// the refused Credential is rolled back. Without the reverted hash, a
    /// verification failure is paid again, up to the retry limit.
    #[tokio::test]
    async fn reverted_transaction_does_not_pay_again() {
        for (reverted, same_challenge) in [(true, false), (true, true), (false, false)] {
            let (url, seen) = spawn_credit_server(move |credential| {
                let next = match paid_id(credential) {
                    None => return challenged(&[charge("charge-0", "100")], None),
                    Some(_) if same_challenge => 0,
                    Some(id) => id.trim_start_matches("charge-").parse::<u32>().unwrap() + 1,
                };
                verification_failed(&[charge(&format!("charge-{next}"), "100")], reverted)
            })
            .await;

            for via in BOTH {
                let case = format!("{via:?} reverted={reverted} same={same_challenge}");
                seen.lock().unwrap().clear();
                let provider = CreditProvider::new();
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));

                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{case}");
                let problem: serde_json::Value = response.json().await.unwrap();
                assert_eq!(
                    problem["type"], "https://paymentauth.org/problems/verification-failed",
                    "{case}"
                );
                if reverted {
                    assert_eq!(
                        problem["details"]["revertedTransaction"], "0x11de",
                        "{case}"
                    );
                    assert_eq!(provider.paid(), ["charge-0"], "{case}");
                    assert_eq!(credentials(&seen).len(), 1, "{case}");
                    assert_eq!(seen.lock().unwrap().len(), 2, "{case}");
                    assert_eq!(provider.settled(), (0, 1), "{case}");
                } else {
                    let expected: Vec<_> = (0..DEFAULT_MAX_PAYMENT_RETRIES)
                        .map(|n| format!("charge-{n}"))
                        .collect();
                    assert_eq!(provider.paid(), expected, "{case}");
                    assert_eq!(credential_ids(&seen), expected, "{case}");
                }
            }
        }
    }

    /// A reverted Tempo charge refuses only Tempo offers: an offer on another
    /// method the client can pay, such as Stripe, is paid as before, while
    /// Tempo offers alone end the request. The refusal holds for the rest of
    /// the request, so a later answer offering Tempo again is not paid.
    #[tokio::test]
    async fn reverted_charge_refuses_only_its_method() {
        let stripe = |id: &str| {
            PaymentChallenge::new(
                id,
                REALM,
                "stripe",
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({"amount": "100"})).unwrap(),
            )
        };
        // (Stripe offered after the revert, what answers Stripe, expected
        // Challenges paid, final status)
        let cases = [
            (
                false,
                StatusCode::OK,
                vec!["charge-0"],
                StatusCode::PAYMENT_REQUIRED,
            ),
            (
                true,
                StatusCode::OK,
                vec!["charge-0", "stripe-1"],
                StatusCode::OK,
            ),
            // Stripe refused with a plain verification failure offering Tempo
            // again: Tempo stays refused.
            (
                true,
                StatusCode::PAYMENT_REQUIRED,
                vec!["charge-0", "stripe-1"],
                StatusCode::PAYMENT_REQUIRED,
            ),
        ];
        for (offer_stripe, stripe_answer, expected, status) in cases {
            let (url, seen) =
                spawn_credit_server(move |credential| match paid_id(credential).as_deref() {
                    None => challenged(&[charge("charge-0", "100")], None),
                    Some("charge-0") => {
                        let mut offers = vec![charge("charge-1", "100")];
                        if offer_stripe {
                            offers.push(stripe("stripe-1"));
                        }
                        verification_failed(&offers, true)
                    }
                    Some("stripe-1") if stripe_answer == StatusCode::OK => {
                        (StatusCode::OK, "paid").into_response()
                    }
                    Some("stripe-1") => verification_failed(&[charge("charge-2", "100")], false),
                    other => panic!("unexpected credential for {other:?}"),
                })
                .await;

            for via in BOTH {
                let case = format!("{via:?} stripe={offer_stripe} answer={stripe_answer}");
                seen.lock().unwrap().clear();
                let provider = CreditProvider {
                    stripe: true,
                    ..CreditProvider::new()
                };
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));

                assert_eq!(response.status(), status, "{case}");
                assert_eq!(provider.paid(), expected, "{case}");
                assert_eq!(credential_ids(&seen), expected, "{case}");
                // The reverted Tempo Credential is rolled back, and a paid
                // Stripe Credential committed or, refused, rolled back.
                let settled = match (offer_stripe, stripe_answer) {
                    (false, _) => (0, 1),
                    (true, StatusCode::OK) => (1, 1),
                    (true, _) => (0, 2),
                };
                assert_eq!(provider.settled(), settled, "{case}");
            }
        }
    }

    /// After a reverted Tempo charge, a Stripe Credential answered with
    /// payment-expired or payment-outcome-unknown is resent unchanged, even
    /// once its Challenge has expired: the refusal of Tempo does not end a
    /// resend round.
    #[tokio::test]
    async fn reverted_charge_still_resends_another_method() {
        let stripe = PaymentChallenge::new(
            "stripe-1",
            REALM,
            "stripe",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({"amount": "100"})).unwrap(),
        )
        .with_expires("2020-01-01T00:00:00Z");
        for problem in ["payment-expired", "payment-outcome-unknown"] {
            let answered = Arc::new(AtomicUsize::new(0));
            let (url, seen) = spawn_credit_server({
                let stripe = stripe.clone();
                let answered = answered.clone();
                move |credential| match paid_id(credential).as_deref() {
                    None => challenged(&[charge("charge-0", "100")], None),
                    Some("charge-0") => {
                        // payment-outcome-unknown resends the Challenge that
                        // was paid, so that one must lapse before the answer.
                        let mut fresh = stripe.clone();
                        fresh.expires = (problem == "payment-outcome-unknown")
                            .then(|| crate::expires::seconds(2));
                        verification_failed(&[charge("charge-1", "100"), fresh], true)
                    }
                    Some("stripe-1") if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                        if problem == "payment-outcome-unknown" {
                            std::thread::sleep(std::time::Duration::from_secs(3));
                        }
                        challenged(&[stripe.clone(), charge("charge-2", "100")], Some(problem))
                    }
                    Some("stripe-1") => (StatusCode::OK, "paid").into_response(),
                    other => panic!("unexpected credential for {other:?}"),
                }
            })
            .await;

            for via in BOTH {
                let case = format!("{via:?} {problem}");
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
                let provider = CreditProvider {
                    stripe: true,
                    ..CreditProvider::new()
                };
                let response = get(via, &url, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));

                assert_eq!(response.status(), StatusCode::OK, "{case}");
                assert_eq!(provider.paid(), ["charge-0", "stripe-1"], "{case}");
                assert_eq!(
                    credential_ids(&seen),
                    ["charge-0", "stripe-1", "stripe-1"],
                    "{case}"
                );
            }
        }
    }

    /// A Credential the caller attached is the caller's, possibly from
    /// another payer, so a reverted answer to it is paid once with the
    /// provider, as after payment-expired. A revert answering that payment,
    /// with only that method offered, ends the request.
    #[tokio::test]
    async fn reverted_caller_credential_is_paid_once() {
        let attached = PaymentCredential::new(
            charge("attached", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        for fresh_reverts in [false, true] {
            let (url, seen) =
                spawn_credit_server(move |credential| match paid_id(credential).as_deref() {
                    Some("attached") => verification_failed(&[charge("fresh", "100")], true),
                    Some("fresh") if fresh_reverts => {
                        verification_failed(&[charge("fresh-2", "100")], true)
                    }
                    Some("fresh") => (StatusCode::OK, "paid").into_response(),
                    other => panic!("unexpected credential for {other:?}"),
                })
                .await;

            for via in BOTH {
                let case = format!("{via:?} fresh_reverts={fresh_reverts}");
                let provider = CreditProvider::new();
                let request = reqwest::Client::new()
                    .get(format!("{url}/paid"))
                    .header("authorization", &authorization);
                let response = send(via, request, &provider)
                    .await
                    .unwrap_or_else(|err| panic!("{case}: {err}"));

                let status = if fresh_reverts {
                    StatusCode::PAYMENT_REQUIRED
                } else {
                    StatusCode::OK
                };
                assert_eq!(response.status(), status, "{case}");
                assert_eq!(provider.paid(), ["fresh"], "{case}");
                assert_eq!(credential_ids(&seen), ["attached", "fresh"], "{case}");
                seen.lock().unwrap().clear();
            }
        }
    }

    // payment-outcome-unknown answering a sent Credential, as in mppx: it
    // offers no Challenge, and the payment may still settle.

    /// A payment-outcome-unknown 402, also offering `offers`.
    fn outcome_unknown_offering(offers: &[PaymentChallenge]) -> axum::response::Response {
        challenged(offers, Some("payment-outcome-unknown"))
    }

    /// Sends `request` with `events` and at most `max_retries` paid rounds.
    async fn send_with(
        via: Via,
        request: reqwest::RequestBuilder,
        provider: &CreditProvider,
        events: ClientEvents,
        max_retries: usize,
    ) -> Result<reqwest::Response, HttpError> {
        match via {
            Via::Fetch => {
                request
                    .send_with_payment_options_max_retries(
                        provider,
                        &AcceptPaymentPolicy::Always,
                        events,
                        max_retries,
                    )
                    .await
            }
            Via::Middleware => {
                let (client, request) = request.build_split();
                ClientBuilder::new(client.clone())
                    .with(
                        PaymentMiddleware::new(provider.clone())
                            .with_accept_payment_policy(AcceptPaymentPolicy::Always)
                            .with_events(events)
                            .with_max_payment_retries(max_retries),
                    )
                    .build()
                    .execute(request.unwrap())
                    .await
                    .map_err(|err| match err {
                        reqwest_middleware::Error::Middleware(err) => err.downcast().unwrap(),
                        reqwest_middleware::Error::Reqwest(err) => HttpError::Request(err),
                    })
            }
        }
    }

    /// The Challenge ID and status a single `PaymentFailed` event reported
    /// an unknown outcome with, and the Credential it reported.
    fn reported(
        failed: &Mutex<Vec<crate::client::PaymentFailedContext>>,
    ) -> (String, Option<u16>, PaymentCredential) {
        let failed = failed.lock().unwrap();
        assert_eq!(failed.len(), 1, "{failed:?}");
        let Some(PaymentFailureReason::OutcomeUnknown {
            status, credential, ..
        }) = &failed[0].reason
        else {
            panic!("{:?}", failed[0].reason);
        };
        let id = failed[0].challenge.as_ref().unwrap().id.clone();
        (id, *status, parse_authorization(credential).unwrap())
    }

    #[tokio::test]
    async fn outcome_unknown_resends_the_same_credential_asking_no_handler() {
        for offers in [vec![], vec![charge("fresh", "100")]] {
            let answered = Arc::new(AtomicUsize::new(0));
            let (url, seen) = spawn_credit_server({
                let answered = answered.clone();
                move |credential| match credential {
                    None => challenged(&[charge("charge-1", "100")], None),
                    Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                        outcome_unknown_offering(&offers)
                    }
                    Some(_) => (StatusCode::OK, "paid").into_response(),
                }
            })
            .await;
            for via in BOTH {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let asked = Arc::new(AtomicUsize::new(0));
                let _asked = events.on_challenge_received({
                    let asked = asked.clone();
                    move |_| {
                        asked.fetch_add(1, Ordering::SeqCst);
                        async { None }
                    }
                });
                let request = reqwest::Client::new().get(format!("{url}/paid"));
                let response = send_with(via, request, &provider, events, 3)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::OK, "{via:?}");
                assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
                // Once, for the first Challenge.
                assert_eq!(asked.load(Ordering::SeqCst), 1, "{via:?}");
                let credentials = credentials(&seen);
                assert_eq!(credentials.len(), 2, "{via:?}");
                assert_eq!(credentials[0], credentials[1], "{via:?}");
                assert_eq!(provider.settled(), (1, 0), "{via:?}");
                assert!(failed.lock().unwrap().is_empty(), "{via:?}");
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
            }
        }
    }

    /// A request that stops without a settled payment after
    /// payment-outcome-unknown reports the Credential sent, which may still
    /// settle, and pays nothing more.
    #[tokio::test]
    async fn outcome_unknown_reports_the_credential_when_the_request_stops() {
        /// A later answer's name and maker, the requests sent and its status.
        type Later = (&'static str, fn() -> axum::response::Response, usize, u16);
        let later: [Later; 4] = [
            (
                "a later fresh Challenge",
                || challenged(&[charge("fresh", "100")], None),
                3,
                402,
            ),
            (
                "a later payment-expired with a fresh Challenge",
                || challenged(&[charge("fresh", "100")], Some("payment-expired")),
                3,
                402,
            ),
            (
                "the resends run out",
                || outcome_unknown_offering(&[]),
                4,
                402,
            ),
            (
                "a later error",
                || (StatusCode::FORBIDDEN, "forbidden").into_response(),
                3,
                403,
            ),
        ];
        for (name, answer, requests, status) in later {
            let answered = Arc::new(AtomicUsize::new(0));
            let (url, seen) = spawn_credit_server({
                let answered = answered.clone();
                move |credential| match credential {
                    None => challenged(&[charge("charge-1", "100")], None),
                    Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 => {
                        outcome_unknown_offering(&[])
                    }
                    Some(_) => answer(),
                }
            })
            .await;
            for via in BOTH {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let request = reqwest::Client::new().get(format!("{url}/paid"));
                let response = send_with(via, request, &provider, events, 3)
                    .await
                    .unwrap_or_else(|err| panic!("{name} {via:?}: {err}"));

                assert_eq!(response.status(), status, "{name} {via:?}");
                assert_eq!(provider.paid(), ["charge-1"], "{name} {via:?}");
                assert_eq!(seen.lock().unwrap().len(), requests, "{name} {via:?}");
                let credentials = credentials(&seen);
                assert!(
                    credentials.iter().all(|sent| *sent == credentials[0]),
                    "{name} {via:?}"
                );
                let (id, reported_status, credential) = reported(&failed);
                assert_eq!(id, "charge-1", "{name} {via:?}");
                assert_eq!(reported_status, Some(status), "{name} {via:?}");
                // It may still settle: its provider state is kept.
                assert_eq!(provider.settled(), (0, 0), "{name} {via:?}");
                assert_eq!(
                    serde_json::to_value(&credential).unwrap(),
                    credentials[0],
                    "{name} {via:?}"
                );
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
            }
        }
    }

    /// A Credential a `challenge.received` handler returns for another offer
    /// than the one selected is the one sent again, and the one reported.
    #[tokio::test]
    async fn outcome_unknown_resends_a_handler_credential_for_another_offer() {
        for (resends_paid, requests) in [(true, 3), (false, 4)] {
            let answered = Arc::new(AtomicUsize::new(0));
            let (url, seen) = spawn_credit_server({
                let answered = answered.clone();
                move |credential| match credential {
                    None => challenged(&[charge("first", "100"), charge("second", "100")], None),
                    Some(_) if answered.fetch_add(1, Ordering::SeqCst) == 0 || !resends_paid => {
                        outcome_unknown_offering(&[])
                    }
                    Some(_) => (StatusCode::OK, "paid").into_response(),
                }
            })
            .await;
            for via in BOTH {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let selected = Arc::new(Mutex::new(Vec::new()));
                let _hook = events.on_challenge_received({
                    let selected = selected.clone();
                    move |ctx| {
                        selected.lock().unwrap().push(ctx.challenge.id.clone());
                        async {
                            Some(PaymentCredential::new(
                                charge("second", "100").to_echo(),
                                PaymentPayload::transaction("0x76hook"),
                            ))
                        }
                    }
                });
                let request = reqwest::Client::new().get(format!("{url}/paid"));
                let response = send_with(via, request, &provider, events, 3)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(*selected.lock().unwrap(), ["first"], "{via:?}");
                assert!(provider.paid().is_empty(), "{via:?}");
                assert_eq!(seen.lock().unwrap().len(), requests, "{via:?}");
                let credentials = credentials(&seen);
                assert_eq!(credentials[0]["challenge"]["id"], "second", "{via:?}");
                assert!(credentials.iter().all(|sent| *sent == credentials[0]));
                if resends_paid {
                    assert_eq!(response.status(), StatusCode::OK, "{via:?}");
                    assert!(failed.lock().unwrap().is_empty(), "{via:?}");
                } else {
                    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                    let (id, _, credential) = reported(&failed);
                    assert_eq!(id, "second", "{via:?}");
                    assert_eq!(
                        serde_json::to_value(&credential).unwrap(),
                        credentials[0],
                        "{via:?}"
                    );
                }
                seen.lock().unwrap().clear();
                answered.store(0, Ordering::SeqCst);
            }
        }
    }

    /// The answer to the last round is read too: payment-outcome-unknown there
    /// reports the Credential, whatever the answer offers.
    #[tokio::test]
    async fn outcome_unknown_answering_the_last_round_reports_the_credential() {
        for offers in [vec![], vec![charge("fresh", "100")]] {
            let (url, seen) = spawn_credit_server(move |credential| match credential {
                None => challenged(&[charge("charge-1", "100")], None),
                Some(_) => outcome_unknown_offering(&offers),
            })
            .await;
            for via in BOTH {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let request = reqwest::Client::new().get(format!("{url}/paid"));
                let response = send_with(via, request, &provider, events, 1)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
                assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
                assert_eq!(reported(&failed).0, "charge-1", "{via:?}");
                assert_eq!(provider.settled(), (0, 0), "{via:?}");
                // The caller still gets the problem.
                let problem: serde_json::Value = response.json().await.unwrap();
                assert_eq!(
                    problem["type"], "https://paymentauth.org/problems/payment-outcome-unknown",
                    "{via:?}"
                );
                seen.lock().unwrap().clear();
            }
        }
    }

    /// A Credential the caller attached is not sent again: the 402 is final,
    /// and the Credential is reported, as in mppx.
    #[tokio::test]
    async fn outcome_unknown_answering_a_caller_credential_reports_it() {
        let attached = PaymentCredential::new(
            charge("attached", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        let (url, seen) = spawn_credit_server(|_| outcome_unknown_offering(&[])).await;
        for max_retries in [3, 0] {
            for via in BOTH {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let request = reqwest::Client::new()
                    .get(format!("{url}/paid"))
                    .header("authorization", &authorization);
                let response = send_with(via, request, &provider, events, max_retries)
                    .await
                    .unwrap_or_else(|err| panic!("{max_retries} {via:?}: {err}"));

                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
                assert!(provider.paid().is_empty(), "{max_retries} {via:?}");
                assert_eq!(seen.lock().unwrap().len(), 1, "{max_retries} {via:?}");
                let (id, status, credential) = reported(&failed);
                assert_eq!(id, "attached", "{max_retries} {via:?}");
                assert_eq!(status, Some(402), "{max_retries} {via:?}");
                assert_eq!(
                    serde_json::to_value(&credential).unwrap(),
                    serde_json::to_value(&attached).unwrap(),
                    "{max_retries} {via:?}"
                );
                seen.lock().unwrap().clear();
            }
        }
    }

    /// A bodiless 402 answering a paid HEAD can't say why: its Credential,
    /// which may still settle, is reported (mppx's `finishSent`) and its
    /// provider state kept, in the last round too.
    #[tokio::test]
    async fn paid_head_retry_reports_its_credential() {
        for offers in [vec![], vec![charge("fresh", "100")]] {
            let (url, seen) = spawn_credit_server(move |credential| match credential {
                None => challenged(&[charge("charge-1", "100")], None),
                Some(_) => challenged(&offers, None),
            })
            .await;
            for (via, max_retries) in BOTH.into_iter().flat_map(|via| [(via, 3), (via, 1)]) {
                let provider = CreditProvider::new();
                let events = ClientEvents::default();
                let (failed, _failures) = failed_events(&events);
                let request = reqwest::Client::new().head(format!("{url}/paid"));
                let response = send_with(via, request, &provider, events, max_retries)
                    .await
                    .unwrap_or_else(|err| panic!("{via:?} {max_retries}: {err}"));

                let case = (via, max_retries);
                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{case:?}");
                assert_eq!(provider.paid(), ["charge-1"], "{case:?}");
                assert_eq!(seen.lock().unwrap().len(), 2, "{case:?}");
                assert_eq!(reported(&failed).0, "charge-1", "{case:?}");
                assert_eq!(provider.settled(), (0, 0), "{case:?}");
                seen.lock().unwrap().clear();
            }
        }
    }

    /// With no paid round allowed, a bodiless 402 answering a HEAD that
    /// carried the caller's Credential reports it, as mppx's `stop` does.
    #[tokio::test]
    async fn head_with_a_caller_credential_reports_it_without_paid_rounds() {
        let attached = PaymentCredential::new(
            charge("attached", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        let (url, seen) =
            spawn_credit_server(|_| challenged(&[charge("fresh", "100")], None)).await;
        for via in BOTH {
            let provider = CreditProvider::new();
            let events = ClientEvents::default();
            let (failed, _failures) = failed_events(&events);
            let request = reqwest::Client::new()
                .head(format!("{url}/paid"))
                .header("authorization", &authorization);
            let response = send_with(via, request, &provider, events, 0)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert!(provider.paid().is_empty(), "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 1, "{via:?}");
            let (id, status, credential) = reported(&failed);
            assert_eq!(id, "attached", "{via:?}");
            assert_eq!(status, Some(402), "{via:?}");
            assert_eq!(
                serde_json::to_value(&credential).unwrap(),
                serde_json::to_value(&attached).unwrap(),
                "{via:?}"
            );
            seen.lock().unwrap().clear();
        }
    }

    /// The Credential the caller attached to a request whose body can't be
    /// sent again is reported too: nothing is sent again to report it.
    #[tokio::test]
    async fn outcome_unknown_answering_a_caller_credential_with_a_streaming_body_reports_it() {
        let attached = PaymentCredential::new(
            charge("attached", "100").to_echo(),
            PaymentPayload::transaction("0x76signed"),
        );
        let authorization = crate::protocol::core::format_authorization(&attached).unwrap();
        let (url, seen) = spawn_credit_server(|_| outcome_unknown_offering(&[])).await;
        for via in BOTH {
            let provider = CreditProvider::new();
            let events = ClientEvents::default();
            let (failed, _failures) = failed_events(&events);
            let request = reqwest::Client::new()
                .post(format!("{url}/paid"))
                .header("authorization", &authorization)
                .body(streaming_body("payload"));
            let response = send_with(via, request, &provider, events, 3)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            assert!(provider.paid().is_empty(), "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 1, "{via:?}");
            let (id, status, credential) = reported(&failed);
            assert_eq!(id, "attached", "{via:?}");
            assert_eq!(status, Some(402), "{via:?}");
            assert_eq!(
                serde_json::to_value(&credential).unwrap(),
                serde_json::to_value(&attached).unwrap(),
                "{via:?}"
            );
            seen.lock().unwrap().clear();
        }
    }

    // A problem document not read whole within mppx's bound (64 KiB, 2
    // seconds) may be payment-expired, so no fresh Challenge is paid.

    /// Answers the Credential for `charge-1` with a problem 402 offering a
    /// fresh Challenge, whose body `body` makes, and any later one with OK.
    async fn spawn_unread_problem_server(body: fn() -> Body) -> (String, Arc<Mutex<Vec<Seen>>>) {
        spawn_credit_server(move |credential| match paid_id(credential).as_deref() {
            None => challenged(&[charge("charge-1", "100")], None),
            Some("charge-1") => {
                let mut response = challenged(&[charge("fresh", "100")], None);
                *response.body_mut() = body();
                response
            }
            Some(_) => (StatusCode::OK, "paid twice").into_response(),
        })
        .await
    }

    fn oversized_problem() -> String {
        // Its type comes after the bound, so it isn't read.
        serde_json::json!({
            "detail": "x".repeat(70_000),
            "type": "https://paymentauth.org/problems/verification-failed",
        })
        .to_string()
    }

    #[tokio::test]
    async fn oversized_problem_does_not_pay_a_fresh_challenge() {
        let (url, seen) = spawn_unread_problem_server(|| Body::from(oversized_problem())).await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            // The caller still gets the whole body.
            assert_eq!(
                response.content_length(),
                Some(oversized_problem().len() as u64),
                "{via:?}"
            );
            assert_eq!(
                response.text().await.unwrap(),
                oversized_problem(),
                "{via:?}"
            );
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    #[tokio::test]
    async fn problem_cut_off_by_a_read_error_does_not_pay_a_fresh_challenge() {
        use futures_util::StreamExt;

        let (url, seen) = spawn_unread_problem_server(|| {
            let start = futures_util::stream::iter([Ok(axum::body::Bytes::from_static(
                br#"{"type":"https://paymentauth.org/problems/"#,
            ))]);
            // After the headers and the first bytes have gone out.
            let cut_off = futures_util::stream::once(async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Err(std::io::Error::other("cut off"))
            });
            Body::from_stream(start.chain(cut_off))
        })
        .await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            // The read error reaches the caller instead of a shorter body.
            assert!(response.bytes().await.is_err(), "{via:?}");
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    fn stalled_problem_body() -> Body {
        use futures_util::StreamExt;

        Body::from_stream(
            futures_util::stream::iter([Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                b"{",
            ))])
            .chain(futures_util::stream::pending()),
        )
    }

    #[tokio::test]
    async fn problem_still_arriving_after_the_deadline_does_not_pay_a_fresh_challenge() {
        let (url, seen) = spawn_unread_problem_server(stalled_problem_body).await;

        for via in BOTH {
            seen.lock().unwrap().clear();
            let provider = CreditProvider::new();
            let mut response = get(via, &url, &provider)
                .await
                .unwrap_or_else(|err| panic!("{via:?}: {err}"));

            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
            // The bytes read come first, then the rest of the stream.
            assert_eq!(
                response.chunk().await.unwrap().as_deref(),
                Some(&b"{"[..]),
                "{via:?}"
            );
            assert_eq!(provider.paid(), ["charge-1"], "{via:?}");
            assert_eq!(seen.lock().unwrap().len(), 2, "{via:?}");
            assert_eq!(provider.settled(), (0, 1), "{via:?}");
        }
    }

    // Multi-threaded, so the server keeps running while this thread joins.
    #[tokio::test(flavor = "multi_thread")]
    async fn problem_deadline_needs_no_tokio_timer() {
        let (url, _seen) = spawn_unread_problem_server(stalled_problem_body).await;

        // A runtime built without a time driver panics on a Tokio timer.
        let status = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap()
                .block_on(async {
                    let provider = CreditProvider::new();
                    let response = get(Via::Fetch, &url, &provider).await.unwrap();
                    assert_eq!(provider.paid(), ["charge-1"]);
                    response.status()
                })
        })
        .join()
        .expect("no panic without a time driver");
        assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
    }
}

/// Sends every request to `target`, so the flow sees a non-loopback URL
/// while a local server answers.
struct Rewrites {
    client: reqwest::Client,
    target: String,
    sent_credential: bool,
}

impl Exchange for Rewrites {
    type Error = HttpError;

    async fn send(
        &mut self,
        mut request: reqwest::Request,
    ) -> Result<reqwest::Response, HttpError> {
        self.sent_credential |= request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION);
        let path = request.url().path().to_string();
        *request.url_mut() = reqwest::Url::parse(&format!("{}{path}", self.target)).unwrap();
        self.client
            .execute(request)
            .await
            .map_err(HttpError::request)
    }
}

/// In HTTPS-only mode a 402 from a plain HTTP URL outside loopback is
/// refused before anything is signed; loopback is still paid.
#[tokio::test]
async fn https_only_refuses_plain_http_outside_loopback() {
    let app = Router::new().route(
        "/paid",
        get(|| async { payment_required("challenge-1", "charge") }),
    );
    let url = spawn_server(app).await;
    let provider = TestProvider::default();
    let flow = super::PaymentFlow {
        provider: &provider,
        policy: &AcceptPaymentPolicy::Always,
        events: &ClientEvents::default(),
        max_payment_retries: 1,
        require_https: true,
        waiting: None,
    };
    let mut exchange = Rewrites {
        client: reqwest::Client::new(),
        target: url.clone(),
        sent_credential: false,
    };
    let request = reqwest::Client::new()
        .get("http://api.example.com/paid")
        .build()
        .unwrap();
    let error = match flow.run(&mut exchange, request, None).await {
        Err(super::FlowError::Payment(error)) => error,
        other => panic!(
            "expected a payment error, got {:?}",
            other.map(|r| r.status())
        ),
    };
    assert!(error.to_string().contains("HTTPS is required"), "{error}");
    assert!(
        error.to_string().contains("http://api.example.com"),
        "{error}"
    );
    assert!(provider.paid().is_empty());
    assert!(!exchange.sent_credential);

    let request = reqwest::Client::new()
        .get(format!("{url}/paid"))
        .build()
        .unwrap();
    let mut client = reqwest::Client::new();
    let response = flow.run(&mut client, request, None).await;
    assert!(response.is_ok());
    assert_eq!(provider.paid().len(), 1);
}

/// A session Challenge `id` binding `digest`, whose snapshot reports
/// `accepted` for channel `0xsession` when given.
fn session_required_with_digest(
    id: &str,
    digest: String,
    accepted: Option<&str>,
) -> axum::response::Response {
    let details = match accepted {
        Some(accepted) => serde_json::json!({
            "sessionSnapshot": {"channelId": "0xSESSION", "acceptedCumulative": accepted},
        }),
        None => serde_json::json!({}),
    };
    let request =
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1000", "methodDetails": details}))
            .unwrap();
    let mut challenge = PaymentChallenge::new(id, "127.0.0.1", "tempo", "session", request);
    challenge.digest = Some(digest);
    (
        StatusCode::PAYMENT_REQUIRED,
        [(
            WWW_AUTHENTICATE,
            format_www_authenticate(&challenge).unwrap(),
        )],
    )
        .into_response()
}

/// As mppx does, a channel open answered with a new session Challenge that
/// binds another body is not rolled back: it is committed when the snapshot
/// acknowledges it, and otherwise kept with an unknown outcome.
#[tokio::test]
async fn session_open_answered_with_a_digest_mismatch_is_not_dropped() {
    let other = crate::body_digest::compute(br#"{"op":"delete"}"#);
    for (accepted, acknowledged) in [(None, false), (Some("1000"), true)] {
        for via in BOTH {
            let requests = Arc::new(AtomicU32::new(0));
            let app = Router::new().route(
                "/paid",
                get({
                    let requests = requests.clone();
                    let other = other.clone();
                    move || async move {
                        match requests.fetch_add(1, Ordering::SeqCst) {
                            0 => payment_required("session-0", "session"),
                            _ => with_problem_detail(
                                session_required_with_digest("next", other, accepted),
                                "digest\nrefused",
                            ),
                        }
                    }
                }),
            );
            let url = spawn_server(app).await;
            let provider = TestProvider {
                open: true,
                ..Default::default()
            };

            let request = reqwest::Client::new().get(format!("{url}/paid"));
            let result = via.send(request, &provider, ClientEvents::default()).await;

            assert_eq!(provider.paid(), ["session-0"], "{via:?} {accepted:?}");
            assert_eq!(provider.rolled_back.load(Ordering::SeqCst), 0, "{via:?}");
            if acknowledged {
                let response = result.unwrap_or_else(|err| panic!("{via:?}: {err}"));
                assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED, "{via:?}");
                assert_eq!(provider.committed.load(Ordering::SeqCst), 1, "{via:?}");
            } else {
                let Err(HttpError::Payment(MppError::SessionPaymentOutcomeUnknown { context })) =
                    result
                else {
                    panic!("{via:?}: {result:?}");
                };
                assert!(context.ends_with(": digest refused"), "{via:?}: {context}");
                assert_eq!(provider.committed.load(Ordering::SeqCst), 0, "{via:?}");
            }
        }
    }
}

/// A sole expired offer that binds another body is refused for its digest,
/// not reported as an unsupported method.
#[tokio::test]
async fn expired_challenge_binding_another_body_is_refused_for_its_digest() {
    let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
    let mut challenge = PaymentChallenge::new("expired", "127.0.0.1", "tempo", "charge", request);
    challenge.digest = Some(crate::body_digest::compute(br#"{"op":"delete"}"#));
    challenge.expires = Some("2020-01-01T00:00:00Z".to_owned());
    let (url, _) = spawn_digest_server(vec![format_www_authenticate(&challenge).unwrap()]).await;
    for via in BOTH {
        let provider = TestProvider::default();
        let request = reqwest::Client::new()
            .post(format!("{url}/paid"))
            .body(br#"{"op":"read"}"#.to_vec());
        let result = via.send(request, &provider, ClientEvents::default()).await;
        assert!(
            matches!(&result, Err(HttpError::InvalidChallenge(message)) if message.contains("digest")),
            "{via:?}: {result:?}"
        );
        assert!(provider.paid().is_empty(), "{via:?}");
    }
}

/// An exchange that sends the body re-encoded: its server binds the bytes it
/// receives, so the flow does not check `digest`.
struct RewritesBody(reqwest::Client);

impl Exchange for RewritesBody {
    type Error = HttpError;

    fn sends_body_unchanged(&self) -> bool {
        false
    }

    async fn send(&mut self, request: reqwest::Request) -> Result<reqwest::Response, HttpError> {
        self.0.execute(request).await.map_err(HttpError::request)
    }
}

/// A transport that rewrites the body opts out of the digest check, while the
/// default exchange keeps refusing the same Challenge.
#[tokio::test]
async fn exchange_that_rewrites_the_body_skips_the_digest_check() {
    let other = crate::body_digest::compute(br#"{"op":"read","gzip":true}"#);
    let (url, _) =
        spawn_digest_server(vec![www_authenticate_with_digest("rewritten", Some(other))]).await;
    let provider = TestProvider::default();
    let flow = super::PaymentFlow {
        provider: &provider,
        policy: &AcceptPaymentPolicy::Always,
        events: &ClientEvents::default(),
        max_payment_retries: 1,
        require_https: false,
        waiting: None,
    };
    let build = || {
        reqwest::Client::new()
            .post(format!("{url}/paid"))
            .body(br#"{"op":"read"}"#.to_vec())
            .build()
            .unwrap()
    };

    let mut client = reqwest::Client::new();
    assert!(flow.run(&mut client, build(), None).await.is_err());
    assert!(provider.paid().is_empty());

    let mut exchange = RewritesBody(reqwest::Client::new());
    let response = flow
        .run(&mut exchange, build(), None)
        .await
        .unwrap_or_else(|_| panic!("expected the rewritten request to be paid"));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(provider.paid(), ["rewritten"]);
}

/// A second payment middleware later in the same chain is refused before
/// anything is sent or paid: it would pay before the first one saw the 402.
#[tokio::test]
async fn nested_payment_middleware_is_refused() {
    let served = Arc::new(AtomicU32::new(0));
    let app = Router::new().route(
        "/paid",
        get({
            let served = served.clone();
            move || {
                served.fetch_add(1, Ordering::SeqCst);
                async { payment_required("challenge-1", "charge") }
            }
        }),
    );
    let url = spawn_server(app).await;
    let outer = TestProvider::default();
    let inner = TestProvider::default();
    let err = ClientBuilder::new(reqwest::Client::new())
        .with(PaymentMiddleware::new(outer.clone()))
        .with(PaymentMiddleware::new(inner.clone()))
        .build()
        .get(format!("{url}/paid"))
        .send()
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot send through another payment flow"),
        "{err}"
    );
    assert!(outer.paid().is_empty());
    assert!(inner.paid().is_empty());
    assert_eq!(served.load(Ordering::SeqCst), 0);
}

/// An exchange that pays another request while it sends the flow's request,
/// as a handler called in process that pays an upstream API.
struct PaysUpstream {
    client: reqwest::Client,
    upstream: String,
    provider: TestProvider,
    policy: AcceptPaymentPolicy,
    spawn: bool,
}

impl Exchange for PaysUpstream {
    type Error = HttpError;

    async fn send(&mut self, request: reqwest::Request) -> Result<reqwest::Response, HttpError> {
        let upstream = self.client.get(&self.upstream);
        let provider = self.provider.clone();
        let policy = self.policy.clone();
        if self.spawn {
            tokio::spawn(
                async move { upstream.send_with_payment_policy(&provider, &policy).await },
            )
            .await
            .unwrap()?;
        } else {
            upstream
                .send_with_payment_policy(&provider, &policy)
                .await?;
        }
        self.client
            .execute(request)
            .await
            .map_err(HttpError::request)
    }
}

/// A payment flow below another flow's send is refused, whatever request it
/// could pay; one in a spawned task, which does not inherit the flow, is paid,
/// and one whose policy never pays is sent unpaid.
#[tokio::test]
async fn payment_flow_inside_another_flows_send_is_refused() {
    for (spawn, policy) in [
        (false, AcceptPaymentPolicy::Always),
        (true, AcceptPaymentPolicy::Always),
        (false, AcceptPaymentPolicy::Disabled),
    ] {
        let disabled = matches!(policy, AcceptPaymentPolicy::Disabled);
        let app = Router::new()
            .route(
                "/paid",
                get(|request: Request<Body>| async move {
                    if is_paid(&request) {
                        StatusCode::OK.into_response()
                    } else {
                        payment_required("challenge-1", "charge")
                    }
                }),
            )
            .route(
                "/upstream",
                get(|request: Request<Body>| async move {
                    if is_paid(&request) {
                        StatusCode::OK.into_response()
                    } else {
                        payment_required("challenge-2", "charge")
                    }
                }),
            );
        let url = spawn_server(app).await;
        let outer = TestProvider::default();
        let upstream = TestProvider::default();
        let client = reqwest::Client::new();
        let request = client.get(format!("{url}/paid")).build().unwrap();
        let mut exchange = PaysUpstream {
            client,
            upstream: format!("{url}/upstream"),
            provider: upstream.clone(),
            policy,
            spawn,
        };

        let result = send_with_exchange(
            &mut exchange,
            request,
            &outer,
            &AcceptPaymentPolicy::Always,
            &ClientEvents::default(),
            1,
        )
        .await;

        if spawn || disabled {
            assert_eq!(result.ok().unwrap().status(), StatusCode::OK);
            assert_eq!(upstream.paid().is_empty(), disabled);
            assert_eq!(outer.paid(), ["challenge-1"]);
        } else {
            assert!(matches!(
                result,
                Err(FlowError::Send(HttpError::Payment(
                    MppError::InvalidConfig(_)
                )))
            ));
            assert!(upstream.paid().is_empty());
            assert!(outer.paid().is_empty());
        }
    }
}

/// A payment flow that never pays a request, by its policy, leaves it to a
/// flow below it; a non-402 response the caller already has is returned as is.
#[tokio::test]
async fn flow_that_never_pays_leaves_payment_below_it() {
    let app = Router::new().route(
        "/paid",
        get(|request: Request<Body>| async move {
            if is_paid(&request) {
                StatusCode::OK.into_response()
            } else {
                payment_required("challenge-1", "charge")
            }
        }),
    );
    let url = spawn_server(app).await;
    let outer = TestProvider::default();
    let inner = TestProvider::default();
    let response = ClientBuilder::new(reqwest::Client::new())
        .with(
            PaymentMiddleware::new(outer.clone()).with_accept_payment_policy(
                AcceptPaymentPolicy::Origins(vec!["https://other.example".to_owned()]),
            ),
        )
        .with(PaymentMiddleware::new(inner.clone()))
        .build()
        .get(format!("{url}/paid"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(outer.paid().is_empty());
    assert_eq!(inner.paid(), ["challenge-1"]);
}

/// A payment flow with no retries below another flow's send cannot pay a 402,
/// so its request is sent, and a free response is returned.
#[tokio::test]
async fn nested_flow_without_retries_sends_its_request() {
    let app = Router::new().route("/free", get(|| async { StatusCode::OK }));
    let url = spawn_server(app).await;
    let outer = TestProvider::default();
    let inner = TestProvider::default();
    let response = ClientBuilder::new(reqwest::Client::new())
        .with(PaymentMiddleware::new(outer.clone()))
        .with(PaymentMiddleware::new(inner.clone()).with_max_payment_retries(0))
        .build()
        .get(format!("{url}/free"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(outer.paid().is_empty());
    assert!(inner.paid().is_empty());
}

/// A flow with no retries that sends a prepaid credential pays the request, so
/// a flow below its send is refused.
#[tokio::test]
async fn prepaid_send_without_retries_refuses_nested_payment() {
    let app = Router::new()
        .route("/paid", get(|| async { StatusCode::OK }))
        .route(
            "/upstream",
            get(|request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    payment_required("challenge-2", "charge")
                }
            }),
        );
    let url = spawn_server(app).await;
    let outer = TestProvider {
        prepaid: true,
        ..TestProvider::default()
    };
    let upstream = TestProvider::default();
    let client = reqwest::Client::new();
    let request = client.get(format!("{url}/paid")).build().unwrap();
    let mut exchange = PaysUpstream {
        client,
        upstream: format!("{url}/upstream"),
        provider: upstream.clone(),
        policy: AcceptPaymentPolicy::Always,
        spawn: false,
    };
    let result = send_with_exchange(
        &mut exchange,
        request,
        &outer,
        &AcceptPaymentPolicy::Always,
        &ClientEvents::default(),
        0,
    )
    .await;
    assert!(matches!(
        result,
        Err(FlowError::Send(HttpError::Payment(
            MppError::InvalidConfig(_)
        )))
    ));
    assert!(upstream.paid().is_empty());
}

/// Pays upstream only for a request that carries no credential.
struct PaysUpstreamWhenUnpaid(PaysUpstream);

impl Exchange for PaysUpstreamWhenUnpaid {
    type Error = HttpError;

    async fn send(&mut self, request: reqwest::Request) -> Result<reqwest::Response, HttpError> {
        if request
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION)
        {
            return self
                .0
                .client
                .execute(request)
                .await
                .map_err(HttpError::request);
        }
        Box::pin(self.0.send(request)).await
    }
}

/// After a prepaid credential is refused, the request sent again without it
/// is not paid by the flow, so a payment below it is not refused.
#[tokio::test]
async fn unpaid_send_after_a_refused_prepaid_credential_leaves_payment_below_it() {
    let app = Router::new()
        .route(
            "/paid",
            get(|request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::GONE
                } else {
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/upstream",
            get(|request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    payment_required("challenge-2", "charge")
                }
            }),
        );
    let url = spawn_server(app).await;
    let outer = TestProvider {
        prepaid: true,
        ..TestProvider::default()
    };
    let upstream = TestProvider::default();
    let client = reqwest::Client::new();
    let request = client.get(format!("{url}/paid")).build().unwrap();
    let mut exchange = PaysUpstreamWhenUnpaid(PaysUpstream {
        client,
        upstream: format!("{url}/upstream"),
        provider: upstream.clone(),
        policy: AcceptPaymentPolicy::Always,
        spawn: false,
    });
    let resp = send_with_exchange(
        &mut exchange,
        request,
        &outer,
        &AcceptPaymentPolicy::Always,
        &ClientEvents::default(),
        0,
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(upstream.paid().len(), 1);
}

/// A credential the caller attached is not paid by the flow, so a flow with no
/// retries sending it leaves payment below it.
#[tokio::test]
async fn caller_credential_without_retries_leaves_payment_below_it() {
    let app = Router::new()
        .route(
            "/paid",
            get(|request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    payment_required("challenge-1", "charge")
                }
            }),
        )
        .route(
            "/upstream",
            get(|request: Request<Body>| async move {
                if is_paid(&request) {
                    StatusCode::OK.into_response()
                } else {
                    payment_required("challenge-2", "charge")
                }
            }),
        );
    let url = spawn_server(app).await;
    let outer = TestProvider::default();
    let upstream = TestProvider::default();
    let client = reqwest::Client::new();
    let request = client
        .get(format!("{url}/paid"))
        .header(reqwest::header::AUTHORIZATION, "Payment caller-credential")
        .build()
        .unwrap();
    let mut exchange = PaysUpstream {
        client,
        upstream: format!("{url}/upstream"),
        provider: upstream.clone(),
        policy: AcceptPaymentPolicy::Always,
        spawn: false,
    };
    let resp = Box::pin(send_with_exchange(
        &mut exchange,
        request,
        &outer,
        &AcceptPaymentPolicy::Always,
        &ClientEvents::default(),
        0,
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(upstream.paid().len(), 1);
    assert!(outer.paid().is_empty());
}
