use alloy_transport_mpp::{
    CloseProvider, CloseRequest, MppApplicationWsConnect, VoucherProvider, VoucherRequest,
};
use axum::{
    extract::{
        ws::{rejection::WebSocketUpgradeRejection, Message, WebSocketUpgrade},
        State,
    },
    http::{header::WWW_AUTHENTICATE, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use futures::StreamExt;
use mpp::{
    client::{PaymentContext, PaymentProvider},
    parse_authorization,
    protocol::core::Base64UrlJson,
    MppError, PaymentChallenge, PaymentCredential, PaymentPayload,
};
use serde_json::{json, Value};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex, Notify, OwnedMutexGuard};

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex as StdMutex,
};

#[derive(Clone)]
struct StubProvider;

impl PaymentProvider for StubProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && intent == "session"
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xopen"),
        ))
    }
}

#[derive(Clone)]
struct ContextProvider {
    observed: Arc<Mutex<Option<PaymentContext>>>,
}

impl PaymentProvider for ContextProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && intent == "session"
    }

    async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        panic!("application transport must call pay_with_context")
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        _: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xopen"),
        ))
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        *self.observed.lock().await = Some(context);
        Ok(challenge.clone())
    }

    fn accept_payment_header(&self) -> Option<String> {
        Some("tempo/session".into())
    }
}

impl VoucherProvider for ContextProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request("unexpected voucher request"))
    }
}

impl CloseProvider for ContextProvider {
    async fn close_credential(&self, _: &CloseRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request("unexpected close request"))
    }
}

impl VoucherProvider for StubProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request(
            "socket-bound voucher challenge was not forwarded",
        ))
    }

    async fn next_voucher_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        _: &VoucherRequest,
    ) -> Result<PaymentCredential, MppError> {
        assert_eq!(challenge.id, "challenge-1");
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xvoucher"),
        ))
    }
}

impl CloseProvider for StubProvider {
    async fn close_credential(&self, _: &CloseRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request(
            "socket-bound close challenge was not forwarded",
        ))
    }

    async fn close_credential_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        request: &CloseRequest,
    ) -> Result<PaymentCredential, MppError> {
        assert_eq!(challenge.id, "challenge-1");
        assert_eq!(request.channel_id, "0xchannel");
        assert_eq!(request.cumulative_amount, "37");
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xclose"),
        ))
    }
}

/// Like the Tempo session provider, serializes payments with a lease that is
/// held from `pay` until the payment is committed, rolled back or abandoned.
#[derive(Clone, Default)]
struct TrackingProvider {
    commits: Arc<AtomicUsize>,
    rollbacks: Arc<AtomicUsize>,
    abandons: Arc<AtomicUsize>,
    payment_lock: Arc<Mutex<()>>,
    lease: Arc<StdMutex<Option<OwnedMutexGuard<()>>>>,
}

impl TrackingProvider {
    fn release_lease(&self) {
        self.lease.lock().unwrap().take();
    }
}

impl PaymentProvider for TrackingProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && intent == "session"
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        let lease = Arc::clone(&self.payment_lock).lock_owned().await;
        *self.lease.lock().unwrap() = Some(lease);
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xopen"),
        ))
    }

    async fn commit_payment(
        &self,
        _: &PaymentChallenge,
        _: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.release_lease();
        Ok(())
    }

    async fn rollback_payment(
        &self,
        _: &PaymentChallenge,
        _: &PaymentCredential,
    ) -> Result<(), MppError> {
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
        self.release_lease();
        Ok(())
    }

    fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
        self.abandons.fetch_add(1, Ordering::SeqCst);
        self.release_lease();
    }
}

impl VoucherProvider for TrackingProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request("unexpected voucher request"))
    }
}

fn challenge() -> PaymentChallenge {
    challenge_with_id("challenge-1")
}

fn challenge_with_id(id: &str) -> PaymentChallenge {
    PaymentChallenge::new(
        id,
        // The fixtures serve from 127.0.0.1: clients refuse session Challenges
        // whose realm is not the request host.
        "127.0.0.1",
        "tempo",
        "session",
        Base64UrlJson::from_value(&json!({
            "amount": "0",
            "currency": "0x0000000000000000000000000000000000000001",
            "recipient": "0x0000000000000000000000000000000000000002"
        }))
        .unwrap(),
    )
}

#[derive(Clone)]
struct RefreshProvider {
    voucher_challenges: Arc<Mutex<Vec<String>>>,
}

impl PaymentProvider for RefreshProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && intent == "session"
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xopen"),
        ))
    }
}

impl VoucherProvider for RefreshProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request(
            "socket-bound voucher challenge was not forwarded",
        ))
    }

    async fn next_voucher_for_challenge(
        &self,
        challenge: &PaymentChallenge,
        _: &VoucherRequest,
    ) -> Result<PaymentCredential, MppError> {
        self.voucher_challenges
            .lock()
            .await
            .push(challenge.id.clone());
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xvoucher"),
        ))
    }
}

#[derive(Clone, Default)]
struct RefreshState {
    challenge_requests: Arc<AtomicUsize>,
}

async fn refresh_route(
    State(state): State<RefreshState>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(upgrade) = upgrade else {
        let request = state.challenge_requests.fetch_add(1, Ordering::SeqCst) + 1;
        if request > 1 {
            assert_eq!(headers["payment-session"], "0xchannel");
        }
        let expires = (OffsetDateTime::now_utc() + Duration::seconds(2))
            .format(&Rfc3339)
            .unwrap();
        let header = HeaderValue::from_str(
            &challenge_with_id(&format!("challenge-{request}"))
                .with_expires(expires)
                .to_header()
                .unwrap(),
        )
        .unwrap();
        return (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, header)]).into_response();
    };

    upgrade
        .on_upgrade(|mut socket| async move {
            let opening = socket.next().await.unwrap().unwrap();
            assert!(matches!(opening, Message::Text(_)));
            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-receipt", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();

            tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
            socket
                .send(Message::Text(
                    json!({
                        "mpp": "payment-need-voucher",
                        "data": {
                            "channelId": "0xchannel",
                            "requiredCumulative": "100",
                            "acceptedCumulative": "0",
                            "deposit": "100"
                        }
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();

            let voucher = socket.next().await.unwrap().unwrap();
            let Message::Text(voucher) = voucher else {
                panic!("expected voucher authorization text frame")
            };
            let voucher: Value = serde_json::from_str(&voucher).unwrap();
            let credential =
                parse_authorization(voucher["authorization"].as_str().unwrap()).unwrap();
            assert_eq!(credential.challenge.id, "challenge-2");

            socket
                .send(Message::Text(
                    json!({ "mpp": "message", "data": "after-refresh" })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        })
        .into_response()
}

fn receipt() -> Value {
    json!({
        "method": "tempo",
        "intent": "session",
        "status": "success",
        "timestamp": "2026-07-19T00:00:00Z",
        "reference": "0xchannel",
        "challengeId": "challenge-1",
        "channelId": "0xchannel",
        "acceptedCumulative": "100",
        "spent": "37"
    })
}

async fn route(upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>) -> Response {
    let Ok(upgrade) = upgrade else {
        let header = HeaderValue::from_str(&challenge().to_header().unwrap()).unwrap();
        return (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, header)]).into_response();
    };

    upgrade
        .on_upgrade(|mut socket| async move {
            let authorization = socket.next().await.unwrap().unwrap();
            let Message::Text(authorization) = authorization else {
                panic!("expected authorization text frame")
            };
            let authorization: Value = serde_json::from_str(&authorization).unwrap();
            assert_eq!(authorization["mpp"], "authorization");
            assert!(authorization["authorization"]
                .as_str()
                .unwrap()
                .starts_with("Payment "));

            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-receipt", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();

            let application = socket.next().await.unwrap().unwrap();
            let Message::Text(application) = application else {
                panic!("expected application text frame")
            };
            let application: Value = serde_json::from_str(&application).unwrap();
            assert_eq!(application, json!({ "mpp": "message", "data": "hello" }));

            socket
                .send(Message::Text(
                    json!({
                        "mpp": "payment-need-voucher",
                        "data": {
                            "channelId": "0xchannel",
                            "requiredCumulative": "100",
                            "acceptedCumulative": "0",
                            "deposit": "100"
                        }
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            let voucher = socket.next().await.unwrap().unwrap();
            let Message::Text(voucher) = voucher else {
                panic!("expected voucher authorization text frame")
            };
            assert_eq!(
                serde_json::from_str::<Value>(&voucher).unwrap()["mpp"],
                "authorization"
            );

            socket
                .send(Message::Text(
                    json!({ "mpp": "message", "data": "world" })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();

            let close_request = socket.next().await.unwrap().unwrap();
            let Message::Text(close_request) = close_request else {
                panic!("expected close request text frame")
            };
            assert_eq!(
                serde_json::from_str::<Value>(&close_request).unwrap(),
                json!({ "mpp": "payment-close-request" })
            );

            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-close-ready", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();

            let close_authorization = socket.next().await.unwrap().unwrap();
            let Message::Text(close_authorization) = close_authorization else {
                panic!("expected close authorization text frame")
            };
            let close_authorization: Value = serde_json::from_str(&close_authorization).unwrap();
            assert_eq!(close_authorization["mpp"], "authorization");

            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-receipt", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        })
        .into_response()
}

type DisconnectSignal = Arc<Mutex<Option<oneshot::Sender<bool>>>>;

async fn disconnect_route(
    State(signal): State<DisconnectSignal>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(upgrade) = upgrade else {
        let header = HeaderValue::from_str(&challenge().to_header().unwrap()).unwrap();
        return (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, header)]).into_response();
    };

    upgrade
        .on_upgrade(|mut socket| async move {
            let authorization = socket.next().await.unwrap().unwrap();
            assert!(matches!(authorization, Message::Text(_)));
            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-receipt", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();

            let transport_only_close = matches!(socket.next().await, Some(Ok(Message::Close(_))));
            if let Some(signal) = signal.lock().await.take() {
                let _ = signal.send(transport_only_close);
            }
        })
        .into_response()
}

async fn rejection_route(
    State(message): State<Option<String>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(upgrade) = upgrade else {
        let header = HeaderValue::from_str(&challenge().to_header().unwrap()).unwrap();
        return (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, header)]).into_response();
    };

    upgrade
        .on_upgrade(move |mut socket| async move {
            let authorization = socket.next().await.unwrap().unwrap();
            assert!(matches!(authorization, Message::Text(_)));
            if let Some(message) = message {
                socket.send(Message::Text(message.into())).await.unwrap();
            } else {
                socket.send(Message::Close(None)).await.unwrap();
            }
        })
        .into_response()
}

#[derive(Clone, Default)]
struct StallState {
    sockets: Arc<AtomicUsize>,
    authorized: Arc<Notify>,
}

/// Leaves the first socket's credential unanswered; later sockets get a receipt.
async fn stall_first_route(
    State(state): State<StallState>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let Ok(upgrade) = upgrade else {
        let header = HeaderValue::from_str(&challenge().to_header().unwrap()).unwrap();
        return (StatusCode::PAYMENT_REQUIRED, [(WWW_AUTHENTICATE, header)]).into_response();
    };

    upgrade
        .on_upgrade(|mut socket| async move {
            let authorization = socket.next().await.unwrap().unwrap();
            assert!(matches!(authorization, Message::Text(_)));
            if state.sockets.fetch_add(1, Ordering::SeqCst) == 0 {
                state.authorized.notify_one();
                while socket.next().await.is_some() {}
                return;
            }
            socket
                .send(Message::Text(
                    json!({ "mpp": "payment-receipt", "data": receipt() })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        })
        .into_response()
}

async fn spawn_stall_first_server() -> (String, StallState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = StallState::default();
    let server_state = state.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/", get(stall_first_route))
                .with_state(server_state),
        )
        .await
        .unwrap();
    });
    (format!("ws://{address}/"), state)
}

#[tokio::test]
async fn probes_then_authorizes_and_translates_application_messages() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/", get(route)))
            .await
            .unwrap();
    });

    let connector =
        MppApplicationWsConnect::new(format!("ws://{address}/"), StubProvider, StubProvider);
    let mut socket = connector.connect().await.unwrap();
    socket.send("hello").await.unwrap();
    assert_eq!(socket.next().await.unwrap(), "world");
    assert_eq!(socket.close().await.unwrap()["channelId"], "0xchannel");
}

#[tokio::test]
async fn refreshes_expiring_challenge_before_later_voucher() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = RefreshState::default();
    let server_state = state.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/", get(refresh_route))
                .with_state(server_state),
        )
        .await
        .unwrap();
    });

    let voucher_challenges = Arc::new(Mutex::new(Vec::new()));
    let provider = RefreshProvider {
        voucher_challenges: Arc::clone(&voucher_challenges),
    };
    let connector =
        MppApplicationWsConnect::new(format!("ws://{address}/"), provider.clone(), provider);
    let mut socket = connector.connect().await.unwrap();

    assert_eq!(socket.next().await.unwrap(), "after-refresh");
    assert_eq!(state.challenge_requests.load(Ordering::SeqCst), 2);
    assert_eq!(*voucher_challenges.lock().await, ["challenge-2"]);
}

#[tokio::test]
async fn payment_provider_receives_probe_url_and_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (signal_tx, signal_rx) = oneshot::channel();
    let signal = Arc::new(Mutex::new(Some(signal_tx)));
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/", get(disconnect_route))
                .with_state(signal),
        )
        .await
        .unwrap();
    });

    let observed = Arc::new(Mutex::new(None));
    let provider = ContextProvider {
        observed: Arc::clone(&observed),
    };
    let connector =
        MppApplicationWsConnect::new(format!("ws://{address}/"), provider.clone(), provider)
            .with_header(
                "x-test-routing".parse().unwrap(),
                HeaderValue::from_static("preserved"),
            );
    connector
        .connect()
        .await
        .unwrap()
        .disconnect()
        .await
        .unwrap();

    assert!(signal_rx.await.unwrap());
    let context = observed.lock().await.take().unwrap();
    assert_eq!(context.url.as_str(), format!("http://{address}/"));
    assert_eq!(context.headers["x-test-routing"], "preserved");
    assert_eq!(context.headers["accept-payment"], "tempo/session");
}

#[tokio::test]
async fn disconnect_closes_transport_without_requesting_session_settlement() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (signal_tx, signal_rx) = oneshot::channel();
    let signal = Arc::new(Mutex::new(Some(signal_tx)));
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/", get(disconnect_route))
                .with_state(signal),
        )
        .await
        .unwrap();
    });

    let connector =
        MppApplicationWsConnect::new(format!("ws://{address}/"), StubProvider, StubProvider);
    connector
        .connect()
        .await
        .unwrap()
        .disconnect()
        .await
        .unwrap();

    assert!(signal_rx.await.unwrap());
}

#[tokio::test]
async fn rejected_delivered_credential_retains_provider_recovery_state() {
    for message in [
        Some(json!({ "mpp": "payment-error", "status": 410, "message": "session/channel-not-found" }).to_string()),
        Some("not a receipt".to_string()),
        None,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", get(rejection_route)).with_state(message))
                .await.unwrap();
        });
        let provider = TrackingProvider::default();
        let connector = MppApplicationWsConnect::new(
            format!("ws://{address}/"), provider.clone(), provider.clone(),
        );
        assert!(connector.connect().await.is_err());
        assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
        assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
        server.abort();
    }
}

#[tokio::test]
async fn handshake_timeout_releases_pending_payment() {
    let (url, _state) = spawn_stall_first_server().await;
    let provider = TrackingProvider::default();
    let connector = MppApplicationWsConnect::new(url, provider.clone(), provider.clone())
        .with_handshake_timeout(std::time::Duration::from_secs(5));

    let error = connector
        .clone()
        .with_handshake_timeout(std::time::Duration::from_millis(250))
        .connect()
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);

    connector.connect().await.unwrap();
    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropped_connect_releases_pending_payment() {
    let (url, state) = spawn_stall_first_server().await;
    let provider = TrackingProvider::default();
    let connector = MppApplicationWsConnect::new(url, provider.clone(), provider.clone())
        .with_handshake_timeout(std::time::Duration::from_secs(5));

    tokio::select! {
        _ = connector.connect() => panic!("handshake completed without a receipt"),
        () = state.authorized.notified() => {}
    }
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);

    connector.connect().await.unwrap();
    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn https_only_refuses_plain_ws_outside_loopback() {
    let connector =
        MppApplicationWsConnect::new("ws://api.example.com/", StubProvider, StubProvider)
            .with_require_https(true);
    let error = match connector.connect().await {
        Err(error) => error,
        Ok(_) => panic!("expected HTTPS-only mode to refuse ws://"),
    };
    assert!(
        matches!(&error, alloy_transport_mpp::MppWsError::Payment(MppError::Http(message))
            if message.contains("HTTPS is required") && message.contains("ws://api.example.com")),
        "{error:?}"
    );
}

#[derive(Clone)]
struct MultiIntentProvider {
    accept_payment: Option<String>,
    paid_intents: Arc<StdMutex<Vec<String>>>,
    replace_with: Option<PaymentChallenge>,
}

impl MultiIntentProvider {
    fn new(accept_payment: Option<&str>) -> Self {
        Self {
            accept_payment: accept_payment.map(str::to_owned),
            paid_intents: Arc::new(StdMutex::new(Vec::new())),
            replace_with: None,
        }
    }

    fn with_prepared_replacement(mut self, challenge: PaymentChallenge) -> Self {
        self.replace_with = Some(challenge);
        self
    }
}

impl PaymentProvider for MultiIntentProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        method == "tempo" && matches!(intent, "charge" | "session")
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.paid_intents
            .lock()
            .unwrap()
            .push(challenge.intent.as_str().to_owned());
        Ok(PaymentCredential::new(
            challenge.to_echo(),
            PaymentPayload::hash("0xopen"),
        ))
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        _: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        Ok(self
            .replace_with
            .clone()
            .unwrap_or_else(|| challenge.clone()))
    }

    fn accept_payment_header(&self) -> Option<String> {
        self.accept_payment.clone()
    }
}

impl VoucherProvider for MultiIntentProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request("unexpected voucher request"))
    }
}

fn charge_challenge(id: &str) -> PaymentChallenge {
    let request = Base64UrlJson::from_value(&json!({
        "amount": "1000",
        "currency": "0x20c0000000000000000000000000000000000000",
        "recipient": "0x1111111111111111111111111111111111111111",
    }))
    .unwrap();
    PaymentChallenge::new(id, "127.0.0.1", "tempo", "charge", request)
}

#[tokio::test]
async fn caller_accept_payment_exclusions_prevent_paying_excluded_charge() {
    let observed_accept = Arc::new(StdMutex::new(None::<String>));
    let observed_for_route = Arc::clone(&observed_accept);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(move |headers: HeaderMap| {
                let observed = Arc::clone(&observed_for_route);
                async move {
                    *observed.lock().unwrap() = headers
                        .get("accept-payment")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let header = mpp::format_www_authenticate(&charge_challenge("charge-only"))
                        .expect("format challenge");
                    (
                        StatusCode::PAYMENT_REQUIRED,
                        [(WWW_AUTHENTICATE, HeaderValue::from_str(&header).unwrap())],
                    )
                }
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let provider = MultiIntentProvider::new(Some("tempo/session, tempo/charge;q=0.5"));
    let connector = MppApplicationWsConnect::new(
        format!("ws://{address}/"),
        provider.clone(),
        provider.clone(),
    )
    .with_header(
        "accept-payment".parse().unwrap(),
        HeaderValue::from_static("tempo/session, tempo/charge;q=0"),
    );

    let error = match connector.connect().await {
        Err(error) => error,
        Ok(_) => panic!("excluded tempo/charge must not be paid"),
    };
    assert!(
        matches!(error, alloy_transport_mpp::MppWsError::UnsupportedChallenge),
        "{error:?}"
    );
    assert_eq!(
        observed_accept.lock().unwrap().as_deref(),
        Some("tempo/session, tempo/charge;q=0")
    );
    assert!(provider.paid_intents.lock().unwrap().is_empty());
}

#[tokio::test]
async fn caller_accept_payment_skips_excluded_offer_and_selects_allowed_one() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(
                |upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| async move {
                    match upgrade {
                        Ok(ws) => ws.on_upgrade(|mut socket| async move {
                            let Some(Ok(Message::Text(_))) = socket.next().await else {
                                return;
                            };
                            let receipt = json!({
                                "mpp": "payment-receipt",
                                "data": receipt(),
                            });
                            let _ = socket.send(Message::Text(receipt.to_string().into())).await;
                        }),
                        Err(_) => {
                            let charge =
                                mpp::format_www_authenticate(&charge_challenge("charge-1"))
                                    .expect("format charge");
                            let session =
                                mpp::format_www_authenticate(&challenge_with_id("session-1"))
                                    .expect("format session");
                            let mut headers = HeaderMap::new();
                            headers
                                .append(WWW_AUTHENTICATE, HeaderValue::from_str(&charge).unwrap());
                            headers
                                .append(WWW_AUTHENTICATE, HeaderValue::from_str(&session).unwrap());
                            (StatusCode::PAYMENT_REQUIRED, headers).into_response()
                        }
                    }
                },
            ),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let provider = MultiIntentProvider::new(Some("tempo/charge, tempo/session;q=0.5"));
    let connector = MppApplicationWsConnect::new(
        format!("ws://{address}/"),
        provider.clone(),
        provider.clone(),
    )
    .with_header(
        "accept-payment".parse().unwrap(),
        HeaderValue::from_static("tempo/session, tempo/charge;q=0"),
    );

    let ws = connector.connect().await.unwrap();
    ws.disconnect().await.unwrap();
    assert_eq!(
        provider.paid_intents.lock().unwrap().as_slice(),
        ["session"]
    );
}

#[tokio::test]
async fn provider_accept_payment_exclusions_prevent_paying_excluded_charge() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(|| async move {
                let header = mpp::format_www_authenticate(&charge_challenge("charge-only"))
                    .expect("format challenge");
                (
                    StatusCode::PAYMENT_REQUIRED,
                    [(WWW_AUTHENTICATE, HeaderValue::from_str(&header).unwrap())],
                )
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let provider = MultiIntentProvider::new(Some("tempo/session, tempo/charge;q=0"));
    let connector = MppApplicationWsConnect::new(
        format!("ws://{address}/"),
        provider.clone(),
        provider.clone(),
    );

    let error = match connector.connect().await {
        Err(error) => error,
        Ok(_) => panic!("provider-excluded tempo/charge must not be paid"),
    };
    assert!(
        matches!(error, alloy_transport_mpp::MppWsError::UnsupportedChallenge),
        "{error:?}"
    );
    assert!(provider.paid_intents.lock().unwrap().is_empty());
}

#[tokio::test]
async fn prepared_challenge_cannot_bypass_accept_payment_exclusions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(|| async move {
                let header = mpp::format_www_authenticate(&challenge_with_id("session-1"))
                    .expect("format challenge");
                (
                    StatusCode::PAYMENT_REQUIRED,
                    [(WWW_AUTHENTICATE, HeaderValue::from_str(&header).unwrap())],
                )
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let provider = MultiIntentProvider::new(Some("tempo/session, tempo/charge;q=0"))
        .with_prepared_replacement(charge_challenge("replaced-charge"));
    let connector = MppApplicationWsConnect::new(
        format!("ws://{address}/"),
        provider.clone(),
        provider.clone(),
    );

    let error = match connector.connect().await {
        Err(error) => error,
        Ok(_) => panic!("prepared excluded challenge must not be paid"),
    };
    assert!(
        matches!(error, alloy_transport_mpp::MppWsError::UnsupportedChallenge),
        "{error:?}"
    );
    assert!(provider.paid_intents.lock().unwrap().is_empty());
}

#[tokio::test]
async fn malformed_caller_accept_payment_fails_closed() {
    let provider = MultiIntentProvider::new(Some("tempo/session"));
    let connector =
        MppApplicationWsConnect::new("ws://127.0.0.1:1/", provider.clone(), provider.clone())
            .with_header(
                "accept-payment".parse().unwrap(),
                HeaderValue::from_static("not-a-valid-header"),
            );

    let error = match connector.connect().await {
        Err(error) => error,
        Ok(_) => panic!("malformed Accept-Payment must fail closed"),
    };
    assert!(
        matches!(
            error,
            alloy_transport_mpp::MppWsError::Payment(MppError::InvalidConfig(_))
        ),
        "{error:?}"
    );
    assert!(provider.paid_intents.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unparsable_provider_accept_payment_header_still_connects() {
    let observed_accept = Arc::new(StdMutex::new(None::<String>));
    let observed_for_route = Arc::clone(&observed_accept);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route(
            "/",
            get(
                move |headers: HeaderMap,
                      upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>| {
                    let observed = Arc::clone(&observed_for_route);
                    async move {
                        match upgrade {
                            Ok(ws) => ws.on_upgrade(|mut socket| async move {
                                let Some(Ok(Message::Text(_))) = socket.next().await else {
                                    return;
                                };
                                let receipt = json!({
                                    "mpp": "payment-receipt",
                                    "data": receipt(),
                                });
                                let _ = socket
                                    .send(Message::Text(receipt.to_string().into()))
                                    .await;
                            }),
                            Err(_) => {
                                *observed.lock().unwrap() = headers
                                    .get("accept-payment")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let session =
                                    mpp::format_www_authenticate(&challenge_with_id("session-1"))
                                        .expect("format session");
                                (
                                    StatusCode::PAYMENT_REQUIRED,
                                    [(WWW_AUTHENTICATE, HeaderValue::from_str(&session).unwrap())],
                                )
                                    .into_response()
                            }
                        }
                    }
                },
            ),
        );
        axum::serve(listener, app).await.unwrap();
    });

    for custom_header in ["", "Tempo/Charge"] {
        let provider = MultiIntentProvider::new(Some(custom_header));
        let connector = MppApplicationWsConnect::new(
            format!("ws://{address}/"),
            provider.clone(),
            provider.clone(),
        );
        let ws = connector.connect().await.unwrap();
        ws.disconnect().await.unwrap();
        assert_eq!(
            observed_accept.lock().unwrap().as_deref(),
            Some(custom_header)
        );
        assert_eq!(
            provider.paid_intents.lock().unwrap().as_slice(),
            ["session"]
        );
    }
}
