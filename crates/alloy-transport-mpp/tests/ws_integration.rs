//! Integration tests for `alloy_transport_mpp` against a tiny in-process MPP
//! WebSocket server.
//!
//! Each test spawns a dedicated server on `127.0.0.1:0` that scripts a
//! sequence of MPP frames and asserts the client's responses.

use alloy_json_rpc::{Id, Request};
use alloy_pubsub::PubSubConnect;
use alloy_transport_mpp::{MppEvent, MppWsConnect, VoucherProvider, VoucherRequest};
use futures::{future::BoxFuture, SinkExt, StreamExt};
use mpp::{
    client::{PaymentProvider, DEFAULT_MAX_PAYMENT_RETRIES},
    protocol::core::Base64UrlJson,
    MppError, PaymentChallenge, PaymentCredential, PaymentPayload, Receipt,
};
use serde_json::{from_str as json_from_str, json, to_value as json_to_value, Value};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    spawn,
    sync::{broadcast::Receiver as BroadcastReceiver, oneshot, Notify},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    accept_async, accept_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct StubProvider;

impl PaymentProvider for StubProvider {
    fn supports(&self, _: &str, _: &str) -> bool {
        true
    }
    async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        Ok(PaymentCredential::new(
            ch.to_echo(),
            PaymentPayload::hash("0xdeadbeef"),
        ))
    }
}

#[derive(Clone, Default)]
struct LifecycleProvider {
    /// Pays with a signed transaction for the server to broadcast (pull
    /// mode) instead of the hash of one the client already broadcast.
    pull: bool,
    pays: Arc<AtomicUsize>,
    commits: Arc<AtomicUsize>,
    rollbacks: Arc<AtomicUsize>,
    abandons: Arc<AtomicUsize>,
}

impl PaymentProvider for LifecycleProvider {
    fn supports(&self, _: &str, _: &str) -> bool {
        true
    }

    async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        self.pays.fetch_add(1, Ordering::SeqCst);
        let payload = if self.pull {
            PaymentPayload::transaction("0xsigned")
        } else {
            PaymentPayload::hash("0xlifecycle")
        };
        Ok(PaymentCredential::new(ch.to_echo(), payload))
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

    fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
        self.abandons.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct StubVoucherProvider;

impl VoucherProvider for StubVoucherProvider {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        let ch = test_challenge();
        Ok(PaymentCredential::new(
            ch.to_echo(),
            PaymentPayload::hash("0xvoucher"),
        ))
    }
}

fn test_challenge() -> PaymentChallenge {
    PaymentChallenge::new(
        "test-id",
        "alloy-test",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&json!({"amount":"1000","currency":"USD"})).unwrap(),
    )
}

type ServerStream = WebSocketStream<TcpStream>;

async fn spawn_server<F>(script: F) -> String
where
    F: FnOnce(ServerStream) -> BoxFuture<'static, ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        script(ws).await;
    });
    format!("ws://127.0.0.1:{port}")
}

async fn send_text(ws: &mut ServerStream, value: Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn recv_value(ws: &mut ServerStream) -> Value {
    let msg = ws.next().await.unwrap().unwrap();
    let text = msg.into_text().unwrap();
    json_from_str(&text).unwrap()
}

fn challenge_frame() -> Value {
    json!({
        "type": "challenge",
        "challenge": json_to_value(test_challenge()).unwrap(),
        "error": null,
    })
}

fn receipt_frame() -> Value {
    let receipt = Receipt::success("tempo", "0xreference");
    json!({ "type": "receipt", "receipt": receipt })
}

#[tokio::test]
async fn handshake_emits_challenge_credential_and_receipt_events() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let cred = recv_value(&mut ws).await;
            assert_eq!(cred["type"], "credential");
            assert!(cred["credential"].as_str().unwrap().starts_with("Payment "));
            send_text(&mut ws, receipt_frame()).await;
            // Hold the connection open briefly so the client can observe.
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    // Receipt watch updates.
    timeout(TIMEOUT, handle.receipt.changed())
        .await
        .unwrap()
        .unwrap();
    let r = handle.receipt.borrow().clone().expect("receipt set");
    assert_eq!(r.reference, "0xreference");
    assert_eq!(r.method.as_str(), "tempo");

    // Events stream sees the full handshake in order.
    let e1 = timeout(TIMEOUT, handle.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(e1, MppEvent::Challenge(_)));
    let e2 = timeout(TIMEOUT, handle.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(e2, MppEvent::CredentialSent));
    let e3 = timeout(TIMEOUT, handle.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(e3, MppEvent::Receipt(_)));
}

#[tokio::test]
async fn receipt_commits_payment_state() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            send_text(&mut ws, receipt_frame()).await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    loop {
        let event = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap();
        if matches!(event, MppEvent::Receipt(_)) {
            break;
        }
    }

    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn receipt_frame_without_object_does_not_commit_payment() {
    for body in [json!(null), json!("ok"), json!([])] {
        let url = spawn_server(move |mut ws| {
            Box::pin(async move {
                send_text(&mut ws, challenge_frame()).await;
                let _credential = recv_value(&mut ws).await;
                send_text(&mut ws, json!({ "type": "receipt", "receipt": body })).await;
                sleep(Duration::from_millis(100)).await;
            })
        })
        .await;

        let provider = LifecycleProvider::default();
        let connect = MppWsConnect::new(url, provider.clone());
        let mut events = connect.mpp_handle().events;
        let _connection = connect.connect().await.unwrap();

        let error = next_error(&mut events).await;
        assert!(error.contains("malformed Receipt"), "{error}");
        assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn receipt_object_not_acknowledging_payment_does_not_commit() {
    let mut failed = json_to_value(Receipt::success("tempo", "0xfailed")).unwrap();
    failed["status"] = json!("failed");
    let mut other_method = json_to_value(Receipt::success("tempo", "0xother")).unwrap();
    other_method["method"] = json!("stripe");
    let mut no_reference = json_to_value(Receipt::success("tempo", "0xnone")).unwrap();
    no_reference.as_object_mut().unwrap().remove("reference");
    for body in [json!({}), failed, other_method, no_reference] {
        // Hold the acknowledging Receipt until the test has checked that the
        // first one committed nothing, or the second can commit before then.
        let (checked_tx, checked_rx) = oneshot::channel::<()>();
        let url = spawn_server(move |mut ws| {
            Box::pin(async move {
                send_text(&mut ws, challenge_frame()).await;
                let _credential = recv_value(&mut ws).await;
                send_text(&mut ws, json!({ "type": "receipt", "receipt": body })).await;
                // The connection stays open and the payment pending, so a
                // later Receipt still commits it.
                if checked_rx.await.is_err() {
                    return;
                }
                send_text(&mut ws, receipt_frame()).await;
                sleep(Duration::from_millis(100)).await;
            })
        })
        .await;

        let provider = LifecycleProvider::default();
        let connect = MppWsConnect::new(url, provider.clone());
        let mut events = connect.mpp_handle().events;
        let _connection = connect.connect().await.unwrap();

        let error = next_error(&mut events).await;
        assert!(error.contains("does not acknowledge"), "{error}");
        assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
        checked_tx.send(()).unwrap();
        loop {
            let event = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap();
            if matches!(event, MppEvent::Receipt(_)) {
                break;
            }
        }
        assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
        assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn unacknowledged_payment_is_abandoned_at_the_receipt_deadline() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            // A non-acknowledging Receipt every 150ms for 2s: if each one
            // extended the deadline, it would fire only ~500ms after the last.
            for _ in 0..14 {
                send_text(&mut ws, json!({ "type": "receipt", "receipt": {} })).await;
                sleep(Duration::from_millis(150)).await;
            }
            sleep(Duration::from_secs(2)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(500));
    let mut events = connect.mpp_handle().events;
    let started = Instant::now();
    let _connection = connect.connect().await.unwrap();

    loop {
        let error = next_error(&mut events).await;
        if error.contains("in time") {
            break;
        }
        assert!(error.contains("does not acknowledge"), "{error}");
    }
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(450), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn payment_without_any_receipt_is_abandoned_at_the_receipt_deadline() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            sleep(Duration::from_secs(3)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(300));
    let mut events = connect.mpp_handle().events;
    let started = Instant::now();
    let _connection = connect.connect().await.unwrap();

    let error = next_error(&mut events).await;
    assert!(error.contains("in time"), "{error}");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn payment_is_abandoned_at_the_receipt_deadline_while_a_write_blocks() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            // Stop reading but hold the socket open, so the client's writes
            // fill the TCP buffers and block.
            sleep(Duration::from_secs(5)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(500));
    let mut events = connect.mpp_handle().events;
    let started = Instant::now();
    let frontend = connect.into_service().await.unwrap();

    // 32 MiB of outbound RPCs: more than loopback TCP buffers hold.
    let raw = format!("0x{}", "ab".repeat(512 * 1024));
    for id in 0..32 {
        let req = Request::new("eth_sendRawTransaction", Id::Number(id), [raw.clone()])
            .serialize()
            .unwrap();
        let frontend = frontend.clone();
        spawn(async move {
            let _ = frontend.send(req).await;
        });
    }

    let error = next_error(&mut events).await;
    assert!(error.contains("in time"), "{error}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(450), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(2000), "{elapsed:?}");
    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
}

/// Pays with a credential larger than loopback TCP buffers hold.
#[derive(Clone)]
struct LargeCredentialProvider {
    /// Bytes of the credential's hash payload, before hex encoding.
    bytes: usize,
    abandons: Arc<AtomicUsize>,
}

impl Default for LargeCredentialProvider {
    fn default() -> Self {
        Self {
            bytes: 16 * 1024 * 1024,
            abandons: Arc::default(),
        }
    }
}

impl PaymentProvider for LargeCredentialProvider {
    fn supports(&self, _: &str, _: &str) -> bool {
        true
    }

    async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        Ok(PaymentCredential::new(
            ch.to_echo(),
            PaymentPayload::hash(format!("0x{}", "ab".repeat(self.bytes))),
        ))
    }

    fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
        self.abandons.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn payment_is_abandoned_at_the_receipt_deadline_while_the_credential_write_blocks() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            // Never read the credential, so the client's write fills the TCP
            // buffers and blocks. Without a bound on the write, the payment
            // would stay pending until this socket closes.
            sleep(Duration::from_secs(10)).await;
        })
    })
    .await;

    let provider = LargeCredentialProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(500));
    let mut events = connect.mpp_handle().events;
    let started = Instant::now();
    let _connection = connect.connect().await.unwrap();

    let error = next_error(&mut events).await;
    assert!(error.contains("in time"), "{error}");
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn slow_credential_write_keeps_the_full_receipt_window() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let config = WebSocketConfig::default()
            .max_message_size(None)
            .max_frame_size(None);
        let mut ws = accept_async_with_config(stream, Some(config))
            .await
            .unwrap();
        send_text(&mut ws, challenge_frame()).await;
        // Read the credential late, so the client's write takes about half
        // the timeout, then answer inside the window that starts once the
        // write completes but after the one that started before it.
        sleep(Duration::from_millis(1000)).await;
        let _credential = ws.next().await.unwrap().unwrap();
        sleep(Duration::from_millis(1300)).await;
        send_text(&mut ws, receipt_frame()).await;
        sleep(Duration::from_millis(500)).await;
    });
    let url = format!("ws://127.0.0.1:{port}");

    let provider = LargeCredentialProvider {
        bytes: 4 * 1024 * 1024,
        ..LargeCredentialProvider::default()
    };
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_secs(2));
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    loop {
        let event = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap();
        match event {
            MppEvent::Receipt(_) => break,
            MppEvent::Error(error) => panic!("{error}"),
            _ => {}
        }
    }
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

fn data_frame() -> Value {
    let notification = json!({
        "jsonrpc": "2.0",
        "method": "eth_subscription",
        "params": { "subscription": "0x1", "result": "0x1" },
    });
    json!({ "type": "message", "data": notification.to_string() })
}

#[tokio::test]
async fn data_stream_longer_than_the_receipt_deadline_keeps_the_payment() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            // Stream Data for ~1s, more than three timeouts, and send the
            // payment's Receipt only at the end.
            for _ in 0..10 {
                send_text(&mut ws, data_frame()).await;
                sleep(Duration::from_millis(100)).await;
            }
            send_text(&mut ws, receipt_frame()).await;
            sleep(Duration::from_millis(500)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(300));
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    loop {
        match timeout(TIMEOUT, events.recv()).await.unwrap().unwrap() {
            MppEvent::Receipt(_) => break,
            MppEvent::Error(error) => panic!("unexpected error: {error}"),
            _ => {}
        }
    }
    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unacknowledged_receipts_after_data_end_at_the_receipt_deadline() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            for _ in 0..3 {
                send_text(&mut ws, data_frame()).await;
                sleep(Duration::from_millis(100)).await;
            }
            // Non-acknowledging Receipts, then Data, every 100ms for 2s: the
            // first Receipt re-arms the deadline and nothing extends it.
            for _ in 0..10 {
                send_text(&mut ws, json!({ "type": "receipt", "receipt": {} })).await;
                sleep(Duration::from_millis(100)).await;
                send_text(&mut ws, data_frame()).await;
                sleep(Duration::from_millis(100)).await;
            }
            sleep(Duration::from_secs(2)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect =
        MppWsConnect::new(url, provider.clone()).with_handshake_timeout(Duration::from_millis(300));
    let mut events = connect.mpp_handle().events;
    let started = Instant::now();
    let _connection = connect.connect().await.unwrap();

    loop {
        let error = next_error(&mut events).await;
        if error.contains("in time") {
            break;
        }
        assert!(error.contains("does not acknowledge"), "{error}");
    }
    // Data for ~300ms, then the 300ms window after the first Receipt.
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(550), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unreadable_receipt_keeps_payment_and_connection() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            // An explicit null `externalId` makes the Receipt unreadable, while
            // its status, method and reference still acknowledge the payment.
            let mut receipt = json_to_value(Receipt::success("tempo", "0xfirst")).unwrap();
            receipt["externalId"] = Value::Null;
            send_text(&mut ws, json!({ "type": "receipt", "receipt": receipt })).await;
            send_text(&mut ws, receipt_frame()).await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    let error = next_error(&mut events).await;
    assert!(error.contains("unreadable Receipt"), "{error}");
    // The connection stays open: the next readable Receipt still arrives.
    loop {
        let event = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap();
        if matches!(event, MppEvent::Receipt(_)) {
            break;
        }
    }

    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn server_error_rolls_back_payment_state() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({ "type": "error", "error": "credential rejected" }),
            )
            .await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    loop {
        let event = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap();
        if matches!(event, MppEvent::Error(_)) {
            break;
        }
    }

    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn close_before_receipt_abandons_transient_payment_state() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _credential = recv_value(&mut ws).await;
            ws.close(None).await.unwrap();
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let _connection = connect.connect().await.unwrap();

    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn json_rpc_round_trips_through_mpp_message_envelope() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Handshake.
            send_text(&mut ws, challenge_frame()).await;
            let _cred = recv_value(&mut ws).await;

            // Receive the wrapped JSON-RPC request.
            let outbound = recv_value(&mut ws).await;
            assert_eq!(outbound["type"], "message");
            let inner = &outbound["data"];
            assert_eq!(inner["method"], "eth_blockNumber");
            let id = inner["id"].clone();

            // Echo back a wrapped JSON-RPC response.
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": "0x1234",
            });
            // mpp-rs's WsServerMessage::Data has data: String (JSON-encoded).
            send_text(
                &mut ws,
                json!({ "type": "message", "data": response.to_string() }),
            )
            .await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let frontend = MppWsConnect::new(url, StubProvider)
        .into_service()
        .await
        .unwrap();
    let req = Request::new("eth_blockNumber", Id::Number(1), ())
        .serialize()
        .unwrap();
    let resp = timeout(TIMEOUT, frontend.send(req)).await.unwrap().unwrap();
    let payload = resp.payload.as_success().unwrap();
    assert_eq!(payload.get(), "\"0x1234\"");
}

#[tokio::test]
async fn progress_does_not_leave_a_blocked_voucher_write_unbounded() {
    #[derive(Clone)]
    struct LargeVoucher;
    impl VoucherProvider for LargeVoucher {
        async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
            LargeCredentialProvider::default()
                .pay(&test_challenge())
                .await
        }
    }
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({"type":"needVoucher", "channelId":"0xchannel",
            "requiredCumulative":"2000","acceptedCumulative":"1000","deposit":"5000"}),
            )
            .await;
            sleep(Duration::from_secs(10)).await;
        })
    })
    .await;
    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone())
        .with_voucher_provider(LargeVoucher)
        .with_handshake_timeout(Duration::from_millis(500));
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();
    let error = next_error(&mut events).await;
    assert!(error.contains("in time"), "{error}");
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn need_voucher_with_provider_emits_voucher_credential() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({
                    "type": "needVoucher",
                    "channelId": "0xchannel",
                    "requiredCumulative": "2000",
                    "acceptedCumulative": "1000",
                    "deposit": "5000",
                }),
            )
            .await;
            // Expect a second credential frame in response.
            let cred = recv_value(&mut ws).await;
            assert_eq!(cred["type"], "credential");
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider).with_voucher_provider(StubVoucherProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    // Drain events until we see VoucherSent.
    let mut saw_voucher = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::VoucherSent = ev {
            saw_voucher = true;
            break;
        }
    }
    assert!(saw_voucher, "expected VoucherSent event");
}

#[tokio::test]
async fn need_voucher_without_provider_surfaces_error_event() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({
                    "type": "needVoucher",
                    "channelId": "0xchannel",
                    "requiredCumulative": "2000",
                    "acceptedCumulative": "1000",
                    "deposit": "5000",
                }),
            )
            .await;
            // Translator should error and close; absorb the close.
            let _ = ws.next().await;
        })
    })
    .await;

    // Default voucher provider = NoVoucher.
    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut saw_error = false;
    let mut saw_need_voucher = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        match ev {
            MppEvent::NeedVoucher(_) => saw_need_voucher = true,
            MppEvent::Error(_) => {
                saw_error = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_need_voucher, "expected NeedVoucher event");
    assert!(
        saw_error,
        "expected Error event when NoVoucher provider rejects"
    );
}

#[tokio::test]
async fn duplicate_challenge_or_voucher_closes_connection() {
    // Test (a): two Challenge frames back-to-back before the first pay completes.
    // The provider blocks until released so the second Challenge arrives while
    // the first JoinHandle is still pending.
    #[derive(Clone)]
    struct BlockingProvider(Arc<Notify>);
    impl PaymentProvider for BlockingProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.notified().await;
            Ok(PaymentCredential::new(
                ch.to_echo(),
                PaymentPayload::hash("0xfeedface"),
            ))
        }
    }

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            send_text(&mut ws, challenge_frame()).await;
            // Drain whatever the client sends until the socket dies.
            while let Some(msg) = ws.next().await {
                if msg.is_err() {
                    break;
                }
            }
        })
    })
    .await;

    let release = Arc::new(Notify::new());
    let connect = MppWsConnect::new(url, BlockingProvider(release.clone()));
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    // Drop the connector so its `events_tx` sender clone goes away — the
    // broadcast channel only closes once *all* senders are gone.
    drop(connect);

    // The translator should close because the second Challenge is duplicate.
    // The pending pay task is aborted on shutdown — release the latch so it
    // doesn't hold the test open if abort racy.
    release.notify_waiters();

    // Receiver should eventually close (RecvError::Closed) once the translator exits.
    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(closed, "translator should close after duplicate Challenge");
}

#[tokio::test]
async fn duplicate_need_voucher_closes_connection() {
    #[derive(Clone)]
    struct BlockingVoucher(Arc<Notify>);
    impl VoucherProvider for BlockingVoucher {
        async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
            self.0.notified().await;
            let ch = test_challenge();
            Ok(PaymentCredential::new(
                ch.to_echo(),
                PaymentPayload::hash("0xvoucher"),
            ))
        }
    }

    let voucher_frame = json!({
        "type": "needVoucher",
        "channelId": "0xchannel",
        "requiredCumulative": "2000",
        "acceptedCumulative": "1000",
        "deposit": "5000",
    });

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Complete the initial challenge handshake.
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            // Two needVoucher frames back-to-back.
            send_text(&mut ws, voucher_frame.clone()).await;
            send_text(&mut ws, voucher_frame).await;
            while let Some(msg) = ws.next().await {
                if msg.is_err() {
                    break;
                }
            }
        })
    })
    .await;

    let release = Arc::new(Notify::new());
    let connect = MppWsConnect::new(url, StubProvider)
        .with_voucher_provider(BlockingVoucher(release.clone()));
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    drop(connect);

    release.notify_waiters();

    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(
        closed,
        "translator should close after duplicate NeedVoucher"
    );
}

#[tokio::test]
async fn payment_provider_error_surfaces_event_and_closes() {
    // The provider rejects the challenge with an error; the translator must
    // surface it as MppEvent::Error and close.
    #[derive(Clone)]
    struct FailingProvider;
    impl PaymentProvider for FailingProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            Err(MppError::bad_request("nope"))
        }
    }

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            // Client should NOT send a credential; just absorb whatever ends the conn.
            let _ = ws.next().await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, FailingProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut saw_error = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::Error(s) = ev {
            assert!(s.contains("nope") || !s.is_empty());
            saw_error = true;
            break;
        }
    }
    assert!(
        saw_error,
        "expected Error event when payment provider returns Err"
    );
}

#[tokio::test]
async fn voucher_provider_error_surfaces_event_and_closes() {
    #[derive(Clone)]
    struct FailingVoucher;
    impl VoucherProvider for FailingVoucher {
        async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
            Err(MppError::bad_request("voucher unavailable"))
        }
    }

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({
                    "type": "needVoucher",
                    "channelId": "0xchannel",
                    "requiredCumulative": "2000",
                    "acceptedCumulative": "1000",
                    "deposit": "5000",
                }),
            )
            .await;
            let _ = ws.next().await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider).with_voucher_provider(FailingVoucher);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut saw_error = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::Error(_) = ev {
            saw_error = true;
            break;
        }
    }
    assert!(
        saw_error,
        "expected Error event when voucher provider returns Err"
    );
}

#[tokio::test]
async fn multiple_json_rpc_requests_round_trip_in_session() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Handshake.
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            // Echo back a fixed result for each incoming request.
            for _ in 0..3 {
                let outbound = recv_value(&mut ws).await;
                assert_eq!(outbound["type"], "message");
                let inner = &outbound["data"];
                let id = inner["id"].clone();
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": format!("0x{}", id),
                });
                send_text(
                    &mut ws,
                    json!({ "type": "message", "data": response.to_string() }),
                )
                .await;
            }
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let frontend = MppWsConnect::new(url, StubProvider)
        .into_service()
        .await
        .unwrap();
    for i in 1..=3u64 {
        let req = Request::new("eth_blockNumber", Id::Number(i), ())
            .serialize()
            .unwrap();
        let resp = timeout(TIMEOUT, frontend.send(req)).await.unwrap().unwrap();
        let payload = resp.payload.as_success().unwrap();
        assert_eq!(payload.get(), &format!("\"0x{i}\""));
    }
}

#[tokio::test]
async fn request_buffered_until_handshake_completes() {
    // Verifies that an RPC issued before the challenge arrives is held in
    // the frontend channel and only flushed once the credential is sent.
    // Server-side ordering of reads guarantees the property: credential
    // MUST come before the wrapped JSON-RPC `message`.
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Delay so the client has time to push the RPC into the channel
            // before the challenge is even on the wire.
            sleep(Duration::from_millis(150)).await;
            send_text(&mut ws, challenge_frame()).await;

            // The very first frame from the client must be the credential,
            // not the queued JSON-RPC message.
            let first = recv_value(&mut ws).await;
            assert_eq!(first["type"], "credential");

            // The next frame is the buffered JSON-RPC request.
            let second = recv_value(&mut ws).await;
            assert_eq!(second["type"], "message");
            let id = second["data"]["id"].clone();
            let response = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": "0xqueued",
            });
            send_text(
                &mut ws,
                json!({ "type": "message", "data": response.to_string() }),
            )
            .await;
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let frontend = MppWsConnect::new(url, StubProvider)
        .into_service()
        .await
        .unwrap();
    let req = Request::new("eth_blockNumber", Id::Number(1), ())
        .serialize()
        .unwrap();
    let resp = timeout(TIMEOUT, frontend.send(req)).await.unwrap().unwrap();
    let payload = resp.payload.as_success().unwrap();
    assert_eq!(payload.get(), "\"0xqueued\"");
}

#[tokio::test]
async fn re_challenge_mid_session_pays_again() {
    // Server sends two challenges (with a gap so the first pay completes
    // before the second arrives) and expects two credentials.
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let first = recv_value(&mut ws).await;
            assert_eq!(first["type"], "credential");
            // Brief gap so `pending_pay` is None when the next challenge lands.
            sleep(Duration::from_millis(50)).await;
            send_text(&mut ws, challenge_frame()).await;
            let second = recv_value(&mut ws).await;
            assert_eq!(second["type"], "credential");
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let provider = LifecycleProvider {
        pull: true,
        ..Default::default()
    };
    let connect = MppWsConnect::new(url, provider.clone());
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut challenges = 0;
    let mut credentials_sent = 0;
    while let Ok(Ok(ev)) = timeout(Duration::from_millis(800), handle.events.recv()).await {
        match ev {
            MppEvent::Challenge(_) => challenges += 1,
            MppEvent::CredentialSent => credentials_sent += 1,
            _ => {}
        }
        if challenges == 2 && credentials_sent == 2 {
            break;
        }
    }
    assert_eq!(challenges, 2, "expected two challenges");
    assert_eq!(credentials_sent, 2, "expected two credentials sent");
    assert_eq!(provider.pays.load(Ordering::SeqCst), 2);
    // The superseded credential's payment is rolled back before paying again.
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn re_challenge_after_settled_payment_does_not_pay_again() {
    // The first credential carries the hash of a transaction the client
    // already broadcast. A new challenge before its receipt must not be paid.
    let (second_frame_tx, second_frame_rx) = oneshot::channel();
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let first = recv_value(&mut ws).await;
            assert_eq!(first["type"], "credential");
            let mut replacement = challenge_frame();
            replacement["challenge"]["id"] = json!("replacement-id");
            send_text(&mut ws, replacement).await;
            // The client closes instead of sending a second credential.
            let next = timeout(TIMEOUT, ws.next()).await.unwrap();
            let _ = second_frame_tx.send(match next {
                Some(Ok(Message::Text(text))) => Some(text.to_string()),
                _ => None,
            });
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let mut events = connect.mpp_handle().events;
    let _connection = connect.connect().await.unwrap();

    let error = next_error(&mut events).await;
    assert!(error.contains("outcome unknown"), "{error}");
    assert!(error.contains("0xlifecycle"), "{error}");
    assert_eq!(
        timeout(TIMEOUT, second_frame_rx).await.unwrap().unwrap(),
        None,
        "no second credential is sent"
    );
    assert_eq!(provider.pays.load(Ordering::SeqCst), 1);
    assert_eq!(provider.commits.load(Ordering::SeqCst), 0);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 0);

    // The settled payment's outcome is unknown, so it is abandoned, not
    // rolled back, and the transport refuses to reconnect.
    timeout(TIMEOUT, async {
        while provider.abandons.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let Err(error) = connect.connect().await else {
        panic!("reconnected after the settled payment's outcome went unknown");
    };
    assert!(
        error.to_string().contains("fatal error; not reconnecting"),
        "{error}"
    );
}

#[tokio::test]
async fn re_challenge_after_data_pays_again_and_keeps_the_connection() {
    // The server serves the first (hash) payment with Data, then asks for
    // another payment before sending the first payment's Receipt.
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let first = recv_value(&mut ws).await;
            assert_eq!(first["type"], "credential");
            send_text(&mut ws, data_frame()).await;
            let mut replacement = challenge_frame();
            replacement["challenge"]["id"] = json!("replacement-id");
            send_text(&mut ws, replacement).await;
            let second = recv_value(&mut ws).await;
            assert_eq!(second["type"], "credential");
            send_text(&mut ws, receipt_frame()).await;

            // The connection keeps serving requests.
            let outbound = recv_value(&mut ws).await;
            assert_eq!(outbound["type"], "message");
            let response = json!({
                "jsonrpc": "2.0",
                "id": outbound["data"]["id"].clone(),
                "result": "0x1234",
            });
            send_text(
                &mut ws,
                json!({ "type": "message", "data": response.to_string() }),
            )
            .await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone());
    let mut events = connect.mpp_handle().events;
    let frontend = connect.into_service().await.unwrap();

    let mut credentials_sent = 0;
    loop {
        match timeout(TIMEOUT, events.recv()).await.unwrap().unwrap() {
            MppEvent::CredentialSent => credentials_sent += 1,
            MppEvent::Receipt(_) => break,
            MppEvent::Error(error) => panic!("unexpected error: {error}"),
            _ => {}
        }
    }
    assert_eq!(credentials_sent, 2);

    let request = Request::new("eth_blockNumber", Id::Number(1), ())
        .serialize()
        .unwrap();
    let response = timeout(TIMEOUT, frontend.send(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.payload.as_success().unwrap().get(), "\"0x1234\"");
    assert_eq!(provider.pays.load(Ordering::SeqCst), 2);
    // As before, the superseded payment is rolled back before paying again,
    // and the Receipt commits the replacement.
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(provider.commits.load(Ordering::SeqCst), 1);
    assert_eq!(provider.abandons.load(Ordering::SeqCst), 0);
}

/// Waits for the next [`MppEvent::Error`] and returns its message.
async fn next_error(events: &mut BroadcastReceiver<MppEvent>) -> String {
    loop {
        if let MppEvent::Error(message) = timeout(TIMEOUT, events.recv()).await.unwrap().unwrap() {
            return message;
        }
    }
}

#[tokio::test]
async fn payments_per_connection_are_capped() {
    for (configured, limit) in [(None, DEFAULT_MAX_PAYMENT_RETRIES), (Some(1), 1)] {
        let url = spawn_server(|mut ws| {
            Box::pin(async move {
                for round in 0..25 {
                    let mut frame = challenge_frame();
                    frame["challenge"]["id"] = json!(format!("id-{round}"));
                    if ws
                        .send(Message::Text(frame.to_string().into()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Some(Ok(_credential)) = ws.next().await else {
                        return;
                    };
                    send_text(&mut ws, receipt_frame()).await;
                }
            })
        })
        .await;

        let provider = LifecycleProvider::default();
        let mut connect = MppWsConnect::new(url, provider.clone());
        if let Some(max_payments) = configured {
            connect = connect.with_max_payments(max_payments);
        }
        let mut events = connect.mpp_handle().events;
        let _connection = connect.connect().await.unwrap();

        let error = next_error(&mut events).await;
        assert!(
            error.contains(&format!("payment limit of {limit}")),
            "{error}"
        );
        assert_eq!(provider.pays.load(Ordering::SeqCst), limit);
        assert_eq!(provider.commits.load(Ordering::SeqCst), limit);
    }
}

#[tokio::test]
async fn server_close_frame_closes_connection() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Send a Close frame straight away.
            ws.close(None).await.ok();
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    drop(connect);

    // Translator should exit; eventually the events channel closes once the
    // last sender (the translator's clone) is dropped.
    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(closed, "translator should close after server Close frame");
}

#[tokio::test]
async fn binary_frame_closes_connection() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Send an unsolicited binary frame; translator only handles text.
            ws.send(Message::Binary(vec![0xde, 0xad, 0xbe, 0xef].into()))
                .await
                .unwrap();
            let _ = ws.next().await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    drop(connect);

    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(closed, "translator should close on binary frame");
}

#[tokio::test]
async fn malformed_challenge_closes_connection() {
    // The outer envelope is valid, but the inner `challenge` payload cannot
    // be deserialized into a PaymentChallenge.
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(
                &mut ws,
                json!({
                    "type": "challenge",
                    "challenge": "not-an-object",
                    "error": null,
                }),
            )
            .await;
            let _ = ws.next().await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    drop(connect);

    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(closed, "translator should close on malformed challenge");
}

#[tokio::test]
async fn malformed_data_payload_closes_connection() {
    // Handshake completes, then server sends a Data frame whose inner
    // payload is not valid JSON-RPC. The translator must close.
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(
                &mut ws,
                json!({ "type": "message", "data": "not json at all" }),
            )
            .await;
            let _ = ws.next().await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();
    drop(connect);

    let mut closed = false;
    for _ in 0..50 {
        match timeout(Duration::from_millis(100), handle.events.recv()).await {
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => continue,
        }
    }
    assert!(closed, "translator should close on malformed Data payload");
}

#[tokio::test]
async fn multiple_receipts_update_watch_channel() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            // Two distinct receipts back-to-back.
            send_text(
                &mut ws,
                json!({
                    "type": "receipt",
                    "receipt": Receipt::success("tempo", "0xfirst"),
                }),
            )
            .await;
            send_text(
                &mut ws,
                json!({
                    "type": "receipt",
                    "receipt": Receipt::success("tempo", "0xsecond"),
                }),
            )
            .await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    // The broadcast event channel sees one event per receipt — collect both.
    let mut refs = Vec::new();
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::Receipt(r) = ev {
            refs.push(r.reference);
            if refs.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(refs, vec!["0xfirst".to_string(), "0xsecond".to_string()]);

    // The watch channel collapses to the most recent value; assert it
    // converges on the second receipt (may already be there).
    if handle
        .receipt
        .borrow()
        .as_ref()
        .map(|r| r.reference.as_str())
        != Some("0xsecond")
    {
        timeout(TIMEOUT, handle.receipt.changed())
            .await
            .unwrap()
            .unwrap();
    }
    let latest = handle
        .receipt
        .borrow()
        .as_ref()
        .expect("latest receipt")
        .reference
        .clone();
    assert_eq!(latest, "0xsecond");
}

#[tokio::test]
async fn multiple_event_subscribers_each_receive_handshake() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            let _ = recv_value(&mut ws).await;
            send_text(&mut ws, receipt_frame()).await;
            sleep(Duration::from_millis(100)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut h1 = connect.mpp_handle();
    let mut h2 = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    async fn drain_until_receipt(rx: &mut BroadcastReceiver<MppEvent>) -> bool {
        let mut saw_challenge = false;
        let mut saw_credential = false;
        let mut saw_receipt = false;
        while let Ok(Ok(ev)) = timeout(TIMEOUT, rx.recv()).await {
            match ev {
                MppEvent::Challenge(_) => saw_challenge = true,
                MppEvent::CredentialSent => saw_credential = true,
                MppEvent::Receipt(_) => {
                    saw_receipt = true;
                    break;
                }
                _ => {}
            }
        }
        saw_challenge && saw_credential && saw_receipt
    }

    assert!(drain_until_receipt(&mut h1.events).await);
    assert!(drain_until_receipt(&mut h2.events).await);
}

#[tokio::test]
async fn server_error_frame_surfaces_event_and_closes() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, json!({ "type": "error", "error": "bad request" })).await;
            sleep(Duration::from_millis(50)).await;
        })
    })
    .await;

    let connect = MppWsConnect::new(url, StubProvider);
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let ev = timeout(TIMEOUT, handle.events.recv())
        .await
        .unwrap()
        .unwrap();
    match ev {
        MppEvent::Error(s) => assert_eq!(s, "bad request"),
        other => panic!("unexpected event: {other:?}"),
    }
}

#[tokio::test]
async fn excluded_challenge_skips_pay() {
    #[derive(Clone, Default)]
    struct SelectiveProvider(Arc<AtomicUsize>);
    impl PaymentProvider for SelectiveProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        fn accept_payment_header(&self) -> Option<String> {
            Some("*/*, tempo/charge;q=0".into())
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(MppError::bad_request("should not be called"))
        }
    }

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            // Server must not receive a credential frame.
            let next = timeout(Duration::from_millis(200), ws.next()).await;
            assert!(next.is_err() || matches!(next, Ok(None) | Ok(Some(Err(_)))));
        })
    })
    .await;

    let pay_calls = Arc::new(AtomicUsize::new(0));
    let connect = MppWsConnect::new(url, SelectiveProvider(pay_calls.clone()));
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let error = next_error(&mut handle.events).await;
    assert!(error.contains("Accept-Payment"), "{error}");
    assert_eq!(pay_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unsupported_challenge_skips_pay_and_closes_fatal() {
    #[derive(Clone, Default)]
    struct UnsupportedProvider(Arc<AtomicUsize>);
    impl PaymentProvider for UnsupportedProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            false
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(MppError::bad_request("should not be called"))
        }
    }

    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            // Server must not receive a credential frame.
            let next = timeout(Duration::from_millis(200), ws.next()).await;
            assert!(next.is_err() || matches!(next, Ok(None) | Ok(Some(Err(_)))));
        })
    })
    .await;

    let pay_calls = Arc::new(AtomicUsize::new(0));
    let connect = MppWsConnect::new(url, UnsupportedProvider(pay_calls.clone()));
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut saw_unsupported = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::Error(s) = ev {
            assert!(s.contains("does not support"), "unexpected error: {s}");
            saw_unsupported = true;
            break;
        }
    }
    assert!(saw_unsupported, "expected unsupported-method error event");
    assert_eq!(
        pay_calls.load(Ordering::SeqCst),
        0,
        "pay() must not be invoked"
    );
}

#[tokio::test]
async fn handshake_timeout_surfaces_error_when_server_silent() {
    let url = spawn_server(|mut ws| {
        Box::pin(async move {
            // Hold the connection open without sending any frame.
            let _ = timeout(Duration::from_secs(2), ws.next()).await;
        })
    })
    .await;

    let connect =
        MppWsConnect::new(url, StubProvider).with_handshake_timeout(Duration::from_millis(200));
    let mut handle = connect.mpp_handle();
    let _conn = connect.connect().await.unwrap();

    let mut saw_timeout = false;
    while let Ok(Ok(ev)) = timeout(TIMEOUT, handle.events.recv()).await {
        if let MppEvent::Error(s) = ev {
            assert!(s.contains("timed out"), "unexpected error message: {s}");
            saw_timeout = true;
            break;
        }
    }
    assert!(saw_timeout, "expected handshake timeout error event");
}

#[tokio::test]
async fn fatal_provider_error_does_not_re_invoke_pay() {
    // The server issues a challenge on every accept; any reconnect would
    // surface as another accept and another `pay()` call.
    #[derive(Clone, Default)]
    struct CountingFailingProvider(Arc<AtomicUsize>);
    impl PaymentProvider for CountingFailingProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(MppError::bad_request("insufficient funds"))
        }
    }

    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts_srv = accepts.clone();
    spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                if let Ok(mut ws) = accept_async(stream).await {
                    send_text(&mut ws, challenge_frame()).await;
                    let _ = timeout(Duration::from_millis(200), ws.next()).await;
                }
            });
        }
    });
    let url = format!("ws://127.0.0.1:{port}");

    let pay_calls = Arc::new(AtomicUsize::new(0));
    let connect = MppWsConnect::new(url, CountingFailingProvider(pay_calls.clone()))
        .with_max_retries(5)
        .with_retry_interval(Duration::from_millis(10));
    let _frontend = connect.into_service().await.unwrap();

    // Long enough that several reconnects would happen if classification were wrong.
    sleep(Duration::from_millis(800)).await;

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "fatal error must not trigger reconnects"
    );
    assert_eq!(
        pay_calls.load(Ordering::SeqCst),
        1,
        "pay() must not be re-invoked"
    );
}

#[tokio::test]
async fn close_after_credential_does_not_re_invoke_pay() {
    #[derive(Clone, Default)]
    struct CountingProvider(Arc<AtomicUsize>);
    impl PaymentProvider for CountingProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(PaymentCredential::new(
                ch.to_echo(),
                PaymentPayload::hash("0xdeadbeef"),
            ))
        }
    }

    let accepts = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts_srv = accepts.clone();
    spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(p) => p,
                Err(_) => return,
            };
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            spawn(async move {
                if let Ok(mut ws) = accept_async(stream).await {
                    send_text(&mut ws, challenge_frame()).await;
                    let _ = timeout(Duration::from_millis(500), ws.next()).await;
                    let _ = ws.send(Message::Close(None)).await;
                }
            });
        }
    });
    let url = format!("ws://127.0.0.1:{port}");

    let pay_calls = Arc::new(AtomicUsize::new(0));
    let connect = MppWsConnect::new(url, CountingProvider(pay_calls.clone()))
        .with_max_retries(5)
        .with_retry_interval(Duration::from_millis(10));
    let _frontend = connect.into_service().await.unwrap();

    sleep(Duration::from_millis(800)).await;

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "close after credential must not trigger reconnects"
    );
    assert_eq!(
        pay_calls.load(Ordering::SeqCst),
        1,
        "pay() must not be re-invoked after credential was sent"
    );
}

#[tokio::test]
async fn shutdown_during_in_flight_payment_breaks_promptly() {
    // Dropping the handle while pay() is parked must close the socket
    // without waiting for the keepalive interval or handshake timeout.
    #[derive(Clone)]
    struct BlockingProvider(Arc<Notify>);
    impl PaymentProvider for BlockingProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.0.notified().await;
            Ok(PaymentCredential::new(
                ch.to_echo(),
                PaymentPayload::hash("0xnever"),
            ))
        }
    }

    // Server signals once the client closes the WS.
    let (client_gone_tx, client_gone_rx) = oneshot::channel::<()>();
    let url = spawn_server(move |mut ws| {
        Box::pin(async move {
            send_text(&mut ws, challenge_frame()).await;
            while let Some(msg) = ws.next().await {
                match msg {
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
            let _ = client_gone_tx.send(());
        })
    })
    .await;

    let release = Arc::new(Notify::new());
    let connect = MppWsConnect::new(url, BlockingProvider(release.clone()));
    let mut handle = connect.mpp_handle();
    let conn = connect.connect().await.unwrap();

    // Wait until pay() has been spawned (and is now parked).
    let ev = timeout(TIMEOUT, handle.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, MppEvent::Challenge(_)));

    let start = Instant::now();
    drop(conn);

    timeout(Duration::from_secs(2), client_gone_rx)
        .await
        .expect("translator should drop the WS stream promptly after handle is dropped")
        .expect("server task should still be alive");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown observed in {elapsed:?}; should be ≪ keepalive interval"
    );

    // Unpark pay() so the spawned task can finish on abort.
    release.notify_waiters();
}

/// A receipt followed by a retryable close must not mint a fresh payment allowance.
#[tokio::test]
async fn reconnect_must_not_renew_payment_authorization() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = spawn(async move {
        for n in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            let challenge = PaymentChallenge::new(
                format!("fresh-{n}"),
                "alloy-test",
                "tempo",
                "charge",
                Base64UrlJson::from_value(&json!({
                    "amount": ((n + 1) * 1000).to_string(),
                    "currency": "USD", "recipient": format!("recipient-{n}")
                }))
                .unwrap(),
            );
            send_text(&mut ws, json!({"type":"challenge", "challenge":challenge})).await;
            if let Ok(Some(Ok(Message::Text(_)))) = timeout(TIMEOUT, ws.next()).await {
                send_text(&mut ws, receipt_frame()).await;
                if n == 0 {
                    let rpc = timeout(TIMEOUT, recv_value(&mut ws)).await.unwrap();
                    assert_eq!(rpc["type"], "message");
                }
                // Acknowledge payment, but never answer the pending application request.
                ws.send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Restart,
                    reason: "restart".into(),
                }))).await.unwrap();
            }
        }
    });
    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone())
        .with_max_payments(1)
        .with_max_retries(5)
        .with_retry_interval(Duration::from_millis(10));
    let frontend = connect.into_service().await.unwrap();
    let req = Request::new("eth_blockNumber", Id::Number(1), ())
        .serialize()
        .unwrap();
    let pending_rpc = spawn(frontend.send(req));
    sleep(Duration::from_millis(500)).await;
    pending_rpc.abort();
    server.abort();
    assert_eq!(
        provider.pays.load(Ordering::SeqCst),
        1,
        "one authorization must survive reconnects, including fresh IDs and changed terms"
    );
}

#[tokio::test]
async fn voucher_only_reconnect_requires_renewed_authorization() {
    #[derive(Clone)]
    struct CountingVoucher(Arc<AtomicUsize>);
    impl VoucherProvider for CountingVoucher {
        async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let challenge = test_challenge();
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::hash("0xvoucher"),
            ))
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = spawn(async move {
        for n in 0..3 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(stream).await.unwrap();
            send_text(
                &mut ws,
                json!({
                    "type": "needVoucher",
                    "channelId": "0xchannel",
                    "requiredCumulative": ((n + 1) * 1000).to_string(),
                    "acceptedCumulative": "0",
                    "deposit": "5000",
                }),
            )
            .await;
            if let Ok(Some(Ok(Message::Text(_)))) = timeout(TIMEOUT, ws.next()).await {
                send_text(&mut ws, receipt_frame()).await;
                ws.send(Message::Close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Restart,
                    reason: "restart".into(),
                }))).await.unwrap();
            }
        }
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let connect = MppWsConnect::new(url, StubProvider)
        .with_voucher_provider(CountingVoucher(calls.clone()))
        .with_max_retries(5)
        .with_retry_interval(Duration::from_millis(10));
    let _frontend = connect.into_service().await.unwrap();
    sleep(Duration::from_millis(500)).await;
    server.abort();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn disconnect_during_pay_requires_renewed_authorization() {
    #[derive(Clone)]
    struct BlockedProvider {
        calls: Arc<AtomicUsize>,
        started: Arc<Notify>,
    }
    impl PaymentProvider for BlockedProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }
        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            std::future::pending().await
        }
    }
    let provider = BlockedProvider {
        calls: Arc::new(AtomicUsize::new(0)),
        started: Arc::new(Notify::new()),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let started = provider.started.clone();
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = accepts.clone();
    let server = spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let mut ws = accept_async(stream).await.unwrap();
            send_text(&mut ws, challenge_frame()).await;
            started.notified().await;
            drop(ws);
        }
    });
    let connect =
        MppWsConnect::new(url, provider.clone()).with_retry_interval(Duration::from_millis(10));
    let mut events = connect.mpp_handle().events;
    let _frontend = connect.into_service().await.unwrap();
    let error = timeout(TIMEOUT, async {
        loop {
            if let MppEvent::Error(error) = events.recv().await.unwrap() {
                break error;
            }
        }
    })
    .await
    .unwrap();
    assert!(error.contains("renewed authorization"));
    sleep(Duration::from_millis(100)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn disconnect_before_payment_still_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        drop(ws);
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        send_text(&mut ws, challenge_frame()).await;
        assert_eq!(recv_value(&mut ws).await["type"], "credential");
        send_text(&mut ws, receipt_frame()).await;
        std::future::pending::<()>().await;
    });
    let provider = LifecycleProvider::default();
    let connect = MppWsConnect::new(url, provider.clone())
        .with_max_payments(1)
        .with_retry_interval(Duration::from_millis(10));
    let mut receipt = connect.mpp_handle().receipt;
    let _frontend = connect.into_service().await.unwrap();
    timeout(TIMEOUT, receipt.changed()).await.unwrap().unwrap();
    assert_eq!(provider.pays.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn https_only_refuses_plain_ws_outside_loopback() {
    let connect = MppWsConnect::new("ws://api.example.com/", StubProvider).with_require_https(true);
    let error = match connect.connect().await {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected HTTPS-only mode to refuse ws://"),
    };
    assert!(error.contains("HTTPS is required"), "{error}");
    assert!(error.contains("ws://api.example.com"), "{error}");
}
