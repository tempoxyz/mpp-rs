//! MPP WebSocket transport for alloy.
//!
//! Wraps every outgoing JSON-RPC frame in an MPP `message` envelope and
//! intercepts inbound `challenge`, `needVoucher`, `receipt`, and `error`
//! frames to drive a user-supplied [`PaymentProvider`] (and optional
//! [`VoucherProvider`] for streaming sessions).

use alloy_json_rpc::PubSubItem;
use alloy_pubsub::{ConnectionHandle, ConnectionInterface, PubSubConnect};
use alloy_transport::{
    utils::{guess_local_url, Spawnable},
    Authorization, TransportErrorKind, TransportResult,
};
use alloy_transport_ws::WebSocketConfig;
use futures::{SinkExt, StreamExt};
use http::{header::AUTHORIZATION, HeaderValue, Request as HttpRequest};
#[cfg(test)]
use mpp::PaymentPayload;
use mpp::{
    client::{
        payment_lifecycle::{Event, PaymentLifecycle, Reason, State},
        ws::{WsClientMessage, WsServerMessage},
        PaymentContext, PaymentProvider, PendingPayment, DEFAULT_MAX_PAYMENT_RETRIES,
    },
    format_authorization, MppError, PaymentChallenge, PaymentCredential, Receipt,
};
use serde::{Deserialize, Serialize};
use serde_json::{
    from_str as json_from_str, from_value as json_from_value, value::RawValue, Value,
};
use std::{
    collections::VecDeque,
    fmt,
    future::{ready, Future},
    io::Error as IoError,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::TcpStream,
    pin, select, spawn,
    sync::{
        broadcast::{self, Receiver as BroadcastReceiver},
        watch::{self, Receiver as WatchReceiver},
    },
    task::{JoinError, JoinHandle},
    time::{sleep, Instant, Sleep},
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{self, client::IntoClientRequest, protocol::frame::coding::CloseCode, Message},
    MaybeTlsStream, WebSocketStream,
};
use url::Url;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

const DEFAULT_KEEPALIVE_SECS: u64 = 10;
const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
const DEFAULT_EVENTS_CAPACITY: usize = 64;
const FATAL_TERMINATION_MESSAGE: &str =
    "MPP connection terminated by a fatal error; not reconnecting";

/// Server-issued request for a fresh session voucher.
///
/// Emitted as part of an MPP `needVoucher` frame when a streaming session's
/// channel balance has been exhausted and the server is asking the client
/// for a new signed cumulative voucher.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherRequest {
    /// Channel ID (`"0x…"`).
    pub channel_id: String,
    /// Cumulative amount the server needs the next voucher to cover.
    pub required_cumulative: String,
    /// Cumulative amount the server has already accepted vouchers for.
    pub accepted_cumulative: String,
    /// Total channel deposit on-chain.
    pub deposit: String,
}

/// Server-issued parameters for the final signed session close action.
///
/// The cumulative amount is the authoritative `spent` value from the
/// `payment-close-ready` receipt. It can be lower than the most recent voucher
/// ceiling, so clients must sign this exact amount instead of reusing their
/// locally authorized maximum.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseRequest {
    /// Channel ID (`"0x…"`).
    pub channel_id: String,
    /// Exact cumulative amount requested by the close-ready receipt.
    pub cumulative_amount: String,
}

/// Optional companion to [`PaymentProvider`] for streaming/session intents.
///
/// When the server emits a `needVoucher` frame, the translator calls
/// [`VoucherProvider::next_voucher`] to obtain the next signed voucher.
/// The default [`NoVoucher`] implementation rejects all voucher requests,
/// which is the right behavior for charge-only flows.
pub trait VoucherProvider: Clone + Send + Sync + 'static {
    /// Produce a fresh voucher credential for the given session request.
    fn next_voucher(
        &self,
        request: &VoucherRequest,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send;

    /// Produce a voucher bound to the challenge selected for this socket.
    ///
    /// Providers that do not retain mutable challenge state can use the
    /// default implementation. Session managers should override this so
    /// overlapping reconnects cannot cross-sign credentials.
    fn next_voucher_for_challenge(
        &self,
        _challenge: &PaymentChallenge,
        request: &VoucherRequest,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send {
        self.next_voucher(request)
    }
}

/// Companion provider for the final signed session close action.
pub trait CloseProvider: Clone + Send + Sync + 'static {
    /// Produce a close credential for the authorized session channel.
    fn close_credential(
        &self,
        request: &CloseRequest,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send;

    /// Produce a close credential bound to this socket's selected challenge.
    fn close_credential_for_challenge(
        &self,
        _challenge: &PaymentChallenge,
        request: &CloseRequest,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send {
        self.close_credential(request)
    }
}

/// Default no-op [`VoucherProvider`].
///
/// Returns an error for every voucher request. Use this when your
/// `PaymentProvider` only handles one-shot `charge` intents.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoVoucher;

impl VoucherProvider for NoVoucher {
    async fn next_voucher(&self, _: &VoucherRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request(
            "voucher provider not configured; configure MppWsConnect::with_voucher_provider",
        ))
    }
}

impl CloseProvider for NoVoucher {
    async fn close_credential(&self, _: &CloseRequest) -> Result<PaymentCredential, MppError> {
        Err(MppError::bad_request(
            "close provider not configured for this MPP session",
        ))
    }
}

/// Significant MPP events observed by the translator.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum MppEvent {
    /// A challenge was received from the server.
    Challenge(PaymentChallenge),
    /// A credential was successfully sent in response to a challenge.
    CredentialSent,
    /// A `needVoucher` frame was received.
    NeedVoucher(VoucherRequest),
    /// A voucher credential was sent.
    VoucherSent,
    /// A receipt was received.
    Receipt(Receipt),
    /// The server emitted an error frame.
    Error(String),
}

/// Side channel for observing MPP-specific events on a connection.
///
/// Obtain one with [`MppWsConnect::mpp_handle`] **before** calling
/// `connect_pubsub`/`connect_client`. Receivers are persistent across
/// reconnects — the senders live on `MppWsConnect` itself, and every
/// successive translator task publishes into the same channels.
#[derive(Debug)]
pub struct MppHandle {
    /// The most recently observed receipt (`None` until the first one).
    pub receipt: WatchReceiver<Option<Receipt>>,
    /// Stream of MPP events; lossy under backpressure (uses
    /// [`tokio::sync::broadcast`]).
    pub events: BroadcastReceiver<MppEvent>,
}

/// Reason a translator session ended; controls whether the pubsub layer
/// reconnects.
#[derive(Clone, Copy, Debug)]
enum TerminationReason {
    /// Socket-level failure. Reconnect using the configured retry policy.
    Transient,
    /// Deterministic MPP failure (provider error, server `error` frame,
    /// malformed/unexpected frame). Do not reconnect.
    Fatal,
}

/// Connection details for an MPP-over-WebSocket transport.
///
/// `MppWsConnect` is a drop-in [`PubSubConnect`] that speaks the
/// [MPP WS wire protocol](https://github.com/tempoxyz/mpp-rs). Outbound
/// JSON-RPC frames are wrapped as `{"type":"message","data":<payload>}`;
/// server-issued `challenge` / `needVoucher` frames are settled by the
/// supplied [`PaymentProvider`] / [`VoucherProvider`].
///
/// Automatic reconnect is permitted only before the first payment attempt.
/// Once payment starts, losing the socket is terminal: a new connection would
/// otherwise authorize a new challenge for work that may already be paid for.
/// Create a new connector only after explicitly authorizing a new payment.
///
/// A server may challenge again mid-connection, up to
/// [`with_max_payments`](Self::with_max_payments) payments per connection.
/// A challenge beyond that limit is a fatal error and is not paid.
///
/// Only socket-level failures before payment are retried; deterministic MPP
/// failures and socket failures after payment starts are terminal.
#[derive(Clone)]
pub struct MppWsConnect<P, V = NoVoucher> {
    url: String,
    auth: Option<Authorization>,
    config: Option<WebSocketConfig>,
    max_retries: u32,
    retry_interval: Duration,
    keepalive_interval: Duration,
    handshake_timeout: Duration,
    max_payments: usize,
    require_https: Option<bool>,
    payment_provider: P,
    voucher_provider: V,
    receipt_tx: watch::Sender<Option<Receipt>>,
    events_tx: broadcast::Sender<MppEvent>,
    /// Latched on fatal MPP failure; short-circuits future `connect()` calls.
    fatal: Arc<AtomicBool>,
}

// Manual Debug impl: redact secrets in `url` and `auth`; omit providers
// and internal channels.
impl<P, V> fmt::Debug for MppWsConnect<P, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MppWsConnect")
            .field("url", &redact_url_userinfo(&self.url))
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .field("max_retries", &self.max_retries)
            .field("retry_interval", &self.retry_interval)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("max_payments", &self.max_payments)
            .finish_non_exhaustive()
    }
}

/// Strip `user:pass@` from a URL string for safe logging.
fn redact_url_userinfo(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Ok(_) => raw.to_string(),
        Err(_) => "<unparsable>".to_string(),
    }
}

impl<P> MppWsConnect<P, NoVoucher> {
    /// Create a new MPP WebSocket connector.
    ///
    /// If the URL contains userinfo (`wss://user:pass@host`), it is extracted
    /// as a basic `Authorization` header for the WS handshake.
    pub fn new<S: Into<String>>(url: S, payment_provider: P) -> Self {
        let url = url.into();
        let auth = Url::parse(&url)
            .ok()
            .and_then(|parsed| Authorization::extract_from_url(&parsed));
        let (receipt_tx, _) = watch::channel(None);
        let (events_tx, _) = broadcast::channel(DEFAULT_EVENTS_CAPACITY);
        Self {
            url,
            auth,
            config: None,
            max_retries: 10,
            retry_interval: Duration::from_secs(3),
            keepalive_interval: Duration::from_secs(DEFAULT_KEEPALIVE_SECS),
            handshake_timeout: Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS),
            max_payments: DEFAULT_MAX_PAYMENT_RETRIES,
            require_https: None,
            payment_provider,
            voucher_provider: NoVoucher,
            receipt_tx,
            events_tx,
            fatal: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl<P, V> MppWsConnect<P, V> {
    /// Sets the authorization header for the underlying WS handshake.
    pub fn with_auth(mut self, auth: Authorization) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Sets the websocket config.
    pub const fn with_config(mut self, config: WebSocketConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the max number of reconnect retries.
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Sets the base reconnect retry interval.
    pub const fn with_retry_interval(mut self, retry_interval: Duration) -> Self {
        self.retry_interval = retry_interval;
        self
    }

    /// Sets the keepalive ping interval.
    pub const fn with_keepalive_interval(mut self, keepalive_interval: Duration) -> Self {
        self.keepalive_interval = keepalive_interval;
        self
    }

    /// Sets the per-phase handshake timeout.
    ///
    /// Bounds the time spent waiting for the server's `challenge` /
    /// `needVoucher` and for the local `pay()` / `next_voucher()` to complete.
    /// It also bounds a payment that the server neither acknowledges nor
    /// serves: writing a payment's credential may take at most this long, and
    /// once it is sent, the server has this long to send a Data or
    /// `needVoucher` frame, or a Receipt that acknowledges it. After a
    /// Receipt that does not acknowledge the payment, a final window of this
    /// length starts, which later frames don't extend. On
    /// expiry the connection is closed with a fatal error and not
    /// reconnected.
    pub const fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Sets the maximum number of challenges paid on one connection.
    ///
    /// Defaults to [`DEFAULT_MAX_PAYMENT_RETRIES`], the same cap the HTTP
    /// client applies per request. A challenge beyond the limit closes the
    /// connection with a fatal error instead of being paid. Every reconnect
    /// starts with a fresh budget; vouchers requested through `needVoucher`
    /// are not counted.
    pub const fn with_max_payments(mut self, max_payments: usize) -> Self {
        self.max_payments = max_payments;
        self
    }

    /// Turns HTTPS-only mode on or off, as the HTTP payment flow does: the
    /// connector then refuses to connect to a plain `ws:` URL outside
    /// loopback, so no Challenge is paid over it. Defaults to the
    /// `MPP_REQUIRE_HTTPS` environment variable; see [`mpp::https`].
    pub const fn with_require_https(mut self, enabled: bool) -> Self {
        self.require_https = Some(enabled);
        self
    }

    /// Plug in a [`VoucherProvider`] for streaming/session intents.
    pub fn with_voucher_provider<V2: VoucherProvider>(
        self,
        voucher_provider: V2,
    ) -> MppWsConnect<P, V2> {
        MppWsConnect {
            url: self.url,
            auth: self.auth,
            config: self.config,
            max_retries: self.max_retries,
            retry_interval: self.retry_interval,
            keepalive_interval: self.keepalive_interval,
            handshake_timeout: self.handshake_timeout,
            max_payments: self.max_payments,
            require_https: self.require_https,
            payment_provider: self.payment_provider,
            voucher_provider,
            receipt_tx: self.receipt_tx,
            events_tx: self.events_tx,
            fatal: self.fatal,
        }
    }

    /// Get a side-channel handle to observe receipts and MPP events.
    ///
    /// Call this **before** handing the connector to a `ProviderBuilder`
    /// or `ClientBuilder`. The receivers stay valid across reconnects.
    pub fn mpp_handle(&self) -> MppHandle {
        MppHandle {
            receipt: self.receipt_tx.subscribe(),
            events: self.events_tx.subscribe(),
        }
    }

    /// Get the URL of the connection.
    pub fn url(&self) -> &str {
        &self.url
    }
}

impl<P: Clone, V: Clone> IntoClientRequest for MppWsConnect<P, V> {
    fn into_client_request(self) -> tungstenite::Result<tungstenite::handshake::client::Request> {
        let mut request: HttpRequest<()> = self.url.into_client_request()?;
        if let Some(auth) = self.auth {
            let mut auth_value = HeaderValue::from_str(&auth.to_string())?;
            auth_value.set_sensitive(true);
            request.headers_mut().insert(AUTHORIZATION, auth_value);
        }
        request.into_client_request()
    }
}

impl<P, V> PubSubConnect for MppWsConnect<P, V>
where
    P: PaymentProvider + 'static,
    V: VoucherProvider,
{
    fn is_local(&self) -> bool {
        guess_local_url(&self.url)
    }

    async fn connect(&self) -> TransportResult<ConnectionHandle> {
        // Refuse to reconnect after a fatal MPP failure.
        if self.fatal.load(Ordering::Acquire) {
            return Err(TransportErrorKind::non_retryable_str(
                FATAL_TERMINATION_MESSAGE,
            ));
        }

        #[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
        install_default_crypto_provider();

        let request = self
            .clone()
            .into_client_request()
            .map_err(TransportErrorKind::custom)?;
        let url = Url::parse(&self.url).map_err(TransportErrorKind::custom)?;
        if self.require_https.unwrap_or_else(mpp::https::required)
            && !mpp::https::allows_url(url.scheme(), url.host_str())
        {
            return Err(TransportErrorKind::non_retryable_str(&format!(
                "Refusing to send a payment credential to {}: HTTPS is required.",
                url.origin().ascii_serialization()
            )));
        }
        let payment_context = PaymentContext {
            url,
            headers: request.headers().clone(),
            http_client: None,
        };
        let (socket, _) = connect_async_with_config(request, self.config, false)
            .await
            .map_err(TransportErrorKind::custom)?;

        let (handle, interface) = ConnectionHandle::new();

        run_translator(
            socket,
            interface,
            payment_context,
            self.payment_provider.clone(),
            self.voucher_provider.clone(),
            self.keepalive_interval,
            self.handshake_timeout,
            self.max_payments,
            self.receipt_tx.clone(),
            self.events_tx.clone(),
            self.fatal.clone(),
        )
        .spawn_task();

        Ok(handle
            .with_max_retries(self.max_retries)
            .with_retry_interval(self.retry_interval))
    }
}

/// Bridge between alloy's JSON-RPC channels and MPP frames.
#[allow(clippy::too_many_arguments)]
async fn run_translator<P, V>(
    mut socket: WsStream,
    mut interface: ConnectionInterface,
    payment_context: PaymentContext,
    payment_provider: P,
    voucher_provider: V,
    keepalive_interval: Duration,
    handshake_timeout: Duration,
    max_payments: usize,
    receipt_tx: watch::Sender<Option<Receipt>>,
    events_tx: broadcast::Sender<MppEvent>,
    fatal: Arc<AtomicBool>,
) where
    P: PaymentProvider + 'static,
    V: VoucherProvider,
{
    let mut termination: Option<TerminationReason> = None;
    let mut expecting_pong = false;
    // `false` until the first credential has been sent; gates outbound JSON-RPC
    // so application traffic never races the initial challenge.
    let mut handshake_complete = false;
    let mut credential_awaiting_receipt = false;
    let keepalive = sleep(keepalive_interval);
    pin!(keepalive);

    // Bounds time spent waiting for a challenge or a pay()/next_voucher()
    // task to complete.
    let handshake_deadline = sleep(handshake_timeout);
    pin!(handshake_deadline);

    // Bounds how long a payment may stay pending without a Receipt that
    // acknowledges it, so a server cannot hold the payment (and any lease its
    // provider keeps) open indefinitely. See `ReceiptDeadline` for when it is
    // armed. An armed deadline is never extended by later frames.
    let receipt_deadline = sleep(handshake_timeout);
    pin!(receipt_deadline);
    let mut receipt_deadline_state = ReceiptDeadline::Off;

    // Off-loop tasks: spawning `pay`/`next_voucher` keeps the keepalive arm
    // responsive while signing/broadcasting takes place.
    let mut pending_pay: Option<JoinHandle<Result<PendingPayment<P>, MppError>>> = None;
    let mut pending_voucher: Option<JoinHandle<Result<PaymentCredential, MppError>>> = None;
    let mut payment_awaiting_receipt: Option<PendingPayment<P>> = None;
    // Decides when a Challenge may be paid, as for HTTP and MCP: at most
    // `max_payments` Credentials go out per connection, and a payment that
    // already moved funds is never paid again.
    let mut lifecycle = PaymentLifecycle::new(false, max_payments);
    let mut vouchers_started = false;
    // Outbound RPCs queued while not safe to send (handshake/payment).
    // Polling `recv_from_frontend` unconditionally lets shutdown be observed
    // mid-payment.
    let mut pending_outbound: VecDeque<Box<RawValue>> = VecDeque::new();

    loop {
        let payment_in_flight = pending_pay.is_some() || pending_voucher.is_some();
        let frontend_open = handshake_complete && !payment_in_flight;
        let can_flush = frontend_open && !pending_outbound.is_empty();
        let receipt_deadline_armed = receipt_deadline_state.is_armed();
        // Progress allows a long-lived stream, not an unbounded socket write.
        // Keep a separate write budget without arming the idle Receipt timer.
        let bound_write = payment_awaiting_receipt.is_some();
        select! {
            biased;

            // 1. Flush one buffered RPC when handshake is done and no
            //    credential exchange is in flight. The ready future keeps
            //    other arms reachable between sends.
            _ = ready(()), if can_flush => {
                let rpc = pending_outbound.pop_front().expect("guarded by can_flush");
                keepalive.as_mut().reset(Instant::now() + keepalive_interval);
                let sent = until_receipt_deadline(
                    send_jsonrpc(&mut socket, rpc),
                    receipt_deadline.as_mut(),
                    bound_write,
                    (!receipt_deadline_armed).then_some(handshake_timeout),
                ).await;
                match sent {
                    Some(Ok(())) => {}
                    Some(Err(err)) => {
                        error!(%err, "WS connection error");
                        termination = Some(TerminationReason::Transient);
                        break;
                    }
                    None => {
                        termination = Some(receipt_deadline_expired(&events_tx));
                        break;
                    }
                }
            }

            // 2. Inbound RPC from frontend → buffer. Always polled so a
            //    `None` (shutdown / handle dropped) is seen promptly.
            inst = interface.recv_from_frontend() => {
                match inst {
                    Some(rpc) => pending_outbound.push_back(rpc),
                    None => break,
                }
            }

            // 3. Pay task completion.
            res = poll_join(&mut pending_pay), if pending_pay.is_some() => {
                pending_pay = None;
                match res {
                    Ok(Ok(payment)) => {
                        let key = Some(payment.challenge().id.clone());
                        if let Err(reason) = advance(
                            &mut lifecycle,
                            Event::Send { key, resent: false },
                            &events_tx,
                        ) {
                            termination = Some(reason);
                            break;
                        }
                        // The Receipt deadline starts before the credential
                        // write and bounds it, so a peer that stops reading
                        // cannot hold the payment (and any lease its provider
                        // keeps) open while the write blocks. It is armed
                        // again once the write completes, so a slow write
                        // doesn't shorten the server's window to answer.
                        receipt_deadline
                            .as_mut()
                            .reset(Instant::now() + handshake_timeout);
                        let sent = until_receipt_deadline(
                            send_credential(&mut socket, payment.credential(), &events_tx, false),
                            receipt_deadline.as_mut(),
                            true,
                            None,
                        ).await;
                        match sent {
                            Some(Ok(())) => {}
                            Some(Err(reason)) => {
                                termination = Some(reason);
                                break;
                            }
                            None => {
                                termination = Some(receipt_deadline_expired(&events_tx));
                                break;
                            }
                        }
                        handshake_complete = true;
                        credential_awaiting_receipt = true;
                        payment_awaiting_receipt = Some(payment);
                        receipt_deadline_state = ReceiptDeadline::AwaitingProgress;
                        receipt_deadline
                            .as_mut()
                            .reset(Instant::now() + handshake_timeout);
                    }
                    Ok(Err(err)) => {
                        error!(?err, "MPP payment provider failed");
                        let _ = events_tx.send(MppEvent::Error(format!(
                            "{err}; not reconnecting"
                        )));
                        termination = Some(TerminationReason::Fatal);
                        break;
                    }
                    Err(join_err) => {
                        error!(%join_err, "MPP payment task panicked");
                        let _ = events_tx.send(MppEvent::Error(format!(
                            "payment task panicked: {join_err}; not reconnecting"
                        )));
                        termination = Some(TerminationReason::Fatal);
                        break;
                    }
                }
            }

            // 4. Voucher task completion.
            res = poll_join(&mut pending_voucher), if pending_voucher.is_some() => {
                pending_voucher = None;
                match res {
                    Ok(Ok(cred)) => {
                        // A pending payment's Receipt deadline also bounds
                        // the voucher write, so a peer that stops reading
                        // cannot hold the payment open.
                        let sent = until_receipt_deadline(
                            send_credential(&mut socket, &cred, &events_tx, true),
                            receipt_deadline.as_mut(),
                            bound_write,
                            (!receipt_deadline_armed).then_some(handshake_timeout),
                        ).await;
                        match sent {
                            Some(Ok(())) => {}
                            Some(Err(reason)) => {
                                termination = Some(reason);
                                break;
                            }
                            None => {
                                termination = Some(receipt_deadline_expired(&events_tx));
                                break;
                            }
                        }
                        handshake_complete = true;
                        credential_awaiting_receipt = true;
                    }
                    Ok(Err(err)) => {
                        error!(?err, "MPP voucher provider failed");
                        let _ = events_tx.send(MppEvent::Error(format!(
                            "{err}; not reconnecting"
                        )));
                        termination = Some(TerminationReason::Fatal);
                        break;
                    }
                    Err(join_err) => {
                        error!(%join_err, "MPP voucher task panicked");
                        let _ = events_tx.send(MppEvent::Error(format!(
                            "voucher task panicked: {join_err}; not reconnecting"
                        )));
                        termination = Some(TerminationReason::Fatal);
                        break;
                    }
                }
            }

            // 5. Keepalive ping.
            _ = &mut keepalive => {
                if expecting_pong {
                    error!("WS server missed a pong");
                    termination = Some(TerminationReason::Transient);
                    break;
                }
                keepalive.as_mut().reset(Instant::now() + keepalive_interval);
                let sent = until_receipt_deadline(
                    socket.send(Message::Ping(Default::default())),
                    receipt_deadline.as_mut(),
                    bound_write,
                    (!receipt_deadline_armed).then_some(handshake_timeout),
                ).await;
                match sent {
                    Some(Ok(())) => {}
                    Some(Err(err)) => {
                        error!(%err, "WS connection error");
                        termination = Some(TerminationReason::Transient);
                        break;
                    }
                    None => {
                        termination = Some(receipt_deadline_expired(&events_tx));
                        break;
                    }
                }
                expecting_pong = true;
            }

            // 6. Handshake / payment timeout. Only armed while not `frontend_open`.
            _ = &mut handshake_deadline, if !frontend_open => {
                error!("MPP handshake timed out");
                let _ = events_tx.send(MppEvent::Error(
                    "MPP handshake timed out; not reconnecting".to_string(),
                ));
                termination = Some(TerminationReason::Fatal);
                break;
            }

            // 7. Inbound from socket → MPP frame. Polled before the Receipt
            //    deadline so a frame that already arrived (an acknowledging
            //    Receipt) settles the payment before an expired deadline is
            //    seen.
            resp = socket.next() => {
                let pay_was_pending = pending_pay.is_some();
                let voucher_was_pending = pending_voucher.is_some();
                match resp {
                    Some(Ok(item)) => {
                        if item.is_pong() {
                            expecting_pong = false;
                        }
                        match handle_message(
                            item,
                            &interface,
                            &payment_context,
                            &payment_provider,
                            &voucher_provider,
                            &receipt_tx,
                            &events_tx,
                            &mut pending_pay,
                            &mut pending_voucher,
                            &mut payment_awaiting_receipt,
                            &mut credential_awaiting_receipt,
                            receipt_deadline_state,
                            &mut lifecycle,
                        ).await {
                            Ok(frame) => {
                                // Track the Receipt deadline for the pending
                                // payment, then end the connection if it has
                                // passed: checking here keeps a server that
                                // floods frames from starving arm 8.
                                if payment_awaiting_receipt.is_none() {
                                    receipt_deadline_state = ReceiptDeadline::Off;
                                }
                                if receipt_deadline_state.observe(frame) {
                                    receipt_deadline
                                        .as_mut()
                                        .reset(Instant::now() + handshake_timeout);
                                }
                                if receipt_deadline_state.is_armed()
                                    && Instant::now() >= receipt_deadline.deadline()
                                {
                                    termination = Some(receipt_deadline_expired(&events_tx));
                                    break;
                                }
                                // Reset the handshake deadline when a new
                                // pay()/next_voucher() task is spawned.
                                let entered_pay = !pay_was_pending && pending_pay.is_some();
                                let entered_voucher =
                                    !voucher_was_pending && pending_voucher.is_some();
                                if entered_voucher {
                                    vouchers_started = true;
                                }
                                if entered_pay || entered_voucher {
                                    handshake_deadline
                                        .as_mut()
                                        .reset(Instant::now() + handshake_timeout);
                                }
                            }
                            Err(reason) => {
                                termination = Some(reason);
                                break;
                            }
                        }
                    }
                    Some(Err(err)) => {
                        error!(%err, "WS connection error");
                        termination = Some(if credential_awaiting_receipt {
                            TerminationReason::Fatal
                        } else {
                            TerminationReason::Transient
                        });
                        break;
                    }
                    None => {
                        error!("WS server has gone away");
                        termination = Some(if credential_awaiting_receipt {
                            TerminationReason::Fatal
                        } else {
                            TerminationReason::Transient
                        });
                        break;
                    }
                }
            }

            // 8. A pending payment is still unacknowledged at the Receipt
            //    deadline: end the connection, which abandons it.
            _ = &mut receipt_deadline, if receipt_deadline_armed => {
                termination = Some(receipt_deadline_expired(&events_tx));
                break;
            }
        }
    }

    // A receipt acknowledges payment, not completion of pending RPCs. Never
    // turn a paid (or ambiguously paid) socket failure into fresh authorization.
    if matches!(termination, Some(TerminationReason::Transient))
        && (lifecycle.state().payment_started() || vouchers_started)
    {
        let _ = events_tx.send(MppEvent::Error(
            "MPP connection lost after payment started; renewed authorization required".to_string(),
        ));
        termination = Some(TerminationReason::Fatal);
    }

    // Cancel any background tasks still running on shutdown.
    if let Some(h) = pending_pay {
        h.abort();
    }
    if let Some(h) = pending_voucher {
        h.abort();
    }

    match termination {
        Some(TerminationReason::Transient) => interface.close_with_error(),
        Some(TerminationReason::Fatal) => {
            // Latch so subsequent `connect()` calls short-circuit.
            fatal.store(true, Ordering::Release);
            interface.close_with_transport_error(TransportErrorKind::non_retryable_str(
                FATAL_TERMINATION_MESSAGE,
            ));
        }
        None => {}
    }
}

/// Run a socket write, giving up at the Receipt deadline while it is
/// `armed`. A peer that stops reading can block a write indefinitely, and
/// the deadline arm is only polled between writes. Returns `None` when the
/// deadline fired first.
async fn until_receipt_deadline<F: Future>(
    write: F,
    mut deadline: Pin<&mut Sleep>,
    armed: bool,
    write_budget: Option<Duration>,
) -> Option<F::Output> {
    // Start a fresh budget only when writing, not while waiting for a frame.
    if let Some(budget) = write_budget.filter(|_| armed) {
        deadline.as_mut().reset(Instant::now() + budget);
    }
    select! {
        biased;
        out = write => Some(out),
        _ = deadline, if armed => None,
    }
}

/// What an inbound frame means for the Receipt deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InboundFrame {
    /// A Data or `needVoucher` frame: the server is serving the payment.
    Progress,
    /// A Receipt that does not acknowledge the pending payment.
    UnacknowledgedReceipt,
    /// Any other frame.
    Other,
}

/// Where the Receipt deadline of the pending payment stands.
///
/// A server may stream Data frames and send the payment's Receipt only at
/// the end, so the deadline bounds only a server that shows no progress
/// after the credential, or one that keeps sending Receipts that
/// acknowledge nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptDeadline {
    /// No payment is pending.
    Off,
    /// Armed when the credential was sent; the first Data or `needVoucher`
    /// frame disarms it.
    AwaitingProgress,
    /// Disarmed: the server is serving the payment, whose final Receipt
    /// commits it.
    Progressing,
    /// Armed after a Receipt that does not acknowledge the payment; no later
    /// frame disarms or extends it. `progressed` records whether the server
    /// had served the payment first.
    Final { progressed: bool },
}

impl ReceiptDeadline {
    /// Whether the deadline can fire.
    const fn is_armed(self) -> bool {
        matches!(self, Self::AwaitingProgress | Self::Final { .. })
    }

    /// Whether a Data or `needVoucher` frame showed the server serving the
    /// pending payment.
    const fn progressed(self) -> bool {
        matches!(self, Self::Progressing | Self::Final { progressed: true })
    }

    /// Apply an inbound frame. Returns `true` when the deadline must be
    /// re-armed from now: only on a first unacknowledging Receipt while
    /// disarmed, so an armed deadline is never extended.
    fn observe(&mut self, frame: InboundFrame) -> bool {
        match (*self, frame) {
            (Self::AwaitingProgress, InboundFrame::Progress) => {
                *self = Self::Progressing;
                false
            }
            (Self::AwaitingProgress, InboundFrame::UnacknowledgedReceipt) => {
                *self = Self::Final { progressed: false };
                false
            }
            (Self::Progressing, InboundFrame::UnacknowledgedReceipt) => {
                *self = Self::Final { progressed: true };
                true
            }
            _ => false,
        }
    }
}

/// Report that the pending payment went unacknowledged past the Receipt
/// deadline. Ending the connection abandons the payment.
fn receipt_deadline_expired(events_tx: &broadcast::Sender<MppEvent>) -> TerminationReason {
    error!("MPP payment not acknowledged before the Receipt deadline");
    let _ = events_tx.send(MppEvent::Error(
        "no Receipt acknowledged the pending payment in time; not reconnecting".to_string(),
    ));
    TerminationReason::Fatal
}

/// Wait on a possibly-`None` `JoinHandle`. Caller must guard with
/// `pending.is_some()` in the surrounding `select!`.
async fn poll_join<T>(pending: &mut Option<JoinHandle<T>>) -> Result<T, JoinError> {
    pending
        .as_mut()
        .expect("guarded by select! `if` clause")
        .await
}

async fn send_jsonrpc(socket: &mut WsStream, rpc: Box<RawValue>) -> Result<(), tungstenite::Error> {
    // Parse the JSON-RPC envelope so it serializes back as a structured object
    // (matching mpp-rs's `WsClientMessage::Data { data: Value }`).
    let data: Value =
        json_from_str(rpc.get()).map_err(|e| tungstenite::Error::Io(IoError::other(e)))?;
    let frame = WsClientMessage::Data { data };
    socket.send(Message::Text(frame.to_text().into())).await
}

async fn send_credential(
    socket: &mut WsStream,
    cred: &PaymentCredential,
    events_tx: &broadcast::Sender<MppEvent>,
    is_voucher: bool,
) -> Result<(), TerminationReason> {
    // Malformed credentials from the provider are deterministic; don't retry.
    let auth = match format_authorization(cred) {
        Ok(s) => s,
        Err(err) => {
            error!(?err, "failed to format MPP credential");
            let _ = events_tx.send(MppEvent::Error(format!(
                "failed to format MPP credential: {err}; not reconnecting"
            )));
            return Err(TerminationReason::Fatal);
        }
    };
    // Socket errors are transient: a fresh socket yields a fresh challenge.
    let frame = WsClientMessage::Credential { credential: auth };
    if let Err(err) = socket.send(Message::Text(frame.to_text().into())).await {
        error!(%err, "failed to send MPP credential");
        return Err(TerminationReason::Transient);
    }
    let _ = events_tx.send(if is_voucher {
        MppEvent::VoucherSent
    } else {
        MppEvent::CredentialSent
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_message<P: PaymentProvider + 'static, V: VoucherProvider>(
    msg: Message,
    interface: &ConnectionInterface,
    payment_context: &PaymentContext,
    payment_provider: &P,
    voucher_provider: &V,
    receipt_tx: &watch::Sender<Option<Receipt>>,
    events_tx: &broadcast::Sender<MppEvent>,
    pending_pay: &mut Option<JoinHandle<Result<PendingPayment<P>, MppError>>>,
    pending_voucher: &mut Option<JoinHandle<Result<PaymentCredential, MppError>>>,
    payment_awaiting_receipt: &mut Option<PendingPayment<P>>,
    credential_awaiting_receipt: &mut bool,
    receipt_deadline_state: ReceiptDeadline,
    lifecycle: &mut PaymentLifecycle,
) -> Result<InboundFrame, TerminationReason> {
    match msg {
        Message::Text(text) => {
            handle_text(
                &text,
                interface,
                payment_context,
                payment_provider,
                voucher_provider,
                receipt_tx,
                events_tx,
                pending_pay,
                pending_voucher,
                payment_awaiting_receipt,
                credential_awaiting_receipt,
                receipt_deadline_state,
                lifecycle,
            )
            .await
        }
        Message::Close(frame) => {
            error!(?frame, "Received WS close frame");
            if *credential_awaiting_receipt || is_fatal_close(frame.as_ref().map(|f| f.code)) {
                Err(TerminationReason::Fatal)
            } else {
                Err(TerminationReason::Transient)
            }
        }
        Message::Binary(_) => {
            error!("Received binary WS frame; expected text");
            Err(TerminationReason::Fatal)
        }
        Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Ok(InboundFrame::Other),
    }
}

/// Applies `event` to the connection's lifecycle. The translator sends events
/// only where the table allows them, so a refusal is a bug, which ends the
/// connection.
fn advance(
    lifecycle: &mut PaymentLifecycle,
    event: Event,
    events_tx: &broadcast::Sender<MppEvent>,
) -> Result<State, TerminationReason> {
    lifecycle.dispatch(event).cloned().map_err(|err| {
        error!(%err, "MPP payment lifecycle refused an event");
        let _ = events_tx.send(MppEvent::Error(format!("{err}; not reconnecting")));
        TerminationReason::Fatal
    })
}

fn is_fatal_close(code: Option<CloseCode>) -> bool {
    !matches!(code, Some(CloseCode::Restart) | Some(CloseCode::Again))
}

#[allow(clippy::too_many_arguments)]
async fn handle_text<P: PaymentProvider + 'static, V: VoucherProvider>(
    text: &str,
    interface: &ConnectionInterface,
    payment_context: &PaymentContext,
    payment_provider: &P,
    voucher_provider: &V,
    receipt_tx: &watch::Sender<Option<Receipt>>,
    events_tx: &broadcast::Sender<MppEvent>,
    pending_pay: &mut Option<JoinHandle<Result<PendingPayment<P>, MppError>>>,
    pending_voucher: &mut Option<JoinHandle<Result<PaymentCredential, MppError>>>,
    payment_awaiting_receipt: &mut Option<PendingPayment<P>>,
    credential_awaiting_receipt: &mut bool,
    receipt_deadline_state: ReceiptDeadline,
    lifecycle: &mut PaymentLifecycle,
) -> Result<InboundFrame, TerminationReason> {
    let server_msg: WsServerMessage = match json_from_str(text) {
        Ok(m) => m,
        Err(err) => {
            error!(%err, %text, "failed to deserialize MPP frame");
            let _ = events_tx.send(MppEvent::Error(format!(
                "malformed MPP frame: {err}; not reconnecting"
            )));
            return Err(TerminationReason::Fatal);
        }
    };

    match server_msg {
        WsServerMessage::Challenge { challenge, error } => {
            if pending_pay.is_some() {
                error!("server issued a second challenge while a payment was in flight");
                let _ = events_tx.send(MppEvent::Error(
                    "server issued a second challenge while a payment was in flight; not reconnecting"
                        .to_string(),
                ));
                return Err(TerminationReason::Fatal);
            }
            // As the HTTP payment flow does (and mppx), a Challenge answering a
            // Credential whose payment already moved funds (a Tempo push hash
            // or Zone withdrawal) is not paid: rolling it back cannot undo the
            // transfer and paying again would pay twice, so hand back its
            // transaction hash to reconcile and close instead. Once Data or
            // `needVoucher` frames showed the server serving the payment, a
            // Challenge asks for the next one and is paid as below.
            let settled = payment_awaiting_receipt
                .as_ref()
                .filter(|_| !receipt_deadline_state.progressed())
                .and_then(|payment| settled_transaction_hash(payment.credential()));
            let round = advance(
                lifecycle,
                Event::Challenge {
                    problem: None,
                    broadcast: settled.is_some(),
                },
                events_tx,
            )?;
            // The lifecycle stops at a payment that already moved funds, or at the
            // payment limit, whichever comes first; the hash is what the caller
            // needs to reconcile.
            if let Some(transaction_hash) = settled
                .filter(|_| matches!(round.reason, Some(Reason::Broadcast | Reason::Exhausted)))
            {
                let err = MppError::PaymentOutcomeUnknown { transaction_hash };
                error!(%err, "server issued a new challenge after a settled payment");
                let _ = events_tx.send(MppEvent::Error(format!("{err}; not reconnecting")));
                return Err(TerminationReason::Fatal);
            }
            // A fresh challenge supersedes an unacknowledged credential. The
            // server has definitively declined to acknowledge it, so undo
            // optimistic provider state before paying the replacement.
            if let Some(payment) = payment_awaiting_receipt.take() {
                if let Err(err) = payment.rollback().await {
                    error!(%err, "failed to roll back superseded MPP payment");
                    let _ = events_tx.send(MppEvent::Error(format!(
                        "failed to roll back superseded MPP payment: {err}; not reconnecting"
                    )));
                    return Err(TerminationReason::Fatal);
                }
                *credential_awaiting_receipt = false;
            }
            if let Some(err) = error {
                warn!(%err, "MPP challenge carried error message");
            }
            let parsed: PaymentChallenge = match json_from_value(challenge) {
                Ok(c) => c,
                Err(err) => {
                    error!(%err, "failed to deserialize PaymentChallenge");
                    let _ = events_tx.send(MppEvent::Error(format!(
                        "malformed PaymentChallenge: {err}; not reconnecting"
                    )));
                    return Err(TerminationReason::Fatal);
                }
            };
            debug!(method = %parsed.method, intent = %parsed.intent, "MPP challenge received");
            let _ = events_tx.send(MppEvent::Challenge(parsed.clone()));
            let proof_origin =
                proof_http_origin(&payment_context.url).map_err(|_| TerminationReason::Fatal)?;
            if mpp::client::is_cross_realm_proof_with_trust(
                &parsed,
                &payment_context.url,
                &payment_context.headers,
                payment_provider.trusted_tempo_proof_realm(&proof_origin),
            ) {
                let _ = events_tx.send(MppEvent::Error(
                    "refusing to sign a Tempo proof or session payment for a different HTTP realm"
                        .into(),
                ));
                return Err(TerminationReason::Fatal);
            }

            // Respect the same provider preferences as the application connector.
            if let Some(accept) = payment_provider.accept_payment_header() {
                if let Ok(entries) = mpp::accept_payment::parse(&accept) {
                    if mpp::accept_payment::select(std::slice::from_ref(&parsed), &entries)
                        .is_none()
                    {
                        let _ = events_tx.send(MppEvent::Error(
                            "Accept-Payment excludes this challenge".into(),
                        ));
                        return Err(TerminationReason::Fatal);
                    }
                }
            }

            // Skip `pay()` if the provider doesn't support (method, intent).
            if !payment_provider.supports(parsed.method.as_str(), parsed.intent.as_str()) {
                error!(method = %parsed.method, intent = %parsed.intent, "unsupported MPP challenge");
                let _ = events_tx.send(MppEvent::Error(format!(
                    "PaymentProvider does not support method={}, intent={}; not reconnecting",
                    parsed.method, parsed.intent,
                )));
                return Err(TerminationReason::Fatal);
            }

            if round.reason == Some(Reason::Exhausted) {
                let max_payments = round.max_rounds;
                error!(max_payments, "MPP payment limit reached");
                let _ = events_tx.send(MppEvent::Error(format!(
                    "server exceeded the payment limit of {max_payments} per connection; not reconnecting"
                )));
                return Err(TerminationReason::Fatal);
            }
            // This connector has never checked `expires` of a Challenge, so none is
            // passed on.
            advance(
                lifecycle,
                Event::Select {
                    key: Some(parsed.id.clone()),
                    expires: None,
                    now: time::OffsetDateTime::now_utc(),
                },
                events_tx,
            )?;
            advance(lifecycle, Event::Create, events_tx)?;

            // Spawn `pay()` so the main loop stays responsive (keepalive,
            // socket reads) while the provider signs/broadcasts.
            let provider = payment_provider.clone();
            *pending_pay = Some(spawn(async move {
                let credential = provider.pay(&parsed).await?;
                Ok(PendingPayment::new(provider, parsed, credential))
            }));
            Ok(InboundFrame::Other)
        }
        WsServerMessage::Data { data } => {
            // mpp-rs encodes the inner payload as a JSON-encoded string.
            let item: PubSubItem = match json_from_str(&data) {
                Ok(i) => i,
                Err(err) => {
                    error!(%err, %data, "failed to deserialize JSON-RPC payload from MPP data frame");
                    let _ = events_tx.send(MppEvent::Error(format!(
                        "malformed MPP Data payload: {err}; not reconnecting"
                    )));
                    return Err(TerminationReason::Fatal);
                }
            };
            interface
                .send_to_frontend(item)
                .map(|()| InboundFrame::Progress)
                .map_err(|err| {
                    error!(item=?err.0, "failed to forward to frontend");
                    TerminationReason::Fatal
                })
        }
        WsServerMessage::NeedVoucher {
            channel_id,
            required_cumulative,
            accepted_cumulative,
            deposit,
        } => {
            if pending_voucher.is_some() {
                error!("server issued a second NeedVoucher while a voucher was in flight; closing");
                let _ = events_tx.send(MppEvent::Error(
                    "server issued a second NeedVoucher while a voucher was in flight; not \
                     reconnecting"
                        .to_string(),
                ));
                return Err(TerminationReason::Fatal);
            }
            let req = VoucherRequest {
                channel_id,
                required_cumulative,
                accepted_cumulative,
                deposit,
            };
            debug!(?req, "MPP needVoucher received");
            let _ = events_tx.send(MppEvent::NeedVoucher(req.clone()));

            let provider = voucher_provider.clone();
            *pending_voucher = Some(spawn(async move { provider.next_voucher(&req).await }));
            Ok(InboundFrame::Progress)
        }
        WsServerMessage::Receipt { receipt } => {
            // A frame without a Receipt object (such as `null`) is malformed,
            // not an acceptance: end the connection without committing.
            if !receipt.is_object() {
                error!("Receipt frame carries no Receipt object");
                let _ = events_tx.send(MppEvent::Error(
                    "malformed Receipt: not an object; not reconnecting".to_owned(),
                ));
                return Err(TerminationReason::Fatal);
            }
            // A success Receipt for the pending Challenge's method means the
            // server accepted the Credential, so the payment is committed
            // before the rest of the Receipt body is read. Any other object
            // (an empty one, a failed status, another method) acknowledges
            // nothing: it is reported and skipped, and the payment stays
            // pending until a Receipt or an error frame settles it, or the
            // Receipt deadline (armed by this Receipt if it wasn't) ends the
            // connection.
            if let Some(payment) = payment_awaiting_receipt.as_ref() {
                if !acknowledges_payment(&receipt, payment.challenge()) {
                    error!("Receipt frame does not acknowledge the pending payment");
                    let _ = events_tx.send(MppEvent::Error(
                        "Receipt does not acknowledge the pending payment; payment not committed"
                            .to_owned(),
                    ));
                    return Ok(InboundFrame::UnacknowledgedReceipt);
                }
            }
            if let Some(payment) = payment_awaiting_receipt.take() {
                if let Err(err) = payment.commit().await {
                    error!(%err, "failed to commit accepted MPP payment");
                    let _ = events_tx.send(MppEvent::Error(format!(
                        "failed to commit accepted MPP payment: {err}; not reconnecting"
                    )));
                    return Err(TerminationReason::Fatal);
                }
            }
            *credential_awaiting_receipt = false;
            // A Receipt this SDK can't read (for example a method outside the
            // method-id grammar) is reported and skipped, as the HTTP client
            // ignores an unreadable Payment-Receipt header: the payment
            // already went through, so the connection stays open.
            let parsed: Receipt = match json_from_value(receipt) {
                Ok(r) => r,
                Err(err) => {
                    error!(%err, "failed to deserialize Receipt");
                    let _ = events_tx.send(MppEvent::Error(format!(
                        "unreadable Receipt: {err}; payment kept"
                    )));
                    return Ok(InboundFrame::Other);
                }
            };
            debug!(?parsed, "MPP receipt received");
            let _ = receipt_tx.send(Some(parsed.clone()));
            let _ = events_tx.send(MppEvent::Receipt(parsed));
            Ok(InboundFrame::Other)
        }
        WsServerMessage::Error { error } => {
            if let Some(payment) = payment_awaiting_receipt.take() {
                if let Err(err) = payment.rollback().await {
                    error!(%err, "failed to roll back rejected MPP payment");
                }
            }
            *credential_awaiting_receipt = false;
            error!(%error, "MPP error frame");
            let _ = events_tx.send(MppEvent::Error(error));
            Err(TerminationReason::Fatal)
        }
    }
}

/// The transaction hash of a Credential whose payment settled before it was
/// sent (a Tempo push hash or Zone withdrawal), empty when it carries none, or
/// `None` for a Credential the provider can still roll back.
fn settled_transaction_hash(credential: &PaymentCredential) -> Option<String> {
    matches!(
        credential.payload.get("type").and_then(Value::as_str),
        Some("hash" | "zone")
    )
    .then(|| {
        credential
            .payload
            .get("hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    })
}

/// Whether a Receipt frame's body identifies the server's acceptance of the
/// pending payment: a `success` status, a `reference` string and the
/// Challenge's method. The rest of the body may still be unreadable.
fn acknowledges_payment(receipt: &serde_json::Value, challenge: &PaymentChallenge) -> bool {
    receipt.get("status").and_then(serde_json::Value::as_str) == Some("success")
        && receipt
            .get("reference")
            .is_some_and(serde_json::Value::is_string)
        && receipt
            .get("method")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case(challenge.method.as_str()))
}

fn proof_http_origin(url: &Url) -> Result<Url, ()> {
    let mut origin = url.clone();
    let scheme = match origin.scheme() {
        "ws" => "http",
        "wss" => "https",
        _ => return Ok(origin),
    };
    origin.set_scheme(scheme)?;
    Ok(origin)
}

#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
fn install_default_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return;
    }
    #[cfg(feature = "aws-lc-rs")]
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    let provider = rustls::crypto::ring::default_provider();
    let _ = rustls::crypto::CryptoProvider::install_default(provider);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_deadline_is_disarmed_by_progress_and_never_extended() {
        let mut state = ReceiptDeadline::AwaitingProgress;
        assert!(state.is_armed());
        assert!(!state.progressed());
        assert!(!state.observe(InboundFrame::Other));
        assert!(!state.observe(InboundFrame::Progress));
        assert_eq!(state, ReceiptDeadline::Progressing);
        assert!(!state.is_armed());
        assert!(state.progressed());
        // The first unacknowledging Receipt re-arms it from now, once.
        assert!(state.observe(InboundFrame::UnacknowledgedReceipt));
        assert_eq!(state, ReceiptDeadline::Final { progressed: true });
        assert!(!state.observe(InboundFrame::UnacknowledgedReceipt));
        assert!(!state.observe(InboundFrame::Progress));
        assert_eq!(state, ReceiptDeadline::Final { progressed: true });
        assert!(state.progressed());

        // An unacknowledging Receipt before any progress keeps the original
        // deadline.
        let mut state = ReceiptDeadline::AwaitingProgress;
        assert!(!state.observe(InboundFrame::UnacknowledgedReceipt));
        assert_eq!(state, ReceiptDeadline::Final { progressed: false });
        assert!(!state.observe(InboundFrame::Progress));
        assert!(state.is_armed());
        assert!(!state.progressed());
    }

    #[test]
    fn websocket_proof_lookup_uses_corresponding_http_origin() {
        let ws = proof_http_origin(&Url::parse("ws://api.example:8545/rpc").unwrap()).unwrap();
        let wss = proof_http_origin(&Url::parse("wss://api.example:8545/rpc").unwrap()).unwrap();
        assert_eq!(
            ws.origin(),
            Url::parse("http://api.example:8545").unwrap().origin()
        );
        assert_eq!(
            wss.origin(),
            Url::parse("https://api.example:8545").unwrap().origin()
        );
        assert_ne!(
            wss.origin(),
            Url::parse("https://api.example:8546").unwrap().origin()
        );
        assert_ne!(
            wss.origin(),
            Url::parse("http://api.example:8545").unwrap().origin()
        );
    }

    #[derive(Clone)]
    struct DummyProvider;
    impl PaymentProvider for DummyProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            false
        }
        async fn pay(&self, ch: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            Ok(PaymentCredential::new(
                ch.to_echo(),
                PaymentPayload::hash("0x00"),
            ))
        }
    }

    #[test]
    fn into_client_request_sets_auth_header() {
        let connect = MppWsConnect::new("ws://example.com/rpc", DummyProvider)
            .with_auth(Authorization::bearer("tok"));
        let req = connect.into_client_request().unwrap();
        let v = req.headers().get(AUTHORIZATION).unwrap();
        assert_eq!(v.to_str().unwrap(), "Bearer tok");
    }

    #[test]
    fn is_local_heuristic() {
        assert!(MppWsConnect::new("ws://localhost:8545", DummyProvider).is_local());
        assert!(MppWsConnect::new("ws://127.0.0.1:8545", DummyProvider).is_local());
        assert!(!MppWsConnect::new("wss://eth.example/rpc", DummyProvider).is_local());
    }

    #[test]
    fn mpp_handle_initial_state() {
        let connect = MppWsConnect::new("ws://localhost", DummyProvider);
        let handle = connect.mpp_handle();
        assert!(handle.receipt.borrow().is_none());
        // Multiple subscribers are independent.
        let _other = connect.mpp_handle();
    }

    #[tokio::test]
    async fn no_voucher_returns_error() {
        let req = VoucherRequest {
            channel_id: "0xabc".into(),
            required_cumulative: "100".into(),
            accepted_cumulative: "50".into(),
            deposit: "200".into(),
        };
        assert!(NoVoucher.next_voucher(&req).await.is_err());
    }

    #[test]
    fn voucher_request_uses_canonical_camel_case_wire_fields() {
        let request: VoucherRequest = serde_json::from_value(serde_json::json!({
            "channelId": "0xabc",
            "requiredCumulative": "100",
            "acceptedCumulative": "50",
            "deposit": "200"
        }))
        .unwrap();
        assert_eq!(request.channel_id, "0xabc");
        assert_eq!(request.required_cumulative, "100");
    }

    #[test]
    fn with_voucher_provider_swaps_v_type() {
        // Compile-time assertion that the type parameter changes as advertised.
        #[derive(Clone)]
        struct V;
        impl VoucherProvider for V {
            async fn next_voucher(
                &self,
                _: &VoucherRequest,
            ) -> Result<PaymentCredential, MppError> {
                Err(MppError::bad_request("never"))
            }
        }
        let connect: MppWsConnect<DummyProvider, V> =
            MppWsConnect::new("ws://localhost", DummyProvider).with_voucher_provider(V);
        // The connector remains usable.
        assert!(connect.is_local());
    }

    #[test]
    fn new_extracts_basic_auth_from_url_userinfo() {
        let connect = MppWsConnect::new("ws://alice:secret@example.com/rpc", DummyProvider);
        let req = connect.into_client_request().unwrap();
        let v = req.headers().get(AUTHORIZATION).expect("auth header set");
        // The exact base64 of "alice:secret" is fixed.
        assert_eq!(v.to_str().unwrap(), "Basic YWxpY2U6c2VjcmV0");
    }

    #[test]
    fn new_without_userinfo_has_no_auth_header() {
        let connect = MppWsConnect::new("ws://example.com/rpc", DummyProvider);
        let req = connect.into_client_request().unwrap();
        assert!(req.headers().get(AUTHORIZATION).is_none());
    }

    #[test]
    fn with_auth_overrides_url_extracted_auth() {
        // URL has userinfo, but explicit `with_auth` should win.
        let connect = MppWsConnect::new("ws://alice:secret@example.com/rpc", DummyProvider)
            .with_auth(Authorization::bearer("override"));
        let req = connect.into_client_request().unwrap();
        let v = req.headers().get(AUTHORIZATION).unwrap();
        assert_eq!(v.to_str().unwrap(), "Bearer override");
    }

    #[test]
    fn url_accessor_returns_configured_url() {
        let connect = MppWsConnect::new("ws://example.com/rpc", DummyProvider);
        assert_eq!(connect.url(), "ws://example.com/rpc");
    }

    #[test]
    fn is_local_handles_more_url_shapes() {
        // Path-only does not change the locality of the host.
        assert!(MppWsConnect::new("ws://localhost/rpc", DummyProvider).is_local());
        assert!(MppWsConnect::new("ws://127.0.0.1:8545/v1/ws", DummyProvider).is_local());
        // Public hosts and TLS schemes are not local.
        assert!(!MppWsConnect::new("ws://eth.example.com", DummyProvider).is_local());
        assert!(!MppWsConnect::new("wss://eth.example.com:8545/rpc", DummyProvider).is_local());
        // 0.0.0.0 is *not* treated as local by the upstream heuristic, despite
        // being a bind-any address; pin this behavior to catch surprises.
        assert!(!MppWsConnect::new("ws://0.0.0.0:8545", DummyProvider).is_local());
    }

    #[test]
    fn mpp_handle_multiple_subscribers_are_independent() {
        let connect = MppWsConnect::new("ws://localhost", DummyProvider);
        let h1 = connect.mpp_handle();
        let h2 = connect.mpp_handle();
        // Both watchers see the initial empty state.
        assert!(h1.receipt.borrow().is_none());
        assert!(h2.receipt.borrow().is_none());
        // Two independent receivers exist; sender count is 1 (the connector's tx).
        assert_eq!(connect.events_tx.receiver_count(), 2);
    }

    #[test]
    fn debug_redacts_url_userinfo_and_auth() {
        let connect = MppWsConnect::new("wss://alice:supersecret@example.com/rpc", DummyProvider)
            .with_auth(Authorization::bearer("token-xyz"));
        let s = format!("{connect:?}");
        assert!(!s.contains("supersecret"), "password leaked: {s}");
        assert!(!s.contains("alice"), "username leaked: {s}");
        assert!(!s.contains("token-xyz"), "bearer token leaked: {s}");
        assert!(s.contains("<redacted>"), "auth not marked redacted: {s}");
        assert!(s.contains("example.com"), "host should remain: {s}");
    }

    #[test]
    fn builder_setters_apply() {
        // Ensure the const builder methods chain cleanly. Field correctness
        // is covered indirectly by the integration tests; here we just assert
        // the type compiles and is usable across all setters.
        let cfg = WebSocketConfig::default();
        let connect = MppWsConnect::new("ws://localhost:8545", DummyProvider)
            .with_config(cfg)
            .with_max_retries(7)
            .with_retry_interval(Duration::from_millis(250))
            .with_keepalive_interval(Duration::from_millis(500))
            .with_auth(Authorization::raw("custom-token"));
        // Round-trips through IntoClientRequest with the explicit auth header.
        let req = connect.into_client_request().unwrap();
        let v = req.headers().get(AUTHORIZATION).unwrap();
        assert_eq!(v.to_str().unwrap(), "custom-token");
    }
}
