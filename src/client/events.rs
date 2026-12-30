//! Client-side payment event callbacks.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use reqwest::{StatusCode, Url};

use super::on_challenge::{ChallengeDecision, OnChallenge};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type EventHandler = Arc<dyn Fn(ClientEvent) -> BoxFuture<Option<PaymentCredential>> + Send + Sync>;
type ChallengeReceivedHandler =
    Arc<dyn Fn(ChallengeReceivedContext) -> BoxFuture<Option<PaymentCredential>> + Send + Sync>;

/// Return type for client event callbacks.
///
/// Most observers return `()`. `challenge.received` handlers may return a
/// credential to bypass the default provider payment flow.
pub trait IntoClientEventResult {
    /// Convert the callback result into an optional override credential.
    fn into_credential(self) -> Option<PaymentCredential>;
}

impl IntoClientEventResult for () {
    fn into_credential(self) -> Option<PaymentCredential> {
        None
    }
}

impl IntoClientEventResult for Option<PaymentCredential> {
    fn into_credential(self) -> Option<PaymentCredential> {
        self
    }
}

impl IntoClientEventResult for PaymentCredential {
    fn into_credential(self) -> Option<PaymentCredential> {
        Some(self)
    }
}

/// Client event names emitted by automatic 402 handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientEventKind {
    /// A 402 challenge was selected from `WWW-Authenticate`.
    ChallengeReceived,
    /// A provider or hook created a credential for the selected challenge.
    CredentialCreated,
    /// The retried request completed after payment.
    PaymentResponse,
    /// The payment flow failed after a 402 response.
    PaymentFailed,
    /// A payment channel was opened or topped up.
    Deposit,
    /// A session request was charged or credited while its response streamed.
    PaymentUpdate,
}

impl ClientEventKind {
    /// Stable event name, matching mppx-style event names.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChallengeReceived => "challenge.received",
            Self::CredentialCreated => "credential.created",
            Self::PaymentResponse => "payment.response",
            Self::PaymentFailed => "payment.failed",
            Self::Deposit => "channel.deposit",
            Self::PaymentUpdate => "payment.update",
        }
    }
}

/// Context for `challenge.received`.
#[derive(Debug, Clone)]
pub struct ChallengeReceivedContext {
    /// Selected challenge.
    pub challenge: PaymentChallenge,
    /// All parseable challenges from the 402 response.
    pub challenges: Vec<PaymentChallenge>,
}

/// Context for `credential.created`.
#[derive(Debug, Clone)]
pub struct CredentialCreatedContext {
    /// Challenge used to create the credential.
    pub challenge: PaymentChallenge,
    /// Credential sent on the retry.
    pub credential: PaymentCredential,
}

/// Context for `payment.response`.
#[derive(Debug, Clone)]
pub struct PaymentResponseContext {
    /// Challenge used for the paid retry.
    pub challenge: PaymentChallenge,
    /// Credential sent on the retry.
    pub credential: PaymentCredential,
    /// Status returned by the retried request.
    pub status: StatusCode,
    /// URL of the paid request.
    pub url: Url,
    /// The response's `Payment-Receipt`. A session receipt is included only
    /// when it matches the challenge and the paying channel.
    pub receipt: Option<Box<Receipt>>,
    /// What the server charged for the request, in base units of the
    /// challenge's currency: a charge's amount, or for a session the change in
    /// the channel's `spent` reported by the receipt (the quoted price the
    /// first time a channel is seen). `None` when the provider does not track it.
    pub amount: Option<u128>,
    /// The token the payer spent, when the provider reports one, such as MACH swapped into a
    /// charge's currency. See [`PaymentProvider::funding_currency`](super::PaymentProvider::funding_currency).
    pub funding_currency: Option<String>,
}

/// Context for `channel.deposit`: money moved from the wallet into a payment
/// channel, when the server accepted the channel's open or a top-up.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DepositContext {
    /// URL of the request that opened or topped up the channel.
    pub url: Url,
    /// Channel identifier.
    pub channel_id: String,
    /// Token the channel holds, when the channel has a descriptor.
    pub currency: Option<String>,
    /// Amount this deposit added, in base units of the channel's token.
    pub amount: u128,
    /// The channel's deposit afterwards.
    pub deposit: u128,
    /// Whether this deposit opened the channel; otherwise it topped it up.
    pub opened: bool,
}

/// Context for `payment.update`: a session server reported, in a
/// `payment-receipt` event of a streaming response, that it charged the
/// request more as output was delivered, or settled it at its final usage.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PaymentUpdateContext {
    /// URL of the streaming request.
    pub url: Url,
    /// Channel identifier.
    pub channel_id: String,
    /// The channel's `spent` after the update, in base units of its token.
    pub spent: u128,
    /// How much `spent` changed since the channel's previous receipt:
    /// positive for a charge, negative for a credit.
    pub change: i128,
}

/// Structured reason for a `payment.failed` event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentFailureReason {
    /// Client refused before signing because the challenge was expired or had
    /// an unparsable `expires`. `provider.pay()` was not called.
    PreSigningExpired { expires: Option<String> },
    /// The credential was sent but the paid request returned a 5xx response
    /// (`status`) or no response at all (`status` is `None`), so the payment
    /// may or may not have settled. Reconcile it before paying again.
    #[non_exhaustive]
    OutcomeUnknown {
        /// Status of the paid response, when one arrived.
        status: Option<u16>,
        /// The serialized credential that was sent (an `Authorization: Payment` value).
        credential: String,
        /// Transaction hash the payment can be looked up by, when known: the
        /// broadcast hash of a Tempo charge's `hash` credential.
        transaction_hash: Option<String>,
    },
}

/// Context for `payment.failed`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PaymentFailedContext {
    /// Selected challenge, when one was available.
    pub challenge: Option<PaymentChallenge>,
    /// Human-readable failure.
    pub error: String,
    /// Structured reason, when classified.
    pub reason: Option<PaymentFailureReason>,
}

impl PaymentFailedContext {
    /// Create a context with no structured reason.
    pub fn new(challenge: Option<PaymentChallenge>, error: impl Into<String>) -> Self {
        Self {
            challenge,
            error: error.into(),
            reason: None,
        }
    }

    /// Attach a structured failure reason.
    pub fn with_reason(mut self, reason: PaymentFailureReason) -> Self {
        self.reason = Some(reason);
        self
    }
}

/// Client payment event payload.
#[derive(Debug, Clone)]
pub enum ClientEvent {
    /// A 402 challenge was selected.
    ChallengeReceived(ChallengeReceivedContext),
    /// A credential was created.
    CredentialCreated(CredentialCreatedContext),
    /// A retried request completed after payment.
    PaymentResponse(PaymentResponseContext),
    /// The payment flow failed.
    PaymentFailed(PaymentFailedContext),
    /// A payment channel was opened or topped up.
    Deposit(DepositContext),
    /// A session request was charged or credited while its response streamed.
    PaymentUpdate(PaymentUpdateContext),
}

impl ClientEvent {
    /// Event kind.
    pub fn kind(&self) -> ClientEventKind {
        match self {
            Self::ChallengeReceived(_) => ClientEventKind::ChallengeReceived,
            Self::CredentialCreated(_) => ClientEventKind::CredentialCreated,
            Self::PaymentResponse(_) => ClientEventKind::PaymentResponse,
            Self::PaymentFailed(_) => ClientEventKind::PaymentFailed,
            Self::Deposit(_) => ClientEventKind::Deposit,
            Self::PaymentUpdate(_) => ClientEventKind::PaymentUpdate,
        }
    }
}

/// Subscription handle. Dropping it unregisters the callback.
#[must_use = "dropping the subscription immediately unregisters the callback"]
pub struct ClientEventSubscription {
    remove: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl ClientEventSubscription {
    fn new(remove: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            remove: Some(Box::new(remove)),
        }
    }

    /// Unregister the callback before the handle is dropped.
    pub fn unsubscribe(mut self) {
        if let Some(remove) = self.remove.take() {
            remove();
        }
    }
}

impl Drop for ClientEventSubscription {
    fn drop(&mut self) {
        if let Some(remove) = self.remove.take() {
            remove();
        }
    }
}

#[derive(Default)]
struct ClientEventsInner {
    next_id: AtomicUsize,
    challenge_received: Mutex<Vec<(usize, ChallengeReceivedHandler)>>,
    event_handlers: Mutex<Vec<RegisteredEventHandler>>,
}

struct RegisteredEventHandler {
    id: usize,
    kind: Option<ClientEventKind>,
    /// Whether it can answer `challenge.received` with a Credential: it
    /// receives that event and returns something other than `()`.
    supplies_credential: bool,
    handler: EventHandler,
}

/// Cloneable registry for client payment event callbacks.
#[derive(Clone, Default)]
pub struct ClientEvents {
    inner: Arc<ClientEventsInner>,
    pub(super) on_challenge: Option<OnChallenge>,
}

impl std::fmt::Debug for ClientEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEvents")
            .field("on_challenge", &self.on_challenge.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientEvents {
    /// Set the callback that decides whether to pay each selected Challenge,
    /// as mppx's `onChallenge`.
    ///
    /// It runs before the provider prepares or pays the Challenge and before
    /// `challenge.received` callbacks. [`ChallengeDecision::Allow`] pays as
    /// usual. [`ChallengeDecision::Decline`] pays nothing and returns the
    /// server's `402` response with its body unread. An error pays nothing and
    /// fails the request with [`MppError::OnChallengeFailed`](crate::MppError::OnChallengeFailed).
    /// Neither tries another offer.
    ///
    /// It is asked about each Challenge the client is about to pay: again when
    /// the server answers a payment with a new Challenge, or when the provider
    /// needs a fresh one or replaces it with other terms. It is not asked when
    /// the same Credential is sent again, or when the provider resumes a
    /// payment whose funds already moved
    /// ([`resumes_payment`](super::PaymentProvider::resumes_payment)).
    /// While it is set, the provider's
    /// [`prepaid_credential`](super::PaymentProvider::prepaid_credential) is
    /// not used, so no request pays before the callback is asked.
    ///
    /// Applies to this value and the clones made from it afterwards. Replaces
    /// a callback set before.
    ///
    /// ```
    /// use mpp::client::{ChallengeDecision, ClientEvents};
    ///
    /// # async fn already_owned(_realm: &str) -> std::io::Result<bool> { Ok(true) }
    /// let events = ClientEvents::default().with_on_challenge(|challenge| async move {
    ///     if already_owned(&challenge.realm).await? {
    ///         return Ok(ChallengeDecision::Decline);
    ///     }
    ///     Ok(ChallengeDecision::Allow)
    /// });
    /// # let _ = events;
    /// ```
    pub fn with_on_challenge<F, Fut>(mut self, callback: F) -> Self
    where
        F: Fn(PaymentChallenge) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ChallengeDecision, Box<dyn std::error::Error + Send + Sync>>>
            + Send
            + 'static,
    {
        self.on_challenge = Some(OnChallenge::new(callback));
        self
    }

    /// Register a callback for one event kind.
    ///
    /// Returning a credential from `challenge.received` bypasses the provider's
    /// default payment flow. Returned credentials are ignored for other events.
    pub fn on<F, Fut, R>(&self, kind: ClientEventKind, handler: F) -> ClientEventSubscription
    where
        F: Fn(ClientEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoClientEventResult + Send + 'static,
    {
        self.push_event_handler(Some(kind), handler)
    }

    /// Register a callback for every client event.
    ///
    /// Returning a credential from `challenge.received` bypasses the provider's
    /// default payment flow. Returned credentials are ignored for other events.
    pub fn on_any<F, Fut, R>(&self, handler: F) -> ClientEventSubscription
    where
        F: Fn(ClientEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoClientEventResult + Send + 'static,
    {
        self.push_event_handler(None, handler)
    }

    /// Register a `challenge.received` callback.
    ///
    /// Returning `Some(credential)` bypasses the provider's default payment
    /// flow for this challenge.
    ///
    /// As in mppx, a Challenge offered again after its Credential was sent
    /// keeps that Credential. While a callback that can return a Credential
    /// is registered, the provider's hold on it (such as a session payment
    /// lease) is released before the callback runs, so the callback may pay
    /// through the same provider. Returning a different Credential rolls the
    /// previous one back and sends the new one; returning `None` (or the same
    /// Credential) resends the previous Credential, never a second payment.
    /// Without such a callback the previous Credential is resent under the
    /// provider's hold.
    pub fn on_challenge_received<F, Fut>(&self, handler: F) -> ClientEventSubscription
    where
        F: Fn(ChallengeReceivedContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<PaymentCredential>> + Send + 'static,
    {
        let id = self.next_id();
        let wrapped: ChallengeReceivedHandler =
            Arc::new(move |ctx| Box::pin(handler(ctx)) as BoxFuture<Option<PaymentCredential>>);
        self.inner
            .challenge_received
            .lock()
            .unwrap()
            .push((id, wrapped));
        let inner = self.inner.clone();
        ClientEventSubscription::new(move || {
            inner
                .challenge_received
                .lock()
                .unwrap()
                .retain(|(handler_id, _)| *handler_id != id);
        })
    }

    /// Register a `channel.deposit` observer.
    pub fn on_deposit<F, Fut>(&self, handler: F) -> ClientEventSubscription
    where
        F: Fn(DepositContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on(ClientEventKind::Deposit, move |event| {
            let fut = match event {
                ClientEvent::Deposit(ctx) => Some(handler(ctx)),
                _ => None,
            };
            async move {
                if let Some(fut) = fut {
                    fut.await;
                }
            }
        })
    }

    /// Register a `payment.update` callback.
    pub fn on_payment_update<F, Fut>(&self, handler: F) -> ClientEventSubscription
    where
        F: Fn(PaymentUpdateContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on(ClientEventKind::PaymentUpdate, move |event| {
            let fut = match event {
                ClientEvent::PaymentUpdate(ctx) => Some(handler(ctx)),
                _ => None,
            };
            async move {
                if let Some(fut) = fut {
                    fut.await;
                }
            }
        })
    }

    pub(crate) async fn emit_challenge_received(
        &self,
        context: ChallengeReceivedContext,
    ) -> Option<PaymentCredential> {
        let mut override_credential = self
            .emit(ClientEvent::ChallengeReceived(context.clone()))
            .await;

        let handlers: Vec<_> = self
            .inner
            .challenge_received
            .lock()
            .unwrap()
            .iter()
            .map(|(_, handler)| handler.clone())
            .collect();

        for handler in handlers {
            let result = run_challenge_received_handler(&handler, context.clone()).await;
            if override_credential.is_none() {
                override_credential = result;
            }
        }
        override_credential
    }

    /// Whether a registered callback can answer `challenge.received` with its
    /// own Credential. Observers returning `()` cannot.
    pub(crate) fn may_supply_credential(&self) -> bool {
        !self.inner.challenge_received.lock().unwrap().is_empty()
            || self
                .inner
                .event_handlers
                .lock()
                .unwrap()
                .iter()
                .any(|registered| registered.supplies_credential)
    }

    pub(crate) async fn emit(&self, event: ClientEvent) -> Option<PaymentCredential> {
        let handlers: Vec<_> = self
            .inner
            .event_handlers
            .lock()
            .unwrap()
            .iter()
            .filter(|registered| registered.kind.is_none_or(|kind| kind == event.kind()))
            .map(|registered| registered.handler.clone())
            .collect();

        let mut override_credential = None;
        for handler in handlers {
            let result = run_event_handler(&handler, event.clone()).await;
            if event.kind() == ClientEventKind::ChallengeReceived && override_credential.is_none() {
                override_credential = result;
            }
        }
        override_credential
    }

    fn push_event_handler<F, Fut, R>(
        &self,
        kind: Option<ClientEventKind>,
        handler: F,
    ) -> ClientEventSubscription
    where
        F: Fn(ClientEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoClientEventResult + Send + 'static,
    {
        let id = self.next_id();
        let supplies_credential = kind
            .is_none_or(|kind| kind == ClientEventKind::ChallengeReceived)
            && std::any::TypeId::of::<R>() != std::any::TypeId::of::<()>();
        let wrapped: EventHandler = Arc::new(move |event| {
            let future = handler(event);
            Box::pin(async move { future.await.into_credential() })
                as BoxFuture<Option<PaymentCredential>>
        });
        self.inner
            .event_handlers
            .lock()
            .unwrap()
            .push(RegisteredEventHandler {
                id,
                kind,
                supplies_credential,
                handler: wrapped,
            });
        let inner = self.inner.clone();
        ClientEventSubscription::new(move || {
            inner
                .event_handlers
                .lock()
                .unwrap()
                .retain(|registered| registered.id != id);
        })
    }

    fn next_id(&self) -> usize {
        self.inner.next_id.fetch_add(1, Ordering::Relaxed)
    }
}

async fn run_event_handler(
    handler: &EventHandler,
    event: ClientEvent,
) -> Option<PaymentCredential> {
    let future = match catch_unwind(AssertUnwindSafe(|| handler(event))) {
        Ok(future) => future,
        Err(_) => return None,
    };
    catch_future(future).await.flatten()
}

async fn run_challenge_received_handler(
    handler: &ChallengeReceivedHandler,
    context: ChallengeReceivedContext,
) -> Option<PaymentCredential> {
    let future = match catch_unwind(AssertUnwindSafe(|| handler(context))) {
        Ok(future) => future,
        Err(_) => return None,
    };
    catch_future(future).await.flatten()
}

async fn catch_future<F>(future: F) -> Option<F::Output>
where
    F: Future,
{
    CatchUnwindFuture { future }.await.ok()
}

struct CatchUnwindFuture<F> {
    future: F,
}

impl<F> Future for CatchUnwindFuture<F>
where
    F: Future,
{
    type Output = std::thread::Result<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let future = unsafe { self.map_unchecked_mut(|this| &mut this.future) };
        match catch_unwind(AssertUnwindSafe(|| future.poll(cx))) {
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(panic) => Poll::Ready(Err(panic)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::{Base64UrlJson, PaymentPayload};
    use std::sync::{Arc, Mutex};

    fn test_challenge() -> PaymentChallenge {
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        PaymentChallenge::new("test-id", "example.com", "tempo", "charge", request)
    }

    #[tokio::test]
    async fn test_challenge_received_runs_all_handlers_after_override() {
        let events = ClientEvents::default();
        let calls = Arc::new(Mutex::new(Vec::new()));

        let _first = events.on(ClientEventKind::ChallengeReceived, {
            let calls = calls.clone();
            move |event| {
                calls.lock().unwrap().push("first");
                async move {
                    match event {
                        ClientEvent::ChallengeReceived(ctx) => Some(PaymentCredential::new(
                            ctx.challenge.to_echo(),
                            PaymentPayload::hash("0xoverride"),
                        )),
                        _ => None,
                    }
                }
            }
        });
        let _any = events.on_any({
            let calls = calls.clone();
            move |_| {
                calls.lock().unwrap().push("any");
                async {}
            }
        });
        let _typed = events.on_challenge_received({
            let calls = calls.clone();
            move |_| {
                calls.lock().unwrap().push("typed");
                async { None }
            }
        });

        let challenge = test_challenge();
        let credential = events
            .emit_challenge_received(ChallengeReceivedContext {
                challenge: challenge.clone(),
                challenges: vec![challenge],
            })
            .await;

        assert!(credential.is_some());
        assert_eq!(*calls.lock().unwrap(), vec!["first", "any", "typed"]);
    }

    #[test]
    fn test_payment_failed_context_constructors() {
        let ctx = PaymentFailedContext::new(None, "boom");
        assert_eq!(ctx.error, "boom");
        assert!(ctx.challenge.is_none());
        assert_eq!(ctx.reason, None);

        let ctx = ctx.with_reason(PaymentFailureReason::PreSigningExpired { expires: None });
        assert_eq!(
            ctx.reason,
            Some(PaymentFailureReason::PreSigningExpired { expires: None })
        );
    }
}
