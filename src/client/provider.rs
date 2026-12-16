//! Payment provider trait and implementations.
//!
//! The `PaymentProvider` trait abstracts over payment execution, allowing
//! different payment methods (Tempo, Stripe, etc.) to be used with the
//! HTTP client extensions.

use crate::client::flow::Waiting;
use crate::error::MppError;
use crate::protocol::core::accept_payment::{self, Entry};
use crate::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
use reqwest::header::HeaderMap;
use reqwest::Url;
use std::future::Future;

pub(crate) mod sealed {
    /// Seals [`PaymentProvider::release_unsent_payment`](super::PaymentProvider::release_unsent_payment):
    /// only this crate can name it, so only this crate can call or implement it.
    #[derive(Clone, Copy, Debug)]
    pub struct Token(pub(crate) ());
}

/// Whether a realm pin set for `pinned` applies to `url`: the same tuple
/// origin, or for URLs with an opaque origin (such as `mcp://host/tool`) the
/// same scheme, host and port. An opaque URL without a host never matches.
pub(crate) fn same_pin_origin(pinned: &Url, url: &Url) -> bool {
    let (pinned_origin, url_origin) = (pinned.origin(), url.origin());
    if pinned_origin.is_tuple() || url_origin.is_tuple() {
        return pinned_origin == url_origin;
    }
    pinned.host().is_some()
        && pinned.scheme() == url.scheme()
        && pinned.host() == url.host()
        && pinned.port() == url.port()
}

/// Work a payment event in a response stream triggers, such as sending a voucher.
pub type PaymentEventFuture = std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send>>;

/// Delivery of a management credential, resolving to the receipt the resource answered with.
pub type ManagementFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<Option<Receipt>, MppError>> + Send + 'a>>;

/// Delivers a session management credential, such as a channel top-up or
/// close, to the resource that issued its challenge.
///
/// HTTP resources take management credentials as an empty request to the
/// challenged URL, which session providers send themselves from a
/// [`PaymentContext`]. Other transports implement this trait, for example an
/// MCP client that calls the challenged tool again with the credential in its
/// `_meta` (see [`McpManagement`](crate::mcp::client::McpManagement)).
pub trait ManagementTransport: Send + Sync {
    /// Sends `credential`, which answers `challenge`, and returns the
    /// resource's receipt. Fails when the resource rejects the credential.
    ///
    /// Return [`MppError::Http`] when the credential may have been delivered
    /// but no answer arrived: a session then treats a top-up's outcome as
    /// unknown and signs no further top-ups on that channel.
    fn send<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> ManagementFuture<'a>;
}

/// Creates a credential with `create` and, while the Zone withdrawal that pays
/// its challenge is still settling, creates it again for the same challenge,
/// up to `attempts` times in all, as mppx's `PendingSettlement.resume`. Each
/// attempt resumes waiting for that withdrawal; requesting a new challenge
/// instead would not settle it sooner. Other errors return at once. Dropping
/// the future stops it.
pub(crate) async fn resume_pending_settlement<T, F, Fut>(
    attempts: usize,
    mut create: F,
) -> Result<T, MppError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, MppError>>,
{
    let mut attempt = 1;
    loop {
        match create().await {
            Err(MppError::ZoneSettlementPending { .. }) if attempt < attempts => attempt += 1,
            result => return result,
        }
    }
}

/// HTTP request context available while creating a payment credential.
///
/// Session providers use this to submit management credentials, such as a
/// channel top-up, to the same resource before replaying the paid request.
#[derive(Clone, Debug)]
pub struct PaymentContext {
    /// URL of the request that returned the payment challenge.
    pub url: Url,
    /// Caller-provided request headers to preserve for management requests.
    pub headers: HeaderMap,
    /// Caller-configured HTTP client for management requests. No default client is substituted.
    pub http_client: Option<reqwest::Client>,
}

/// Trait for payment providers that can execute payments for challenges.
///
/// Implement this trait to add support for custom payment methods.
/// PaymentProvider is the client-side counterpart to server-side method traits
/// like [`ChargeMethod`](crate::protocol::traits::ChargeMethod).
///
/// # Examples
///
/// ```ignore
/// use mpp::client::PaymentProvider;
/// use mpp::protocol::core::{PaymentChallenge, PaymentCredential, PaymentPayload};
/// use mpp::MppError;
///
/// #[derive(Clone)]
/// struct MyProvider { /* ... */ }
///
/// impl PaymentProvider for MyProvider {
///     fn supports(&self, method: &str, intent: &str) -> bool {
///         method == "mynetwork" && intent == "charge"
///     }
///
///     async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
///         // 1. Parse the challenge request
///         // 2. Execute payment (sign tx, call API, etc.)
///         // 3. Return credential with proof
///         let echo = challenge.to_echo();
///         Ok(PaymentCredential::new(echo, PaymentPayload::hash("0x...")))
///     }
/// }
/// ```
pub trait PaymentProvider: Clone + Send + Sync {
    /// Check if this provider supports the given method and intent combination.
    ///
    /// This allows clients to filter providers based on challenge requirements
    /// before attempting payment.
    ///
    /// # Arguments
    ///
    /// * `method` - Payment method name (e.g., "tempo", "stripe")
    /// * `intent` - Payment intent name (e.g., "charge", "authorize")
    ///
    /// # Returns
    ///
    /// `true` if this provider can handle the combination.
    fn supports(&self, method: &str, intent: &str) -> bool;

    /// Explicitly trusted Tempo proof realm for a caller-pinned HTTP origin.
    /// Defaults to the request host when unset. Never derive this from a challenge.
    fn trusted_tempo_proof_realm(&self, _url: &reqwest::Url) -> Option<&str> {
        None
    }

    /// Propagate an explicit realm pin to providers that also issue bootstrap proofs.
    fn set_trusted_tempo_proof_realm(&mut self, _origin: reqwest::Url, _realm: String) {}

    /// Select one challenge from the supported, unexpired candidates.
    ///
    /// Candidates have already been ordered by the caller's `Accept-Payment`
    /// preferences. The default preserves that order. Providers may override
    /// this to choose between otherwise equivalent offers using complete
    /// challenge details such as currency, chain, or amount. Returning `None`
    /// rejects every candidate.
    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        challenges.first().copied()
    }

    /// Why this provider declines `challenge`, an offer for a method and
    /// intent it [`supports`](Self::supports), such as a currency outside its
    /// pins or an amount over its cap.
    ///
    /// The error for a `402` with no payable Challenge lists these reasons,
    /// as pympp's `NoMethodFoundError` does. `None`, the default, means the
    /// provider gives no reason.
    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        let _ = challenge;
        None
    }

    /// Execute payment for the given challenge and return a credential.
    ///
    /// This method should:
    /// 1. Parse the challenge request for payment details
    /// 2. Execute the payment (sign transaction, call API, etc.)
    /// 3. Build and return a `PaymentCredential` with the proof
    fn pay(
        &self,
        challenge: &PaymentChallenge,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send;

    /// Execute payment with access to the challenged HTTP request.
    ///
    /// Most providers only need the challenge and inherit this default. A
    /// session provider may use the URL and headers to top up its channel via
    /// the resource's management endpoint before returning a voucher.
    fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send {
        let _ = context;
        self.pay(challenge)
    }

    /// Execute payment like [`pay_with_context`](Self::pay_with_context), but
    /// deliver any management credential the payment needs first, such as a
    /// session channel top-up, through `management` instead of HTTP.
    ///
    /// Providers without management credentials inherit `pay_with_context`.
    fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> impl Future<Output = Result<PaymentCredential, MppError>> + Send {
        let _ = management;
        self.pay_with_context(challenge, context)
    }

    /// Prepare a challenge before creating an HTTP payment credential.
    ///
    /// Providers that need interactive setup may perform it here. Returning
    /// `None` asks the client to discard the current challenge and repeat the
    /// original unauthenticated request, so setup never signs an expired
    /// challenge. Other providers inherit the challenge unchanged.
    fn prepare_http_payment_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> impl Future<Output = Result<Option<PaymentChallenge>, MppError>> + Send {
        let challenge = challenge.clone();
        async move {
            let _ = context;
            Ok(Some(challenge))
        }
    }

    /// Reconcile a challenge before opening an application WebSocket.
    ///
    /// Session providers may use this hook to refresh persisted state from the
    /// server before creating the socket-bound credential. Other providers
    /// inherit the challenge unchanged.
    fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> impl Future<Output = Result<PaymentChallenge, MppError>> + Send {
        let challenge = challenge.clone();
        async move {
            let _ = context;
            Ok(challenge)
        }
    }

    /// Commit optimistic provider state after the server accepts a credential.
    fn commit_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        let _ = (challenge, credential);
        async { Ok(()) }
    }

    /// Roll back optimistic provider state after the credential was not sent
    /// or the server definitively rejected it.
    ///
    /// Callers must not invoke this hook after an ambiguous transport failure:
    /// the server may have accepted the credential even if its response was
    /// lost.
    fn rollback_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        let _ = (challenge, credential);
        async { Ok(()) }
    }

    /// Discard provider state the server reported as permanently unusable.
    ///
    /// Called instead of [`rollback_payment`](Self::rollback_payment) when the
    /// server answers a credential with `410 Gone`, e.g. a session channel it
    /// no longer knows or that is already finalized. Defaults to
    /// `rollback_payment`.
    fn invalidate_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> impl Future<Output = Result<(), MppError>> + Send {
        self.rollback_payment(challenge, credential)
    }

    /// Release transient delivery state when a paid request future is dropped,
    /// or when its Credential is kept to be sent again
    /// ([`PendingPayment::release`]).
    ///
    /// This hook is synchronous because cancellation is observed from `Drop`.
    /// Providers must preserve any durable or ambiguously delivered payment
    /// state, and the Credential must stay valid to send again; this is only
    /// for resources such as delivery-ordering leases.
    fn abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        let _ = (challenge, credential);
    }

    /// Releases a Credential that never left, as
    /// [`rollback_payment`](Self::rollback_payment) does, without waiting,
    /// and returns whether it did. A paid request dropped before its
    /// Credential leaves calls this from `Drop`, and abandons the payment
    /// when it returns `false`.
    ///
    /// Only this crate's providers can implement it: `sealed::Token` cannot
    /// be named outside the crate. Defaults to `false`.
    #[doc(hidden)]
    fn release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        token: sealed::Token,
    ) -> bool {
        let _ = (challenge, credential, token);
        false
    }

    /// Credential to send with a request before the server asks for payment.
    ///
    /// A session provider holding a reusable challenge for the request's URL
    /// may return one with a fresh voucher, which saves the unpaid round trip.
    /// A `402` answer then continues the normal payment flow. Defaults to none.
    ///
    /// Before signing or reserving authorization, implementations must check the
    /// cached challenge against `context.headers`' `Accept-Payment` preference.
    /// Return `None` for an excluded challenge so unpaid negotiation can proceed.
    /// The flow checks eligibility again before sending, but cannot undo signing
    /// or durable state changes made by this hook.
    fn prepaid_credential(
        &self,
        context: PaymentContext,
    ) -> impl Future<Output = Option<(PaymentChallenge, PaymentCredential)>> + Send {
        let _ = context;
        async { None }
    }

    /// Observe the receipt of a response that accepted this provider's credential.
    ///
    /// Session providers use the amount charged to size later prepaid vouchers.
    fn observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) {
        let _ = (context, challenge, receipt);
    }

    /// Observe a receipt like [`observe_receipt`](Self::observe_receipt) and
    /// return what the server charged for the request, when the provider tracks
    /// it. Session providers report the change in the channel's `spent`. The
    /// default observes the receipt and reports nothing.
    fn record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128> {
        self.observe_receipt(context, challenge, receipt);
        None
    }

    /// The token the payer spent on `challenge`'s credential, when it differs from or is not
    /// stated by the challenge, such as MACH swapped into a charge's currency. Providers that
    /// fund payments in the challenge currency report nothing, the default.
    fn funding_currency(&self, challenge: &PaymentChallenge) -> Option<String> {
        let _ = challenge;
        None
    }

    /// Whether paying `challenge` resumes a payment this provider already made, such as a Zone
    /// withdrawal still settling for it or for an earlier Challenge with the same terms, rather
    /// than paying anew. [`LimitedProvider`](crate::client::spend::LimitedProvider) pays such a
    /// Challenge without checking its limits again, as mppx's `resumes` spending hook, so a
    /// provider that answers `true` must then only resume that payment. Providers that never
    /// resume a payment answer `false`, the default.
    fn resumes_payment(&self, challenge: &PaymentChallenge) -> bool {
        let _ = challenge;
        false
    }

    /// What paying `challenge` anew costs the payer on top of its `amount`,
    /// in atomic units of its `currency`, such as a Zone withdrawal fee, as
    /// mppx's `fee` spending hook. [`LimitedProvider`](crate::client::spend::LimitedProvider)
    /// counts it against its limits and `authorize`, so a provider that
    /// quotes a fee must not then pay more than it.
    ///
    /// `None`, the default, means the provider doesn't quote fees: the
    /// payment is checked on its amount and paid without a fee cap. A
    /// provider that pays only the amount may quote `Some(0)`. A provider
    /// that wraps one paying fees, such as a Zone-enabled
    /// [`TempoProvider`](crate::client::TempoProvider), should forward this.
    fn payment_fee(
        &self,
        challenge: &PaymentChallenge,
    ) -> impl Future<Output = Result<Option<u128>, MppError>> + Send {
        let _ = challenge;
        std::future::ready(Ok(None))
    }

    /// Handle a named server-sent event from a paid response to `url`, such as
    /// an mppx session's `payment-need-voucher`, and return the work it
    /// triggers. Providers without in-stream payments return `None`, the default.
    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        let _ = (client, url, name, data);
        None
    }

    /// Handle an event only within the method and intent that paid for this response.
    /// A provider handling both Tempo sessions and another protocol must explicitly
    /// route shared payment event names before passing them to a session handler.
    fn stream_event_for(
        &self,
        paid: (&str, &str),
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        if !self.supports(paid.0, paid.1)
            || (paid != ("tempo", "session")
                && matches!(name, "payment-need-voucher" | "payment-receipt")
                && self.supports("tempo", "session"))
        {
            return None;
        }
        self.stream_event(client, url, name, data)
    }

    /// Build an `Accept-Payment` header value from this provider's supported methods.
    ///
    /// Returns `None` if the provider does not advertise specific methods.
    /// The default implementation returns `None`; providers that know their
    /// supported `(method, intent)` pairs should override this. Offers that
    /// match no advertised entry are not paid, so the value must cover every
    /// pair [`supports`](Self::supports) accepts.
    fn accept_payment_header(&self) -> Option<String> {
        None
    }
}

/// A payment credential awaiting a definitive delivery outcome.
///
/// Dropping an active payment invokes [`PaymentProvider::abandon_payment`],
/// which is the cancellation and ambiguous-delivery path. Call [`Self::commit`]
/// after acceptance or [`Self::rollback`] when the credential was not sent or
/// was definitively rejected.
pub struct PendingPayment<P: PaymentProvider> {
    provider: P,
    challenge: PaymentChallenge,
    credential: PaymentCredential,
    active: bool,
    /// While set, the Credential has not left, so dropping rolls it back.
    unsent: Option<Waiting>,
}

impl<P: PaymentProvider> PendingPayment<P> {
    /// Tracks a credential the provider created for `challenge`.
    pub fn new(provider: P, challenge: PaymentChallenge, credential: PaymentCredential) -> Self {
        Self {
            provider,
            challenge,
            credential,
            active: true,
            unsent: None,
        }
    }

    /// Rolls the payment back instead of abandoning it when dropped while
    /// `waiting` is set: the exchange is waiting and the Credential has not
    /// left. `None` restores the default.
    pub(crate) fn roll_back_if_dropped_while(&mut self, waiting: Option<Waiting>) {
        self.unsent = waiting;
    }

    /// Releases the unsent Credential from `Drop`, which cannot wait, through
    /// the provider's synchronous release. Returns whether it did.
    fn roll_back_now(&self) -> bool {
        self.provider
            .release_unsent_payment(&self.challenge, &self.credential, sealed::Token(()))
    }

    /// Returns the selected challenge.
    pub fn challenge(&self) -> &PaymentChallenge {
        &self.challenge
    }

    /// Returns the credential to send to the server.
    pub fn credential(&self) -> &PaymentCredential {
        &self.credential
    }

    /// Releases transient delivery state, such as a delivery-ordering lease,
    /// while the Credential stays valid to send again.
    ///
    /// The payment is still settled later by [`commit`](Self::commit),
    /// [`rollback`](Self::rollback) or [`invalidate`](Self::invalidate). As
    /// mppx settles a Challenge offered again as pending, the payment flow
    /// releases its Credential before a `challenge.received` callback that can
    /// return a Credential runs, so a callback paying through the same
    /// provider does not wait on it.
    pub fn release(&self) {
        self.provider
            .abandon_payment(&self.challenge, &self.credential);
    }

    /// Commits provider state after the server accepts the credential.
    pub async fn commit(mut self) -> Result<(), MppError> {
        self.provider
            .commit_payment(&self.challenge, &self.credential)
            .await?;
        self.active = false;
        Ok(())
    }

    /// Rolls back provider state after definitive non-delivery or rejection.
    pub async fn rollback(mut self) -> Result<(), MppError> {
        self.provider
            .rollback_payment(&self.challenge, &self.credential)
            .await?;
        self.active = false;
        Ok(())
    }

    /// Discards provider state the server reported as permanently unusable.
    pub async fn invalidate(mut self) -> Result<(), MppError> {
        self.provider
            .invalidate_payment(&self.challenge, &self.credential)
            .await?;
        self.active = false;
        Ok(())
    }
}

impl<P: PaymentProvider> Drop for PendingPayment<P> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if self.unsent.as_ref().is_some_and(Waiting::get) && self.roll_back_now() {
            return;
        }
        self.provider
            .abandon_payment(&self.challenge, &self.credential);
    }
}

/// A provider that wraps multiple payment providers and picks the right one.
///
/// `MultiProvider` iterates through its providers and uses the first one that
/// supports the challenge's method and intent combination.
///
/// The `Accept-Payment` header is the union of the children's headers. If any
/// child does not advertise one, none is sent and challenges are considered in
/// the server's order.
///
/// # Examples
///
/// ```ignore
/// use mpp::client::{MultiProvider, TempoProvider};
///
/// let provider = MultiProvider::new()
///     .with(TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?);
///
/// // Automatically picks the right provider based on challenge.method
/// let resp = client.get(url).send_with_payment(&provider).await?;
/// ```
#[derive(Clone)]
pub struct MultiProvider {
    providers: Vec<Box<dyn DynPaymentProvider>>,
    trusted_tempo_proof_realms: Vec<(reqwest::Url, String)>,
}

impl MultiProvider {
    /// Create a new empty multi-provider.
    pub fn new() -> Self {
        Self {
            providers: Vec::new(),
            trusted_tempo_proof_realms: Vec::new(),
        }
    }

    /// Add a provider to the list.
    pub fn with<P: PaymentProvider + 'static>(mut self, mut provider: P) -> Self {
        for (origin, realm) in &self.trusted_tempo_proof_realms {
            provider.set_trusted_tempo_proof_realm(origin.clone(), realm.clone());
        }
        self.providers.push(Box::new(provider));
        self
    }

    /// Trust a non-hostname Tempo proof realm for one explicit HTTP origin.
    pub fn with_trusted_tempo_proof_realm(
        mut self,
        origin: reqwest::Url,
        realm: impl Into<String>,
    ) -> Self {
        self.set_trusted_tempo_proof_realm(origin, realm.into());
        self
    }

    /// Add a provider to the list (mutable reference version).
    pub fn add<P: PaymentProvider + 'static>(&mut self, mut provider: P) -> &mut Self {
        for (origin, realm) in &self.trusted_tempo_proof_realms {
            provider.set_trusted_tempo_proof_realm(origin.clone(), realm.clone());
        }
        self.providers.push(Box::new(provider));
        self
    }

    /// Check if any provider supports the given method and intent.
    pub fn has_support(&self, method: &str, intent: &str) -> bool {
        self.providers
            .iter()
            .any(|p| p.dyn_supports(method, intent))
    }
}

impl Default for MultiProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PaymentProvider for MultiProvider {
    fn supports(&self, method: &str, intent: &str) -> bool {
        self.has_support(method, intent)
    }

    fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        self.trusted_tempo_proof_realms
            .iter()
            .find(|(origin, _)| same_pin_origin(origin, url))
            .map(|(_, realm)| realm.as_str())
            .or_else(|| {
                self.providers
                    .iter()
                    .find_map(|provider| provider.dyn_trusted_tempo_proof_realm(url))
            })
    }

    fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        for provider in &mut self.providers {
            provider.dyn_set_trusted_tempo_proof_realm(origin.clone(), realm.clone());
        }
        self.trusted_tempo_proof_realms
            .retain(|(existing, _)| !same_pin_origin(existing, &origin));
        self.trusted_tempo_proof_realms.push((origin, realm));
    }

    fn select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        // Ask each provider in the rank order of its best challenge, so a
        // provider that rejects all of its offers (for example a Tempo policy
        // skip) falls through to the next supported method.
        let owner = |challenge: &PaymentChallenge| {
            self.providers.iter().position(|provider| {
                provider.dyn_supports(challenge.method.as_str(), challenge.intent.as_str())
            })
        };
        let mut tried = Vec::new();
        for challenge in challenges {
            let Some(index) = owner(challenge) else {
                continue;
            };
            if tried.contains(&index) {
                continue;
            }
            tried.push(index);
            let candidates = challenges
                .iter()
                .copied()
                .filter(|candidate| owner(candidate) == Some(index))
                .collect::<Vec<_>>();
            if let Some(selected) = self.providers[index].dyn_select_challenge(&candidates) {
                return Some(selected);
            }
        }
        None
    }

    fn rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        // Asks the provider that pays it.
        self.providers
            .iter()
            .find(|provider| {
                provider.dyn_supports(challenge.method.as_str(), challenge.intent.as_str())
            })
            .and_then(|provider| provider.dyn_rejection_reason(challenge))
    }

    async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider.dyn_pay(challenge).await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn pay_with_context(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentCredential, MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider.dyn_pay_with_context(challenge, context).await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn pay_with_management(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
        management: &dyn ManagementTransport,
    ) -> Result<PaymentCredential, MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider
                    .dyn_pay_with_management(challenge, context, management)
                    .await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn prepare_http_payment_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<Option<PaymentChallenge>, MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider
                    .dyn_prepare_http_payment_challenge(challenge, context)
                    .await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn prepare_application_websocket_challenge(
        &self,
        challenge: &PaymentChallenge,
        context: PaymentContext,
    ) -> Result<PaymentChallenge, MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider
                    .dyn_prepare_application_websocket_challenge(challenge, context)
                    .await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn commit_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider.dyn_commit_payment(challenge, credential).await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn rollback_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider.dyn_rollback_payment(challenge, credential).await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    async fn invalidate_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
    ) -> Result<(), MppError> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                return provider.dyn_invalidate_payment(challenge, credential).await;
            }
        }

        Err(MppError::UnsupportedPaymentMethod(format!(
            "no provider supports method={}, intent={}",
            method, intent
        )))
    }

    fn abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                provider.dyn_abandon_payment(challenge, credential);
                return;
            }
        }
    }

    fn release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        token: sealed::Token,
    ) -> bool {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();
        self.providers
            .iter()
            .find(|provider| provider.dyn_supports(method, intent))
            .is_some_and(|provider| {
                provider.dyn_release_unsent_payment(challenge, credential, token)
            })
    }

    async fn prepaid_credential(
        &self,
        context: PaymentContext,
    ) -> Option<(PaymentChallenge, PaymentCredential)> {
        for provider in &self.providers {
            if let Some(prepaid) = provider.dyn_prepaid_credential(context.clone()).await {
                return Some(prepaid);
            }
        }
        None
    }

    fn observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();

        for provider in &self.providers {
            if provider.dyn_supports(method, intent) {
                provider.dyn_observe_receipt(context, challenge, receipt);
                return;
            }
        }
    }

    fn record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128> {
        let method = challenge.method.as_str();
        let intent = challenge.intent.as_str();
        self.providers
            .iter()
            .find(|provider| provider.dyn_supports(method, intent))
            .and_then(|provider| provider.dyn_record_receipt(context, challenge, receipt))
    }

    fn stream_event_for(
        &self,
        paid: (&str, &str),
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        self.providers
            .iter()
            // A prepaid credential can come from a later matching provider.
            // A child without a handler must not hide that provider's callback.
            .filter(|p| p.dyn_supports(paid.0, paid.1))
            .find_map(|p| p.dyn_stream_event_for(paid, client, url, name, data))
    }

    fn stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        self.providers
            .iter()
            .find_map(|provider| provider.dyn_stream_event(client, url, name, data))
    }

    fn funding_currency(&self, challenge: &PaymentChallenge) -> Option<String> {
        self.providers
            .iter()
            .find_map(|provider| provider.dyn_funding_currency(challenge))
    }

    fn resumes_payment(&self, challenge: &PaymentChallenge) -> bool {
        // Asks the provider that pays it.
        self.providers
            .iter()
            .find(|provider| {
                provider.dyn_supports(challenge.method.as_str(), challenge.intent.as_str())
            })
            .is_some_and(|provider| provider.dyn_resumes_payment(challenge))
    }

    async fn payment_fee(&self, challenge: &PaymentChallenge) -> Result<Option<u128>, MppError> {
        // Asks the provider that pays it.
        match self.providers.iter().find(|provider| {
            provider.dyn_supports(challenge.method.as_str(), challenge.intent.as_str())
        }) {
            Some(provider) => provider.dyn_payment_fee(challenge).await,
            None => Ok(None),
        }
    }

    fn accept_payment_header(&self) -> Option<String> {
        let mut entries: Vec<Entry> = Vec::new();
        for provider in &self.providers {
            // The pairs of a child that does not advertise are unknown, and a
            // partial header would rank that child's challenges out.
            let header = provider.dyn_accept_payment_header()?;
            for entry in accept_payment::parse(&header).ok()? {
                // Payment is routed to the first child supporting a pair, so
                // that child's preference is the one advertised.
                if entries
                    .iter()
                    .all(|seen| seen.method != entry.method || seen.intent != entry.intent)
                {
                    entries.push(entry);
                }
            }
        }

        (!entries.is_empty()).then(|| accept_payment::serialize(&entries))
    }
}

/// Object-safe version of PaymentProvider for use in MultiProvider.
type PrepaidFuture<'a> = std::pin::Pin<
    Box<dyn Future<Output = Option<(PaymentChallenge, PaymentCredential)>> + Send + 'a>,
>;

trait DynPaymentProvider: Send + Sync {
    fn dyn_supports(&self, method: &str, intent: &str) -> bool;
    fn dyn_trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str>;
    fn dyn_set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String);
    fn dyn_select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge>;
    fn dyn_rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String>;
    fn dyn_pay<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>;
    fn dyn_pay_with_context<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>;
    fn dyn_pay_with_management<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
        management: &'a dyn ManagementTransport,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>;
    fn dyn_prepare_http_payment_challenge<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Option<PaymentChallenge>, MppError>> + Send + 'a>,
    >;
    fn dyn_prepare_application_websocket_challenge<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentChallenge, MppError>> + Send + 'a>>;
    fn dyn_commit_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>>;
    fn dyn_rollback_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>>;
    fn dyn_invalidate_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>>;
    fn dyn_abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential);
    fn dyn_release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        token: sealed::Token,
    ) -> bool;
    fn dyn_prepaid_credential<'a>(&'a self, context: PaymentContext) -> PrepaidFuture<'a>;
    fn dyn_observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    );
    fn dyn_record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128>;
    fn dyn_stream_event_for(
        &self,
        paid: (&str, &str),
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture>;
    fn dyn_stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture>;
    fn dyn_funding_currency(&self, challenge: &PaymentChallenge) -> Option<String>;
    fn dyn_resumes_payment(&self, challenge: &PaymentChallenge) -> bool;
    fn dyn_payment_fee<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Option<u128>, MppError>> + Send + 'a>>;
    fn dyn_accept_payment_header(&self) -> Option<String>;
    fn clone_box(&self) -> Box<dyn DynPaymentProvider>;
}

impl<P: PaymentProvider + 'static> DynPaymentProvider for P {
    fn dyn_supports(&self, method: &str, intent: &str) -> bool {
        PaymentProvider::supports(self, method, intent)
    }

    fn dyn_trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
        PaymentProvider::trusted_tempo_proof_realm(self, url)
    }

    fn dyn_set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
        PaymentProvider::set_trusted_tempo_proof_realm(self, origin, realm);
    }

    fn dyn_select_challenge<'a>(
        &self,
        challenges: &[&'a PaymentChallenge],
    ) -> Option<&'a PaymentChallenge> {
        PaymentProvider::select_challenge(self, challenges)
    }

    fn dyn_rejection_reason(&self, challenge: &PaymentChallenge) -> Option<String> {
        PaymentProvider::rejection_reason(self, challenge)
    }

    fn dyn_pay<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>
    {
        Box::pin(PaymentProvider::pay(self, challenge))
    }

    fn dyn_pay_with_context<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>
    {
        Box::pin(PaymentProvider::pay_with_context(self, challenge, context))
    }

    fn dyn_pay_with_management<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
        management: &'a dyn ManagementTransport,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentCredential, MppError>> + Send + 'a>>
    {
        Box::pin(PaymentProvider::pay_with_management(
            self, challenge, context, management,
        ))
    }

    fn dyn_prepare_http_payment_challenge<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<Option<PaymentChallenge>, MppError>> + Send + 'a>,
    > {
        Box::pin(PaymentProvider::prepare_http_payment_challenge(
            self, challenge, context,
        ))
    }

    fn dyn_prepare_application_websocket_challenge<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        context: PaymentContext,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<PaymentChallenge, MppError>> + Send + 'a>>
    {
        Box::pin(PaymentProvider::prepare_application_websocket_challenge(
            self, challenge, context,
        ))
    }

    fn dyn_commit_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>> {
        Box::pin(PaymentProvider::commit_payment(self, challenge, credential))
    }

    fn dyn_rollback_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>> {
        Box::pin(PaymentProvider::rollback_payment(
            self, challenge, credential,
        ))
    }

    fn dyn_invalidate_payment<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), MppError>> + Send + 'a>> {
        Box::pin(PaymentProvider::invalidate_payment(
            self, challenge, credential,
        ))
    }

    fn dyn_abandon_payment(&self, challenge: &PaymentChallenge, credential: &PaymentCredential) {
        PaymentProvider::abandon_payment(self, challenge, credential);
    }

    fn dyn_release_unsent_payment(
        &self,
        challenge: &PaymentChallenge,
        credential: &PaymentCredential,
        token: sealed::Token,
    ) -> bool {
        PaymentProvider::release_unsent_payment(self, challenge, credential, token)
    }

    fn dyn_prepaid_credential<'a>(&'a self, context: PaymentContext) -> PrepaidFuture<'a> {
        Box::pin(PaymentProvider::prepaid_credential(self, context))
    }

    fn dyn_observe_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) {
        PaymentProvider::observe_receipt(self, context, challenge, receipt);
    }

    fn dyn_record_receipt(
        &self,
        context: &PaymentContext,
        challenge: &PaymentChallenge,
        receipt: &Receipt,
    ) -> Option<u128> {
        PaymentProvider::record_receipt(self, context, challenge, receipt)
    }

    fn dyn_stream_event_for(
        &self,
        paid: (&str, &str),
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        PaymentProvider::stream_event_for(self, paid, client, url, name, data)
    }

    fn dyn_stream_event(
        &self,
        client: &reqwest::Client,
        url: &str,
        name: &str,
        data: &str,
    ) -> Option<PaymentEventFuture> {
        PaymentProvider::stream_event(self, client, url, name, data)
    }

    fn dyn_funding_currency(&self, challenge: &PaymentChallenge) -> Option<String> {
        PaymentProvider::funding_currency(self, challenge)
    }

    fn dyn_resumes_payment(&self, challenge: &PaymentChallenge) -> bool {
        PaymentProvider::resumes_payment(self, challenge)
    }

    fn dyn_payment_fee<'a>(
        &'a self,
        challenge: &'a PaymentChallenge,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Option<u128>, MppError>> + Send + 'a>> {
        Box::pin(PaymentProvider::payment_fee(self, challenge))
    }

    fn dyn_accept_payment_header(&self) -> Option<String> {
        PaymentProvider::accept_payment_header(self)
    }

    fn clone_box(&self) -> Box<dyn DynPaymentProvider> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn DynPaymentProvider> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn realm_pins_match_opaque_origins_by_scheme_host_and_port() {
        let url = |value: &str| reqwest::Url::parse(value).unwrap();
        let pinned = url("mcp://target.example/tool");
        assert!(super::same_pin_origin(
            &pinned,
            &url("mcp://target.example/other")
        ));
        assert!(!super::same_pin_origin(
            &pinned,
            &url("mcp://TARGET.example")
        ));
        for other in [
            "mcp://other.example/tool",
            "mcp://target.example:1/tool",
            "mcps://target.example/tool",
            "http://target.example/tool",
        ] {
            assert!(!super::same_pin_origin(&pinned, &url(other)), "{other}");
        }
        // Opaque URLs without a host share no identity, even with themselves.
        let hostless = url("mcp:tool");
        assert!(!super::same_pin_origin(&hostless, &hostless));
        assert!(super::same_pin_origin(
            &url("https://api.example"),
            &url("https://api.example:443/pay")
        ));
    }

    #[tokio::test]
    async fn resume_pending_settlement_retries_only_while_settling() {
        use super::*;
        let pending = || MppError::ZoneSettlementPending {
            challenge: Box::new(PaymentChallenge::new(
                "id",
                "realm",
                "tempo",
                "charge",
                crate::protocol::core::Base64UrlJson::from_raw("e30"),
            )),
            challenge_id: "id".into(),
            sender_tag: String::new(),
            sender_tags: Vec::new(),
            zone_id: 3,
        };
        // Retried up to the limit, then returned.
        let calls = std::cell::Cell::new(0);
        let result: Result<(), _> = resume_pending_settlement(3, || {
            calls.set(calls.get() + 1);
            std::future::ready(Err(pending()))
        })
        .await;
        assert!(matches!(
            result,
            Err(MppError::ZoneSettlementPending { .. })
        ));
        assert_eq!(calls.get(), 3);
        // Settles on a retry.
        calls.set(0);
        let result = resume_pending_settlement(3, || {
            calls.set(calls.get() + 1);
            std::future::ready(if calls.get() < 2 {
                Err(pending())
            } else {
                Ok(7)
            })
        })
        .await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls.get(), 2);
        // Any other error returns at once.
        calls.set(0);
        let result: Result<(), _> = resume_pending_settlement(3, || {
            calls.set(calls.get() + 1);
            std::future::ready(Err(MppError::Http("boom".into())))
        })
        .await;
        assert!(matches!(result, Err(MppError::Http(_))));
        assert_eq!(calls.get(), 1);
    }

    use super::*;

    #[derive(Clone, Default)]
    struct PinnedProvider(Option<(reqwest::Url, String)>);

    impl PaymentProvider for PinnedProvider {
        fn supports(&self, _: &str, _: &str) -> bool {
            true
        }

        fn trusted_tempo_proof_realm(&self, url: &reqwest::Url) -> Option<&str> {
            self.0
                .as_ref()
                .filter(|(origin, _)| same_pin_origin(origin, url))
                .map(|(_, realm)| realm.as_str())
        }

        fn set_trusted_tempo_proof_realm(&mut self, origin: reqwest::Url, realm: String) {
            self.0 = Some((origin, realm));
        }

        async fn pay(&self, _: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            Err(MppError::InvalidConfig("unused".into()))
        }
    }

    #[test]
    fn multi_provider_forwards_and_propagates_proof_pins() {
        let origin = reqwest::Url::parse("https://api.example").unwrap();
        let request = reqwest::Url::parse("https://api.example/pay").unwrap();
        let other = reqwest::Url::parse("https://other.example/pay").unwrap();
        let child = PinnedProvider(Some((origin.clone(), "child".into())));
        let multi = MultiProvider::new().with(child);
        assert_eq!(multi.trusted_tempo_proof_realm(&request), Some("child"));
        assert_eq!(multi.trusted_tempo_proof_realm(&other), None);

        let pinned = multi.with_trusted_tempo_proof_realm(origin.clone(), "outer");
        assert_eq!(pinned.trusted_tempo_proof_realm(&request), Some("outer"));
        assert_eq!(
            pinned.providers[0].dyn_trusted_tempo_proof_realm(&request),
            Some("outer")
        );

        let before_child = MultiProvider::new()
            .with_trusted_tempo_proof_realm(origin, "outer")
            .with(PinnedProvider::default());
        assert_eq!(
            before_child.providers[0].dyn_trusted_tempo_proof_realm(&request),
            Some("outer")
        );

        let updated = before_child.with_trusted_tempo_proof_realm(
            reqwest::Url::parse("https://api.example/another-path").unwrap(),
            "updated",
        );
        assert_eq!(updated.trusted_tempo_proof_realm(&request), Some("updated"));
        assert_eq!(updated.trusted_tempo_proof_realms.len(), 1);
        assert_eq!(
            updated.providers[0].dyn_trusted_tempo_proof_realm(&request),
            Some("updated")
        );
    }

    #[derive(Clone)]
    struct MockProvider {
        method: &'static str,
        intent: &'static str,
    }

    impl PaymentProvider for MockProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            self.method == method && self.intent == intent
        }

        fn stream_event(
            &self,
            _: &reqwest::Client,
            _: &str,
            name: &str,
            _: &str,
        ) -> Option<PaymentEventFuture> {
            assert_eq!(self.method, "custom");
            assert_eq!(name, "payment-receipt");
            Some(Box::pin(async { Ok(()) }))
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            use crate::protocol::core::PaymentPayload;
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::hash(format!("mock-{}", self.method)),
            ))
        }
    }

    #[test]
    fn paid_stream_dispatches_only_to_the_matching_provider() {
        let custom = MockProvider {
            method: "custom",
            intent: "stream",
        };
        let client = reqwest::Client::new();
        let dispatch = |p: &MultiProvider| {
            p.stream_event_for(
                ("custom", "stream"),
                &client,
                "https://example.com",
                "payment-receipt",
                "{}",
            )
        };
        assert!(custom
            .stream_event_for(
                ("custom", "stream"),
                &client,
                "https://example.com",
                "payment-receipt",
                "{}"
            )
            .is_some());
        let multi = MultiProvider::new().with(MockProvider {
            method: "tempo",
            intent: "session",
        });
        assert!(dispatch(&multi).is_none());
        // The first matching child supports the offer but has no event hook.
        let multi = multi.with(PinnedProvider::default()).with(custom);
        assert!(dispatch(&multi).is_some());
    }

    #[derive(Clone)]
    struct Advertising(Option<&'static str>);

    impl PaymentProvider for Advertising {
        fn supports(&self, _method: &str, _intent: &str) -> bool {
            false
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            Err(MppError::UnsupportedPaymentMethod(
                challenge.method.to_string(),
            ))
        }

        fn accept_payment_header(&self) -> Option<String> {
            self.0.map(str::to_owned)
        }
    }

    #[test]
    fn multi_provider_accept_payment_merges_children() {
        let multi = MultiProvider::new()
            .with(Advertising(Some("tempo/session, tempo/charge;q=0.5")))
            .with(Advertising(Some("tempo/charge, stripe/charge")));

        // The first child that lists a pair is the one that pays it, so its
        // q-value is the one advertised.
        assert_eq!(
            multi.accept_payment_header().as_deref(),
            Some("tempo/session, tempo/charge;q=0.5, stripe/charge")
        );
    }

    #[test]
    fn multi_provider_accept_payment_requires_every_child_to_advertise() {
        assert_eq!(MultiProvider::new().accept_payment_header(), None);

        for silent in [None, Some("not an accept-payment header")] {
            let multi = MultiProvider::new()
                .with(Advertising(Some("tempo/charge")))
                .with(Advertising(silent));
            assert_eq!(multi.accept_payment_header(), None);
        }
    }

    #[cfg(all(feature = "tempo", feature = "stripe"))]
    #[test]
    fn multi_provider_advertises_built_in_providers() {
        use crate::client::{StripeProvider, TempoProvider, TempoSessionProvider};
        use crate::protocol::methods::stripe::CreateTokenResult;
        use alloy::signers::local::PrivateKeySigner;

        let rpc_url = "https://rpc.example.com";
        let multi = MultiProvider::new()
            .with(TempoSessionProvider::new(PrivateKeySigner::random(), rpc_url).unwrap())
            .with(TempoProvider::new(PrivateKeySigner::random(), rpc_url).unwrap())
            .with(StripeProvider::new(|_| {
                Box::pin(async { Ok(CreateTokenResult::from("spt_test".to_string())) })
            }));

        assert_eq!(
            multi.accept_payment_header().as_deref(),
            Some("tempo/session, tempo/charge, stripe/charge")
        );
    }

    #[test]
    fn test_multi_provider_supports() {
        let multi = MultiProvider::new()
            .with(MockProvider {
                method: "tempo",
                intent: "charge",
            })
            .with(MockProvider {
                method: "stripe",
                intent: "charge",
            });

        assert!(multi.has_support("tempo", "charge"));
        assert!(multi.has_support("stripe", "charge"));
        assert!(!multi.has_support("bitcoin", "charge"));
        assert!(!multi.has_support("tempo", "authorize"));
    }

    #[derive(Clone)]
    struct RejectingProvider;

    impl PaymentProvider for RejectingProvider {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && intent == "charge"
        }

        fn select_challenge<'a>(
            &self,
            _challenges: &[&'a PaymentChallenge],
        ) -> Option<&'a PaymentChallenge> {
            None
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            Err(MppError::UnsupportedPaymentMethod(
                challenge.method.to_string(),
            ))
        }
    }

    #[test]
    fn test_multi_provider_select_falls_through_rejecting_provider() {
        use crate::protocol::core::Base64UrlJson;

        let challenge = |id: &str, method: &str| {
            PaymentChallenge::new(
                id,
                "api.example.com",
                method,
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap(),
            )
        };
        let tempo = challenge("tempo", "tempo");
        let stripe = challenge("stripe", "stripe");
        let multi = MultiProvider::new()
            .with(RejectingProvider)
            .with(MockProvider {
                method: "stripe",
                intent: "charge",
            });

        assert_eq!(
            multi.select_challenge(&[&tempo, &stripe]).map(|c| &c.id),
            Some(&stripe.id)
        );
        assert!(multi.select_challenge(&[&tempo]).is_none());
    }

    #[test]
    fn test_multi_provider_empty() {
        let multi = MultiProvider::new();
        assert!(!multi.has_support("tempo", "charge"));
    }

    #[test]
    fn test_multi_provider_clone() {
        let multi = MultiProvider::new().with(MockProvider {
            method: "tempo",
            intent: "charge",
        });

        let cloned = multi.clone();
        assert!(cloned.has_support("tempo", "charge"));
    }

    /// Counts rollbacks, which never finish, abandons and synchronous releases.
    #[derive(Clone, Default)]
    struct Lifecycle {
        release: bool,
        rolled_back: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        abandoned: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        released: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Lifecycle {
        fn counts(&self) -> (usize, usize, usize) {
            use std::sync::atomic::Ordering::SeqCst;
            (
                self.rolled_back.load(SeqCst),
                self.abandoned.load(SeqCst),
                self.released.load(SeqCst),
            )
        }
    }

    impl PaymentProvider for Lifecycle {
        fn supports(&self, method: &str, intent: &str) -> bool {
            method == "tempo" && intent == "charge"
        }

        async fn pay(&self, challenge: &PaymentChallenge) -> Result<PaymentCredential, MppError> {
            use crate::protocol::core::PaymentPayload;
            Ok(PaymentCredential::new(
                challenge.to_echo(),
                PaymentPayload::hash("0x1"),
            ))
        }

        async fn rollback_payment(
            &self,
            _: &PaymentChallenge,
            _: &PaymentCredential,
        ) -> Result<(), MppError> {
            self.rolled_back
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        }

        fn abandon_payment(&self, _: &PaymentChallenge, _: &PaymentCredential) {
            self.abandoned
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        fn release_unsent_payment(
            &self,
            _: &PaymentChallenge,
            _: &PaymentCredential,
            _: sealed::Token,
        ) -> bool {
            self.released
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.release
        }
    }

    /// Drops a payment for `provider` while its exchange waits with nothing
    /// in flight, outside any async runtime.
    fn drop_unsent<P: PaymentProvider + 'static>(provider: P) {
        let challenge = PaymentChallenge::new(
            "challenge-1",
            "api.example",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
        );
        let credential = PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0x1"),
        );
        let waiting = Waiting::default();
        let mut pending = PendingPayment::new(provider, challenge, credential);
        pending.roll_back_if_dropped_while(Some(waiting.clone()));
        waiting.set(true);
        std::thread::spawn(move || drop(pending)).join().unwrap();
    }

    #[test]
    fn unsent_payment_dropped_releases_it_without_polling_its_rollback() {
        let provider = Lifecycle {
            release: true,
            ..Default::default()
        };
        drop_unsent(provider.clone());
        assert_eq!(provider.counts(), (0, 0, 1));

        // Through a MultiProvider, the provider that pays it releases it.
        drop_unsent(MultiProvider::new().with(provider.clone()));
        assert_eq!(provider.counts(), (0, 0, 2));

        // Through a LimitedProvider, the wrapped provider releases it.
        drop_unsent(crate::client::spend::LimitedProvider::new(
            provider.clone(),
            crate::client::spend::SpendingLimits::new(),
        ));
        assert_eq!(provider.counts(), (0, 0, 3));
    }

    #[test]
    fn unsent_payment_dropped_without_a_release_is_abandoned() {
        let provider = Lifecycle::default();
        drop_unsent(provider.clone());
        assert_eq!(provider.counts(), (0, 1, 1));

        // A provider with only an async rollback is abandoned, never polled.
        drop_unsent(MockProvider {
            method: "tempo",
            intent: "charge",
        });
        drop_unsent(
            MultiProvider::new()
                .with(Lifecycle::default())
                .with(provider.clone()),
        );
        assert_eq!(provider.counts(), (0, 1, 1));
    }
}
