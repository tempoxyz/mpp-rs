//! Stripe charge method for server-side payment verification.
//!
//! Verifies payments by creating a Stripe PaymentIntent with the client's
//! Shared Payment Token (SPT). Supports both a pre-configured Stripe SDK
//! client and raw secret key modes.
//!
//! Each Credential's charge is recorded in a [`ReplayLedger`] over an [`AtomicStore`] you
//! choose (there is no in-memory default), as mppx's
//! `stripe.charge({ store })`: a charge whose outcome is unknown is answered
//! with a 500 and `Retry-After`, and the same Credential sent again pays for
//! the request once Stripe's PaymentIntent succeeded (see
//! [`ChargeMethod::with_store`]).
//!
//! # Example
//!
//! ```ignore
//! use mpp::protocol::methods::stripe::method::ChargeMethod;
//!
//! let method = ChargeMethod::new("sk_test_...", "internal", vec!["card"]);
//! let receipt = method.broadcast(&credential, &request).await?;
//! ```

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::protocol::core::{Amount, PaymentCredential, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ChargeMethod as ChargeMethodTrait, VerificationError};
use crate::store::{AtomicStore, Change, ClaimState, LedgerRecord, MemoryStore, ReplayLedger};

use super::error::{
    api_error_fields, classify, is_not_charged_status, StripeChargeCode, StripeChargeError,
    StripeChargeOutcome, StripeErrorFields,
};
use super::types::{ConnectSettlement, StripeCredentialPayload, StripeMethodDetails};
use super::{DEFAULT_STRIPE_API_BASE, METHOD_NAME};

/// SDK identifier recorded in PaymentIntent metadata as `mpp_sdk`.
const SDK_IDENTIFIER: &str = concat!("mpp-rs/", env!("CARGO_PKG_VERSION"));

/// Stripe's limit for a metadata value, in characters.
const MAX_METADATA_VALUE_CHARS: usize = 500;

/// Seconds a client waits before sending a Credential with an unknown
/// outcome again, as mppx's `retryAfterSeconds`.
const RETRY_AFTER_SECONDS: f64 = 2.0;

/// How long a reservation stands for its request while it waits on Stripe,
/// in milliseconds, as mppx's `leaseMs`: longer than the Stripe SDKs'
/// 80-second request timeout. Past it, the reservation counts as pending.
const LEASE_MS: u64 = 90_000;

/// Total time limit on each Stripe request, the Stripe SDKs' default
/// request timeout. A charge runs on its own task, so this bounds it when
/// Stripe stalls; a create that times out has an unknown outcome.
const STRIPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(80);

/// The HTTP client for Stripe requests, with a total time limit per request.
fn stripe_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// How long Stripe keeps an idempotency key's result, in milliseconds.
const IDEMPOTENCY_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// Minimal Stripe PaymentIntent response fields.
#[derive(serde::Deserialize)]
struct PaymentIntentResponse {
    id: String,
    status: String,
    /// Read only to check a PaymentIntent against a request, so a create's
    /// answer never fails on its shape.
    #[serde(default)]
    amount: serde_json::Value,
    #[serde(default)]
    currency: serde_json::Value,
}

impl PaymentIntentResponse {
    /// Whether the PaymentIntent charges the request's amount and currency.
    fn charges(&self, request: &ChargeRequest) -> bool {
        let amount = self
            .amount
            .as_u64()
            .map(Amount::from)
            .or_else(|| Amount::parse_atomic(self.amount.as_str()?).ok());
        amount.is_some()
            && Amount::parse_atomic(request.amount.trim()).ok() == amount
            && self
                .currency
                .as_str()
                .is_some_and(|currency| currency.eq_ignore_ascii_case(&request.currency))
    }
}

/// A PaymentIntent a create returned: its ID and status, and whether Stripe
/// replayed the stored result of an earlier request with the same
/// idempotency key.
struct CreatedIntent {
    id: String,
    status: String,
    replayed: bool,
}

/// Why a PaymentIntent create failed.
enum CreateFailure {
    /// Stripe refused the charge, or its outcome is unknown.
    Charge(Box<StripeChargeError>),
    /// Stripe replayed a 5xx it stored for this idempotency key: the first
    /// request's outcome stays unknown, and sending it again replays the same
    /// 5xx, so it is answered without `Retry-After`.
    ReplayedUnknown(Box<StripeChargeError>),
    /// The first request with this idempotency key is still in flight.
    InFlight,
    /// Stripe refused the create with a 400 `idempotency_error`: its
    /// parameters differ from the first request's with this idempotency key
    /// (such as PaymentIntent options resolved again), so sending it again
    /// gets the same answer.
    Mismatch,
    /// Any other failure, such as a request that could not be built.
    Other(VerificationError),
}

impl CreateFailure {
    fn charge(error: StripeChargeError) -> Self {
        Self::Charge(Box::new(error))
    }
}

/// A Credential's charge record in the method's store, as mppx's
/// `charge.ChargeRecord`: `reserved` by the request sending it to Stripe
/// until its lease runs out, `pending` once its outcome is unknown, and
/// `served` once a success pays for a request. Each keeps its own expiry, in
/// Unix milliseconds.
#[derive(Debug, Clone, PartialEq)]
enum ChargeRecord {
    Pending {
        expires: u64,
        /// The pending charge's PaymentIntent, once Stripe returned one.
        payment_intent: Option<String>,
        /// The `mpp_sdk` metadata the charge was first sent with.
        sdk: Option<String>,
        /// The Connect account the charge was first sent to, when not the
        /// platform's.
        stripe_account: Option<String>,
    },
    Served {
        expires: u64,
        /// The request that claimed it, so a claim whose store write landed
        /// but reported an error can tell its own write from another
        /// request's. mppx doesn't write it, and reading ignores it.
        owner: Option<String>,
    },
    Reserved {
        expires: u64,
        /// When the reservation stops standing for its request.
        lease: u64,
        /// The request that reserved it.
        owner: String,
        /// The `mpp_sdk` metadata the charge is sent with.
        sdk: Option<String>,
        /// The Connect account the charge is sent to, when not the
        /// platform's.
        stripe_account: Option<String>,
    },
    /// A pending record or a reservation whose `stripeAccount` is not a
    /// string: it can't name the account to recover the charge on, so it is
    /// kept as stored.
    MalformedAccount {
        expires: u64,
        /// When a reservation stops standing for its request; none for a
        /// pending record.
        lease: Option<u64>,
        value: serde_json::Value,
    },
}

impl ChargeRecord {
    const PENDING: &'static str = "mppx:stripe:pending";
    const SERVED: &'static str = "mppx:stripe:served";
    const RESERVED: &'static str = "mppx:stripe:reserved";

    /// The record `value` holds if it is one that hasn't expired, as mppx's
    /// `isLive`. An `sdk` other than a string reads as none, as mppx's
    /// `sdkOf`.
    fn live(value: Option<&serde_json::Value>) -> Option<Self> {
        let value = value?;
        let number = |name: &str| value.get(name)?.as_f64().filter(|n| n.is_finite());
        let string = |name: &str| value.get(name)?.as_str().map(str::to_owned);
        let expires = number("expires")?;
        if expires <= now_ms() as f64 {
            return None;
        }
        let expires = expires as u64;
        let malformed_account = value
            .get("stripeAccount")
            .is_some_and(|account| !account.is_null() && !account.is_string());
        let malformed = |lease| Self::MalformedAccount {
            expires,
            lease,
            value: value.clone(),
        };
        match value.get("type")?.as_str()? {
            Self::PENDING if malformed_account => Some(malformed(None)),
            Self::PENDING => Some(Self::Pending {
                expires,
                payment_intent: string("paymentIntent").filter(|id| !id.is_empty()),
                sdk: string("sdk"),
                stripe_account: string("stripeAccount").filter(|id| !id.is_empty()),
            }),
            Self::SERVED => Some(Self::Served {
                expires,
                owner: string("owner"),
            }),
            Self::RESERVED => {
                let lease = number("lease")? as u64;
                let owner = string("owner")?;
                if malformed_account {
                    return Some(malformed(Some(lease)));
                }
                Some(Self::Reserved {
                    expires,
                    lease,
                    owner,
                    sdk: string("sdk"),
                    stripe_account: string("stripeAccount").filter(|id| !id.is_empty()),
                })
            }
            _ => None,
        }
    }

    /// The record as mppx stores it.
    fn to_value(&self) -> serde_json::Value {
        if let Self::MalformedAccount { value, .. } = self {
            return value.clone();
        }
        let mut value = serde_json::Map::new();
        let mut insert = |name: &str, field: Option<&str>| {
            if let Some(field) = field {
                value.insert(name.into(), field.into());
            }
        };
        match self {
            Self::Pending {
                expires,
                payment_intent,
                sdk,
                stripe_account,
            } => {
                insert("paymentIntent", payment_intent.as_deref());
                // An empty identifier is still the one the create was sent with.
                insert("sdk", sdk.as_deref());
                insert("stripeAccount", stripe_account.as_deref());
                insert("type", Some(Self::PENDING));
                value.insert("expires".into(), (*expires).into());
            }
            Self::Served { expires, owner } => {
                insert("owner", owner.as_deref());
                insert("type", Some(Self::SERVED));
                value.insert("expires".into(), (*expires).into());
            }
            Self::Reserved {
                expires,
                lease,
                owner,
                sdk,
                stripe_account,
            } => {
                insert("owner", Some(owner));
                insert("sdk", sdk.as_deref());
                insert("stripeAccount", stripe_account.as_deref());
                insert("type", Some(Self::RESERVED));
                value.insert("expires".into(), (*expires).into());
                value.insert("lease".into(), (*lease).into());
            }
            // Returned as stored above.
            Self::MalformedAccount { .. } => {}
        }
        serde_json::Value::Object(value)
    }

    fn expires(&self) -> u64 {
        match self {
            Self::Pending { expires, .. }
            | Self::Served { expires, .. }
            | Self::Reserved { expires, .. }
            | Self::MalformedAccount { expires, .. } => *expires,
        }
    }

    fn sdk(&self) -> Option<&str> {
        match self {
            Self::Pending { sdk, .. } | Self::Reserved { sdk, .. } => sdk.as_deref(),
            Self::Served { .. } | Self::MalformedAccount { .. } => None,
        }
    }

    fn stripe_account(&self) -> Option<&str> {
        match self {
            Self::Pending { stripe_account, .. } | Self::Reserved { stripe_account, .. } => {
                stripe_account.as_deref()
            }
            Self::Served { .. } | Self::MalformedAccount { .. } => None,
        }
    }
}

impl LedgerRecord for ChargeRecord {
    fn decode(value: &serde_json::Value) -> Option<Self> {
        Self::live(Some(value))
    }

    fn encode(&self) -> serde_json::Value {
        self.to_value()
    }

    fn state(&self) -> ClaimState {
        match self {
            Self::Reserved { .. } | Self::MalformedAccount { lease: Some(_), .. } => {
                ClaimState::Pending
            }
            Self::Pending { .. } | Self::MalformedAccount { lease: None, .. } => {
                ClaimState::Unknown
            }
            Self::Served { .. } => ClaimState::Committed,
        }
    }

    fn expires(&self) -> u64 {
        ChargeRecord::expires(self)
    }
}

/// This request's reservation of a Credential's charge.
#[derive(Debug, Clone)]
struct Reservation {
    lease: u64,
    owner: String,
}

/// A reserved charge: when its record expires, the Connect account and SDK
/// identifier it was first sent with, and either this request's
/// reservation or, when recovering a charge an earlier request left pending,
/// the PaymentIntent that request got, when known.
#[derive(Debug, Clone)]
struct Reserved {
    expires: u64,
    payment_intent: Option<String>,
    sdk: Option<String>,
    stripe_account: Option<String>,
    reservation: Option<Reservation>,
}

/// The facts about one charge attempt that recording its outcome needs.
struct Attempt<'a> {
    key: &'a str,
    /// When the Credential's record expires.
    expires: u64,
    challenge_expires: Option<&'a str>,
    /// The Connect account the charge was sent to, or was first sent to when
    /// recovering, when not the platform's: the one its PaymentIntent is on.
    stripe_account: Option<&'a str>,
    /// The SDK identifier the charge's create was sent with, once known.
    sent_sdk: Option<&'a str>,
}

/// Future returned by a Stripe Connect settlement resolver.
pub type ConnectFuture = Pin<Box<dyn Future<Output = Option<ConnectSettlement>> + Send>>;

/// Resolves the Stripe Connect settlement for one Credential and the route's
/// request, as mppx's `ResolveConnectSettlement` does. It is async so a
/// server can look up the connected account without blocking.
pub type ConnectResolver =
    Arc<dyn Fn(&PaymentCredential, &ChargeRequest) -> ConnectFuture + Send + Sync>;

/// Server-side Stripe Connect settlement policy: fixed, or resolved per
/// Credential.
#[derive(Clone)]
pub(crate) enum Connect {
    Settlement(ConnectSettlement),
    Resolver(ConnectResolver),
}

impl Connect {
    /// Box an async resolver function.
    pub(crate) fn resolver<F, Fut>(resolve: F) -> Self
    where
        F: Fn(&PaymentCredential, &ChargeRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<ConnectSettlement>> + Send + 'static,
    {
        Self::Resolver(Arc::new(move |credential, request| {
            Box::pin(resolve(credential, request))
        }))
    }

    async fn resolve(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> Option<ConnectSettlement> {
        match self {
            Self::Settlement(settlement) => Some(settlement.clone()),
            Self::Resolver(resolve) => resolve(credential, request).await,
        }
    }
}

/// Stripe charge method for one-time payment verification via SPTs.
#[derive(Clone)]
pub struct ChargeMethod {
    secret_key: String,
    network_id: String,
    payment_method_types: Vec<String>,
    api_base: String,
    client: reqwest::Client,
    connect: Option<Connect>,
    livemode: Option<bool>,
    ledger: ReplayLedger,
    /// Whether a store was chosen with [`with_store`](Self::with_store) or
    /// [`with_memory_store`](Self::with_memory_store). Until then the ledger's
    /// store refuses every operation and verification fails before Stripe is called.
    store_chosen: bool,
    /// Whether `ledger` is this method's own in-memory store, which drops
    /// expired pending records itself.
    own_store: bool,
}

impl ChargeMethod {
    /// Create a new Stripe charge method.
    ///
    /// # Arguments
    ///
    /// * `secret_key` - Stripe secret API key (e.g., `sk_test_...` or `sk_live_...`)
    /// * `network_id` - Stripe Business Network profile ID
    /// * `payment_method_types` - Accepted payment method types (e.g., `["card"]`)
    pub fn new(
        secret_key: impl Into<String>,
        network_id: impl Into<String>,
        payment_method_types: Vec<String>,
    ) -> Self {
        Self {
            secret_key: secret_key.into(),
            network_id: network_id.into(),
            payment_method_types,
            api_base: DEFAULT_STRIPE_API_BASE.to_string(),
            client: stripe_client(STRIPE_REQUEST_TIMEOUT),
            connect: None,
            livemode: None,
            ledger: ReplayLedger::unconfigured(),
            store_chosen: false,
            own_store: false,
        }
    }

    /// Record each Credential's charge in `store`, as mppx's `store` option
    /// does. Required: without a store (or [`with_memory_store`](Self::with_memory_store)),
    /// verifying a Credential fails with an internal error before Stripe is called.
    ///
    /// Records are keyed by the Challenge and a SHA-256 digest of the shared
    /// payment token, the scope of Stripe's idempotency key. A charge is
    /// reserved before it is sent to Stripe, so a copy of the Credential sent
    /// meanwhile is refused; if that write fails, verification fails with an
    /// internal error and Stripe is not called. A charge whose outcome is
    /// unknown (no response from Stripe, a Stripe 5xx, or a PaymentIntent
    /// still `processing`) is recorded as pending and answered with a 500
    /// and `Retry-After`. The same Credential sent again gets Stripe's stored
    /// result for the first request (same idempotency key) and, once the
    /// PaymentIntent succeeded, pays for that request once.
    ///
    /// A charge sent to Stripe runs to completion on its own task, so its
    /// outcome is recorded even when the request that sent it is dropped.
    ///
    /// Share one store across instances so a retry can land on any of them.
    /// Records stop counting a minute after the Challenge expires (at most 24
    /// hours); a served record is written with that expiry, a refused
    /// charge's record is deleted, and a pending record that is never retried
    /// stays in a shared store until the store reclaims it.
    pub fn with_store(mut self, store: Arc<dyn AtomicStore>) -> Self {
        self.ledger = ReplayLedger::new(store);
        self.store_chosen = true;
        self.own_store = false;
        self
    }

    /// Record charges in a new in-memory store, shared only by this method and
    /// its clones, for development and tests. It drops the records left
    /// pending or reserved once they expire. A deployment with several
    /// instances must share a store with [`with_store`](Self::with_store).
    pub fn with_memory_store(mut self) -> Self {
        self.ledger = ReplayLedger::new(Arc::new(MemoryStore::new()));
        self.store_chosen = true;
        self.own_store = true;
        self
    }

    /// Refuse to verify a Credential until the store is chosen.
    fn ensure_store(&self) -> Result<(), VerificationError> {
        if self.store_chosen {
            return Ok(());
        }
        Err(VerificationError::internal(
            "No replay store is configured for the Stripe charge method. Pass a store shared by \
             every instance with with_store(...), such as a Redis or SQL-backed one, or \
             with_memory_store() to accept replay protection scoped to this instance.",
        ))
    }

    pub(crate) fn with_store_config(self, store: Option<Arc<dyn AtomicStore>>) -> Self {
        match store {
            Some(store) => self.with_store(store),
            None => self,
        }
    }

    /// Apply this Stripe Connect settlement (account context, application
    /// fee, business of record, destination transfer, transfer group) to
    /// every PaymentIntent this method creates, as mppx's `connect` option
    /// does.
    ///
    /// The settlement is never part of the Challenge. It is validated
    /// against each PaymentIntent amount before the PaymentIntent is created.
    pub fn with_connect(mut self, settlement: ConnectSettlement) -> Self {
        self.connect = Some(Connect::Settlement(settlement));
        self
    }

    /// Resolve the Stripe Connect settlement for each Credential from the
    /// Credential and the route's request, as mppx's `connect` resolver
    /// does. The resolver returns a future, so it can look the account up
    /// without blocking; `None` creates the PaymentIntent without Connect
    /// parameters.
    pub fn with_connect_resolver<F, Fut>(mut self, resolve: F) -> Self
    where
        F: Fn(&PaymentCredential, &ChargeRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<ConnectSettlement>> + Send + 'static,
    {
        self.connect = Some(Connect::resolver(resolve));
        self
    }

    pub(crate) fn with_connect_config(mut self, connect: Option<Connect>) -> Self {
        self.connect = connect;
        self
    }

    /// Say in every Challenge whether the Stripe account is in live (`true`)
    /// or test (`false`) mode (`methodDetails.livemode`), as mppx's
    /// `livemode` option does. Clients can then refuse a Challenge for the
    /// other mode before creating an SPT.
    pub fn with_livemode(mut self, livemode: bool) -> Self {
        self.livemode = Some(livemode);
        self
    }

    /// Get the configured live mode, if set.
    pub fn livemode(&self) -> Option<bool> {
        self.livemode
    }

    /// Override the Stripe API base URL (for testing with a mock server).
    pub fn with_api_base(mut self, url: impl Into<String>) -> Self {
        self.api_base = url.into();
        self
    }

    /// Replace the Stripe request time limit (for testing a stalled API).
    #[cfg(test)]
    fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.client = stripe_client(timeout);
        self
    }

    /// Get the configured network ID.
    pub fn network_id(&self) -> &str {
        &self.network_id
    }

    /// Get the configured payment method types.
    pub fn payment_method_types(&self) -> &[String] {
        &self.payment_method_types
    }

    fn idempotency_key(challenge_id: &str, spt: &str) -> String {
        format!("mpp_{challenge_id}_{spt}")
    }

    /// Create a Stripe PaymentIntent with the given SPT.
    async fn create_payment_intent(
        &self,
        spt: &str,
        amount: &str,
        currency: &str,
        idempotency_key: &str,
        metadata: &HashMap<String, String>,
        settlement: Option<&ConnectSettlement>,
    ) -> Result<CreatedIntent, CreateFailure> {
        let url = format!("{}/v1/payment_intents", self.api_base);

        let mut params = vec![
            ("amount".to_string(), amount.to_string()),
            (
                "automatic_payment_methods[allow_redirects]".to_string(),
                "never".to_string(),
            ),
            (
                "automatic_payment_methods[enabled]".to_string(),
                "true".to_string(),
            ),
            ("confirm".to_string(), "true".to_string()),
            ("currency".to_string(), currency.to_string()),
            ("shared_payment_granted_token".to_string(), spt.to_string()),
        ];

        for (key, value) in metadata {
            params.push((format!("metadata[{key}]"), value.clone()));
        }
        if let Some(settlement) = settlement {
            if let Some(fee) = settlement.application_fee_amount {
                params.push(("application_fee_amount".to_string(), fee.to_string()));
            }
            if let Some(account) = &settlement.on_behalf_of {
                params.push(("on_behalf_of".to_string(), account.clone()));
            }
            if let Some(transfer) = &settlement.transfer_data {
                params.push((
                    "transfer_data[destination]".to_string(),
                    transfer.destination.clone(),
                ));
                if let Some(amount) = transfer.amount {
                    params.push(("transfer_data[amount]".to_string(), amount.to_string()));
                }
            }
            if let Some(group) = &settlement.transfer_group {
                params.push(("transfer_group".to_string(), group.clone()));
            }
        }

        let mut builder = self.client.post(&url);
        if let Some(account) = settlement.and_then(|s| s.stripe_account.as_deref()) {
            builder = builder.header("Stripe-Account", account);
        }
        let response = builder
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", self.authorization())
            .header("Idempotency-Key", idempotency_key)
            .form(&params)
            .send()
            .await
            .map_err(|e| {
                // A request that could not be built was never sent.
                if e.is_builder() {
                    return CreateFailure::Other(VerificationError::internal(
                        "Failed to build the Stripe request",
                    ));
                }
                // No response: Stripe may have created and confirmed the
                // PaymentIntent.
                let stripe = StripeErrorFields::default();
                CreateFailure::charge(StripeChargeError::new(classify(&stripe), stripe))
            })?;

        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        // https://docs.stripe.com/error-low-level#idempotency
        let replayed = header("idempotent-replayed").as_deref() == Some("true");
        let request_id = header("request-id").filter(|v| !v.is_empty());

        if !response.status().is_success() {
            let status = response.status();
            // Stripe stored a 5xx for this idempotency key: the first
            // request's outcome stays unknown, and sending it again replays
            // the same 5xx, so it is answered without `Retry-After`.
            // Its body can name the PaymentIntent, which recovery then reads.
            if status.is_server_error() && replayed {
                let body = response.text().await.unwrap_or_default();
                let error = error_object(&body);
                return Err(CreateFailure::ReplayedUnknown(Box::new(
                    StripeChargeError::new(
                        StripeChargeCode::OutcomeUnknown,
                        StripeErrorFields {
                            status_code: Some(status.as_u16()),
                            request_id,
                            replayed,
                            ..error.as_ref().map(api_error_fields).unwrap_or_default()
                        },
                    ),
                )));
            }
            // The first request with this idempotency key is still in
            // flight. A different Challenge uses a different key.
            if status == reqwest::StatusCode::CONFLICT {
                return Err(CreateFailure::InFlight);
            }
            let body = response.text().await.unwrap_or_default();
            let Some(error) = error_object(&body) else {
                // Without a readable error, nothing shows the request was
                // refused.
                return Err(CreateFailure::charge(StripeChargeError::new(
                    StripeChargeCode::OutcomeUnknown,
                    StripeErrorFields {
                        status_code: Some(status.as_u16()),
                        request_id,
                        replayed,
                        ..Default::default()
                    },
                )));
            };
            if status == reqwest::StatusCode::BAD_REQUEST
                && error["type"] == "idempotency_error"
                && error["code"] != "idempotency_key_in_use"
            {
                return Err(CreateFailure::Mismatch);
            }
            // The first request with this key may still complete, as mppx
            // answers an idempotency conflict. Stripe reports one as a client
            // error: a server error carrying these markers leaves the outcome
            // unknown, so it never asks for a new payment.
            if !status.is_server_error()
                && (error["type"] == "idempotency_error"
                    || error["code"] == "idempotency_key_in_use")
            {
                return Err(CreateFailure::InFlight);
            }
            // A replayed refusal is the first request's final answer.
            let stripe = StripeErrorFields {
                status_code: Some(status.as_u16()),
                request_id,
                replayed,
                ..api_error_fields(&error)
            };
            return Err(CreateFailure::charge(StripeChargeError::new(
                classify(&stripe),
                stripe,
            )));
        }

        let status = response.status();
        // Stripe answered with a success, so the PaymentIntent exists and may
        // have charged: a body that can't be read leaves the outcome unknown.
        let pi: PaymentIntentResponse = response.json().await.map_err(|_| {
            CreateFailure::charge(StripeChargeError::new(
                StripeChargeCode::OutcomeUnknown,
                StripeErrorFields {
                    status_code: Some(status.as_u16()),
                    request_id,
                    replayed,
                    ..Default::default()
                },
            ))
        })?;
        // A replayed response is the PaymentIntent an earlier request with
        // this idempotency key created, whatever its status: `verify` decides
        // whether it pays for this request.
        Ok(CreatedIntent {
            id: pi.id,
            status: pi.status,
            replayed,
        })
    }

    /// The `Authorization` header for the secret key.
    fn authorization(&self) -> String {
        format!(
            "Basic {}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                format!("{}:", self.secret_key)
            )
        )
    }

    /// Reads a PaymentIntent's current status, on the Connect account it was
    /// created on (none for the platform), as mppx's
    /// `GET /v1/payment_intents/:id`.
    async fn retrieve_payment_intent(
        &self,
        id: &str,
        stripe_account: Option<&str>,
    ) -> Result<PaymentIntentResponse, ()> {
        let mut url = reqwest::Url::parse(&self.api_base).map_err(drop)?;
        url.path_segments_mut()
            .map_err(drop)?
            .pop_if_empty()
            .extend(["v1", "payment_intents", id]);
        let mut builder = self.client.get(url);
        if let Some(account) = stripe_account {
            builder = builder.header("Stripe-Account", account);
        }
        let response = builder
            .header("Authorization", self.authorization())
            .send()
            .await
            .map_err(drop)?;
        if !response.status().is_success() {
            return Err(());
        }
        response.json().await.map_err(drop)
    }

    /// Reads a PaymentIntent's status again, on the Connect account the
    /// charge is on; a failed read leaves the outcome unknown, with `status`
    /// the one last seen. A PaymentIntent for another amount or currency
    /// than `request` doesn't pay for it, and its record is left as is.
    async fn read(
        &self,
        attempt: &Attempt<'_>,
        id: &str,
        status: &str,
        request: &ChargeRequest,
    ) -> Result<String, VerificationError> {
        match self
            .retrieve_payment_intent(id, attempt.stripe_account)
            .await
        {
            Ok(pi) if pi.charges(request) => Ok(pi.status),
            Ok(_) => Err(VerificationError::new(
                "Stripe PaymentIntent does not match the request",
            )),
            Err(()) => Err(self.unsettled(status_error(id, status), attempt).await),
        }
    }

    /// Reserves a Credential's charge before it is sent to Stripe, as mppx's
    /// `reserve`. Returns this request's reservation, or none when an earlier
    /// request left the charge pending: the only case in which Stripe's
    /// replayed result can pay for this request. A Credential already served
    /// is a replay, one reserved by a request still in flight is already
    /// being processed, and a store that can't be written stops the charge
    /// before Stripe sees it. A reservation whose lease ran out (its request
    /// crashed, or couldn't record a success) counts as pending.
    async fn reserve(
        &self,
        key: &str,
        expires: u64,
        challenge_expires: Option<&str>,
        stripe_account: Option<&str>,
        sdk: Option<&str>,
        owner: &str,
    ) -> Result<Reserved, VerificationError> {
        enum Outcome {
            Reserved(Reserved),
            /// A reservation whose lease ran out, now pending.
            Lapsed(Reserved),
            Served,
            InFlight,
            MalformedAccount,
        }
        let reservation = Reservation {
            lease: now_ms().saturating_add(LEASE_MS),
            owner: owner.to_owned(),
        };
        let outcome = self
            .ledger
            .update(key, |current| match current {
                // As with a marker claim, a deadline that passed before the
                // write grants nothing.
                None if expires <= now_ms() => Change::noop(Outcome::InFlight),
                None => {
                    let record = ChargeRecord::Reserved {
                        expires,
                        lease: reservation.lease,
                        owner: reservation.owner.clone(),
                        sdk: sdk.map(str::to_owned),
                        stripe_account: stripe_account.map(str::to_owned),
                    };
                    Change::set(
                        record,
                        Outcome::Reserved(Reserved {
                            expires,
                            payment_intent: None,
                            sdk: sdk.map(str::to_owned),
                            stripe_account: stripe_account.map(str::to_owned),
                            reservation: Some(reservation.clone()),
                        }),
                    )
                }
                Some(ChargeRecord::Reserved {
                    expires,
                    lease,
                    sdk,
                    stripe_account,
                    ..
                }) if lease <= now_ms() => {
                    let record = ChargeRecord::Pending {
                        expires,
                        payment_intent: None,
                        sdk: sdk.clone(),
                        stripe_account: stripe_account.clone(),
                    };
                    Change::set(
                        record,
                        Outcome::Lapsed(Reserved {
                            expires,
                            payment_intent: None,
                            sdk,
                            stripe_account,
                            reservation: None,
                        }),
                    )
                }
                Some(ChargeRecord::Pending {
                    expires,
                    payment_intent,
                    sdk,
                    stripe_account,
                }) => Change::noop(Outcome::Reserved(Reserved {
                    expires,
                    payment_intent,
                    sdk,
                    stripe_account,
                    reservation: None,
                })),
                Some(ChargeRecord::Served { .. }) => Change::noop(Outcome::Served),
                Some(ChargeRecord::Reserved { .. }) => Change::noop(Outcome::InFlight),
                // Another request is still sending the charge.
                Some(ChargeRecord::MalformedAccount {
                    lease: Some(lease), ..
                }) if lease > now_ms() => Change::noop(Outcome::InFlight),
                Some(ChargeRecord::MalformedAccount { .. }) => {
                    Change::noop(Outcome::MalformedAccount)
                }
            })
            .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(e) => {
                // The write may have landed though the store reported an
                // error: a reservation left behind would lapse into a pending
                // charge this server never sent to Stripe.
                self.release(key, Some(owner), None).await;
                return Err(
                    VerificationError::internal("Failed to record the Stripe charge")
                        .with_source(e),
                );
            }
        };
        match outcome {
            // The deadline passed while the store wrote the reservation: it no
            // longer holds the charge, so nothing is sent to Stripe.
            Outcome::Reserved(reserved)
                if reserved.reservation.is_some() && reserved.expires <= now_ms() =>
            {
                self.drop_expired(key, reserved.expires);
                Err(VerificationError::credential_replayed(
                    "Payment is already being processed",
                ))
            }
            Outcome::Reserved(reserved) => Ok(reserved),
            Outcome::Lapsed(reserved) => {
                self.drop_expired(key, reserved.expires);
                Ok(reserved)
            }
            Outcome::Served => Err(VerificationError::credential_replayed(
                "Payment has already been processed",
            )),
            Outcome::InFlight => Err(VerificationError::credential_replayed(
                "Payment is already being processed",
            )),
            // The platform isn't the account the charge was sent to: the
            // charge stays pending, its record untouched, without asking
            // Stripe.
            Outcome::MalformedAccount => Err(unknown(
                StripeChargeError::new(
                    StripeChargeCode::OutcomeUnknown,
                    StripeErrorFields::default(),
                ),
                None,
                challenge_expires,
                None,
            )),
        }
    }

    /// Deletes a Credential's record once Stripe has definitively not
    /// charged for it: this request's own reservation (`owner`) or, when
    /// recovering, the pending record of a charge on `stripe_account`, the
    /// account Stripe's answer came from. A pending record of a charge on
    /// another account (written meanwhile by another request) says nothing
    /// that answer settled, so it is kept.
    async fn release(&self, key: &str, owner: Option<&str>, stripe_account: Option<&str>) {
        let _ = self
            .ledger
            .release_where(key, |record: &ChargeRecord| match (record, owner) {
                (ChargeRecord::Reserved { owner: held, .. }, Some(owner)) => held == owner,
                (ChargeRecord::Pending { .. }, None) => record.stripe_account() == stripe_account,
                _ => false,
            })
            .await;
    }

    /// Answers a charge whose outcome is unknown with an internal error
    /// caused by it, and records the charge as pending, with its
    /// PaymentIntent when known, so the same Credential sent again recovers
    /// Stripe's result, as mppx's `unsettled`. It adds `Retry-After` when the
    /// record was written and a retry can land before the Challenge or the
    /// record expires. A pending record keeps its expiry, Connect account and
    /// SDK identifier; a served one is left as is, without `Retry-After`.
    async fn unsettled(
        &self,
        error: StripeChargeError,
        attempt: &Attempt<'_>,
    ) -> VerificationError {
        let recorded = self
            .ledger
            .update(attempt.key, |current| {
                // A record whose account can't be read is kept as stored: a
                // rewrite would lose the account and the PaymentIntent on it.
                if let Some(ChargeRecord::Served { .. } | ChargeRecord::MalformedAccount { .. }) =
                    current
                {
                    return Change::noop(None);
                }
                let record = pending(
                    current.as_ref(),
                    attempt,
                    error.stripe.payment_intent.as_deref(),
                );
                let expires = record.expires();
                let was_pending = matches!(current, Some(ChargeRecord::Pending { .. }));
                Change::set(record, Some((expires, was_pending)))
            })
            .await
            .ok()
            .flatten();
        match recorded {
            Some((expires, was_pending)) => {
                // A record that was already pending has its cleanup.
                if !was_pending {
                    self.drop_expired(attempt.key, expires);
                }
                unknown(
                    error,
                    Some(RETRY_AFTER_SECONDS),
                    attempt.challenge_expires,
                    Some(expires),
                )
            }
            None => unknown(error, None, attempt.challenge_expires, None),
        }
    }

    /// Claims a success for its request, once, as mppx's `claim`: the
    /// Credential's record becomes served unless it already is, which makes
    /// this request a replay. `claimant` marks the served record as this
    /// request's.
    ///
    /// When that write fails, the record is read again: the write may have
    /// landed though the store reported an error, and otherwise the charge
    /// is recorded as pending with its PaymentIntent, so the same Credential
    /// sent again recovers it at once. When neither can be written, the
    /// request gets an internal error with `Retry-After` for when its record
    /// can be recovered: after the reservation's lease, or at once when the
    /// charge was already pending.
    ///
    /// When nobody waits for this request's Receipt any more (`waiting` is
    /// cleared, such as on a client disconnect), the charge is recorded as
    /// pending with its PaymentIntent instead, in the same write, so the same
    /// Credential sent again is served rather than refused as a replay. A
    /// served record is never moved back to pending: a caller that stops
    /// waiting after that write decided to serve it loses the Receipt as one
    /// that drops the response would.
    ///
    /// Neither path rewrites a record whose account can't be read, as in
    /// `unsettled`: it is kept as stored, and the request gets an internal
    /// error without `Retry-After`.
    async fn claim(
        &self,
        attempt: &Attempt<'_>,
        payment_intent: &str,
        reservation: Option<&Reservation>,
        claimant: &str,
        waiting: &AtomicBool,
    ) -> Result<(), VerificationError> {
        enum Found {
            Claimed,
            Served,
            Pending { expires: u64, was_pending: bool },
            Unreadable,
        }
        let expires = attempt.expires;
        let served = ChargeRecord::Served {
            expires,
            owner: Some(claimant.to_owned()),
        };
        let claimed = self
            .ledger
            .update(attempt.key, |current| {
                // Read once: the caller can stop waiting while this runs.
                let waiting = waiting.load(Ordering::SeqCst);
                match current {
                    Some(ChargeRecord::Served { .. }) => Change::noop(Found::Served),
                    _ if waiting => Change::set(served.clone(), Found::Claimed),
                    Some(ChargeRecord::MalformedAccount { .. }) => Change::noop(Found::Unreadable),
                    current => {
                        let record = pending(current.as_ref(), attempt, Some(payment_intent));
                        let found = Found::Pending {
                            expires: record.expires(),
                            was_pending: matches!(current, Some(ChargeRecord::Pending { .. })),
                        };
                        Change::set(record, found)
                    }
                }
            })
            .await;
        let found = match claimed {
            Ok(found) => Ok(found),
            Err(_) => {
                self.ledger
                    .update(attempt.key, |current| match &current {
                        Some(ChargeRecord::Served { owner, .. }) => {
                            Change::noop(if owner.as_deref() == Some(claimant) {
                                Found::Claimed
                            } else {
                                Found::Served
                            })
                        }
                        Some(ChargeRecord::MalformedAccount { .. }) => {
                            Change::noop(Found::Unreadable)
                        }
                        _ => {
                            let record = pending(current.as_ref(), attempt, Some(payment_intent));
                            let found = Found::Pending {
                                expires: record.expires(),
                                was_pending: matches!(current, Some(ChargeRecord::Pending { .. })),
                            };
                            Change::set(record, found)
                        }
                    })
                    .await
            }
        };
        let succeeded = || {
            StripeChargeError::new(
                StripeChargeCode::OutcomeUnknown,
                StripeErrorFields {
                    payment_intent: Some(payment_intent.to_owned()),
                    status: Some("succeeded".to_owned()),
                    ..Default::default()
                },
            )
        };
        match found {
            Ok(Found::Claimed) => {
                // The record is served once this write landed: its backend
                // expiry is written without holding up the Receipt, so a
                // store that stalls on it can't leave a paid request
                // unanswered while its retries are refused as replays.
                match tokio::runtime::Handle::try_current() {
                    Ok(runtime) => {
                        let this = self.clone();
                        let key = attempt.key.to_owned();
                        runtime.spawn(async move { this.expire_served(&key, &served).await });
                    }
                    Err(_) => self.expire_served(attempt.key, &served).await,
                }
                Ok(())
            }
            Ok(Found::Served) => Err(VerificationError::credential_replayed(
                "Payment has already been processed",
            )),
            Ok(Found::Pending {
                expires,
                was_pending,
            }) => {
                if !was_pending {
                    self.drop_expired(attempt.key, expires);
                }
                Err(unknown(
                    succeeded(),
                    Some(RETRY_AFTER_SECONDS),
                    attempt.challenge_expires,
                    Some(expires),
                ))
            }
            Ok(Found::Unreadable) => {
                Err(unknown(succeeded(), None, attempt.challenge_expires, None))
            }
            Err(_) => {
                self.drop_expired(attempt.key, expires);
                let retry_after = match reservation {
                    Some(reservation) => (reservation.lease as f64 - now_ms() as f64) / 1000.0,
                    None => RETRY_AFTER_SECONDS,
                };
                Err(unknown(
                    succeeded(),
                    Some(retry_after),
                    attempt.challenge_expires,
                    Some(expires),
                ))
            }
        }
    }

    /// Gives a served record its expiry in the store's backend, so the store
    /// can reclaim it. Served is final (nothing moves a record out of it), so
    /// writing it again can't undo a transition. When the store refuses it
    /// (a store that is full, or unavailable), the record is deleted once it
    /// expires instead, whatever the store.
    async fn expire_served(&self, key: &str, served: &ChargeRecord) {
        let expires = served.expires();
        if self.ledger.persist(key, served).await.is_err() {
            // The store's own error can hold its backend's text: never logged.
            tracing::error!("mpp: stripe charge record failed");
            self.delete_when_expired(key, expires);
        }
    }

    /// With the method's own in-memory store, deletes a record left pending
    /// or reserved once it expires, as mppx's `dropExpired`. A shared store
    /// keeps it until the key is written again or its own cleanup runs.
    fn drop_expired(&self, key: &str, expires: u64) {
        if self.own_store {
            self.delete_when_expired(key, expires);
        }
    }

    /// Deletes the record at `key` once it has expired, unless it was
    /// written again meanwhile.
    fn delete_when_expired(&self, key: &str, expires: u64) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let ledger = self.ledger.clone();
        let key = key.to_owned();
        runtime.spawn(async move {
            loop {
                let now = now_ms();
                if now > expires {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(expires - now + 1)).await;
            }
            let _ = ledger.delete_lapsed::<ChargeRecord>(&key).await;
        });
    }

    /// Answers a failed create, as mppx's handler of a create's error: it
    /// releases this request's reservation when Stripe did not charge for
    /// it, records an unknown outcome as pending, and, when recovering, lets
    /// only a refusal that settles the earlier request's charge release the
    /// pending record.
    async fn create_failed(
        &self,
        failure: CreateFailure,
        attempt: &Attempt<'_>,
        reserved: &Reserved,
        stripe_account: Option<&str>,
    ) -> VerificationError {
        let owner = reserved.reservation.as_ref().map(|r| r.owner.as_str());
        match failure {
            // An error Stripe replayed answered an earlier request that this
            // server did not leave pending: the Credential is being used again.
            CreateFailure::Charge(error) if owner.is_some() && error.stripe.replayed => {
                self.release(attempt.key, owner, None).await;
                VerificationError::credential_replayed("Payment has already been processed")
            }
            CreateFailure::Charge(error) if error.outcome() == StripeChargeOutcome::Unknown => {
                self.unsettled(*error, attempt).await
            }
            // Stripe did not charge for this request: its reservation is
            // released.
            failure if owner.is_some() => {
                self.release(attempt.key, owner, None).await;
                match failure {
                    CreateFailure::Charge(error) => refusal(*error),
                    CreateFailure::ReplayedUnknown(error) => internal(*error),
                    CreateFailure::InFlight | CreateFailure::Mismatch => {
                        VerificationError::credential_replayed("Payment is already being processed")
                    }
                    CreateFailure::Other(error) => error,
                }
            }
            // Recovering: a refusal that settles the earlier request's charge
            // releases the pending record and is the answer. Stripe keeps
            // idempotency keys per account, so only a refusal from the account
            // the charge was first sent to settles it.
            CreateFailure::Charge(error)
                if reserved.stripe_account.as_deref() == stripe_account && settles(&error) =>
            {
                self.release(attempt.key, None, attempt.stripe_account)
                    .await;
                refusal(*error)
            }
            // A replayed Stripe 5xx that names the PaymentIntent records it,
            // so the same Credential sent again reads it.
            CreateFailure::ReplayedUnknown(error) if error.stripe.payment_intent.is_some() => {
                self.unsettled(*error, attempt).await
            }
            // Any other replayed Stripe 5xx keeps its answer.
            CreateFailure::ReplayedUnknown(error) => internal(*error),
            // Stripe refused the resend because its parameters differ from
            // the first create's: every retry gets the same answer, so the
            // charge stays pending and the answer has no `Retry-After`.
            CreateFailure::Mismatch => internal(StripeChargeError::new(
                StripeChargeCode::OutcomeUnknown,
                StripeErrorFields {
                    status_code: Some(400),
                    error_type: Some("idempotency_error".to_string()),
                    ..Default::default()
                },
            )),
            // Any other answer (such as a 429) says nothing about the earlier
            // request's charge, which stays pending.
            CreateFailure::Charge(error) => {
                self.unsettled(
                    StripeChargeError::new(StripeChargeCode::OutcomeUnknown, error.stripe),
                    attempt,
                )
                .await
            }
            CreateFailure::InFlight | CreateFailure::Other(_) => {
                self.unsettled(
                    StripeChargeError::new(
                        StripeChargeCode::OutcomeUnknown,
                        StripeErrorFields::default(),
                    ),
                    attempt,
                )
                .await
            }
        }
    }

    /// Validate a Stripe Connect settlement against the PaymentIntent amount
    /// before the PaymentIntent is created, with mppx's checks and messages:
    /// account identifiers are non-empty, and the application fee and
    /// transfer amount are at most the PaymentIntent amount.
    ///
    /// See <https://paymentauth.org/draft-stripe-charge-00.html#name-stripe-connect-parameter-integrity>.
    fn validate_connect_settlement(
        amount: &str,
        settlement: &ConnectSettlement,
    ) -> Result<(), VerificationError> {
        let payment_amount = Amount::parse_atomic(amount)
            .ok()
            .and_then(|amount| amount.to_u64())
            .ok_or_else(|| {
                VerificationError::new("Stripe amount must be a non-negative integer.")
            })?;
        let non_empty = |value: Option<&str>, name: &str| match value {
            Some("") => Err(VerificationError::new(format!(
                "Stripe Connect {name} must be non-empty."
            ))),
            _ => Ok(()),
        };
        let within = |value: Option<u64>, name: &str| match value {
            Some(value) if value > payment_amount => Err(VerificationError::new(format!(
                "Stripe Connect {name} must be less than or equal to the PaymentIntent amount."
            ))),
            _ => Ok(()),
        };
        non_empty(settlement.stripe_account.as_deref(), "stripeAccount")?;
        if let Some(account) = settlement.stripe_account.as_deref() {
            // Sent as the Stripe-Account header: refuse a value reqwest would
            // fail to send, so the settlement is rejected before Stripe is
            // called rather than surfacing as a network error.
            if account.trim() != account || reqwest::header::HeaderValue::from_str(account).is_err()
            {
                return Err(VerificationError::new(
                    "Stripe Connect stripeAccount must be a valid header value.",
                ));
            }
        }
        non_empty(settlement.on_behalf_of.as_deref(), "onBehalfOf")?;
        within(settlement.application_fee_amount, "applicationFeeAmount")?;
        if let Some(transfer) = &settlement.transfer_data {
            non_empty(Some(&transfer.destination), "transferData.destination")?;
            within(transfer.amount, "transferData.amount")?;
        }
        Ok(())
    }

    /// Build the metadata that identifies and analyzes MPP PaymentIntents:
    /// the machine-payment marker, the SDK identifier, and the challenge's ID
    /// and intent. Values are truncated to Stripe's metadata value limit so a
    /// long challenge field cannot make the request fail.
    fn build_analytics(credential: &PaymentCredential) -> HashMap<String, String> {
        let challenge = &credential.challenge;
        let mut meta: HashMap<String, String> = [
            ("machine_payment", "true"),
            ("mpp_sdk", SDK_IDENTIFIER),
            ("mpp_intent", challenge.intent.as_str()),
            ("mpp_challenge_id", challenge.id.as_str()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
        for value in meta.values_mut() {
            if let Some((end, _)) = value.char_indices().nth(MAX_METADATA_VALUE_CHARS) {
                value.truncate(end);
            }
        }
        meta
    }
}

impl ChargeMethodTrait for ChargeMethod {
    fn method(&self) -> &str {
        METHOD_NAME
    }

    fn replay_store_refusal(&self) -> Option<String> {
        self.ensure_store().err().map(|refusal| refusal.message)
    }

    /// Binds a Credential to the Business Network (`methodDetails.networkId`)
    /// and custom metadata (`methodDetails.metadata`) its Challenge was issued
    /// with, beside the amount, currency and recipient every method binds, as
    /// mppx's Stripe `chargeBinding` does.
    ///
    /// See <https://paymentauth.org/draft-stripe-charge-00.html#name-challenge-binding>.
    fn validate_expected_request(
        &self,
        request: &ChargeRequest,
        expected: &ChargeRequest,
    ) -> Result<(), VerificationError> {
        // An absent member and an explicit null both mean "not set".
        fn detail<'a>(request: &'a ChargeRequest, key: &str) -> Option<&'a serde_json::Value> {
            request
                .method_details
                .as_ref()
                .and_then(|details| details.get(key))
                .filter(|value| !value.is_null())
        }
        // A caller-built expected request may leave networkId unset; every
        // Challenge this method issues carries its own Business Network, so
        // compare against that, as the Tempo Zones check defaults to the
        // handler's config.
        let own_network = serde_json::Value::String(self.network_id.clone());
        let expected_network = detail(expected, "networkId").unwrap_or(&own_network);
        if detail(request, "networkId") != Some(expected_network) {
            return Err(VerificationError::invalid_challenge(
                "credential networkId does not match this route's requirements",
            ));
        }
        if detail(request, "metadata") != detail(expected, "metadata") {
            return Err(VerificationError::invalid_challenge(
                "credential metadata does not match this route's requirements",
            ));
        }
        Ok(())
    }

    fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        // Whether the caller still waits for the Receipt: cleared when this
        // future is dropped, so a success nobody receives isn't served.
        let waiting = Arc::new(AtomicBool::new(true));
        let verification =
            self.clone()
                .charge(credential.clone(), request.clone(), waiting.clone());
        async move {
            let _waiting = Waiting(waiting);
            // The charge runs to completion even when the caller stops
            // waiting for it (a client disconnect or a timeout drops this
            // future), as mppx's handler does: its reservation is then
            // released or its outcome recorded as for any request, never left
            // to lapse into a charge recovery would treat as this server's.
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => match runtime.spawn(verification).await {
                    Ok(result) => result,
                    Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                    Err(_) => Err(VerificationError::internal(
                        "Stripe charge verification was cancelled",
                    )),
                },
                Err(_) => verification.await,
            }
        }
    }
}

/// Clears its flag when dropped: the caller of `broadcast` stopped waiting.
struct Waiting(Arc<AtomicBool>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl ChargeMethod {
    /// Verifies a Credential by charging its shared payment token. A success
    /// is served only while `waiting` holds.
    async fn charge(
        self,
        credential: PaymentCredential,
        charge_request: ChargeRequest,
        waiting: Arc<AtomicBool>,
    ) -> Result<Receipt, VerificationError> {
        let this = self;
        {
            // Parse the SPT from the credential payload
            let payload: StripeCredentialPayload =
                serde_json::from_value(credential.payload.clone()).map_err(|e| {
                    VerificationError::new(format!(
                        "Invalid credential payload: missing or malformed spt: {e}"
                    ))
                })?;

            let challenge = &credential.challenge;

            // Note: expiry is already checked by Mpp::verify_hmac_and_expiry()
            // before this method is called.
            this.ensure_store()?;

            // A request-bound externalId must be echoed by the credential.
            // Rejected as an invalid challenge before Stripe is called, as in mppx.
            if let Some(expected) = charge_request.external_id.as_deref() {
                if payload.external_id.as_deref() != Some(expected) {
                    return Err(VerificationError::invalid_challenge(
                        "credential externalId does not match this route request",
                    ));
                }
            }

            // The amount is sent to Stripe as given and matched again as
            // atomic digits when a pending charge is read, so one that is not
            // digits is refused before Stripe is called.
            if Amount::parse_atomic(&charge_request.amount).is_err() {
                return Err(VerificationError::new(
                    "Stripe amount must be a non-negative integer.",
                ));
            }

            // Server-side Connect settlement, validated before Stripe is
            // called, as in mppx.
            let settlement = match &this.connect {
                Some(connect) => connect.resolve(&credential, &charge_request).await,
                None => None,
            };
            if let Some(settlement) = &settlement {
                Self::validate_connect_settlement(&charge_request.amount, settlement)?;
            }

            // Build metadata: analytics + user metadata from methodDetails
            let mut metadata = Self::build_analytics(&credential);
            let details: StripeMethodDetails = charge_request
                .method_details
                .as_ref()
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| VerificationError::new(format!("Invalid methodDetails: {e}")))?
                .unwrap_or_default();
            if let Some(user_meta) = details.metadata {
                metadata.extend(user_meta);
            }

            // The same Credential always sends the same idempotency key, so
            // sending it again after an unknown outcome gets Stripe's stored
            // result for the first request instead of a new charge.
            let idempotency_key = Self::idempotency_key(&challenge.id, &payload.spt);
            let key = charge_key(&challenge.id, &payload.spt);
            let stripe_account = settlement.as_ref().and_then(|s| s.stripe_account.clone());
            // The metadata can set another `mpp_sdk`: the reservation records
            // the one the create is sent with, so a retry after an unknown
            // outcome sends it too.
            let sdk = metadata.get("mpp_sdk").cloned();
            // This request's reservation and, once it succeeds, its claim.
            let claimant = random_owner()?;
            let reserved = this
                .reserve(
                    &key,
                    record_expiry(challenge.expires.as_deref()),
                    challenge.expires.as_deref(),
                    stripe_account.as_deref(),
                    sdk.as_deref(),
                    &claimant,
                )
                .await?;
            // This request's reservation, or none when recovering a charge an
            // earlier request left pending.
            let owner = reserved.reservation.as_ref().map(|r| r.owner.as_str());
            if owner.is_none() {
                // A retry must send the create's parameters unchanged for
                // Stripe to replay its result, so a recovered charge sends the
                // SDK identifier its record holds, the one its create was
                // first sent with.
                if let Some(sdk) = &reserved.sdk {
                    metadata.insert("mpp_sdk".to_owned(), sdk.clone());
                }
            }
            let sent_sdk = metadata.get("mpp_sdk").cloned();
            let mut attempt = Attempt {
                key: &key,
                expires: reserved.expires,
                challenge_expires: challenge.expires.as_deref(),
                // A fresh reservation records this request's account.
                stripe_account: reserved.stripe_account.as_deref(),
                sent_sdk: if owner.is_some() {
                    sdk.as_deref()
                } else {
                    reserved.sdk.as_deref()
                },
            };

            // Stripe keeps idempotency keys per account: on another account,
            // sending the charge again would make a new charge instead of
            // returning the first one's result. A pending charge stays pending
            // until its Credential is sent to the account it was first sent to.
            if owner.is_none()
                && reserved.payment_intent.is_none()
                && reserved.stripe_account != stripe_account
            {
                return Err(this
                    .unsettled(
                        StripeChargeError::new(
                            StripeChargeCode::OutcomeUnknown,
                            StripeErrorFields::default(),
                        ),
                        &attempt,
                    )
                    .await);
            }

            // A pending charge whose PaymentIntent is known is read from
            // Stripe directly, on the account recorded with it rather than the
            // one this request would charge.
            let pi = match &reserved.payment_intent {
                Some(id) => CreatedIntent {
                    id: id.clone(),
                    status: this
                        .read(&attempt, id, "processing", &charge_request)
                        .await?,
                    replayed: true,
                },
                None => {
                    let created = this
                        .create_payment_intent(
                            &payload.spt,
                            &charge_request.amount,
                            &charge_request.currency,
                            &idempotency_key,
                            &metadata,
                            settlement.as_ref(),
                        )
                        .await;
                    // Stripe compares a create's parameters with the first
                    // one's under its idempotency key and refuses a mismatch,
                    // so a create Stripe answered otherwise was sent with the
                    // SDK identifier Stripe holds: a record without one
                    // takes it.
                    if answered(&created) {
                        attempt.sent_sdk = sent_sdk.as_deref();
                    }
                    match created {
                        Ok(pi) => pi,
                        Err(failure) => {
                            return Err(this
                                .create_failed(
                                    failure,
                                    &attempt,
                                    &reserved,
                                    stripe_account.as_deref(),
                                )
                                .await)
                        }
                    }
                }
            };

            // Stripe's stored result for an earlier request that this server
            // did not leave pending: the Credential is being used again.
            if pi.replayed && owner.is_some() {
                this.release(&key, owner, None).await;
                return Err(VerificationError::credential_replayed(
                    "Payment has already been processed",
                ));
            }
            // When recovering, a replayed status that may still change is read
            // again from Stripe, since a replay keeps returning the first
            // response.
            let status = if pi.replayed
                && reserved.payment_intent.is_none()
                && pi.status != "succeeded"
                && !is_not_charged_status(&pi.status)
            {
                this.read(&attempt, &pi.id, &pi.status, &charge_request)
                    .await?
            } else {
                pi.status
            };
            if status == "requires_action" {
                this.release(&key, owner, attempt.stripe_account).await;
                return Err(VerificationError::payment_action_required(
                    "Stripe PaymentIntent requires action",
                ));
            }
            if status != "succeeded" {
                let error = status_error(&pi.id, &status);
                if error.outcome() == StripeChargeOutcome::Unknown {
                    return Err(this.unsettled(error, &attempt).await);
                }
                this.release(&key, owner, attempt.stripe_account).await;
                return Err(refusal(error));
            }
            this.claim(
                &attempt,
                &pi.id,
                reserved.reservation.as_ref(),
                &claimant,
                &waiting,
            )
            .await?;

            let receipt = Receipt::success(METHOD_NAME, &pi.id);
            Ok(match charge_request.external_id {
                Some(external_id) => receipt.with_external_id(external_id),
                None => receipt,
            })
        }
    }
}

/// The error for a PaymentIntent that did not succeed: unknown while it may
/// still charge.
fn status_error(id: &str, status: &str) -> StripeChargeError {
    StripeChargeError::new(
        if is_not_charged_status(status) {
            StripeChargeCode::PaymentFailed
        } else {
            StripeChargeCode::OutcomeUnknown
        },
        StripeErrorFields {
            payment_intent: Some(id.to_owned()),
            status: Some(status.to_owned()),
            ..Default::default()
        },
    )
}

/// The `error` object of a Stripe error body, when it has one.
fn error_object(body: &str) -> Option<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .map(|v| v["error"].clone())
        .filter(serde_json::Value::is_object)
}

/// Whether Stripe ran a create, or replayed the result of the first one with
/// its idempotency key: a success, a refusal it ran (a 400 or 402) or a 5xx
/// carrying Stripe's error body. Neither a rate limit, an authentication
/// error, a 5xx without Stripe's error (such as a proxy's 502) nor no answer
/// shows that it compared the create's parameters with the first one's.
fn answered(created: &Result<CreatedIntent, CreateFailure>) -> bool {
    match created {
        Ok(_) | Err(CreateFailure::ReplayedUnknown(_)) => true,
        Err(CreateFailure::Charge(error)) => {
            error.stripe.replayed
                || matches!(error.stripe.status_code, Some(200..=299 | 400 | 402))
                || (matches!(error.stripe.status_code, Some(500..=599))
                    && error.stripe.error_type.is_some())
        }
        Err(CreateFailure::InFlight | CreateFailure::Mismatch | CreateFailure::Other(_)) => false,
    }
}

/// The pending record of a charge whose outcome is unknown, as mppx's
/// `unsettled` writes it. A live record keeps its expiry, the Connect
/// account the charge was first sent to, its PaymentIntent and the SDK
/// identifier its create was sent with, which a retry must send unchanged;
/// one without an SDK identifier takes the one the attempt's create was sent
/// with, once known. A record lost meanwhile is rebuilt from the attempt, on
/// the account its PaymentIntent is on. A PaymentIntent this attempt saw is
/// recorded with the attempt's account, the one it is on, even when another
/// request's record holds another account.
fn pending(
    current: Option<&ChargeRecord>,
    attempt: &Attempt<'_>,
    payment_intent: Option<&str>,
) -> ChargeRecord {
    let (expires, mut stripe_account, sdk) = match current {
        Some(record) => (
            record.expires(),
            record.stripe_account(),
            record.sdk().or(attempt.sent_sdk),
        ),
        None => (attempt.expires, attempt.stripe_account, attempt.sent_sdk),
    };
    let payment_intent = match current {
        Some(ChargeRecord::Pending {
            payment_intent: Some(id),
            ..
        }) => Some(id.as_str()),
        _ => {
            if payment_intent.is_some() {
                stripe_account = attempt.stripe_account;
            }
            payment_intent
        }
    };
    ChargeRecord::Pending {
        expires,
        payment_intent: payment_intent.map(str::to_owned),
        sdk: sdk.map(str::to_owned),
        stripe_account: stripe_account.map(str::to_owned),
    }
}

/// Whether a refusal answering a resent Credential also settles the earlier
/// request's charge as not made, as mppx's `settles`: Stripe replayed the
/// earlier request's refusal, or ran this request (a 400 or 402), which it
/// would not do had the earlier request run with the same idempotency key.
/// Other refusals (such as a 429, or a 401 or 403 for the server's own keys)
/// say nothing about the earlier request.
///
/// See <https://docs.stripe.com/api/idempotent_requests>.
fn settles(error: &StripeChargeError) -> bool {
    error.outcome() == StripeChargeOutcome::NotCharged
        && (error.stripe.replayed || matches!(error.stripe.status_code, Some(400 | 402)))
}

/// The internal error for a charge whose outcome is unknown, as mppx's
/// `unknown`, with `Retry-After` when a retry after that many seconds can
/// still land before the Challenge expires and, when given, before the
/// charge's record does.
fn unknown(
    error: StripeChargeError,
    retry_after: Option<f64>,
    challenge_expires: Option<&str>,
    record_expires: Option<u64>,
) -> VerificationError {
    let deadline = challenge_expires
        .and_then(parse_expires_ms)
        .unwrap_or(u64::MAX)
        .min(record_expires.unwrap_or(u64::MAX));
    let verification = internal(error);
    match retry_after.map(|seconds| seconds.max(0.0)) {
        Some(seconds) if now_ms().saturating_add(seconds.ceil() as u64 * 1000) < deadline => {
            verification.with_retry_after(Duration::from_secs_f64(seconds))
        }
        _ => verification,
    }
}

/// The internal error for a charge Stripe may have made, caused by `error`,
/// so the client does not pay again.
fn internal(error: StripeChargeError) -> VerificationError {
    VerificationError::internal(error.code.reason()).with_source(error)
}

/// The 402 `verification-failed` error for a charge Stripe did not make,
/// with a fixed reason, so the client may pay another way.
fn refusal(error: StripeChargeError) -> VerificationError {
    VerificationError::new(error.code.reason()).with_source(error)
}

/// Store key of one Credential's charge, as mppx's `chargeKey`: its
/// Challenge and a SHA-256 digest of its shared payment token.
fn charge_key(challenge_id: &str, spt: &str) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(format!("{challenge_id}:{spt}").as_bytes());
    let mut key = String::from("mppx:stripe:charge:0x");
    for byte in digest {
        let _ = write!(key, "{byte:02x}");
    }
    key
}

/// When a charge record expires, as mppx's `recordExpiry`: a minute after
/// the Challenge does, but no later than 24 hours after the first request,
/// as long as Stripe keeps an idempotency key's result.
fn record_expiry(challenge_expires: Option<&str>) -> u64 {
    let window = now_ms().saturating_add(IDEMPOTENCY_WINDOW_MS);
    match challenge_expires.and_then(parse_expires_ms) {
        Some(expires) => expires.saturating_add(60_000).min(window),
        None => window,
    }
}

/// An RFC 3339 expiry in Unix milliseconds.
fn parse_expires_ms(expires: &str) -> Option<u64> {
    let at = time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
        .ok()?;
    u64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok()
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// A random owner for a reservation.
fn random_owner() -> Result<String, VerificationError> {
    use std::fmt::Write;
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| {
        VerificationError::internal("Failed to generate a Stripe charge reservation")
    })?;
    let mut owner = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(owner, "{byte:02x}");
    }
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bound_request(network: &str, metadata: serde_json::Value) -> ChargeRequest {
        ChargeRequest {
            amount: "100".into(),
            currency: "usd".into(),
            method_details: Some(serde_json::json!({
                "metadata": metadata,
                "networkId": network,
            })),
            ..Default::default()
        }
    }

    #[test]
    fn test_expected_request_binds_network_and_metadata() {
        let method =
            ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_memory_store();
        let expected = bound_request("internal", serde_json::json!({"route": "a"}));

        let same = bound_request("internal", serde_json::json!({"route": "a"}));
        assert!(method.validate_expected_request(&same, &expected).is_ok());

        let other_metadata = bound_request("internal", serde_json::json!({"route": "b"}));
        let err = method
            .validate_expected_request(&other_metadata, &expected)
            .unwrap_err();
        assert_eq!(
            err.code,
            Some(crate::protocol::traits::ErrorCode::InvalidChallenge)
        );

        let other_network = bound_request("other", serde_json::json!({"route": "a"}));
        assert!(method
            .validate_expected_request(&other_network, &expected)
            .is_err());

        let unbound = ChargeRequest {
            amount: "100".into(),
            currency: "usd".into(),
            ..Default::default()
        };
        // A Credential without a Business Network never matches: an unset
        // expected networkId defaults to this method's own.
        assert!(method
            .validate_expected_request(&unbound, &unbound)
            .is_err());
        assert!(method
            .validate_expected_request(&unbound, &expected)
            .is_err());
    }

    #[test]
    fn test_charge_method_name() {
        let method =
            ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_memory_store();
        assert_eq!(ChargeMethodTrait::method(&method), "stripe");
    }

    #[test]
    fn test_with_api_base() {
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base("http://localhost:9999");
        assert_eq!(method.api_base, "http://localhost:9999");
    }

    #[test]
    fn test_accessors() {
        let method = ChargeMethod::new(
            "sk_test",
            "my-network",
            vec!["card".into(), "us_bank_account".into()],
        )
        .with_memory_store();
        assert_eq!(method.network_id(), "my-network");
        assert_eq!(method.payment_method_types(), &["card", "us_bank_account"]);
    }

    #[tokio::test]
    async fn test_unreachable_api_is_an_internal_error() {
        use crate::error::PaymentError;

        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base("http://127.0.0.1:1");
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("100"))
                .await
                .unwrap_err();
        assert_eq!(err.to_problem_details(None).status, 500, "{err}");
    }

    #[tokio::test]
    async fn test_idempotency_conflict_is_invalid_challenge() {
        use crate::error::PaymentError;
        use axum::http::StatusCode;

        let cases = [
            (
                StatusCode::CONFLICT,
                false,
                serde_json::json!({ "error": { "code": "idempotency_key_in_use" } }),
                "already being processed",
            ),
            (
                StatusCode::PAYMENT_REQUIRED,
                true,
                serde_json::json!({}),
                "already been processed",
            ),
            (
                StatusCode::BAD_REQUEST,
                false,
                serde_json::json!({ "error": { "type": "idempotency_error" } }),
                "already being processed",
            ),
            (
                StatusCode::BAD_REQUEST,
                false,
                serde_json::json!({ "error": { "code": "idempotency_key_in_use" } }),
                "already being processed",
            ),
        ];
        for (status, replayed, body, detail) in cases {
            let app = axum::Router::new().route(
                "/v1/payment_intents",
                axum::routing::post(move || async move {
                    let mut headers = axum::http::HeaderMap::new();
                    if replayed {
                        headers.insert("idempotent-replayed", "true".parse().unwrap());
                    }
                    (status, headers, axum::Json(body))
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
                .with_memory_store()
                .with_api_base(url);
            let err = ChargeMethodTrait::broadcast(
                &method,
                &connect_credential(),
                &connect_request("100"),
            )
            .await
            .unwrap_err();
            let problem = err.to_problem_details(None);
            assert_eq!(problem.status, 402, "{status}: {err}");
            assert_eq!(
                problem.problem_type,
                format!("{}/invalid-challenge", crate::error::CORE_PROBLEM_TYPE_BASE),
                "{status}: {err}"
            );
            assert!(problem.detail.contains(detail), "{status}: {err}");
        }
    }

    #[tokio::test]
    async fn test_a_method_without_a_chosen_store_refuses_before_calling_stripe() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let app = axum::Router::new().route(
            "/v1/payment_intents",
            axum::routing::post(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let method =
            ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_api_base(url);
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("100"))
                .await
                .unwrap_err();
        assert_eq!(err.code, Some(crate::protocol::traits::ErrorCode::Internal));
        assert!(err.message.contains("No replay store"), "{}", err.message);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_charge_records_map_to_ledger_states() {
        use crate::store::ClaimState;

        let pending = ChargeRecord::Pending {
            expires: u64::MAX,
            payment_intent: None,
            sdk: None,
            stripe_account: None,
        };
        let served = ChargeRecord::Served {
            expires: u64::MAX,
            owner: None,
        };
        let reserved = ChargeRecord::Reserved {
            expires: u64::MAX,
            lease: u64::MAX,
            owner: "request".into(),
            sdk: None,
            stripe_account: None,
        };
        // A charge with an unknown outcome is the ledger's unknown state: kept,
        // never released, until it is recovered or expires.
        assert_eq!(LedgerRecord::state(&reserved), ClaimState::Pending);
        assert_eq!(LedgerRecord::state(&pending), ClaimState::Unknown);
        assert_eq!(LedgerRecord::state(&served), ClaimState::Committed);
    }

    #[tokio::test]
    async fn test_other_stripe_error_is_verification_failed() {
        use crate::error::PaymentError;

        let app = axum::Router::new().route(
            "/v1/payment_intents",
            axum::routing::post(|| async {
                (
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    axum::Json(serde_json::json!({
                        "error": { "type": "card_error", "message": "Your card was declined." }
                    })),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base(url);
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("100"))
                .await
                .unwrap_err();
        // A refusal carries a fixed detail; Stripe's fields stay in the source.
        assert!(
            !err.to_string().contains("Your card was declined."),
            "{err}"
        );
        let failure = std::error::Error::source(&err)
            .and_then(|source| source.downcast_ref::<StripeChargeError>())
            .expect("a Stripe charge failure");
        assert_eq!(failure.code, StripeChargeCode::CardDeclined);
        assert!(
            !err.to_problem_details(None)
                .problem_type
                .ends_with("/invalid-challenge"),
            "{err}"
        );
    }

    #[test]
    fn test_build_analytics_truncates_values() {
        let challenge = crate::protocol::core::ChallengeEcho {
            id: "i".repeat(501),
            realm: "test".into(),
            method: METHOD_NAME.into(),
            intent: "é".repeat(501).into(),
            request: Default::default(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::with_source(
            challenge,
            "s".repeat(501),
            StripeCredentialPayload {
                spt: "spt".into(),
                external_id: None,
            },
        );
        let metadata = ChargeMethod::build_analytics(&credential);
        assert_eq!(metadata["mpp_challenge_id"], "i".repeat(500));
        assert_eq!(metadata["mpp_intent"], "é".repeat(500));
    }

    #[test]
    fn test_build_analytics_standardizes_metadata() {
        let challenge = crate::protocol::core::ChallengeEcho {
            id: "challenge-id".into(),
            realm: "api.example.com".into(),
            method: METHOD_NAME.into(),
            intent: "charge".into(),
            request: Default::default(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::with_source(
            challenge,
            "did:pkh:eip155:4217:0x0000000000000000000000000000000000000001",
            StripeCredentialPayload {
                spt: "spt".into(),
                external_id: None,
            },
        );
        let metadata = ChargeMethod::build_analytics(&credential);
        assert_eq!(metadata["machine_payment"], "true");
        assert_eq!(
            metadata["mpp_sdk"],
            format!("mpp-rs/{}", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(metadata["mpp_challenge_id"], "challenge-id");
        assert_eq!(metadata["mpp_intent"], "charge");
        assert!(!metadata.contains_key("mpp_server_id"));
        assert!(!metadata.contains_key("mpp_client_id"));
    }

    #[test]
    fn test_build_analytics_omits_obsolete_mpp_metadata() {
        let challenge = crate::protocol::core::ChallengeEcho {
            id: "challenge-id".into(),
            realm: "api.example.com".into(),
            method: METHOD_NAME.into(),
            intent: "charge".into(),
            request: Default::default(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::new(
            challenge,
            StripeCredentialPayload {
                spt: "spt".into(),
                external_id: None,
            },
        );
        let metadata = ChargeMethod::build_analytics(&credential);
        assert_eq!(metadata["mpp_challenge_id"], "challenge-id");
        assert!(!metadata.contains_key("mpp_is_mpp"));
        assert!(!metadata.contains_key("mpp_version"));
    }

    fn connect_credential() -> PaymentCredential {
        let challenge = crate::protocol::core::ChallengeEcho {
            id: "challenge-id".into(),
            realm: "api.example.com".into(),
            method: METHOD_NAME.into(),
            intent: "charge".into(),
            request: Default::default(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        PaymentCredential::new(
            challenge,
            StripeCredentialPayload {
                spt: "spt_connect".into(),
                external_id: None,
            },
        )
    }

    fn connect_request(amount: &str) -> ChargeRequest {
        ChargeRequest {
            amount: amount.into(),
            currency: "usd".into(),
            ..Default::default()
        }
    }

    fn full_settlement() -> ConnectSettlement {
        ConnectSettlement {
            stripe_account: Some("acct_platform".into()),
            application_fee_amount: Some(100),
            on_behalf_of: Some("acct_merchant".into()),
            transfer_data: Some(super::super::TransferData {
                destination: "acct_destination".into(),
                amount: Some(800),
            }),
            transfer_group: Some("order_42".into()),
        }
    }

    #[test]
    fn test_connect_settlement_accepts_amounts_up_to_the_payment() {
        let settlement = ConnectSettlement {
            application_fee_amount: Some(1000),
            transfer_data: Some(super::super::TransferData {
                destination: "acct_destination".into(),
                amount: Some(1000),
            }),
            ..Default::default()
        };
        ChargeMethod::validate_connect_settlement("1000", &settlement).unwrap();
        ChargeMethod::validate_connect_settlement("1000", &full_settlement()).unwrap();
        ChargeMethod::validate_connect_settlement("0", &ConnectSettlement::default()).unwrap();
    }

    #[test]
    fn test_connect_settlement_rejections() {
        let cases = [
            (
                "1000",
                ConnectSettlement {
                    application_fee_amount: Some(1001),
                    ..Default::default()
                },
                "Stripe Connect applicationFeeAmount must be less than or equal to the PaymentIntent amount.",
            ),
            (
                "1000",
                ConnectSettlement {
                    transfer_data: Some(super::super::TransferData {
                        destination: "acct_destination".into(),
                        amount: Some(1001),
                    }),
                    ..Default::default()
                },
                "Stripe Connect transferData.amount must be less than or equal to the PaymentIntent amount.",
            ),
            (
                "1000",
                ConnectSettlement {
                    transfer_data: Some(super::super::TransferData::default()),
                    ..Default::default()
                },
                "Stripe Connect transferData.destination must be non-empty.",
            ),
            (
                "1000",
                ConnectSettlement {
                    stripe_account: Some(String::new()),
                    ..Default::default()
                },
                "Stripe Connect stripeAccount must be non-empty.",
            ),
            (
                "1000",
                ConnectSettlement {
                    on_behalf_of: Some(String::new()),
                    ..Default::default()
                },
                "Stripe Connect onBehalfOf must be non-empty.",
            ),
            (
                "1000",
                ConnectSettlement {
                    stripe_account: Some("acct_platform\n".into()),
                    ..Default::default()
                },
                "Stripe Connect stripeAccount must be a valid header value.",
            ),
            (
                "10.5",
                ConnectSettlement::default(),
                "Stripe amount must be a non-negative integer.",
            ),
            (
                "-1",
                ConnectSettlement::default(),
                "Stripe amount must be a non-negative integer.",
            ),
        ];
        for (amount, settlement, message) in cases {
            let err = ChargeMethod::validate_connect_settlement(amount, &settlement).unwrap_err();
            assert!(err.to_string().contains(message), "{err}");
        }
    }

    #[test]
    fn test_connect_settlement_uses_mppx_field_names() {
        let settlement = serde_json::to_value(full_settlement()).unwrap();
        assert_eq!(
            settlement,
            serde_json::json!({
                "stripeAccount": "acct_platform",
                "applicationFeeAmount": 100,
                "onBehalfOf": "acct_merchant",
                "transferData": { "destination": "acct_destination", "amount": 800 },
                "transferGroup": "order_42",
            })
        );
    }

    #[tokio::test]
    async fn test_invalid_connect_settlement_rejected_before_stripe() {
        // An unreachable API base would fail with a 500; the Connect check
        // must reject first.
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base("http://127.0.0.1:1")
            .with_connect(ConnectSettlement {
                application_fee_amount: Some(1001),
                ..Default::default()
            });
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("1000"))
                .await
                .unwrap_err();
        assert!(
            err.to_string().contains(
                "Stripe Connect applicationFeeAmount must be less than or equal to the PaymentIntent amount."
            ),
            "{err}"
        );
    }

    async fn start_connect_mock() -> (
        String,
        std::sync::Arc<std::sync::Mutex<Option<(Option<String>, HashMap<String, String>)>>>,
    ) {
        use axum::extract::{Form, State};
        use axum::http::HeaderMap;

        type Seen =
            std::sync::Arc<std::sync::Mutex<Option<(Option<String>, HashMap<String, String>)>>>;
        let seen: Seen = Default::default();
        let app = axum::Router::new()
            .route(
                "/v1/payment_intents",
                axum::routing::post(
                    |State(seen): State<Seen>,
                     headers: HeaderMap,
                     Form(params): Form<HashMap<String, String>>| async move {
                        let account = headers
                            .get("Stripe-Account")
                            .map(|v| v.to_str().unwrap().to_string());
                        *seen.lock().unwrap() = Some((account, params));
                        axum::Json(serde_json::json!({ "id": "pi_connect", "status": "succeeded" }))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn test_connect_settlement_applied_to_payment_intent() {
        let (url, seen) = start_connect_mock().await;
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base(url)
            .with_connect(full_settlement());
        let receipt =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("1000"))
                .await
                .unwrap();
        assert_eq!(receipt.reference, "pi_connect");

        let (account, params) = seen.lock().unwrap().take().unwrap();
        assert_eq!(account.as_deref(), Some("acct_platform"));
        for (key, value) in [
            ("amount", "1000"),
            ("application_fee_amount", "100"),
            ("on_behalf_of", "acct_merchant"),
            ("transfer_data[destination]", "acct_destination"),
            ("transfer_data[amount]", "800"),
            ("transfer_group", "order_42"),
        ] {
            assert_eq!(params.get(key).map(String::as_str), Some(value), "{key}");
        }
    }

    #[tokio::test]
    async fn test_connect_resolver_sees_the_request() {
        let (url, seen) = start_connect_mock().await;
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base(url.clone())
            .with_connect_resolver(|credential, request| {
                assert_eq!(credential.challenge.id, "challenge-id");
                let settlement = (request.amount == "1000").then(|| ConnectSettlement {
                    transfer_data: Some(super::super::TransferData {
                        destination: "acct_destination".into(),
                        amount: None,
                    }),
                    ..Default::default()
                });
                async move { settlement }
            });
        ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("1000"))
            .await
            .unwrap();
        let (account, params) = seen.lock().unwrap().take().unwrap();
        assert_eq!(account, None);
        assert_eq!(
            params.get("transfer_data[destination]").map(String::as_str),
            Some("acct_destination")
        );
        assert!(!params.contains_key("transfer_data[amount]"));
        assert!(!params.contains_key("application_fee_amount"));

        // A resolver returning None creates a plain PaymentIntent. Another
        // token makes it another Credential, since one Credential pays once.
        let mut other = connect_credential();
        other.payload["spt"] = "spt_other".into();
        ChargeMethodTrait::broadcast(&method, &other, &connect_request("500"))
            .await
            .unwrap();
        let (_, params) = seen.lock().unwrap().take().unwrap();
        assert!(params.keys().all(|key| !key.starts_with("transfer_")));
    }

    /// A mock Stripe API answering every PaymentIntent create with `status`
    /// and `body`, and a `request-id` header.
    async fn start_answering_mock(status: u16, body: serde_json::Value) -> String {
        let app = axum::Router::new().route(
            "/v1/payment_intents",
            axum::routing::post(move || {
                let body = body.clone();
                async move {
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        [("request-id", "req_123")],
                        axum::Json(body),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    /// Verifies a Credential against a mock answering with `status` and
    /// `body`, returning the error and its Stripe failure.
    async fn charge_failure_from(
        status: u16,
        body: serde_json::Value,
    ) -> (VerificationError, Option<StripeChargeError>) {
        let url = start_answering_mock(status, body).await;
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base(url);
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("1000"))
                .await
                .unwrap_err();
        let failure = std::error::Error::source(&err)
            .and_then(|source| source.downcast_ref::<StripeChargeError>())
            .cloned();
        (err, failure)
    }

    fn stripe_error(
        error_type: &str,
        code: &str,
        param: Option<&str>,
        decline_code: Option<&str>,
    ) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "type": error_type,
                "code": code,
                "param": param,
                "decline_code": decline_code,
                "message": "Stripe secret message",
            }
        })
    }

    #[tokio::test]
    async fn test_stripe_refusals_are_payer_safe_verification_failures() {
        use crate::error::PaymentError;

        for (status, body, code, detail) in [
            (
                402,
                stripe_error("card_error", "card_declined", None, Some("stolen_card")),
                StripeChargeCode::CardDeclined,
                "Payment verification failed: Stripe declined the payment method.",
            ),
            (
                400,
                stripe_error("invalid_request_error", "amount_too_small", Some("amount"), None),
                StripeChargeCode::AmountTooSmall,
                "Payment verification failed: the amount is below the Stripe minimum for this payment method.",
            ),
            (
                400,
                stripe_error(
                    "invalid_request_error",
                    "resource_missing",
                    Some("shared_payment_granted_token"),
                    None,
                ),
                StripeChargeCode::TokenRejected,
                "Payment verification failed: Stripe rejected the shared payment token.",
            ),
            (
                400,
                stripe_error("invalid_request_error", "parameter_invalid", Some("currency"), None),
                StripeChargeCode::RequestRejected,
                "Payment verification failed: Stripe rejected the payment request.",
            ),
            (
                429,
                stripe_error("invalid_request_error", "rate_limit", None, None),
                StripeChargeCode::RequestRejected,
                "Payment verification failed: Stripe rejected the payment request.",
            ),
        ] {
            let (err, failure) = charge_failure_from(status, body).await;
            let failure = failure.expect("a Stripe charge failure");
            assert_eq!(failure.code, code);
            assert_eq!(failure.outcome(), StripeChargeOutcome::NotCharged);
            assert_eq!(failure.stripe.status_code, Some(status));
            assert_eq!(failure.stripe.request_id.as_deref(), Some("req_123"));
            let problem = err.to_problem_details(None);
            assert_eq!(problem.status, 402);
            assert!(problem.problem_type.ends_with("/verification-failed"));
            assert_eq!(problem.detail, detail);
            let json = serde_json::to_string(&problem).unwrap();
            assert!(!json.contains("Stripe secret message"), "{json}");
            assert!(!json.contains("stolen_card"), "{json}");
        }
        let (_, failure) = charge_failure_from(
            402,
            stripe_error("card_error", "card_declined", None, Some("stolen_card")),
        )
        .await;
        assert_eq!(
            failure.unwrap().stripe.decline_code.as_deref(),
            Some("stolen_card")
        );
    }

    #[tokio::test]
    async fn test_stripe_server_errors_are_unknown_outcomes() {
        use crate::error::PaymentError;

        for (status, body) in [
            (500, stripe_error("api_error", "", None, None)),
            (503, serde_json::json!("unavailable")),
            (400, serde_json::json!({ "unexpected": true })),
            // A server error never asks for a new payment, even with an
            // idempotency marker.
            (
                500,
                stripe_error("idempotency_error", "idempotency_key_in_use", None, None),
            ),
        ] {
            let (err, failure) = charge_failure_from(status, body).await;
            let failure = failure.expect("a Stripe charge failure");
            assert_eq!(failure.code, StripeChargeCode::OutcomeUnknown, "{status}");
            assert_eq!(failure.outcome(), StripeChargeOutcome::Unknown);
            assert_eq!(err.to_problem_details(None).status, 500, "{status}");
        }
    }

    #[tokio::test]
    async fn test_stripe_idempotency_conflict_is_a_replay() {
        let (err, failure) = charge_failure_from(
            409,
            stripe_error("idempotency_error", "idempotency_key_in_use", None, None),
        )
        .await;
        assert!(failure.is_none());
        assert_eq!(
            err.code,
            Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
        );
    }

    #[tokio::test]
    async fn test_payment_intent_statuses() {
        use crate::error::PaymentError;

        for (status, code, http) in [
            (
                "requires_payment_method",
                StripeChargeCode::PaymentFailed,
                402,
            ),
            (
                "requires_confirmation",
                StripeChargeCode::PaymentFailed,
                402,
            ),
            ("canceled", StripeChargeCode::PaymentFailed, 402),
            ("processing", StripeChargeCode::OutcomeUnknown, 500),
            ("requires_capture", StripeChargeCode::OutcomeUnknown, 500),
            ("something_new", StripeChargeCode::OutcomeUnknown, 500),
        ] {
            let (err, failure) =
                charge_failure_from(200, serde_json::json!({ "id": "pi_1", "status": status }))
                    .await;
            let failure = failure.expect("a Stripe charge failure");
            assert_eq!(failure.code, code, "{status}");
            assert_eq!(failure.stripe.payment_intent.as_deref(), Some("pi_1"));
            assert_eq!(failure.stripe.status.as_deref(), Some(status));
            assert_eq!(err.to_problem_details(None).status, http, "{status}");
        }
    }

    #[tokio::test]
    async fn test_unreachable_api_is_an_unknown_outcome() {
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_memory_store()
            .with_api_base("http://127.0.0.1:1");
        let err =
            ChargeMethodTrait::broadcast(&method, &connect_credential(), &connect_request("100"))
                .await
                .unwrap_err();
        let failure = std::error::Error::source(&err)
            .and_then(|source| source.downcast_ref::<StripeChargeError>())
            .expect("a Stripe charge failure");
        assert_eq!(failure.code, StripeChargeCode::OutcomeUnknown);
        assert_eq!(failure.stripe.status_code, None);
    }

    #[test]
    fn test_idempotency_key_uses_mpp_prefix() {
        assert_eq!(
            ChargeMethod::idempotency_key("challenge-id", "spt_test"),
            "mpp_challenge-id_spt_test"
        );
    }

    /// Charges whose outcome is unknown, recovered when the same Credential
    /// is sent again, as mppx's `stripe.charge unknown outcomes` tests.
    mod recovery {
        use super::*;
        use crate::error::PaymentError;
        use crate::store::{PutOptions, Store, StoreError};
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;

        /// One answer of the mock Stripe API.
        #[derive(Clone)]
        struct Answer {
            status: u16,
            replayed: bool,
            body: serde_json::Value,
            /// How long the mock waits before it answers.
            delay: Duration,
        }

        impl Answer {
            fn delayed(self, delay: Duration) -> Self {
                Self { delay, ..self }
            }
        }

        fn intent(status: &str, replayed: bool) -> Answer {
            Answer {
                status: 200,
                replayed,
                body: serde_json::json!({
                    "amount": 1000,
                    "currency": "usd",
                    "id": "pi_1",
                    "status": status,
                }),
                delay: Duration::ZERO,
            }
        }

        fn failure(status: u16, replayed: bool, body: serde_json::Value) -> Answer {
            Answer {
                status,
                replayed,
                body,
                delay: Duration::ZERO,
            }
        }

        /// A request the mock received.
        #[derive(Debug, Clone)]
        struct Seen {
            path: String,
            idempotency_key: Option<String>,
            account: Option<String>,
            params: HashMap<String, String>,
        }

        /// A mock Stripe API answering PaymentIntent creates and retrieves
        /// from queues; the last answer of a queue repeats.
        #[derive(Clone, Default)]
        struct Mock {
            creates: Arc<Mutex<VecDeque<Answer>>>,
            retrieves: Arc<Mutex<VecDeque<Answer>>>,
            seen: Arc<Mutex<Vec<Seen>>>,
        }

        impl Mock {
            fn creates(self, answers: impl IntoIterator<Item = Answer>) -> Self {
                self.creates.lock().unwrap().extend(answers);
                self
            }

            fn retrieves(self, answers: impl IntoIterator<Item = Answer>) -> Self {
                self.retrieves.lock().unwrap().extend(answers);
                self
            }

            fn seen(&self) -> Vec<Seen> {
                self.seen.lock().unwrap().clone()
            }

            fn creates_seen(&self) -> Vec<Seen> {
                self.seen()
                    .into_iter()
                    .filter(|seen| seen.path == "/v1/payment_intents")
                    .collect()
            }

            fn retrieves_seen(&self) -> Vec<Seen> {
                self.seen()
                    .into_iter()
                    .filter(|seen| seen.path != "/v1/payment_intents")
                    .collect()
            }

            async fn start(&self) -> String {
                use axum::extract::{Form, Request, State};
                use axum::http::HeaderMap;
                use axum::response::IntoResponse;

                fn next(queue: &Mutex<VecDeque<Answer>>) -> Answer {
                    let mut queue = queue.lock().unwrap();
                    if queue.len() > 1 {
                        queue.pop_front().unwrap()
                    } else {
                        queue.front().cloned().expect("an answer")
                    }
                }
                fn respond(answer: Answer) -> axum::response::Response {
                    let mut headers = HeaderMap::new();
                    headers.insert("request-id", "req_1".parse().unwrap());
                    if answer.replayed {
                        headers.insert("idempotent-replayed", "true".parse().unwrap());
                    }
                    (
                        axum::http::StatusCode::from_u16(answer.status).unwrap(),
                        headers,
                        axum::Json(answer.body),
                    )
                        .into_response()
                }
                fn seen(
                    path: String,
                    headers: &HeaderMap,
                    params: HashMap<String, String>,
                ) -> Seen {
                    let header = |name: &str| {
                        headers
                            .get(name)
                            .map(|value| value.to_str().unwrap().to_owned())
                    };
                    Seen {
                        path,
                        idempotency_key: header("Idempotency-Key"),
                        account: header("Stripe-Account"),
                        params,
                    }
                }

                let app = axum::Router::new()
                    .route(
                        "/v1/payment_intents",
                        axum::routing::post(
                            |State(mock): State<Mock>,
                             headers: HeaderMap,
                             Form(params): Form<HashMap<String, String>>| async move {
                                mock.seen.lock().unwrap().push(seen(
                                    "/v1/payment_intents".into(),
                                    &headers,
                                    params,
                                ));
                                let answer = next(&mock.creates);
                                tokio::time::sleep(answer.delay).await;
                                respond(answer)
                            },
                        ),
                    )
                    .route(
                        "/v1/payment_intents/{id}",
                        axum::routing::get(|State(mock): State<Mock>, request: Request| async move {
                            let path = request.uri().path().to_owned();
                            mock.seen.lock().unwrap().push(seen(
                                path,
                                request.headers(),
                                HashMap::new(),
                            ));
                            respond(next(&mock.retrieves))
                        }),
                    )
                    .with_state(self.clone());
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                url
            }
        }

        /// What the store does with one update.
        #[derive(Clone, Copy)]
        enum Fault {
            /// Fails it without writing.
            Fail,
            /// Writes it, then reports an error.
            LoseAck,
            /// Loses the key, then runs it.
            Lose,
            /// Writes it, then answers this much later.
            Slow(Duration),
        }

        /// A memory store that can be told to fail its updates, or one of
        /// them by its number (from 1), and records the TTL of each put.
        #[derive(Default)]
        struct TestStore {
            inner: MemoryStore,
            fail_updates: AtomicBool,
            updates: std::sync::atomic::AtomicUsize,
            fault: Mutex<Option<(usize, Fault)>>,
            puts: Mutex<Vec<(String, Option<Duration>)>>,
            /// Makes each put wait forever.
            stall_puts: AtomicBool,
        }

        impl TestStore {
            fn with_fault(update: usize, fault: Fault) -> Self {
                Self {
                    fault: Mutex::new(Some((update, fault))),
                    ..Self::default()
                }
            }
        }

        impl Store for TestStore {
            fn get(
                &self,
                key: &str,
            ) -> Pin<
                Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>,
            > {
                self.inner.get(key)
            }

            fn put(
                &self,
                key: &str,
                value: serde_json::Value,
                options: PutOptions,
            ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
                self.puts
                    .lock()
                    .unwrap()
                    .push((key.to_owned(), options.ttl));
                if self.stall_puts.load(Ordering::SeqCst) {
                    return Box::pin(std::future::pending());
                }
                self.inner.put(key, value, options)
            }

            fn delete(
                &self,
                key: &str,
            ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
                self.inner.delete(key)
            }
        }

        impl AtomicStore for TestStore {
            fn update_raw<'a>(
                &'a self,
                key: &'a str,
                f: &'a mut crate::store::UpdateFn<'a>,
            ) -> crate::store::BoxFuture<'a, Result<(), StoreError>> {
                if self.fail_updates.load(Ordering::SeqCst) {
                    return Box::pin(async { Err(StoreError::Internal("unavailable".into())) });
                }
                let number = self.updates.fetch_add(1, Ordering::SeqCst) + 1;
                let fault = match *self.fault.lock().unwrap() {
                    Some((at, fault)) if at == number => Some(fault),
                    _ => None,
                };
                Box::pin(async move {
                    match fault {
                        None => self.inner.update_raw(key, f).await,
                        Some(Fault::Fail) => Err(StoreError::Internal("unavailable".into())),
                        Some(Fault::LoseAck) => {
                            self.inner.update_raw(key, f).await?;
                            Err(StoreError::Internal("acknowledgment lost".into()))
                        }
                        Some(Fault::Lose) => {
                            self.inner.delete(key).await?;
                            self.inner.update_raw(key, f).await
                        }
                        Some(Fault::Slow(delay)) => {
                            self.inner.update_raw(key, f).await?;
                            tokio::time::sleep(delay).await;
                            Ok(())
                        }
                    }
                })
            }
        }

        fn credential(spt: &str, expires: Option<String>) -> PaymentCredential {
            let challenge = crate::protocol::core::ChallengeEcho {
                id: "challenge-recover".into(),
                realm: "api.example.com".into(),
                method: METHOD_NAME.into(),
                intent: "charge".into(),
                request: Default::default(),
                expires,
                description: None,
                digest: None,
                opaque: None,
                header: None,
            };
            PaymentCredential::new(
                challenge,
                StripeCredentialPayload {
                    spt: spt.into(),
                    external_id: None,
                },
            )
        }

        fn request() -> ChargeRequest {
            connect_request("1000")
        }

        fn method(url: &str, store: &Arc<TestStore>) -> ChargeMethod {
            ChargeMethod::new("sk_test", "internal", vec!["card".into()])
                .with_memory_store()
                .with_api_base(url)
                .with_store(store.clone())
        }

        /// A method whose Stripe API never answers.
        fn unreachable(store: &Arc<TestStore>) -> ChargeMethod {
            method("http://127.0.0.1:1", store)
        }

        async fn verify(
            method: &ChargeMethod,
            credential: &PaymentCredential,
        ) -> Result<Receipt, VerificationError> {
            ChargeMethodTrait::broadcast(method, credential, &request()).await
        }

        /// The status and `Retry-After` a failed verification answers with.
        fn answer(err: &VerificationError) -> (u16, Option<u64>) {
            let problem = err.to_problem_details(None);
            (problem.status, problem.retry_after)
        }

        fn is_replay(err: &VerificationError) -> bool {
            let problem = err.to_problem_details(None);
            problem.status == 402
                && problem.problem_type.ends_with("/invalid-challenge")
                && problem.detail.contains("already")
        }

        async fn record(store: &TestStore, spt: &str) -> Option<serde_json::Value> {
            store
                .get(&charge_key("challenge-recover", spt))
                .await
                .unwrap()
        }

        fn card_declined() -> serde_json::Value {
            serde_json::json!({ "error": { "type": "card_error", "code": "card_declined" } })
        }

        #[tokio::test]
        async fn no_response_answers_500_with_retry_after_then_the_same_credential_recovers() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            let err = verify(&unreachable(&store), &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:pending"
            );

            let mock = Mock::default().creates([intent("succeeded", true)]);
            let recovering = method(&mock.start().await, &store);
            let receipt = verify(&recovering, &credential).await.unwrap();
            assert_eq!(receipt.reference, "pi_1");
            assert_eq!(
                mock.creates_seen()[0].idempotency_key.as_deref(),
                Some("mpp_challenge-recover_spt_1")
            );

            // A third copy is a replay, refused before Stripe is called.
            let err = verify(&recovering, &credential).await.unwrap_err();
            assert!(is_replay(&err), "{err}");
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn a_stripe_5xx_then_a_replayed_success_recovers_once() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([
                failure(
                    500,
                    false,
                    serde_json::json!({ "error": { "type": "api_error" } }),
                ),
                intent("succeeded", true),
            ]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert!(is_replay(&verify(&method, &credential).await.unwrap_err()));
            let keys: Vec<_> = mock
                .creates_seen()
                .into_iter()
                .map(|seen| seen.idempotency_key)
                .collect();
            assert_eq!(keys.len(), 2);
            assert_eq!(keys[0], keys[1]);
        }

        #[tokio::test]
        async fn keeps_a_processing_payment_intent_unknown_until_it_succeeds() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("processing", false)])
                .retrieves([intent("processing", false), intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);

            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["paymentIntent"],
                "pi_1"
            );
            // The pending PaymentIntent is read, not created again.
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert_eq!(mock.creates_seen().len(), 1);
            let retrieves = mock.retrieves_seen();
            assert_eq!(retrieves.len(), 2);
            assert_eq!(retrieves[0].path, "/v1/payment_intents/pi_1");
            assert!(is_replay(&verify(&method, &credential).await.unwrap_err()));
        }

        #[tokio::test]
        async fn keeps_a_charge_pending_when_its_payment_intent_cannot_be_read() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("processing", false)])
                .retrieves([
                    failure(500, false, serde_json::json!({})),
                    intent("succeeded", false),
                ]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            verify(&method, &credential).await.unwrap_err();
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:pending"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
        }

        #[tokio::test]
        async fn reads_a_replayed_processing_payment_intent_again() {
            let store = Arc::new(TestStore::default());
            verify(&unreachable(&store), &credential("spt_1", None))
                .await
                .unwrap_err();
            let mock = Mock::default()
                .creates([intent("processing", true)])
                .retrieves([intent("succeeded", false)]);
            let receipt = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap();
            assert_eq!(receipt.reference, "pi_1");
            assert_eq!(mock.retrieves_seen().len(), 1);
        }

        #[tokio::test]
        async fn answers_a_replayed_stripe_5xx_as_unknown_without_retry_after() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([failure(
                500,
                true,
                serde_json::json!({ "error": { "type": "api_error" } }),
            )]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert_eq!(answer(&err), (500, None), "{err}");
            let failure = std::error::Error::source(&err)
                .and_then(|source| source.downcast_ref::<StripeChargeError>())
                .expect("a Stripe charge failure");
            assert_eq!(failure.code, StripeChargeCode::OutcomeUnknown);
            assert_eq!(failure.stripe.request_id.as_deref(), Some("req_1"));
            // Its own reservation is dropped: Stripe holds the answer.
            assert_eq!(record(&store, "spt_1").await, None);
        }

        #[tokio::test]
        async fn rejects_a_replay_this_server_never_answered_as_unknown() {
            for answer in [
                intent("succeeded", true),
                failure(402, true, card_declined()),
            ] {
                let store = Arc::new(TestStore::default());
                let mock = Mock::default().creates([answer]);
                let err = verify(
                    &method(&mock.start().await, &store),
                    &credential("spt_1", None),
                )
                .await
                .unwrap_err();
                assert!(is_replay(&err), "{err}");
                assert_eq!(record(&store, "spt_1").await, None);
            }
        }

        #[tokio::test]
        async fn a_fresh_success_after_an_unknown_outcome_is_served_once() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&store), &credential).await.unwrap_err();
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert!(is_replay(&verify(&method, &credential).await.unwrap_err()));
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn refuses_a_copy_while_its_charge_is_in_flight_without_calling_stripe() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let reserved = ChargeRecord::Reserved {
                expires: now_ms() + 60_000,
                lease: now_ms() + 60_000,
                owner: "other".into(),
                sdk: None,
                stripe_account: None,
            };
            store
                .put(&key, reserved.to_value(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("already being processed"), "{err}");
            assert!(mock.seen().is_empty());
        }

        #[tokio::test]
        async fn keeps_a_pending_charge_when_a_retry_is_refused_for_its_own_reasons() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&store), &credential).await.unwrap_err();
            let mock = Mock::default().creates([
                failure(
                    429,
                    false,
                    serde_json::json!({ "error": { "type": "invalid_request_error", "code": "rate_limit" } }),
                ),
                intent("succeeded", true),
            ]);
            let method = method(&mock.start().await, &store);
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
        }

        #[tokio::test]
        async fn answers_a_resend_with_mismatched_parameters_without_retry_after() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&store), &credential).await.unwrap_err();
            // Stripe refuses a resend whose parameters differ from the first
            // create's, and would refuse every retry the same way.
            let mock = Mock::default().creates([
                failure(
                    400,
                    false,
                    serde_json::json!({ "error": { "type": "idempotency_error" } }),
                ),
                intent("succeeded", true),
            ]);
            let method = method(&mock.start().await, &store);
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, None), "{err}");
            // The charge stays pending, so a resend Stripe replays recovers it.
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:pending"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
        }

        #[tokio::test]
        async fn drops_the_record_of_a_charge_stripe_refused() {
            // A fresh refusal releases this request's reservation, and a
            // replayed refusal of a pending charge settles it.
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([failure(402, false, card_declined())]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert_eq!(answer(&err), (402, None));
            assert_eq!(record(&store, "spt_1").await, None);

            verify(&unreachable(&store), &credential("spt_2", None))
                .await
                .unwrap_err();
            let mock = Mock::default().creates([failure(402, true, card_declined())]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_2", None),
            )
            .await
            .unwrap_err();
            let problem = err.to_problem_details(None);
            assert_eq!(problem.status, 402);
            assert!(
                problem.problem_type.ends_with("/verification-failed"),
                "{err}"
            );
            assert_eq!(record(&store, "spt_2").await, None);
        }

        #[tokio::test]
        async fn reads_a_pending_payment_intent_on_the_connect_account_it_was_created_on() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("processing", false)])
                .retrieves([intent("succeeded", false)]);
            let url = mock.start().await;
            let on_account = |account: &str| {
                method(&url, &store).with_connect(ConnectSettlement {
                    stripe_account: Some(account.into()),
                    ..Default::default()
                })
            };
            let credential = credential("spt_1", None);
            verify(&on_account("acct_a"), &credential)
                .await
                .unwrap_err();
            // Routing moved to another account: the PaymentIntent is still
            // read where it was created.
            verify(&on_account("acct_b"), &credential).await.unwrap();
            assert_eq!(mock.retrieves_seen()[0].account.as_deref(), Some("acct_a"));
        }

        #[tokio::test]
        async fn does_not_send_a_pending_charge_to_another_connect_account() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            let unreachable = unreachable(&store).with_connect(ConnectSettlement {
                stripe_account: Some("acct_a".into()),
                ..Default::default()
            });
            verify(&unreachable, &credential).await.unwrap_err();
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["stripeAccount"],
                "acct_a"
            );
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let elsewhere = method(&mock.start().await, &store).with_connect(ConnectSettlement {
                stripe_account: Some("acct_b".into()),
                ..Default::default()
            });
            let err = verify(&elsewhere, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert!(mock.seen().is_empty());
        }

        #[tokio::test]
        async fn omits_retry_after_when_the_challenge_expires_before_the_retry_lands() {
            let store = Arc::new(TestStore::default());
            let err = verify(
                &unreachable(&store),
                &credential("spt_1", Some(crate::expires::seconds(1))),
            )
            .await
            .unwrap_err();
            assert_eq!(answer(&err), (500, None), "{err}");
        }

        #[tokio::test]
        async fn a_replayed_success_on_an_instance_with_its_own_store_is_a_replay() {
            let shared = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&shared), &credential)
                .await
                .unwrap_err();
            let mock = Mock::default().creates([intent("succeeded", true)]);
            let own = Arc::new(TestStore::default());
            let err = verify(&method(&mock.start().await, &own), &credential)
                .await
                .unwrap_err();
            assert!(is_replay(&err), "{err}");
        }

        #[tokio::test]
        async fn gives_a_served_record_an_expiry_the_store_can_reclaim() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([intent("succeeded", false)]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap();
            // The expiry is written after the Receipt is returned.
            for _ in 0..50 {
                if !store.puts.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let puts = store.puts.lock().unwrap().clone();
            assert_eq!(puts.len(), 1);
            assert_eq!(puts[0].0, charge_key("challenge-recover", "spt_1"));
            let ttl = puts[0].1.expect("a TTL");
            assert!(
                ttl <= Duration::from_millis(IDEMPOTENCY_WINDOW_MS),
                "{ttl:?}"
            );
            assert!(
                ttl > Duration::from_millis(IDEMPOTENCY_WINDOW_MS - 60_000),
                "{ttl:?}"
            );
        }

        #[tokio::test]
        async fn keeps_each_credential_on_a_challenge_to_its_own_record() {
            let store = Arc::new(TestStore::default());
            verify(&unreachable(&store), &credential("spt_1", None))
                .await
                .unwrap_err();
            let mock = Mock::default().creates([intent("succeeded", true)]);
            let method = method(&mock.start().await, &store);
            // Another token's replay can't take the first token's record.
            let err = verify(&method, &credential("spt_2", None))
                .await
                .unwrap_err();
            assert!(is_replay(&err), "{err}");
            assert_eq!(
                verify(&method, &credential("spt_1", None))
                    .await
                    .unwrap()
                    .reference,
                "pi_1"
            );
            assert_ne!(
                charge_key("challenge-recover", "spt_1"),
                charge_key("challenge-recover", "spt_2")
            );
        }

        #[tokio::test]
        async fn does_not_re_arm_recovery_for_a_credential_already_served() {
            let store = Arc::new(TestStore::default());
            let method = unreachable(&store);
            let key = charge_key("challenge-recover", "spt_1");
            let expires = now_ms() + 60_000;
            store
                .put(
                    &key,
                    ChargeRecord::Served {
                        expires,
                        owner: None,
                    }
                    .to_value(),
                    PutOptions::default(),
                )
                .await
                .unwrap();
            let attempt = Attempt {
                key: &key,
                expires,
                challenge_expires: None,
                stripe_account: None,
                sent_sdk: None,
            };
            let err = method
                .unsettled(
                    StripeChargeError::new(StripeChargeCode::OutcomeUnknown, Default::default()),
                    &attempt,
                )
                .await;
            assert_eq!(answer(&err), (500, None), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:served"
            );
        }

        #[tokio::test]
        async fn does_not_charge_when_the_record_cannot_be_written() {
            let store = Arc::new(TestStore::default());
            store.fail_updates.store(true, Ordering::SeqCst);
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert_eq!(answer(&err), (500, None), "{err}");
            assert!(mock.seen().is_empty());
        }

        #[tokio::test]
        async fn without_a_writable_store_answers_an_unknown_outcome_without_retry_after() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&store), &credential).await.unwrap_err();
            // The record can't be written when the retry is unknown again,
            // nor taken when recovering: never answered as a replay.
            store.fail_updates.store(true, Ordering::SeqCst);
            let err = verify(&unreachable(&store), &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, None), "{err}");
            assert!(!is_replay(&err));
        }

        #[tokio::test]
        async fn recovers_a_charge_left_pending_by_another_sdk_version_with_its_first_metadata() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let pending = ChargeRecord::Pending {
                expires: now_ms() + 60_000,
                payment_intent: None,
                sdk: Some("mpp-rs/0.0.1".into()),
                stripe_account: None,
            };
            store
                .put(&key, pending.to_value(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([intent("succeeded", true)]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap();
            assert_eq!(
                mock.creates_seen()[0]
                    .params
                    .get("metadata[mpp_sdk]")
                    .map(String::as_str),
                Some("mpp-rs/0.0.1")
            );
        }

        #[tokio::test]
        async fn records_the_sdk_identifier_the_metadata_sets_including_an_empty_one() {
            for sdk in ["custom/1.0", ""] {
                let store = Arc::new(TestStore::default());
                let request = ChargeRequest {
                    method_details: Some(serde_json::json!({
                        "metadata": { "mpp_sdk": sdk },
                        "networkId": "internal",
                        "paymentMethodTypes": ["card"],
                    })),
                    ..request()
                };
                let credential = credential("spt_1", None);
                let err = ChargeMethodTrait::broadcast(&unreachable(&store), &credential, &request)
                    .await
                    .unwrap_err();
                assert_eq!(answer(&err), (500, Some(2)), "{err}");
                assert_eq!(record(&store, "spt_1").await.unwrap()["sdk"], sdk);

                // Recovered without the metadata, the create still sends it.
                let mock = Mock::default().creates([intent("succeeded", true)]);
                verify(&method(&mock.start().await, &store), &credential)
                    .await
                    .unwrap();
                assert_eq!(
                    mock.creates_seen()[0]
                        .params
                        .get("metadata[mpp_sdk]")
                        .map(String::as_str),
                    Some(sdk)
                );
            }
        }

        #[tokio::test]
        async fn keeps_the_sdk_identifier_when_an_expired_reservation_becomes_pending() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let reserved = ChargeRecord::Reserved {
                expires: now_ms() + 60_000,
                lease: now_ms().saturating_sub(1),
                owner: "crashed".into(),
                sdk: Some(String::new()),
                stripe_account: None,
            };
            store
                .put(&key, reserved.to_value(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([intent("succeeded", true)]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap();
            assert_eq!(
                mock.creates_seen()[0]
                    .params
                    .get("metadata[mpp_sdk]")
                    .map(String::as_str),
                Some("")
            );
        }

        #[tokio::test]
        async fn keeps_a_charge_whose_recorded_account_is_not_a_string() {
            for state in ["pending", "reserved"] {
                let store = Arc::new(TestStore::default());
                let key = charge_key("challenge-recover", "spt_1");
                let stored = serde_json::json!({
                    "expires": now_ms() + 60_000,
                    "lease": now_ms().saturating_sub(1),
                    "owner": "crashed",
                    "paymentIntent": "pi_legacy",
                    "stripeAccount": ["acct_connected"],
                    "type": format!("mppx:stripe:{state}"),
                });
                store
                    .put(&key, stored.clone(), PutOptions::default())
                    .await
                    .unwrap();
                let mock = Mock::default()
                    .creates([intent("succeeded", true)])
                    .retrieves([intent("succeeded", false)]);
                let method = method(&mock.start().await, &store);
                let err = verify(&method, &credential("spt_1", None))
                    .await
                    .unwrap_err();
                assert_eq!(answer(&err), (500, None), "{state}: {err}");
                assert!(mock.seen().is_empty(), "{state}");
                assert_eq!(record(&store, "spt_1").await, Some(stored), "{state}");
            }
        }

        #[tokio::test]
        async fn an_unknown_outcome_keeps_a_record_whose_account_is_not_a_string() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let stored = serde_json::json!({
                "expires": now_ms() + 60_000,
                "paymentIntent": "pi_legacy",
                "stripeAccount": ["acct_connected"],
                "type": "mppx:stripe:pending",
            });
            store
                .put(&key, stored.clone(), PutOptions::default())
                .await
                .unwrap();
            let err = method("http://127.0.0.1:1", &store)
                .unsettled(
                    StripeChargeError::new(
                        StripeChargeCode::OutcomeUnknown,
                        StripeErrorFields::default(),
                    ),
                    &Attempt {
                        key: &key,
                        expires: now_ms() + 60_000,
                        challenge_expires: None,
                        stripe_account: None,
                        sent_sdk: None,
                    },
                )
                .await;
            assert_eq!(answer(&err), (500, None), "{err}");
            assert_eq!(record(&store, "spt_1").await, Some(stored));
        }

        #[tokio::test]
        async fn a_claim_left_pending_keeps_a_record_whose_account_is_not_a_string() {
            // The claim's write fails, or nobody waits for its Receipt.
            for (store, waiting) in [
                (TestStore::with_fault(1, Fault::Fail), true),
                (TestStore::default(), false),
            ] {
                let store = Arc::new(store);
                let key = charge_key("challenge-recover", "spt_1");
                let stored = serde_json::json!({
                    "expires": now_ms() + 60_000,
                    "paymentIntent": "pi_legacy",
                    "stripeAccount": ["acct_connected"],
                    "type": "mppx:stripe:pending",
                });
                store
                    .put(&key, stored.clone(), PutOptions::default())
                    .await
                    .unwrap();
                let err = method("http://127.0.0.1:1", &store)
                    .claim(
                        &Attempt {
                            key: &key,
                            expires: now_ms() + 60_000,
                            challenge_expires: None,
                            stripe_account: None,
                            sent_sdk: None,
                        },
                        "pi_1",
                        None,
                        "claimant",
                        &AtomicBool::new(waiting),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(answer(&err), (500, None), "waiting {waiting}: {err}");
                assert_eq!(
                    record(&store, "spt_1").await,
                    Some(stored),
                    "waiting {waiting}"
                );
            }
        }

        #[tokio::test]
        async fn refuses_a_copy_while_a_charge_with_a_malformed_account_is_in_flight() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let stored = serde_json::json!({
                "expires": now_ms() + 60_000,
                "lease": now_ms() + 30_000,
                "owner": "sending",
                "stripeAccount": ["acct_connected"],
                "type": "mppx:stripe:reserved",
            });
            store
                .put(&key, stored.clone(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("already being processed"), "{err}");
            assert!(mock.seen().is_empty());
            assert_eq!(record(&store, "spt_1").await, Some(stored));
        }

        #[tokio::test]
        async fn a_deadline_that_passed_before_the_write_reserves_nothing() {
            let store = Arc::new(TestStore::default());
            let method = method("http://127.0.0.1:1", &store);
            let key = charge_key("challenge-recover", "spt_1");
            let err = method
                .reserve(&key, now_ms(), None, None, None, "request")
                .await
                .unwrap_err();
            assert!(err.to_string().contains("already being processed"), "{err}");
            assert_eq!(record(&store, "spt_1").await, None);
        }

        #[tokio::test]
        async fn a_deadline_that_passes_during_the_write_reserves_nothing() {
            let store = Arc::new(TestStore::with_fault(
                1,
                Fault::Slow(Duration::from_millis(600)),
            ));
            let err = method("http://127.0.0.1:1", &store)
                .reserve(
                    &charge_key("challenge-recover", "spt_1"),
                    now_ms() + 500,
                    None,
                    None,
                    None,
                    "request",
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains("already being processed"), "{err}");
        }

        #[tokio::test]
        async fn recovers_a_pending_charge_whose_recorded_sdk_identifier_is_malformed() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let pending = serde_json::json!({
                "expires": now_ms() + 60_000,
                "sdk": 5,
                "type": "mppx:stripe:pending",
            });
            store
                .put(&key, pending, PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([intent("succeeded", true)]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap();
            assert_eq!(
                mock.creates_seen()[0]
                    .params
                    .get("metadata[mpp_sdk]")
                    .map(String::as_str),
                Some(SDK_IDENTIFIER)
            );
        }

        #[tokio::test]
        async fn recovers_a_charge_whose_success_body_could_not_be_read() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([
                failure(
                    200,
                    false,
                    serde_json::json!({ "object": "payment_intent" }),
                ),
                intent("succeeded", true),
            ]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:pending"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
        }

        #[tokio::test]
        async fn recovers_a_charge_whose_create_timed_out() {
            // Stripe stalls past the request time limit: the create may have
            // charged, so the charge is pending and the same Credential
            // recovers it.
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([
                intent("succeeded", false).delayed(Duration::from_secs(5)),
                intent("succeeded", true),
            ]);
            let method = method(&mock.start().await, &store)
                .with_request_timeout(Duration::from_millis(200));
            let credential = credential("spt_1", None);
            let err = tokio::time::timeout(Duration::from_secs(3), verify(&method, &credential))
                .await
                .expect("the create is bounded by the request time limit")
                .unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:pending"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert_eq!(mock.creates_seen().len(), 2);
        }

        #[tokio::test]
        async fn refuses_an_unreadable_replayed_success_on_a_fresh_reservation_as_a_replay() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([failure(200, true, serde_json::json!({}))]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert!(is_replay(&err), "{err}");
            assert_eq!(record(&store, "spt_1").await, None);
        }

        #[tokio::test]
        async fn records_the_payment_intent_a_replayed_stripe_5xx_names() {
            let store = Arc::new(TestStore::default());
            let credential = credential("spt_1", None);
            verify(&unreachable(&store), &credential).await.unwrap_err();
            let mock = Mock::default()
                .creates([failure(
                    500,
                    true,
                    serde_json::json!({ "error": {
                        "type": "api_error",
                        "payment_intent": { "id": "pi_1", "status": "processing" },
                    } }),
                )])
                .retrieves([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let err = verify(&method, &credential).await.unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            let failure = std::error::Error::source(&err)
                .and_then(|source| source.downcast_ref::<StripeChargeError>())
                .expect("a Stripe charge failure");
            assert!(failure.stripe.replayed);
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["paymentIntent"],
                "pi_1"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn refuses_an_amount_that_is_not_digits_before_calling_stripe() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default().creates([intent("succeeded", true)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            for amount in ["+1000", "-1000", "10.5", ""] {
                let err =
                    ChargeMethodTrait::broadcast(&method, &credential, &connect_request(amount))
                        .await
                        .unwrap_err();
                assert!(
                    err.to_string()
                        .contains("Stripe amount must be a non-negative integer."),
                    "{amount}: {err}"
                );
            }
            assert!(mock.creates_seen().is_empty());
            assert!(record(&store, "spt_1").await.is_none());
        }

        #[tokio::test]
        async fn does_not_pay_for_another_amount_with_a_pending_payment_intent() {
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("processing", false)])
                .retrieves([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            verify(&method, &credential).await.unwrap_err();
            let err = ChargeMethodTrait::broadcast(&method, &credential, &connect_request("5000"))
                .await
                .unwrap_err();
            assert_eq!(answer(&err), (402, None), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["paymentIntent"],
                "pi_1"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
        }

        #[tokio::test]
        async fn finishes_a_charge_whose_request_was_dropped() {
            // A Credential served elsewhere, sent here and dropped while
            // Stripe replays its success: the charge still runs to the end,
            // so its reservation is released, not left to lapse into a
            // pending charge a later copy would recover.
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("succeeded", true).delayed(Duration::from_millis(300))]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            let dropped =
                tokio::time::timeout(Duration::from_millis(50), verify(&method, &credential)).await;
            assert!(dropped.is_err());
            // The record is reserved from before the create is sent until
            // the charge's outcome is handled.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while mock.creates_seen().is_empty() || record(&store, "spt_1").await.is_some() {
                assert!(tokio::time::Instant::now() < deadline, "reservation left");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn keeps_a_success_whose_request_was_dropped_for_the_same_credential() {
            // Dropped while Stripe charges: nobody receives that Receipt, so
            // the charge is recorded as pending with its PaymentIntent and
            // the same Credential sent again is served once.
            let store = Arc::new(TestStore::default());
            let mock = Mock::default()
                .creates([intent("succeeded", false).delayed(Duration::from_millis(300))])
                .retrieves([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            let dropped =
                tokio::time::timeout(Duration::from_millis(50), verify(&method, &credential)).await;
            assert!(dropped.is_err());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                let record = record(&store, "spt_1").await;
                if record
                    .as_ref()
                    .is_some_and(|r| r["type"] == "mppx:stripe:pending")
                {
                    assert_eq!(record.unwrap()["paymentIntent"], "pi_1");
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline, "not recorded");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert!(is_replay(&verify(&method, &credential).await.unwrap_err()));
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn serves_a_claim_whose_write_landed_though_the_store_reported_an_error() {
            // Update 1 reserves, update 2 claims.
            let store = Arc::new(TestStore::with_fault(2, Fault::LoseAck));
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert!(is_replay(&verify(&method, &credential).await.unwrap_err()));
        }

        #[tokio::test]
        async fn records_a_charge_whose_claim_could_not_be_written_as_pending() {
            let store = Arc::new(TestStore::with_fault(2, Fault::Fail));
            let mock = Mock::default()
                .creates([intent("succeeded", false)])
                .retrieves([intent("succeeded", false)]);
            let method = method(&mock.start().await, &store);
            let credential = credential("spt_1", None);
            let err = verify(&method, &credential).await.unwrap_err();
            // Recoverable at once, not after the reservation's lease.
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["paymentIntent"],
                "pi_1"
            );
            assert_eq!(
                verify(&method, &credential).await.unwrap().reference,
                "pi_1"
            );
            assert_eq!(mock.creates_seen().len(), 1);
        }

        #[tokio::test]
        async fn rebuilds_a_lost_record_on_the_account_its_payment_intent_is_on() {
            // Updates 1 and 2 reserve and record the charge as pending; on
            // the retry, update 3 finds it pending and update 4, after the
            // failed read, finds the record lost.
            let store = Arc::new(TestStore::with_fault(4, Fault::Lose));
            let mock = Mock::default()
                .creates([intent("processing", false)])
                .retrieves([failure(500, false, serde_json::json!({}))]);
            let url = mock.start().await;
            let on_account = |account: &str| {
                method(&url, &store).with_connect(ConnectSettlement {
                    stripe_account: Some(account.into()),
                    ..Default::default()
                })
            };
            let credential = credential("spt_1", None);
            let err = verify(&on_account("acct_a"), &credential)
                .await
                .unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            let err = verify(&on_account("acct_b"), &credential)
                .await
                .unwrap_err();
            assert_eq!(answer(&err), (500, Some(2)), "{err}");
            let record = record(&store, "spt_1").await.unwrap();
            assert_eq!(record["paymentIntent"], "pi_1");
            assert_eq!(record["stripeAccount"], "acct_a");
        }

        #[tokio::test]
        async fn returns_the_receipt_while_the_served_record_expiry_write_stalls() {
            let store = Arc::new(TestStore::default());
            store.stall_puts.store(true, Ordering::SeqCst);
            let mock = Mock::default().creates([intent("succeeded", false)]);
            let receipt = tokio::time::timeout(
                Duration::from_secs(5),
                verify(
                    &method(&mock.start().await, &store),
                    &credential("spt_1", None),
                ),
            )
            .await
            .expect("the Receipt does not wait for the expiry write")
            .unwrap();
            assert_eq!(receipt.reference, "pi_1");
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["type"],
                "mppx:stripe:served"
            );
        }

        #[tokio::test]
        async fn releases_a_reservation_whose_write_landed_though_the_store_reported_an_error() {
            let store = Arc::new(TestStore::with_fault(1, Fault::LoseAck));
            let mock = Mock::default().creates([intent("succeeded", true)]);
            let err = verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert_eq!(answer(&err).0, 500, "{err}");
            assert!(mock.seen().is_empty());
            // No reservation is left to lapse into a pending charge.
            assert_eq!(record(&store, "spt_1").await, None);
        }

        #[tokio::test]
        async fn a_refusal_releases_only_a_pending_charge_on_its_own_account() {
            let store = Arc::new(TestStore::default());
            let key = charge_key("challenge-recover", "spt_1");
            let pending_on = |account: &str| {
                ChargeRecord::Pending {
                    expires: now_ms() + 60_000,
                    payment_intent: None,
                    sdk: None,
                    stripe_account: Some(account.into()),
                }
                .to_value()
            };
            store
                .put(&key, pending_on("acct_b"), PutOptions::default())
                .await
                .unwrap();
            let method = unreachable(&store);
            // An answer from acct_a settles nothing on acct_b.
            method.release(&key, None, Some("acct_a")).await;
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["stripeAccount"],
                "acct_b"
            );
            method.release(&key, None, Some("acct_b")).await;
            assert_eq!(record(&store, "spt_1").await, None);
        }

        #[test]
        fn records_a_payment_intent_with_the_account_it_is_on() {
            let other = ChargeRecord::Reserved {
                expires: now_ms() + 60_000,
                lease: now_ms() + 60_000,
                owner: "other".into(),
                sdk: None,
                stripe_account: Some("acct_b".into()),
            };
            let attempt = Attempt {
                key: "key",
                expires: now_ms() + 60_000,
                challenge_expires: None,
                stripe_account: Some("acct_a"),
                sent_sdk: None,
            };
            let record = pending(Some(&other), &attempt, Some("pi_1"));
            assert_eq!(record.stripe_account(), Some("acct_a"));
            assert_eq!(record.to_value()["paymentIntent"], "pi_1");
            // Without a PaymentIntent, the record's account is kept.
            assert_eq!(
                pending(Some(&other), &attempt, None).stripe_account(),
                Some("acct_b")
            );
        }

        #[tokio::test]
        async fn records_the_sdk_identifier_stripe_answered_when_recovering_a_charge_without_one() {
            let pending_without_sdk = || {
                ChargeRecord::Pending {
                    expires: now_ms() + 60_000,
                    payment_intent: None,
                    sdk: None,
                    stripe_account: None,
                }
                .to_value()
            };
            let key = charge_key("challenge-recover", "spt_1");

            // Stripe answered the create: its parameters are the ones Stripe
            // keeps for the key.
            let store = Arc::new(TestStore::default());
            store
                .put(&key, pending_without_sdk(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([failure(
                500,
                false,
                serde_json::json!({ "error": { "type": "api_error" } }),
            )]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert_eq!(
                record(&store, "spt_1").await.unwrap()["sdk"],
                SDK_IDENTIFIER
            );

            // No answer: the first create's identifier stays unknown.
            let store = Arc::new(TestStore::default());
            store
                .put(&key, pending_without_sdk(), PutOptions::default())
                .await
                .unwrap();
            verify(&unreachable(&store), &credential("spt_1", None))
                .await
                .unwrap_err();
            assert!(record(&store, "spt_1").await.unwrap().get("sdk").is_none());

            // A 5xx without Stripe's error body (such as a proxy's 502)
            // doesn't show that Stripe compared the create's parameters.
            let store = Arc::new(TestStore::default());
            store
                .put(&key, pending_without_sdk(), PutOptions::default())
                .await
                .unwrap();
            let mock = Mock::default().creates([failure(502, false, serde_json::json!({}))]);
            verify(
                &method(&mock.start().await, &store),
                &credential("spt_1", None),
            )
            .await
            .unwrap_err();
            assert!(record(&store, "spt_1").await.unwrap().get("sdk").is_none());
        }

        #[test]
        fn charge_records_use_mppx_shapes() {
            let pending = ChargeRecord::Pending {
                expires: 10,
                payment_intent: Some("pi_1".into()),
                sdk: Some(String::new()),
                stripe_account: Some("acct_1".into()),
            };
            assert_eq!(
                pending.to_value(),
                serde_json::json!({
                    "expires": 10,
                    "paymentIntent": "pi_1",
                    "sdk": "",
                    "stripeAccount": "acct_1",
                    "type": "mppx:stripe:pending",
                })
            );
            let expired = pending.to_value();
            assert_eq!(ChargeRecord::live(Some(&expired)), None);
            let live = ChargeRecord::Served {
                expires: now_ms() + 60_000,
                owner: None,
            };
            assert_eq!(
                ChargeRecord::Served {
                    expires: 10,
                    owner: None
                }
                .to_value(),
                serde_json::json!({ "expires": 10, "type": "mppx:stripe:served" })
            );
            assert_eq!(ChargeRecord::live(Some(&live.to_value())), Some(live));
            assert!(charge_key("c", "s").starts_with("mppx:stripe:charge:0x"));
            assert_eq!(
                charge_key("c", "s").len(),
                "mppx:stripe:charge:0x".len() + 64
            );
        }
    }
}
