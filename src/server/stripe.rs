//! Stripe payment method configuration and builder.

use super::mpp::detect_realm;

pub use crate::protocol::methods::stripe::method::ChargeMethod as StripeChargeMethod;
pub use crate::protocol::methods::stripe::{
    ConnectSettlement, StripeCredentialPayload, StripeMethodDetails, TransferData,
};

use std::sync::Arc;

use crate::protocol::core::PaymentCredential;
use crate::protocol::intents::ChargeRequest;
use crate::protocol::methods::stripe::method::Connect;
use crate::store::AtomicStore;

/// Configuration for the Stripe payment method.
///
/// All fields are required for Stripe payment verification.
pub struct StripeConfig<'a> {
    /// Stripe secret API key (e.g., `sk_test_...`).
    pub secret_key: &'a str,
    /// Stripe Business Network profile ID.
    pub network_id: &'a str,
    /// Accepted payment method types (e.g., `&["card"]`).
    pub payment_method_types: &'a [&'a str],
    /// Three-letter ISO currency code (e.g., "usd").
    pub currency: &'a str,
    /// Token decimals for amount conversion (e.g., 2 for USD cents).
    pub decimals: u8,
}

/// Options for [`Mpp::stripe_charge_with_options()`](super::Mpp::stripe_charge_with_options).
#[derive(Debug, Default)]
pub struct StripeChargeOptions<'a> {
    /// Human-readable description.
    pub description: Option<&'a str>,
    /// Merchant reference ID.
    pub external_id: Option<&'a str>,
    /// Custom expiration (ISO 8601). Default: now + 5 minutes.
    pub expires: Option<&'a str>,
    /// Optional metadata key-value pairs.
    pub metadata: Option<&'a std::collections::HashMap<String, String>>,
    /// Framework adapter route/resource/query scope.
    pub mppx_scope: Option<&'a serde_json::Value>,
}

/// Builder returned by [`stripe()`] for configuring a Stripe payment method.
pub struct StripeBuilder {
    pub(crate) secret_key: String,
    pub(crate) network_id: String,
    pub(crate) payment_method_types: Vec<String>,
    pub(crate) currency: String,
    pub(crate) decimals: u8,
    pub(crate) realm: String,
    pub(crate) request_realm_default: bool,
    pub(crate) trusted_request_hosts: Vec<String>,
    pub(crate) hmac_secret_key: Option<String>,
    pub(crate) previous_secret_keys: Vec<String>,
    pub(crate) stripe_api_base: Option<String>,
    pub(crate) requires_auth: bool,
    pub(crate) connect: Option<Connect>,
    pub(crate) livemode: Option<bool>,
    pub(crate) store: Option<Arc<dyn AtomicStore>>,
}

impl StripeBuilder {
    /// Override the realm (default: environment-detected outside trusted HTTP hosts).
    pub fn realm(mut self, realm: &str) -> Self {
        self.realm = realm.to_string();
        self.request_realm_default = false;
        self
    }

    /// Permit these public HTTP hostnames as default realms in Axum.
    /// Specify hostnames without schemes or ports; an unlisted Host header
    /// cannot change the realm used for payment proofs.
    pub fn trusted_hosts<I, T>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.trusted_request_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Override the HMAC secret key (default: reads `MPP_SECRET_KEY` env var).
    ///
    /// Must be at least 32 bytes; [`Mpp::create_stripe()`](super::Mpp::create_stripe)
    /// rejects shorter keys.
    pub fn secret_key(mut self, key: &str) -> Self {
        self.hmac_secret_key = Some(key.to_string());
        self
    }

    /// Keep verifying challenges signed with secret keys a rotation retired
    /// (default: none).
    ///
    /// Challenges are issued with [`secret_key`](Self::secret_key) and
    /// verified against it and these keys, so challenges issued before the
    /// rotation stay valid until they expire. Each key must be at least 32
    /// bytes.
    pub fn previous_secret_keys<I, K>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = K>,
        K: Into<String>,
    {
        self.previous_secret_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    /// Override the Stripe API base URL (for testing with a mock server).
    pub fn stripe_api_base(mut self, url: &str) -> Self {
        self.stripe_api_base = Some(url.to_string());
        self
    }

    /// Use `Payment-Authorization` for Payment credentials so `Authorization`
    /// remains available for application authentication.
    pub fn requires_auth(mut self, enabled: bool) -> Self {
        self.requires_auth = enabled;
        self
    }

    /// Say in every Challenge whether the Stripe account is in live (`true`)
    /// or test (`false`) mode (`methodDetails.livemode`), as mppx's
    /// `livemode` option does (default: unset, so Challenges omit it).
    pub fn livemode(mut self, livemode: bool) -> Self {
        self.livemode = Some(livemode);
        self
    }

    /// Apply this Stripe Connect settlement to every PaymentIntent, as
    /// mppx's `connect` option does (default: none).
    ///
    /// The settlement never appears in the Challenge. Verification rejects
    /// it before calling Stripe when an account is empty or the application
    /// fee or transfer amount exceeds the PaymentIntent amount.
    pub fn connect(mut self, settlement: ConnectSettlement) -> Self {
        self.connect = Some(Connect::Settlement(settlement));
        self
    }

    /// Resolve the Stripe Connect settlement for each Credential from the
    /// Credential and the route's request, as mppx's `connect` resolver
    /// does. The resolver returns a future, so it can look the account up
    /// without blocking; `None` creates the PaymentIntent without Connect
    /// parameters.
    pub fn connect_resolver<F, Fut>(mut self, resolve: F) -> Self
    where
        F: Fn(&PaymentCredential, &ChargeRequest) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Option<ConnectSettlement>> + Send + 'static,
    {
        self.connect = Some(Connect::resolver(resolve));
        self
    }

    /// Record each Credential's Stripe charge in this store, as mppx's
    /// `store` option does. Required: [`Mpp::create_stripe`](super::Mpp::create_stripe)
    /// still creates a handler without one, but it refuses to issue or verify
    /// charges. Pass `Arc::new(MemoryStore::new())` for development and tests.
    ///
    /// A charge whose outcome is unknown (no response from Stripe, a Stripe
    /// 5xx, or a PaymentIntent still `processing`) is answered with a 500 and
    /// `Retry-After`, and the same Credential sent again pays for the request
    /// once Stripe's PaymentIntent succeeded. Share one store across server
    /// instances so a retry that lands on another instance can recover. See
    /// [`StripeChargeMethod::with_store`].
    pub fn store(mut self, store: Arc<dyn AtomicStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Record charges in a new in-memory store, for development and tests:
    /// `store(Arc::new(MemoryStore::new()))`. Its records are shared only by this
    /// handler and its clones, so a deployment with several instances needs
    /// [`store`](Self::store) with a shared backend.
    pub fn memory_store(self) -> Self {
        self.store(Arc::new(crate::store::MemoryStore::new()))
    }
}

/// Create a Stripe payment method configuration.
///
/// Returns a [`StripeBuilder`] that can be passed to [`Mpp::create()`](super::Mpp::create).
///
/// # Example
///
/// ```ignore
/// use mpp::server::{Mpp, stripe, StripeConfig};
///
/// let mpp = Mpp::create(
///     stripe(StripeConfig {
///         secret_key: "sk_test_...",
///         network_id: "internal",
///         payment_method_types: &["card"],
///         currency: "usd",
///         decimals: 2,
///     })
///     .secret_key("my-hmac-secret-of-at-least-32-bytes"),
/// )?;
/// ```
pub fn stripe(config: StripeConfig<'_>) -> StripeBuilder {
    StripeBuilder {
        secret_key: config.secret_key.to_string(),
        network_id: config.network_id.to_string(),
        payment_method_types: config
            .payment_method_types
            .iter()
            .map(|s| s.to_string())
            .collect(),
        currency: config.currency.to_string(),
        decimals: config.decimals,
        realm: detect_realm(),
        request_realm_default: super::mpp::request_realm_default(),
        trusted_request_hosts: Vec::new(),
        hmac_secret_key: None,
        previous_secret_keys: Vec::new(),
        stripe_api_base: None,
        requires_auth: false,
        connect: None,
        livemode: None,
        store: None,
    }
}
