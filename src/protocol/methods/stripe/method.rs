//! Stripe charge method for server-side payment verification.
//!
//! Verifies payments by creating a Stripe PaymentIntent with the client's
//! Shared Payment Token (SPT). Supports both a pre-configured Stripe SDK
//! client and raw secret key modes.
//!
//! # Example
//!
//! ```ignore
//! use mpp::protocol::methods::stripe::method::ChargeMethod;
//!
//! let method = ChargeMethod::new("sk_test_...", "internal", vec!["card"]);
//! let receipt = method.verify(&credential, &request).await?;
//! ```

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::protocol::core::{PaymentCredential, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ChargeMethod as ChargeMethodTrait, VerificationError};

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

/// Minimal Stripe PaymentIntent response fields.
#[derive(serde::Deserialize)]
struct PaymentIntentResponse {
    id: String,
    status: String,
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
            client: reqwest::Client::new(),
            connect: None,
            livemode: None,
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
    ) -> Result<(String, String), VerificationError> {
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
            .header(
                "Authorization",
                format!(
                    "Basic {}",
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        format!("{}:", self.secret_key)
                    )
                ),
            )
            .header("Idempotency-Key", idempotency_key)
            .form(&params)
            .send()
            .await
            .map_err(|e| {
                // A request that could not be built was never sent.
                if e.is_builder() {
                    return VerificationError::internal("Failed to build the Stripe request");
                }
                // No response: Stripe may have created and confirmed the
                // PaymentIntent.
                charge_failure(StripeErrorFields::default())
            })?;

        if !response.status().is_success() {
            let status = response.status();
            // A 409 means the first request with this idempotency key is
            // still in flight; a replayed client error is its final answer.
            // Either way this credential was already used, as mppx's
            // `CredentialReplayedError`. A different Challenge uses a
            // different key. A replayed server error leaves the first
            // request's outcome unknown, so it is classified below.
            if status == reqwest::StatusCode::CONFLICT {
                return Err(VerificationError::credential_replayed(
                    "Payment is already being processed",
                ));
            }
            if !status.is_server_error()
                && response
                    .headers()
                    .get("idempotent-replayed")
                    .and_then(|v| v.to_str().ok())
                    == Some("true")
            {
                return Err(VerificationError::credential_replayed(
                    "Payment has already been processed",
                ));
            }
            let request_id = response
                .headers()
                .get("request-id")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let body = response.text().await.unwrap_or_default();
            let error = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .map(|v| v["error"].clone())
                .filter(serde_json::Value::is_object);
            let Some(error) = error else {
                // Without a readable error, nothing shows the request was
                // refused.
                return Err(charge_error(
                    StripeChargeCode::OutcomeUnknown,
                    StripeErrorFields {
                        status_code: Some(status.as_u16()),
                        request_id,
                        ..Default::default()
                    },
                ));
            };
            // The first request with this key may still complete, as mppx
            // answers an idempotency conflict. Stripe reports one as a client
            // error: a server error carrying these markers leaves the outcome
            // unknown, so it never asks for a new payment.
            if !status.is_server_error()
                && (error["type"] == "idempotency_error"
                    || error["code"] == "idempotency_key_in_use")
            {
                return Err(VerificationError::credential_replayed(
                    "Payment is already being processed",
                ));
            }
            return Err(charge_failure(StripeErrorFields {
                status_code: Some(status.as_u16()),
                request_id,
                ..api_error_fields(&error)
            }));
        }

        // https://docs.stripe.com/error-low-level#idempotency
        let replayed = response
            .headers()
            .get("idempotent-replayed")
            .and_then(|v| v.to_str().ok())
            == Some("true");
        let pi: PaymentIntentResponse = response.json().await.map_err(|e| {
            VerificationError::internal(format!("Failed to parse Stripe response: {e}"))
        })?;
        // A replayed response is the PaymentIntent an earlier request with
        // this idempotency key created, whatever its status, so this
        // credential was already used, as mppx's `CredentialReplayedError`.
        if replayed {
            return Err(VerificationError::credential_replayed(
                "Payment has already been processed",
            ));
        }

        Ok((pi.id, pi.status))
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
        let payment_amount: u64 = amount
            .parse()
            .map_err(|_| VerificationError::new("Stripe amount must be a non-negative integer."))?;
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

    fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        let credential = credential.clone();
        let charge_request = request.clone();
        let this = self.clone();

        async move {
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

            // A request-bound externalId must be echoed by the credential.
            // Rejected as an invalid challenge before Stripe is called, as in mppx.
            if let Some(expected) = charge_request.external_id.as_deref() {
                if payload.external_id.as_deref() != Some(expected) {
                    return Err(VerificationError::invalid_challenge(
                        "credential externalId does not match this route request",
                    ));
                }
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

            let idempotency_key = Self::idempotency_key(&challenge.id, &payload.spt);

            let (pi_id, status) = this
                .create_payment_intent(
                    &payload.spt,
                    &charge_request.amount,
                    &charge_request.currency,
                    &idempotency_key,
                    &metadata,
                    settlement.as_ref(),
                )
                .await?;

            match status.as_str() {
                "succeeded" => {
                    let receipt = Receipt::success(METHOD_NAME, &pi_id);
                    Ok(match charge_request.external_id {
                        Some(external_id) => receipt.with_external_id(external_id),
                        None => receipt,
                    })
                }
                "requires_action" => Err(VerificationError::payment_action_required(
                    "Stripe PaymentIntent requires action",
                )),
                other => Err(charge_error(
                    if is_not_charged_status(other) {
                        StripeChargeCode::PaymentFailed
                    } else {
                        StripeChargeCode::OutcomeUnknown
                    },
                    StripeErrorFields {
                        payment_intent: Some(pi_id),
                        status: Some(other.to_owned()),
                        ..Default::default()
                    },
                )),
            }
        }
    }
}

/// The error a verification returns for a failed Stripe request, classified
/// from Stripe's structured fields, never its message.
fn charge_failure(stripe: StripeErrorFields) -> VerificationError {
    charge_error(classify(&stripe), stripe)
}

/// The error a verification returns for a Stripe charge failure, as mppx's:
/// a 402 `verification-failed` problem with a fixed reason when Stripe did
/// not charge, so the client may pay another way, or an internal error when
/// Stripe may have charged, so the client does not pay again. Either way the
/// [`StripeChargeError`] is its source.
fn charge_error(code: StripeChargeCode, stripe: StripeErrorFields) -> VerificationError {
    let error = StripeChargeError::new(code, stripe);
    let verification = match error.outcome() {
        StripeChargeOutcome::NotCharged => VerificationError::new(code.reason()),
        StripeChargeOutcome::Unknown => VerificationError::internal(code.reason()),
    };
    verification.with_source(error)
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
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()]);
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
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()]);
        assert_eq!(ChargeMethodTrait::method(&method), "stripe");
    }

    #[test]
    fn test_with_api_base() {
        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_api_base("http://localhost:9999");
        assert_eq!(method.api_base, "http://localhost:9999");
    }

    #[test]
    fn test_accessors() {
        let method = ChargeMethod::new(
            "sk_test",
            "my-network",
            vec!["card".into(), "us_bank_account".into()],
        );
        assert_eq!(method.network_id(), "my-network");
        assert_eq!(method.payment_method_types(), &["card", "us_bank_account"]);
    }

    #[tokio::test]
    async fn test_unreachable_api_is_an_internal_error() {
        use crate::error::PaymentError;

        let method = ChargeMethod::new("sk_test", "internal", vec!["card".into()])
            .with_api_base("http://127.0.0.1:1");
        let err = method
            .create_payment_intent("spt_test", "100", "usd", "key", &HashMap::new(), None)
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

            let method =
                ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_api_base(url);
            let err = method
                .create_payment_intent("spt_test", "100", "usd", "key", &HashMap::new(), None)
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

        let method =
            ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_api_base(url);
        let err = method
            .create_payment_intent("spt_test", "100", "usd", "key", &HashMap::new(), None)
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
            .with_api_base("http://127.0.0.1:1")
            .with_connect(ConnectSettlement {
                application_fee_amount: Some(1001),
                ..Default::default()
            });
        let err =
            ChargeMethodTrait::verify(&method, &connect_credential(), &connect_request("1000"))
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
            .with_api_base(url)
            .with_connect(full_settlement());
        let receipt =
            ChargeMethodTrait::verify(&method, &connect_credential(), &connect_request("1000"))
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
        ChargeMethodTrait::verify(&method, &connect_credential(), &connect_request("1000"))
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

        // A resolver returning None creates a plain PaymentIntent.
        ChargeMethodTrait::verify(&method, &connect_credential(), &connect_request("500"))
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
        let method =
            ChargeMethod::new("sk_test", "internal", vec!["card".into()]).with_api_base(url);
        let err =
            ChargeMethodTrait::verify(&method, &connect_credential(), &connect_request("1000"))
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
            .with_api_base("http://127.0.0.1:1");
        let err = method
            .create_payment_intent("spt_test", "100", "usd", "key", &HashMap::new(), None)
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
}
