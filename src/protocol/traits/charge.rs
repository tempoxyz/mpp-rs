//! ChargeMethod trait for server-side one-time payment verification.
//!
//! Implementations verify payment credentials against a typed [`ChargeRequest`],
//! ensuring consistent field names (amount, currency, recipient) across all
//! payment methods.

use crate::protocol::core::{ChallengeEcho, IntentName, MethodName, PaymentCredential, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::VerificationError;
use std::future::Future;

/// Result of non-mutating charge credential validation.
///
/// Validation proves that the credential is structurally and method-specifically
/// acceptable without consuming replay state or performing the terminal payment
/// operation. Use the server acceptance APIs to re-validate and accept payment.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ChargeValidation {
    /// Challenge echoed by the credential.
    pub challenge: ChallengeEcho,
    /// Validated credential.
    pub credential: PaymentCredential,
    /// Method-specific validation details.
    pub details: serde_json::Value,
    /// Validated payment intent.
    pub intent: IntentName,
    /// Validated payment method.
    pub method: MethodName,
    /// Parsed charge request.
    pub request: ChargeRequest,
    /// Optional payer identity.
    pub source: Option<String>,
    /// Payer identity established by method-specific validation, when the
    /// method can determine one (for example, the Tempo address that sent the
    /// payment).
    ///
    /// Unlike `source`, which the credential asserts, this is derived from the
    /// verified credential payload. Its format is method-specific.
    ///
    /// Validation does not settle: for a Tempo transaction (pull) credential it
    /// is the signer the transaction recovers to, and an access-key (keychain)
    /// signature's authorization is only enforced on chain at settlement. Treat
    /// it as the claimed payer until the payment settles, as in mppx.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
}

impl ChargeValidation {
    /// Build a validation result from a credential and parsed request.
    pub fn new(
        credential: &PaymentCredential,
        request: &ChargeRequest,
        details: serde_json::Value,
    ) -> Self {
        Self {
            challenge: credential.challenge.clone(),
            credential: credential.clone(),
            details,
            intent: credential.challenge.intent.clone(),
            method: credential.challenge.method.clone(),
            request: request.clone(),
            source: credential.source.clone(),
            payer: None,
        }
    }
}

/// Trait for payment methods that implement the "charge" intent.
///
/// ChargeMethod verifies one-time payment credentials on the server side.
/// All implementations use the same [`ChargeRequest`] schema, enforcing
/// consistent field names per the IETF spec.
///
/// # Intent = Schema, Method = Implementation
///
/// - **Intent** ("charge"): Defines the shared schema (`ChargeRequest`)
/// - **Method** (e.g., "tempo"): Implements verification for that schema
///
/// This design allows clients to parse any charge request consistently
/// while servers use method-specific verification logic.
///
/// # Examples
///
/// ## Implementing for a custom payment network
///
/// ```
/// use mpp::protocol::traits::{ChargeMethod, VerificationError};
/// use mpp::protocol::core::{PaymentCredential, Receipt};
/// use mpp::protocol::intents::ChargeRequest;
/// use std::future::Future;
///
/// #[derive(Clone)]
/// struct StripeChargeMethod {
///     api_key: String,
/// }
///
/// impl ChargeMethod for StripeChargeMethod {
///     fn method(&self) -> &str {
///         "stripe"
///     }
///
///     fn verify(
///         &self,
///         credential: &PaymentCredential,
///         request: &ChargeRequest,
///     ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
///         let credential = credential.clone();
///         let request = request.clone();
///         async move {
///             // Verify with Stripe API using request.amount, request.currency, etc.
///             Ok(Receipt::success("stripe", "pi_xxx"))
///         }
///     }
/// }
/// ```
///
/// ## Using with Axum
///
/// ```ignore
/// use axum::{extract::State, response::IntoResponse};
/// use mpp::protocol::traits::ChargeMethod;
///
/// async fn verify_payment<M: ChargeMethod>(
///     State(method): State<M>,
///     credential: PaymentCredential,
///     request: ChargeRequest,
/// ) -> impl IntoResponse {
///     match method.verify(&credential, &request).await {
///         Ok(receipt) => (StatusCode::OK, receipt.to_header()),
///         Err(e) => (StatusCode::PAYMENT_REQUIRED, e.to_string()),
///     }
/// }
/// ```
pub trait ChargeMethod: Clone + Send + Sync {
    /// Payment method identifier (e.g., "tempo", "stripe", "base").
    ///
    /// This should match the `method` field in payment challenges.
    fn method(&self) -> &str;

    /// Transform a charge request before challenge creation.
    ///
    /// This hook is called during **challenge creation only** (when `credential` is `None`).
    /// It allows methods to apply defaults and normalize the request before it gets
    /// encoded into the challenge. The credential parameter is provided for future
    /// extensibility but should typically be `None` at call sites.
    ///
    /// **Important**: This must be a fast, synchronous, deterministic operation.
    /// Do not perform network I/O here. Any async operations should happen in
    /// the method constructor or in validation/broadcast hooks.
    ///
    /// # Arguments
    ///
    /// * `request` - The charge request to transform
    /// * `credential` - Always `None` during challenge creation
    ///
    /// # Returns
    ///
    /// The transformed request. Default implementation returns the request unchanged.
    ///
    /// # Example
    ///
    /// ```ignore
    /// fn prepare_request(
    ///     &self,
    ///     request: ChargeRequest,
    ///     _credential: Option<&PaymentCredential>,
    /// ) -> ChargeRequest {
    ///     let mut req = request;
    ///     if req.currency.is_empty() {
    ///         req.currency = self.default_currency.clone();
    ///     }
    ///     if req.recipient.is_none() {
    ///         req.recipient = Some(self.default_recipient.clone());
    ///     }
    ///     req
    /// }
    /// ```
    fn prepare_request(
        &self,
        request: ChargeRequest,
        _credential: Option<&PaymentCredential>,
    ) -> ChargeRequest {
        request
    }

    /// Compare method-specific fields with the route's expected charge request.
    ///
    /// The server's `*_with_expected_request` APIs call this after their core
    /// request comparisons and before method validation or broadcast. `request`
    /// is decoded from the credential; `expected` is supplied by the caller.
    /// Compare only stable fields required by the method, rather than all of
    /// `methodDetails`, since other fields may legitimately vary.
    ///
    /// This must be a fast, synchronous, deterministic, non-mutating comparison.
    /// The decoded request is not yet authenticated at this stage: do not perform
    /// network I/O or treat a successful comparison as proof of payment. Challenge
    /// signature, expiry, body-digest, and pinned-field checks remain separate.
    /// Returning an error stops acceptance before validation or broadcast.
    ///
    /// The hook only adds checks: it runs after the core comparisons and cannot
    /// relax them. The default accepts the additional fields, preserving
    /// existing methods.
    /// Unbound acceptance APIs do not call this hook.
    ///
    /// This example requires a string `merchantAccount` in both requests while
    /// allowing unrelated method fields to vary.
    ///
    /// ```
    /// # use mpp::protocol::traits::{ChargeMethod, VerificationError};
    /// # use mpp::protocol::core::{PaymentCredential, Receipt};
    /// # use mpp::protocol::intents::ChargeRequest;
    /// # #[derive(Clone)]
    /// # struct InvoiceMethod;
    /// # impl ChargeMethod for InvoiceMethod {
    /// # fn method(&self) -> &str { "invoice" }
    /// fn validate_expected_request(
    ///     &self,
    ///     request: &ChargeRequest,
    ///     expected: &ChargeRequest,
    /// ) -> Result<(), VerificationError> {
    ///     let actual_account = request.method_details.as_ref()
    ///         .and_then(|details| details.get("merchantAccount"))
    ///         .and_then(|account| account.as_str());
    ///     let expected_account = expected.method_details.as_ref()
    ///         .and_then(|details| details.get("merchantAccount"))
    ///         .and_then(|account| account.as_str());
    ///     if actual_account.is_none() || actual_account != expected_account {
    ///         return Err(VerificationError::invalid_challenge("Merchant account mismatch"));
    ///     }
    ///     Ok(())
    /// }
    /// # async fn verify(&self, _: &PaymentCredential, _: &ChargeRequest)
    /// #     -> Result<Receipt, VerificationError> { unimplemented!() }
    /// # }
    /// # let method = InvoiceMethod;
    /// # let request = |details| ChargeRequest { method_details: details, ..Default::default() };
    /// # let expected = request(Some(serde_json::json!({"merchantAccount": "merchant-a", "quote": "old"})));
    /// # let matching = request(Some(serde_json::json!({"merchantAccount": "merchant-a", "quote": "new"})));
    /// # assert!(method.validate_expected_request(&matching, &expected).is_ok());
    /// # let other = request(Some(serde_json::json!({"merchantAccount": "merchant-b"})));
    /// # assert!(method.validate_expected_request(&other, &expected).is_err());
    /// # for details in [
    /// #     None,
    /// #     Some(serde_json::json!({})),
    /// #     Some(serde_json::json!({"merchantAccount": null})),
    /// #     Some(serde_json::json!({"merchantAccount": 123})),
    /// #     Some(serde_json::json!({"merchantAccount": true})),
    /// #     Some(serde_json::json!({"merchantAccount": []})),
    /// #     Some(serde_json::json!({"merchantAccount": {}})),
    /// # ] {
    /// #     let invalid = request(details);
    /// #     assert!(method.validate_expected_request(&invalid, &expected).is_err());
    /// #     assert!(method.validate_expected_request(&expected, &invalid).is_err());
    /// #     assert!(method.validate_expected_request(&invalid, &invalid).is_err());
    /// # }
    /// ```
    fn validate_expected_request(
        &self,
        _request: &ChargeRequest,
        _expected: &ChargeRequest,
    ) -> Result<(), VerificationError> {
        Ok(())
    }

    /// Whether this method supports non-mutating validation.
    ///
    /// Existing implementations default to the legacy combined verification
    /// lifecycle. Methods overriding [`Self::validate`] must return `true` so
    /// server acceptance paths validate before broadcasting.
    fn supports_validation(&self) -> bool {
        false
    }

    /// How long after its Challenge expires this method still accepts a
    /// `hash` or `zone` Credential, as mppx's `credentialGraceMs`.
    ///
    /// [`crate::server::Mpp`] issues charge Challenges with the expiry grace
    /// marker while this is nonzero and lets such a Credential for an expired
    /// Challenge reach the method within it. The default is
    /// [`zone_credential_grace`](Self::zone_credential_grace), itself zero: no
    /// grace.
    fn credential_grace(&self) -> std::time::Duration {
        #[allow(deprecated)]
        self.zone_credential_grace()
    }

    /// Deprecated: implement [`credential_grace`](Self::credential_grace),
    /// which also covers `hash` Credentials. Read only by its default.
    #[deprecated(note = "implement `credential_grace`, which also covers `hash` Credentials")]
    fn zone_credential_grace(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }

    /// Whether this method verifies `zone` Credentials.
    ///
    /// [`crate::server::Mpp`] refuses to issue a charge Challenge that offers
    /// Zones (`methodDetails.zones`) for a method that does not, such as a
    /// Tempo charge method that delegates verification to a relay. The default
    /// is `true`.
    fn verifies_zone_credentials(&self) -> bool {
        true
    }

    /// Validate a credential without consuming or broadcasting it.
    ///
    /// This is an advisory pre-check. Implementations must not reserve replay
    /// keys, sign fee-payer transactions, broadcast, or otherwise mutate payment
    /// state. The default reports that validation is unsupported.
    fn validate(
        &self,
        _credential: &PaymentCredential,
        _request: &ChargeRequest,
    ) -> impl Future<Output = Result<ChargeValidation, VerificationError>> + Send {
        let method = self.method().to_string();
        async move {
            Err(VerificationError::new(format!(
                "{method}/charge does not support non-mutating credential validation"
            )))
        }
    }

    /// Validate a credential right before [`Self::broadcast`], as mppx's
    /// `validate` for the `broadcast` operation.
    ///
    /// [`crate::server::Mpp`] calls it instead of [`Self::validate`] before
    /// broadcasting. A method may skip checks here that its broadcast settles
    /// anyway, such as a pre-broadcast simulation. The same rules as
    /// [`Self::validate`] apply. The default calls [`Self::validate`].
    fn validate_for_broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<ChargeValidation, VerificationError>> + Send {
        self.validate(credential, request)
    }

    /// Perform the terminal payment operation.
    ///
    /// [`crate::server::Mpp`] calls [`Self::validate_for_broadcast`] first for split-lifecycle
    /// methods. New methods should override this hook. The compatibility default
    /// invokes the legacy combined [`Self::verify`] hook.
    fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        self.verify(credential, request)
    }

    /// Perform the terminal operation after the server has authenticated the
    /// challenge HMAC and expiry. Direct callers must use `broadcast` unless
    /// they have independently performed those checks.
    fn broadcast_authenticated(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        self.broadcast(credential, request)
    }

    /// Legacy combined verification hook.
    ///
    /// Existing methods may implement only this hook. Split-lifecycle methods
    /// should preserve it for direct consumers by calling validation followed
    /// by broadcast, while server acceptance paths use those hooks directly.
    ///
    /// # Arguments
    ///
    /// * `credential` - The payment credential from the client
    /// * `request` - The typed charge request (parsed from challenge)
    ///
    /// # Returns
    ///
    /// * `Ok(Receipt)` - Payment was verified successfully
    /// * `Err(VerificationError)` - Verification failed
    fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::{ChallengeEcho, PaymentPayload};

    #[derive(Clone)]
    struct TestChargeMethod;

    #[allow(clippy::manual_async_fn)]
    impl ChargeMethod for TestChargeMethod {
        fn method(&self) -> &str {
            "test"
        }

        fn verify(
            &self,
            _credential: &PaymentCredential,
            _request: &ChargeRequest,
        ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
            async { Ok(Receipt::success("test", "test_ref")) }
        }
    }

    #[test]
    fn test_charge_method_name() {
        let method = TestChargeMethod;
        assert_eq!(method.method(), "test");
    }

    #[test]
    fn test_charge_method_prepare_request_defaults_to_identity() {
        let method = TestChargeMethod;
        let request = ChargeRequest {
            amount: "100".into(),
            currency: "USD".into(),
            ..Default::default()
        };

        let prepared = method.prepare_request(request.clone(), None);

        assert_eq!(prepared.amount, request.amount);
        assert_eq!(prepared.currency, request.currency);
    }

    #[tokio::test]
    async fn test_charge_method_verify() {
        let method = TestChargeMethod;
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "charge".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw("eyJ0ZXN0IjoidmFsdWUifQ"),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::new(echo, PaymentPayload::hash("0x123"));
        let request = ChargeRequest {
            amount: "1000".into(),
            currency: "usd".into(),
            ..Default::default()
        };

        let result = method.verify(&credential, &request).await;
        assert!(result.is_ok());
        let receipt = result.unwrap();
        assert_eq!(receipt.reference, "test_ref");
    }

    #[tokio::test]
    async fn test_charge_method_broadcast_falls_back_to_legacy_verify() {
        let method = TestChargeMethod;
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "charge".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw("e30"),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::new(echo, PaymentPayload::hash("0x123"));

        let receipt = method
            .broadcast(&credential, &ChargeRequest::default())
            .await
            .unwrap();

        assert_eq!(receipt.reference, "test_ref");
    }

    #[tokio::test]
    async fn test_legacy_charge_method_reports_validation_unsupported() {
        let method = TestChargeMethod;
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "charge".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw("e30"),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
        };
        let credential = PaymentCredential::new(echo, PaymentPayload::hash("0x123"));

        let error = method
            .validate(&credential, &ChargeRequest::default())
            .await
            .unwrap_err();

        assert!(error.message.contains("test/charge"));
        assert!(error.message.contains("does not support non-mutating"));
    }

    #[test]
    fn test_charge_validation_serializes_public_contract() {
        let request = ChargeRequest {
            amount: "100".into(),
            currency: "USD".into(),
            ..Default::default()
        };
        let credential = PaymentCredential::with_source(
            ChallengeEcho {
                id: "challenge".into(),
                realm: "test.com".into(),
                method: "test".into(),
                intent: "charge".into(),
                request: crate::protocol::core::Base64UrlJson::from_typed(&request).unwrap(),
                expires: None,
                description: None,
                digest: None,
                opaque: None,
                header: None,
            },
            "did:example:payer",
            PaymentPayload::hash("0x123"),
        );

        let value = serde_json::to_value(ChargeValidation::new(
            &credential,
            &request,
            serde_json::json!({ "mode": "test" }),
        ))
        .unwrap();

        assert_eq!(value["challenge"]["id"], "challenge");
        assert_eq!(value["credential"]["source"], "did:example:payer");
        assert_eq!(value["details"]["mode"], "test");
        assert_eq!(value["intent"], "charge");
        assert_eq!(value["method"], "test");
        assert_eq!(value["request"]["amount"], "100");
        assert_eq!(value["source"], "did:example:payer");
    }
}
