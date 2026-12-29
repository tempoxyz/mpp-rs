//! Charge credential verification.
//!
//! Every entry point here hands its Credential to
//! [`Mpp::bind_charge_credential`](super::binding) first and passes the
//! method the request that returns.

use super::binding::ChargeBinding;
use super::{ChargeRoute, Mpp};
use crate::protocol::core::{PaymentCredential, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ChargeMethod, ChargeValidation, VerificationError};
use crate::server::events::PaymentSuccessContext;

/// Decides whether a Credential may settle, after its HMAC, expiry, body
/// digest and pinned fields are checked and before it is validated or
/// broadcast. Identity payment checks use it.
pub(crate) trait CredentialGate: Send + Sync {
    /// Whether `credential` may settle.
    fn admit<'a>(
        &'a self,
        credential: &'a PaymentCredential,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>;
}

/// The error for a route that cannot be built from the handler's settings.
#[cfg(any(feature = "tempo", feature = "stripe"))]
fn route_error(error: crate::error::MppError) -> VerificationError {
    VerificationError::new(format!("Failed to build expected charge request: {error}"))
}

impl<M, S> Mpp<M, S>
where
    M: ChargeMethod,
{
    /// Validate a payment credential without consuming or broadcasting it.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn validate_credential(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_bound(credential, ChargeBinding::Unbound, None)
            .await
    }

    /// Validate a credential against the actual request body without accepting payment.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn validate_credential_with_body(
        &self,
        credential: &PaymentCredential,
        body: &[u8],
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_bound(credential, ChargeBinding::Unbound, Some(body))
            .await
    }

    /// Validate a credential against expected route values without accepting payment.
    ///
    /// Applies core comparisons and [`ChargeMethod::validate_expected_request`].
    pub async fn validate_credential_with_expected_request(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_bound(credential, ChargeBinding::Route(expected), None)
            .await
    }

    /// Validate a credential against expected route values and body bytes.
    ///
    /// Applies core comparisons and [`ChargeMethod::validate_expected_request`].
    pub async fn validate_credential_with_expected_request_and_body(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
        body: &[u8],
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_bound(credential, ChargeBinding::Route(expected), Some(body))
            .await
    }

    /// Re-validate and accept a payment credential.
    ///
    /// Not bound to a route: this accepts any unexpired charge challenge this
    /// handler issued, whatever its amount, and the method sees the request
    /// the credential echoes. A handler that serves routes with different
    /// prices must compare the credential with the route's request, using
    /// [`Self::verify_route`] or
    /// [`Self::broadcast_credential_with_expected_request`]. Otherwise a
    /// credential paid for the cheapest route unlocks every other one.
    pub async fn broadcast_credential(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Unbound, None, None)
            .await?
            .ok_or_else(Self::refused)
    }

    /// Re-validate and accept a credential bound to the actual request body.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn broadcast_credential_with_body(
        &self,
        credential: &PaymentCredential,
        body: &[u8],
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Unbound, Some(body), None)
            .await?
            .ok_or_else(Self::refused)
    }

    /// Re-validate and accept a credential matching expected route values.
    ///
    /// Applies core comparisons and [`ChargeMethod::validate_expected_request`].
    pub async fn broadcast_credential_with_expected_request(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Route(expected), None, None)
            .await?
            .ok_or_else(Self::refused)
    }

    /// Re-validate and accept a credential matching expected route values and body bytes.
    ///
    /// Applies core comparisons and [`ChargeMethod::validate_expected_request`].
    pub async fn broadcast_credential_with_expected_request_and_body(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
        body: &[u8],
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Route(expected), Some(body), None)
            .await?
            .ok_or_else(Self::refused)
    }

    /// Accept a credential for a [`ChargeRoute`].
    ///
    /// The route is the source of what the credential must have paid for: its
    /// amount, currency, recipient, external ID, memo and splits, realm,
    /// body digest and expiry. A credential issued for a route with other
    /// terms is rejected before the method sees it, so a payment for a cheaper
    /// route cannot be replayed here.
    pub async fn verify_route(
        &self,
        credential: &PaymentCredential,
        route: &ChargeRoute<'_>,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(
            credential,
            ChargeBinding::Route(route.expected()),
            route.body(),
            None,
        )
        .await?
        .ok_or_else(Self::refused)
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`charge()`](Self::charge).
    ///
    /// Rejects a credential whose challenge was issued for another amount,
    /// currency or recipient, so a payment for a cheaper route cannot be
    /// replayed here. `amount` is in dollars, as for `charge()`.
    #[cfg(feature = "tempo")]
    #[deprecated(
        since = "0.30.2",
        note = "build the route with `charge_route()` and use `verify_route()`"
    )]
    pub async fn verify_charge(
        &self,
        credential: &PaymentCredential,
        amount: &str,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.verify_charge_store()?;
        let route = self
            .charge_route(amount, crate::server::ChargeOptions::default())
            .map_err(route_error)?;
        self.verify_route(credential, &route).await
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`charge_with_options()`](Self::charge_with_options).
    ///
    /// Pass the options the route issues its challenges with. See
    /// [`verify_charge()`](Self::verify_charge).
    #[cfg(feature = "tempo")]
    #[deprecated(
        since = "0.30.2",
        note = "build the route with `charge_route()` and use `verify_route()`"
    )]
    pub async fn verify_charge_with_options(
        &self,
        credential: &PaymentCredential,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.verify_charge_store()?;
        let route = self.charge_route(amount, options).map_err(route_error)?;
        self.verify_route(credential, &route).await
    }

    /// Backwards-compatible alias for [`Self::broadcast_credential_with_expected_request`].
    pub async fn verify_credential_with_expected_request(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_credential_with_expected_request(credential, expected)
            .await
    }

    /// Backwards-compatible alias for
    /// [`Self::broadcast_credential_with_expected_request_and_body`].
    pub async fn verify_credential_with_expected_request_and_body(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
        body: &[u8],
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_credential_with_expected_request_and_body(credential, expected, body)
            .await
    }

    /// Validate a charge credential with an explicit request without accepting payment.
    ///
    /// `request` is the server's own request and is not compared with the
    /// credential's challenge: see
    /// [`Self::validate_credential_with_expected_request`] for that.
    pub async fn validate(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_bound(credential, ChargeBinding::Request(request), None)
            .await
    }

    async fn validate_bound(
        &self,
        credential: &PaymentCredential,
        binding: ChargeBinding<'_>,
        body: Option<&[u8]>,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        let request = self.bind_charge_credential(credential, binding, body)?;
        self.method.validate(credential, &request).await
    }

    async fn validate_before_broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<Option<ChargeValidation>, VerificationError> {
        if self.method.supports_validation() {
            return self
                .method
                .validate_for_broadcast(credential, request)
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// Re-validate and perform the terminal payment operation for an
    /// explicit request.
    ///
    /// `request` is the server's own request and is not compared with the
    /// credential's challenge: see
    /// [`Self::broadcast_credential_with_expected_request`] for that.
    pub async fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Request(request), None, None)
            .await?
            .ok_or_else(Self::refused)
    }

    fn refused() -> VerificationError {
        VerificationError::new("credential refused before settlement")
    }

    /// Accept a credential matching expected route values, if `gate` admits
    /// it once its HMAC, expiry, body digest and pinned fields check out.
    ///
    /// Returns `None` when the gate refuses; the credential is then neither
    /// validated nor broadcast.
    #[allow(dead_code)]
    pub(crate) async fn verify_credential_with_expected_request_gated(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
        body: Option<&[u8]>,
        gate: Option<&dyn CredentialGate>,
    ) -> std::result::Result<Option<Receipt>, VerificationError> {
        self.broadcast_bound(credential, ChargeBinding::Route(expected), body, gate)
            .await
    }

    async fn broadcast_bound(
        &self,
        credential: &PaymentCredential,
        binding: ChargeBinding<'_>,
        body: Option<&[u8]>,
        gate: Option<&dyn CredentialGate>,
    ) -> std::result::Result<Option<Receipt>, VerificationError> {
        // Binding (id, digest, realm and route) and expiry come first, as the
        // core spec orders them; replay and payment checks belong to the
        // method, which sees only the request binding returns.
        let request = self.bind_charge_credential(credential, binding, body)?;
        let request = &request;
        // An identity payment check runs before the payment is validated or
        // broadcast, as mppx runs it before settlement.
        if let Some(gate) = gate {
            if !gate.admit(credential).await {
                return Ok(None);
            }
        }
        let validation = self.validate_before_broadcast(credential, request).await?;
        let receipt = self
            .method
            .broadcast_authenticated(credential, request)
            .await?;
        self.events
            .emit_payment_success(PaymentSuccessContext {
                credential: credential.clone(),
                receipt: receipt.clone(),
                request: serde_json::to_value(request).unwrap_or(serde_json::Value::Null),
                method: credential.challenge.method.as_str().to_string(),
                intent: credential.challenge.intent.as_str().to_string(),
                management_response: false,
                payer: validation.and_then(|validation| validation.payer),
            })
            .await;
        Ok(Some(receipt))
    }

    /// Backwards-compatible alias for [`Self::broadcast`].
    pub async fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast(credential, request).await
    }
}

#[cfg(feature = "stripe")]
impl<S> Mpp<crate::protocol::methods::stripe::method::ChargeMethod, S> {
    /// Accept a credential for a route that charges `amount` with
    /// [`stripe_charge()`](Self::stripe_charge).
    ///
    /// Rejects a credential whose challenge was issued for another amount or
    /// currency, so a payment for a cheaper route cannot be replayed here.
    #[deprecated(
        since = "0.30.2",
        note = "build the route with `stripe_charge_route()` and use `verify_route()`"
    )]
    pub async fn stripe_verify_charge(
        &self,
        credential: &PaymentCredential,
        amount: &str,
    ) -> std::result::Result<Receipt, VerificationError> {
        let route = self
            .stripe_charge_route(amount, crate::server::StripeChargeOptions::default())
            .map_err(route_error)?;
        self.verify_route(credential, &route).await
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`stripe_charge_with_options()`](Self::stripe_charge_with_options).
    ///
    /// Pass the options the route issues its challenges with. See
    /// [`stripe_verify_charge()`](Self::stripe_verify_charge).
    #[deprecated(
        since = "0.30.2",
        note = "build the route with `stripe_charge_route()` and use `verify_route()`"
    )]
    pub async fn stripe_verify_charge_with_options(
        &self,
        credential: &PaymentCredential,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
    ) -> std::result::Result<Receipt, VerificationError> {
        let route = self
            .stripe_charge_route(amount, options)
            .map_err(route_error)?;
        self.verify_route(credential, &route).await
    }
}
