//! Charge credential verification.

use super::Mpp;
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

/// Whether two base-10 amounts are equal numerically: receivers accept
/// leading zeros, as the Tempo charge spec requires. Anything that is not a
/// digit string compares as text.
fn same_amount(a: &str, b: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if digits(a) && digits(b) {
        a.trim_start_matches('0') == b.trim_start_matches('0')
    } else {
        a == b
    }
}

/// An `opaque` in the form it is matched in: a JSON object without the
/// per-challenge nonces and the expiry grace marker (an object left empty counts as absent), any other
/// JSON value as is, and a value that is not JSON as its raw text.
#[derive(Debug, PartialEq)]
enum MatchedOpaque {
    Json(serde_json::Value),
    Raw(String),
}

fn matched_opaque(opaque: Option<&crate::protocol::core::Base64UrlJson>) -> Option<MatchedOpaque> {
    let opaque = opaque?;
    match opaque.decode_value() {
        Ok(serde_json::Value::Object(mut members)) => {
            members.remove(super::NONCE_KEY);
            members.remove(super::LEGACY_NONCE_KEY);
            members.remove(crate::protocol::core::expiry_grace::EXPIRY_GRACE_KEY);
            (!members.is_empty()).then_some(MatchedOpaque::Json(serde_json::Value::Object(members)))
        }
        Ok(other) => Some(MatchedOpaque::Json(other)),
        Err(_) => Some(MatchedOpaque::Raw(opaque.raw().to_string())),
    }
}

impl<M, S> Mpp<M, S>
where
    M: ChargeMethod,
{
    /// Reject unless the credential's echoed `opaque` equals the configured
    /// one, ignoring the per-challenge `_mpp_nonce` and mppx's `_mppx_nonce`,
    /// and the expiry grace marker (`_mppx_expiry_grace`) that Tempo charge
    /// challenges carry while `credential_grace` is on.
    pub(super) fn verify_opaque(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<(), VerificationError> {
        let mismatch = || {
            VerificationError::with_code(
                "credential opaque data does not match this route's requirements",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            )
        };
        let configured = matched_opaque(self.config.opaque.as_ref());
        let echoed = matched_opaque(credential.challenge.opaque.as_ref());
        if echoed != configured {
            return Err(mismatch());
        }
        Ok(())
    }

    /// Refuse to settle a charge when [`Mpp::create()`](super::Mpp::create)
    /// found the default in-memory replay store in production or on a
    /// multi-instance platform.
    ///
    /// The refusal is the server's own configuration fault, so it carries the
    /// internal code: it maps to a masked 500, as issuance does, and not to a
    /// payment problem a new Credential could fix.
    fn verify_charge_store(&self) -> std::result::Result<(), VerificationError> {
        #[cfg(feature = "tempo")]
        if let Some(refusal) = &self.config.charge_store_refusal {
            return Err(VerificationError::internal(refusal.clone()));
        }
        Ok(())
    }

    /// Tier-2 pinned field verification.
    ///
    /// After the HMAC check (Tier 1) confirms the echoed challenge was issued
    /// by this server, this check compares economically-significant fields
    /// from the credential against the server's current configuration to
    /// prevent cross-route credential replay attacks.
    ///
    /// `bound` says whether the caller already compared the credential's
    /// request with the route's expected request.
    pub(super) fn verify_pinned_fields(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
        bound: bool,
    ) -> std::result::Result<(), VerificationError> {
        // Challenge-level fields: method, intent, realm
        if credential.challenge.method.as_str() != self.method.method() {
            return Err(VerificationError::with_code(
                format!(
                    "credential method '{}' does not match this route's requirements (expected '{}')",
                    credential.challenge.method, self.method.method()
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if !credential.challenge.intent.is_charge() {
            return Err(VerificationError::with_code(
                format!(
                    "credential intent '{}' does not match this route's requirements (expected 'charge')",
                    credential.challenge.intent
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if credential.challenge.realm != self.config.realm {
            return Err(VerificationError::with_code(
                format!(
                    "credential realm '{}' does not match this route's requirements (expected '{}')",
                    credential.challenge.realm, self.config.realm
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        self.verify_opaque(credential)?;

        // Request-level core fields: currency, recipient
        if !self.config.currencies.is_empty() && !self.offers_currency(&request.currency) {
            return Err(VerificationError::with_code(
                format!(
                    "credential currency '{}' does not match this route's requirements",
                    request.currency
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if let Some(ref expected_recipient) = self.config.recipient {
            if request.recipient.as_deref() != Some(expected_recipient.as_str()) {
                return Err(VerificationError::with_code(
                    "credential recipient does not match this route's requirements",
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ));
            }
        }

        // Request-level method fields: chainId (fail-closed when expected but missing)
        if let Some(expected_chain_id) = self.config.chain_id {
            let actual_chain_id = request
                .method_details
                .as_ref()
                .and_then(|md| md.get("chainId"))
                .and_then(|v| match v {
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    serde_json::Value::String(s) => Some(s.clone()),
                    _ => None,
                });

            if actual_chain_id.as_deref() != Some(&*expected_chain_id.to_string()) {
                return Err(VerificationError::with_code(
                    format!(
                        "credential chainId {:?} does not match this route's requirements (expected '{}')",
                        actual_chain_id, expected_chain_id
                    ),
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ));
            }
        }

        #[cfg(feature = "tempo")]
        self.verify_zone(credential, bound)?;
        // Only Zone checks read it.
        #[cfg(not(feature = "tempo"))]
        let _ = bound;

        Ok(())
    }

    /// Reject a `zone` credential from a Zone its challenge does not accept.
    ///
    /// The HMAC-verified challenge's own `methodDetails.zones` decides, so a
    /// route that issues its challenges for other Zones than the handler's
    /// (`charge_challenge_with_options` with explicit `zones`) keeps
    /// verifying them. Unbound verification (`bound` false) also holds the
    /// credential to this handler's Zone ID list, so it never takes a
    /// withdrawal from another Zone for a challenge another handler sharing
    /// its secret and realm issued.
    #[cfg(feature = "tempo")]
    fn verify_zone(
        &self,
        credential: &PaymentCredential,
        bound: bool,
    ) -> std::result::Result<(), VerificationError> {
        use crate::protocol::methods::tempo::zone::{self, Zones};

        let Ok(payload) = credential.charge_payload() else {
            return Ok(());
        };
        if !payload.is_zone() {
            return Ok(());
        }
        let parse_zones = |zones: Option<&serde_json::Value>| {
            zones.and_then(|zones| serde_json::from_value::<Zones>(zones.clone()).ok())
        };
        let challenge_zones =
            Self::decode_credential_request(credential)
                .ok()
                .and_then(|request| {
                    parse_zones(
                        request
                            .method_details
                            .as_ref()
                            .and_then(|details| details.get("zones")),
                    )
                });
        let accepted = payload.zone_id().is_some_and(|id| {
            zone::is_accepted(challenge_zones.as_ref(), id)
                && (bound
                    || !matches!(
                        parse_zones(self.config.zones.as_ref()),
                        Some(Zones::Ids(ref ids)) if !ids.contains(&id)
                    ))
        });
        if !accepted {
            return Err(VerificationError::with_code(
                format!(
                    "credential Zone {:?} does not match this route's requirements",
                    payload.zone_id()
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }
        Ok(())
    }

    /// Verify the challenge HMAC and reject expired challenges.
    ///
    /// Shared validation used by both charge and session verification paths.
    pub(super) fn verify_hmac_and_expiry(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<(), VerificationError> {
        self.verify_hmac(credential)?;
        self.verify_expiry(credential)
    }

    /// Reject a credential whose challenge this handler did not issue, or
    /// any credential when the secret key is too short to bind challenges.
    pub(super) fn verify_hmac(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<(), VerificationError> {
        self.check_secret_key().map_err(|error| {
            VerificationError::with_code(
                error.to_string(),
                crate::protocol::traits::ErrorCode::Internal,
            )
        })?;
        if !self.issued_challenge(credential) {
            return Err(VerificationError::with_code(
                "Challenge ID mismatch - not issued by this server",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }
        Ok(())
    }

    /// Reject a credential whose challenge has no `expires` or has expired.
    pub(super) fn verify_expiry(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<(), VerificationError> {
        let expires = credential.challenge.expires.as_deref().ok_or_else(|| {
            VerificationError::with_code(
                "Challenge missing required expires field",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            )
        })?;

        let expires_at =
            time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
                .map_err(|_| {
                    VerificationError::invalid_challenge("Invalid expires timestamp in challenge")
                })?;

        if expires_at <= time::OffsetDateTime::now_utc()
            && !self.in_credential_grace(credential, expires_at)
        {
            return Err(VerificationError::expired(format!(
                "Challenge expired at {}",
                expires
            )));
        }

        Ok(())
    }

    /// Whether an expired challenge's credential is a `hash` or `zone`
    /// Credential still within the handler's `credential_grace`, as mppx's
    /// `credentialGraceMs`. Only those get the grace: the method then requires
    /// their transaction to predate the expiry.
    #[cfg(feature = "tempo")]
    fn in_credential_grace(
        &self,
        credential: &PaymentCredential,
        expires_at: time::OffsetDateTime,
    ) -> bool {
        use crate::protocol::core::expiry_grace::{has_expiry_grace, has_hash_expiry_grace};
        let grace = self.config.credential_grace;
        if grace.is_zero() {
            return false;
        }
        // Only a challenge issued with the grace on, which carries the
        // HMAC-bound marker, gets it; a `hash` Credential only for the marker
        // this release issues.
        let opaque = credential.challenge.opaque.as_ref();
        let eligible = credential.charge_payload().is_ok_and(|payload| {
            (payload.is_zone() && has_expiry_grace(opaque))
                || (payload.is_hash() && has_hash_expiry_grace(opaque))
        });
        // Compare the time since expiry with the grace instead of adding the
        // grace to the expiry: a custom method's grace is unbounded, and the
        // sum can overflow.
        eligible && time::OffsetDateTime::now_utc() - expires_at < grace
    }

    #[cfg(not(feature = "tempo"))]
    fn in_credential_grace(
        &self,
        _credential: &PaymentCredential,
        _expires_at: time::OffsetDateTime,
    ) -> bool {
        false
    }

    /// Whether the credential's challenge ID is this handler's HMAC over the
    /// echoed challenge, under its current or a previous secret key, i.e.
    /// this handler issued it.
    fn issued_challenge(&self, credential: &PaymentCredential) -> bool {
        // Every key is tried, so the time taken does not say which one matched.
        self.verification_secret_keys()
            .fold(false, |issued, secret_key| {
                let expected_id = crate::protocol::core::compute_challenge_id_with_header(
                    secret_key,
                    &self.config.realm,
                    credential.challenge.method.as_str(),
                    credential.challenge.intent.as_str(),
                    credential.challenge.request.canonical_raw().as_ref(),
                    credential.challenge.expires.as_deref(),
                    credential.challenge.digest.as_deref(),
                    credential.challenge.opaque.as_ref().map(|o| o.raw()),
                    credential.challenge.header.as_deref(),
                );
                crate::protocol::core::constant_time_eq(&credential.challenge.id, &expected_id)
                    | issued
            })
    }

    /// Whether this handler issued the credential's challenge for a route
    /// charging `expected`: its HMAC matches and the echoed request passes the
    /// same expected-request checks as
    /// [`broadcast_credential_with_expected_request`](Self::broadcast_credential_with_expected_request).
    ///
    /// Checks nothing else (expiry, payload) and accepts no payment; composed
    /// verification uses it to pick which route verifies a credential.
    pub(crate) fn issued_challenge_for(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
    ) -> bool {
        self.check_secret_key().is_ok()
            && self.issued_challenge(credential)
            && Self::decode_credential_request(credential).is_ok_and(|request| {
                self.verify_expected_request_matches(credential, &request, expected)
                    .is_ok()
            })
    }

    fn decode_credential_request(
        credential: &PaymentCredential,
    ) -> std::result::Result<ChargeRequest, VerificationError> {
        credential.challenge.request.decode().map_err(|e| {
            VerificationError::invalid_challenge(format!("Failed to decode request: {e}"))
        })
    }

    /// Validate a payment credential without consuming or broadcasting it.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn validate_credential(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        let request = Self::decode_credential_request(credential)?;
        self.validate(credential, &request).await
    }

    /// Validate a credential against the actual request body without accepting payment.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn validate_credential_with_body(
        &self,
        credential: &PaymentCredential,
        body: &[u8],
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        let request = Self::decode_credential_request(credential)?;
        self.validate_with_body(credential, &request, Some(body), false)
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
        let request = Self::decode_credential_request(credential)?;
        self.verify_expected_request_matches(credential, &request, expected)?;
        self.validate_with_body(credential, &request, None, true)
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
        let request = Self::decode_credential_request(credential)?;
        self.verify_expected_request_matches(credential, &request, expected)?;
        self.validate_with_body(credential, &request, Some(body), true)
            .await
    }

    /// Re-validate and accept a payment credential.
    ///
    /// Not bound to a route: this accepts any unexpired charge challenge this
    /// handler issued, whatever its amount. A handler that serves routes with
    /// different prices must compare the credential with the route's request,
    /// using [`Self::broadcast_credential_with_expected_request`] or
    /// [`Self::verify_charge`]. Otherwise a credential paid for the cheapest
    /// route unlocks every other one.
    pub async fn broadcast_credential(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<Receipt, VerificationError> {
        let request = Self::decode_credential_request(credential)?;
        self.broadcast(credential, &request).await
    }

    /// Re-validate and accept a credential bound to the actual request body.
    ///
    /// Not bound to a route: see [`Self::broadcast_credential`].
    pub async fn broadcast_credential_with_body(
        &self,
        credential: &PaymentCredential,
        body: &[u8],
    ) -> std::result::Result<Receipt, VerificationError> {
        let request = Self::decode_credential_request(credential)?;
        self.broadcast_with_body(credential, &request, Some(body), false)
            .await
    }

    /// Re-validate and accept a credential matching expected route values.
    ///
    /// Applies core comparisons and [`ChargeMethod::validate_expected_request`].
    pub async fn broadcast_credential_with_expected_request(
        &self,
        credential: &PaymentCredential,
        expected: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        let request = Self::decode_credential_request(credential)?;
        self.verify_expected_request_matches(credential, &request, expected)?;
        self.broadcast_with_body(credential, &request, None, true)
            .await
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
        let request = Self::decode_credential_request(credential)?;
        self.verify_expected_request_matches(credential, &request, expected)?;
        self.broadcast_with_body(credential, &request, Some(body), true)
            .await
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`charge()`](Self::charge).
    ///
    /// Rejects a credential whose challenge was issued for another amount,
    /// currency or recipient, so a payment for a cheaper route cannot be
    /// replayed here. `amount` is in dollars, as for `charge()`.
    #[cfg(feature = "tempo")]
    pub async fn verify_charge(
        &self,
        credential: &PaymentCredential,
        amount: &str,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.verify_charge_with_options(credential, amount, crate::server::ChargeOptions::default())
            .await
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`charge_with_options()`](Self::charge_with_options).
    ///
    /// Pass the options the route issues its challenges with. See
    /// [`verify_charge()`](Self::verify_charge).
    #[cfg(feature = "tempo")]
    pub async fn verify_charge_with_options(
        &self,
        credential: &PaymentCredential,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.verify_charge_store()?;
        let expected = self.expected_charge_request(amount, options).map_err(|e| {
            VerificationError::new(format!("Failed to build expected charge request: {e}"))
        })?;
        // A route that does not sponsor (it opted out with fee_payer:
        // Some(false), or has no fee payer) must not sponsor a credential
        // issued for a sponsored route at the same price.
        self.broadcast_credential_with_expected_request(credential, &expected)
            .await
    }

    /// Backwards-compatible alias for [`Self::broadcast_credential`].
    #[deprecated(
        since = "0.15.0",
        note = "accepts a credential paid for any route of this handler, whatever its price; use `verify_charge` (Tempo), `stripe_verify_charge` (Stripe) or `verify_credential_with_expected_request`. `broadcast_credential` keeps the unbound behavior"
    )]
    pub async fn verify_credential(
        &self,
        credential: &PaymentCredential,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_credential(credential).await
    }

    /// Backwards-compatible alias for [`Self::broadcast_credential_with_body`].
    #[deprecated(
        since = "0.15.0",
        note = "accepts a credential paid for any route of this handler, whatever its price; use `verify_credential_with_expected_request_and_body`. `broadcast_credential_with_body` keeps the unbound behavior"
    )]
    pub async fn verify_credential_with_body(
        &self,
        credential: &PaymentCredential,
        body: &[u8],
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_credential_with_body(credential, body).await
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

    fn verify_expected_request_matches(
        &self,
        _credential: &PaymentCredential,
        request: &ChargeRequest,
        expected: &ChargeRequest,
    ) -> std::result::Result<(), VerificationError> {
        if !same_amount(&request.amount, &expected.amount) {
            return Err(VerificationError::with_code(
                format!(
                    "Amount mismatch: credential has {} but endpoint expects {}",
                    request.amount, expected.amount
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        // A route built from this handler's bound currencies accepts any of
        // them, since each was offered as an equivalent challenge.
        if request.currency != expected.currency
            && !(self.offers_currency(&expected.currency)
                && self.offers_currency(&request.currency))
        {
            return Err(VerificationError::with_code(
                format!(
                    "Currency mismatch: credential has {} but endpoint expects {}",
                    request.currency, expected.currency
                ),
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if request.recipient != expected.recipient {
            return Err(VerificationError::with_code(
                "Recipient mismatch: credential was issued for a different recipient",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if request.mppx_scope != expected.mppx_scope {
            return Err(VerificationError::with_code(
                "Framework scope mismatch: credential was issued for a different route",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        if request.external_id != expected.external_id {
            return Err(VerificationError::with_code(
                "External ID mismatch: credential was issued for a different order",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            ));
        }

        #[cfg(feature = "tempo")]
        if _credential.challenge.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME {
            let req_transfers =
                crate::protocol::methods::tempo::transfers::get_request_transfers(request)
                    .map_err(|e| {
                        VerificationError::with_code(
                            format!("Invalid Tempo request in credential: {e}"),
                            crate::protocol::traits::ErrorCode::InvalidCredential,
                        )
                    })?;
            let expected_transfers =
                crate::protocol::methods::tempo::transfers::get_request_transfers(expected)
                    .map_err(|e| {
                        VerificationError::with_code(
                            format!("Invalid expected Tempo request: {e}"),
                            crate::protocol::traits::ErrorCode::Internal,
                        )
                    })?;

            let mut unmatched = req_transfers;
            let same_transfers = unmatched.len() == expected_transfers.len()
                && expected_transfers.into_iter().all(|expected| {
                    unmatched
                        .iter()
                        .position(|actual| *actual == expected)
                        .map(|index| unmatched.swap_remove(index))
                        .is_some()
                });
            if !same_transfers {
                return Err(VerificationError::with_code(
                    "Tempo transfer routing mismatch: credential was issued with different memo or splits",
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ));
            }

            // The Zones a challenge accepts decide which Zone withdrawals pay
            // it, so they bind the credential to the route like mppx's
            // `chargeBinding`.
            // Compared as sets: the order and repeats of listed Zone IDs never
            // change which withdrawals pay a challenge.
            let normalize = |zones: serde_json::Value| {
                use crate::protocol::methods::tempo::zone::Zones;
                match serde_json::from_value::<Zones>(zones.clone()) {
                    Ok(Zones::Ids(mut ids)) => {
                        ids.sort_unstable();
                        ids.dedup();
                        serde_json::json!(ids)
                    }
                    Ok(Zones::Any) => serde_json::Value::Bool(true),
                    Err(_) => zones,
                }
            };
            let zones = |request: &ChargeRequest| {
                request
                    .method_details
                    .as_ref()
                    .and_then(|details| details.get("zones"))
                    .filter(|zones| !zones.is_null())
                    .cloned()
                    .map(normalize)
            };
            // An expected request that leaves Zones unset takes this handler's,
            // as the challenges it issues from caller-built requests do; an
            // explicit `"zones": null` expects none.
            let sets_zones = expected
                .method_details
                .as_ref()
                .is_some_and(|details| details.get("zones").is_some());
            let expected_zones = if sets_zones {
                zones(expected)
            } else {
                self.config.zones.clone().map(normalize)
            };
            if zones(request) != expected_zones {
                return Err(VerificationError::with_code(
                    "Zone mismatch: credential was issued for different Zones",
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ));
            }

            // The settlement policy a challenge offers binds the credential
            // to the route too. A credential issued for a sponsored route is
            // never co-signed for a route that does not sponsor, as mppx
            // sponsors only when the route allows it, and the payment modes
            // must match, as in mppx's `chargeBinding`.
            {
                use crate::protocol::methods::tempo::charge::TempoChargeExt;
                // An expected request that leaves `feePayer` unset takes this
                // handler's default sponsorship, as the challenges it issues
                // do; an explicit value, including `false`, is used as given.
                let sets_fee_payer = expected
                    .method_details
                    .as_ref()
                    .is_some_and(|details| details.get("feePayer").is_some());
                let expected_sponsors = if sets_fee_payer {
                    expected.fee_payer()
                } else {
                    self.config.fee_payer
                };
                if request.fee_payer() && !expected_sponsors {
                    return Err(VerificationError::with_code(
                        "Tempo settlement policy mismatch: credential was issued for a fee-sponsored route",
                        crate::protocol::traits::ErrorCode::InvalidChallenge,
                    ));
                }
            }
            // Compared as sets, after the normalization issuance applies (a
            // server memo leaves out `push`); an omitted list allows both.
            let modes = |request: &ChargeRequest| {
                let mut request = request.clone();
                if crate::protocol::methods::tempo::exclude_push_for_server_memo(&mut request)
                    .is_err()
                {
                    return None;
                }
                let mut modes: Vec<String> = match request
                    .method_details
                    .as_ref()
                    .and_then(|details| details.get("supportedModes"))
                {
                    None | Some(serde_json::Value::Null) => vec!["pull".into(), "push".into()],
                    Some(serde_json::Value::Array(modes)) => modes
                        .iter()
                        .map(|mode| match mode.as_str() {
                            Some(mode) => mode.to_owned(),
                            None => mode.to_string(),
                        })
                        .collect(),
                    Some(other) => vec![other.to_string()],
                };
                modes.sort_unstable();
                modes.dedup();
                Some(modes)
            };
            // Issuance normalizes with the handler's Zones when the request
            // leaves them unset, so the expected side does too.
            let mut expected_with_zones = expected.clone();
            if !sets_zones {
                if let Some(zones) = &self.config.zones {
                    if let Some(details) = expected_with_zones
                        .method_details
                        .get_or_insert_with(|| serde_json::json!({}))
                        .as_object_mut()
                    {
                        details.insert("zones".into(), zones.clone());
                    }
                }
            }
            let request_modes = modes(request);
            if request_modes.is_none() || request_modes != modes(&expected_with_zones) {
                return Err(VerificationError::with_code(
                    "Tempo settlement policy mismatch: credential was issued with different payment modes",
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ));
            }
        }

        self.method.validate_expected_request(request, expected)
    }

    /// Validate a charge credential with an explicit request without accepting payment.
    pub async fn validate(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.validate_with_body(credential, request, None, false)
            .await
    }

    async fn validate_with_body(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
        body: Option<&[u8]>,
        bound: bool,
    ) -> std::result::Result<ChargeValidation, VerificationError> {
        self.verify_charge_store()?;
        // The core spec's order: binding (id, digest, realm and route), then
        // expiry, then the payment method.
        self.verify_hmac(credential)?;
        self.verify_body_digest(credential, body)?;
        self.verify_pinned_fields(credential, request, bound)?;
        self.verify_expiry(credential)?;
        self.method.validate(credential, request).await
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

    /// Re-validate and perform the terminal payment operation.
    pub async fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_with_body(credential, request, None, false)
            .await
    }

    async fn broadcast_with_body(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
        body: Option<&[u8]>,
        bound: bool,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.broadcast_gated(credential, request, body, None, bound)
            .await?
            .ok_or_else(|| VerificationError::new("credential refused before settlement"))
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
        let request = Self::decode_credential_request(credential)?;
        self.verify_expected_request_matches(credential, &request, expected)?;
        self.broadcast_gated(credential, &request, body, gate, true)
            .await
    }

    async fn broadcast_gated(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
        body: Option<&[u8]>,
        gate: Option<&dyn CredentialGate>,
        bound: bool,
    ) -> std::result::Result<Option<Receipt>, VerificationError> {
        self.verify_charge_store()?;
        // Tier 1: HMAC provenance and body digest
        self.verify_hmac(credential)?;
        self.verify_body_digest(credential, body)?;
        // Tier 2: Pinned field safety net
        self.verify_pinned_fields(credential, request, bound)?;
        // Expiry comes after every binding check, as the core spec orders
        // them; replay and payment checks belong to the method.
        self.verify_expiry(credential)?;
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

    fn verify_body_digest(
        &self,
        credential: &PaymentCredential,
        body: Option<&[u8]>,
    ) -> std::result::Result<(), VerificationError> {
        match (credential.challenge.digest.as_deref(), body) {
            (Some(_), None) => Err(VerificationError::with_code(
                "body digest present but request body was not provided",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            )),
            (None, Some(_)) => Err(VerificationError::with_code(
                "missing body digest",
                crate::protocol::traits::ErrorCode::InvalidChallenge,
            )),
            (Some(digest), Some(body)) if !crate::body_digest::verify(digest, body) => {
                Err(VerificationError::with_code(
                    "body digest mismatch",
                    crate::protocol::traits::ErrorCode::InvalidChallenge,
                ))
            }
            _ => Ok(()),
        }
    }

    /// Whether `currency` is one of this handler's bound currencies.
    fn offers_currency(&self, currency: &str) -> bool {
        self.config
            .currencies
            .iter()
            .any(|offered| offered == currency)
    }
}

#[cfg(feature = "stripe")]
impl<S> Mpp<crate::protocol::methods::stripe::method::ChargeMethod, S> {
    /// Accept a credential for a route that charges `amount` with
    /// [`stripe_charge()`](Self::stripe_charge).
    ///
    /// Rejects a credential whose challenge was issued for another amount or
    /// currency, so a payment for a cheaper route cannot be replayed here.
    pub async fn stripe_verify_charge(
        &self,
        credential: &PaymentCredential,
        amount: &str,
    ) -> std::result::Result<Receipt, VerificationError> {
        self.stripe_verify_charge_with_options(
            credential,
            amount,
            crate::server::StripeChargeOptions::default(),
        )
        .await
    }

    /// Accept a credential for a route that charges `amount` with
    /// [`stripe_charge_with_options()`](Self::stripe_charge_with_options).
    ///
    /// Pass the options the route issues its challenges with. See
    /// [`stripe_verify_charge()`](Self::stripe_verify_charge).
    pub async fn stripe_verify_charge_with_options(
        &self,
        credential: &PaymentCredential,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
    ) -> std::result::Result<Receipt, VerificationError> {
        let expected = self
            .stripe_expected_charge_request(amount, options)
            .map_err(|e| {
                VerificationError::new(format!("Failed to build expected charge request: {e}"))
            })?;
        self.broadcast_credential_with_expected_request(credential, &expected)
            .await
    }
}
