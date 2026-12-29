//! Credential-to-route binding for charge verification.
//!
//! [`Mpp::bind_charge_credential`] is the one place a Credential's echoed
//! Challenge is compared with the server's own route settings. Every charge
//! validation and acceptance entry point calls it before the method sees the
//! Credential, and the method receives the request it returns: the server's,
//! never the Credential's echo.

use super::Mpp;
use crate::protocol::core::PaymentCredential;
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ChargeMethod, VerificationError};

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

/// Whether two currency or recipient values name the same thing: EVM
/// addresses (`0x` and 40 hex digits) compare case-insensitively, as mppx
/// does, so a checksummed and a lowercase address match. Any other value
/// compares as given.
fn same_address(a: &str, b: &str) -> bool {
    let is_address = |s: &str| {
        s.len() == 42 && s.starts_with("0x") && s.bytes().skip(2).all(|b| b.is_ascii_hexdigit())
    };
    if is_address(a) && is_address(b) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// What a route charges, the one source verification compares a Credential
/// with: the request a Challenge issued for the route carries (amount,
/// currency, recipient, external ID, memo, splits and the rest of its
/// `methodDetails`) and, for a route that binds Challenges to the request
/// body, the body.
///
/// Build it with [`Mpp::charge_route()`] or [`Mpp::stripe_charge_route()`]
/// from the same amount and options the route issues its Challenges with, and
/// pass it to [`Mpp::verify_route()`].
#[derive(Debug, Clone)]
pub struct ChargeRoute<'a> {
    expected: ChargeRequest,
    body: Option<&'a [u8]>,
}

impl<'a> ChargeRoute<'a> {
    /// A route that expects `expected`, such as
    /// [`Mpp::expected_charge_request()`] returns.
    pub fn new(expected: ChargeRequest) -> Self {
        Self {
            expected,
            body: None,
        }
    }

    /// Bind the route to the request body its Challenges carry a digest of.
    pub fn with_body(mut self, body: &'a [u8]) -> Self {
        self.body = Some(body);
        self
    }

    /// The request a Credential must have been issued for.
    pub fn expected(&self) -> &ChargeRequest {
        &self.expected
    }

    /// The request body the route's Challenges are bound to, if any.
    pub fn body(&self) -> Option<&'a [u8]> {
        self.body
    }
}

/// What a Credential is bound to when it is verified; see
/// [`Mpp::bind_charge_credential`].
#[derive(Clone, Copy)]
pub(super) enum ChargeBinding<'a> {
    /// Nothing: the Challenge any handler-issued Credential echoes, whatever
    /// its terms. The method sees the echoed request.
    Unbound,
    /// A request the caller supplies and trusts (the `validate` and
    /// `broadcast` APIs that take one). It is not compared with the echo.
    Request(&'a ChargeRequest),
    /// A route's expected request: the echo must match it in every bound
    /// field, and the method sees the route's request.
    Route(&'a ChargeRequest),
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
    pub(super) fn verify_charge_store(&self) -> std::result::Result<(), VerificationError> {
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
    ///
    /// `bound` says whether the credential's request was compared with the
    /// route's expected request.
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
            if !request
                .recipient
                .as_deref()
                .is_some_and(|recipient| same_address(recipient, expected_recipient))
            {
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
    pub(super) fn issued_challenge(&self, credential: &PaymentCredential) -> bool {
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
                self.verify_route_binding(credential, &request, expected)
                    .is_ok()
            })
    }

    pub(super) fn decode_credential_request(
        credential: &PaymentCredential,
    ) -> std::result::Result<ChargeRequest, VerificationError> {
        credential.challenge.request.decode().map_err(|e| {
            VerificationError::invalid_challenge(format!("Failed to decode request: {e}"))
        })
    }

    /// Bind a Credential to the route it is presented on. Every charge
    /// validation and acceptance entry point calls this before any
    /// method-specific work, and nothing else compares a Credential with a
    /// route.
    ///
    /// For a [`Route`](ChargeBinding::Route) it compares the Credential's
    /// echoed request with the route's, then checks that this handler issued
    /// the echoed Challenge (HMAC over its id), its body digest, the
    /// handler's own pinned settings (method, intent, realm, `opaque`, bound
    /// currencies, recipient, chain ID, Zones) and expiry, as the core spec
    /// orders them. The other bindings skip the route comparison.
    ///
    /// Returns the request the method validates and settles, never terms read
    /// from the Credential's echo when the server has a request of its own: the
    /// route's, completed the way issuance completes a Challenge's request, or
    /// the one the caller supplied. Only an unbound Credential has no other
    /// request than the echo.
    pub(super) fn bind_charge_credential(
        &self,
        credential: &PaymentCredential,
        binding: ChargeBinding<'_>,
        body: Option<&[u8]>,
    ) -> std::result::Result<ChargeRequest, VerificationError> {
        let (request, bound) = match binding {
            ChargeBinding::Route(expected) => {
                let echoed = Self::decode_credential_request(credential)?;
                self.verify_route_binding(credential, &echoed, expected)?;
                (self.route_request(credential, &echoed, expected), true)
            }
            ChargeBinding::Request(request) => (request.clone(), false),
            ChargeBinding::Unbound => (Self::decode_credential_request(credential)?, false),
        };
        self.verify_charge_store()?;
        self.verify_hmac(credential)?;
        self.verify_body_digest(credential, body)?;
        self.verify_pinned_fields(credential, &request, bound)?;
        self.verify_expiry(credential)?;
        Ok(request)
    }

    /// The request a method sees for a Credential bound to `expected`.
    ///
    /// `verify_route_binding` has already shown the Credential's echo
    /// (`echoed`) equal to `expected` in every bound field, so this takes
    /// the route's values and fills what the route leaves to the handler.
    fn route_request(
        &self,
        _credential: &PaymentCredential,
        echoed: &ChargeRequest,
        expected: &ChargeRequest,
    ) -> ChargeRequest {
        let mut request = expected.clone();
        // A route built from this handler's bound currencies accepts each of
        // them; the Credential says which one it pays in, spelled as the
        // handler offers it.
        if !same_address(&echoed.currency, &expected.currency) {
            if let Some(offered) = self
                .config
                .currencies
                .iter()
                .find(|offered| same_address(offered, &echoed.currency))
            {
                request.currency = offered.clone();
            }
        }
        #[cfg(feature = "tempo")]
        if _credential.challenge.method.as_str() == crate::protocol::methods::tempo::METHOD_NAME {
            self.complete_tempo_route_request(&mut request, echoed, expected);
        }
        #[cfg(feature = "stripe")]
        if _credential.challenge.method.as_str() == crate::protocol::methods::stripe::METHOD_NAME {
            Self::complete_stripe_route_request(&mut request, echoed);
        }
        request
    }

    /// Fill the members of a Stripe route request's `methodDetails` that the
    /// route leaves unset, so a caller-built request that carries only
    /// `metadata` still settles. `networkId` is the one the route binding
    /// already held equal to the route's (or the handler's own) and
    /// `paymentMethodTypes` is the Challenge's, which this handler issued.
    #[cfg(feature = "stripe")]
    fn complete_stripe_route_request(request: &mut ChargeRequest, echoed: &ChargeRequest) {
        let Some(serde_json::Value::Object(details)) = &mut request.method_details else {
            return;
        };
        for key in ["networkId", "paymentMethodTypes"] {
            if let Some(value) = echoed
                .method_details
                .as_ref()
                .and_then(|echoed| echoed.get(key))
            {
                // An explicit null is unset, as the route binding reads it.
                if details.get(key).is_none_or(serde_json::Value::is_null) {
                    details.insert(key.into(), value.clone());
                }
            }
        }
    }

    /// Fill a Tempo route request's `methodDetails` as issuance does: the
    /// handler's chain ID and Zones and the Challenge's machine-token flag
    /// when the route leaves them unset, and fee sponsorship only when both
    /// the route and the Credential's Challenge have it, so a route never
    /// sponsors a transaction the payer did not build for a sponsor.
    #[cfg(feature = "tempo")]
    fn complete_tempo_route_request(
        &self,
        request: &mut ChargeRequest,
        echoed: &ChargeRequest,
        expected: &ChargeRequest,
    ) {
        use crate::protocol::methods::tempo::charge::TempoChargeExt;
        let sets_fee_payer = expected
            .method_details
            .as_ref()
            .is_some_and(|details| details.get("feePayer").is_some());
        let route_sponsors = if sets_fee_payer {
            expected.fee_payer()
        } else {
            self.config.fee_payer
        };
        let sponsors = route_sponsors && echoed.fee_payer();
        let mut details = match &request.method_details {
            Some(serde_json::Value::Object(details)) => details.clone(),
            Some(_) => return,
            None => serde_json::Map::new(),
        };
        // An unpinned handler takes the chain its own Challenge named, which
        // `verify_route_binding` holds to the route's when the route sets it.
        if let Some(chain_id) = self.config.chain_id.or_else(|| echoed.chain_id()) {
            details
                .entry("chainId")
                .or_insert_with(|| serde_json::json!(chain_id));
        }
        // The payer paid the route its Challenge offered, so the flag stays the
        // Challenge's when the handler's setting has changed since issuance.
        if echoed.machine_token_enabled() {
            details
                .entry("machineTokenEnabled")
                .or_insert(serde_json::Value::Bool(true));
        }
        if let Some(zones) = &self.config.zones {
            details.entry("zones").or_insert_with(|| zones.clone());
        }
        if sets_fee_payer || sponsors {
            details.insert("feePayer".into(), serde_json::Value::Bool(sponsors));
        }
        if !details.is_empty() {
            request.method_details = Some(serde_json::Value::Object(details));
        }
    }

    /// Reject a Credential whose echoed request (`request`) was issued for
    /// other terms than the route's (`expected`): the core fields, each
    /// method's own binding fields and finally
    /// [`ChargeMethod::validate_expected_request`].
    fn verify_route_binding(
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
        if !same_address(&request.currency, &expected.currency)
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

        let same_recipient = match (&request.recipient, &expected.recipient) {
            (Some(actual), Some(expected)) => same_address(actual, expected),
            (actual, expected) => actual == expected,
        };
        if !same_recipient {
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
            use crate::protocol::methods::tempo::charge::TempoChargeExt;
            // The chain ID the route names binds the Credential to it, as in
            // mppx's `chargeBinding`. A route that leaves it unset takes the
            // handler's, which the Credential's echo must name too.
            if let Some(expected_chain_id) = expected.chain_id().or(self.config.chain_id) {
                if request.chain_id() != Some(expected_chain_id) {
                    return Err(VerificationError::with_code(
                        format!(
                            "credential chainId {:?} does not match this route's requirements (expected '{}')",
                            request.chain_id(),
                            expected_chain_id
                        ),
                        crate::protocol::traits::ErrorCode::InvalidChallenge,
                    ));
                }
            }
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

            // The primary leg is compared in place: a split to the same
            // recipient with another memo is not the primary. Only the order
            // of the splits is free.
            let mut unmatched = req_transfers;
            let mut expected_transfers = expected_transfers;
            let same_primary = unmatched.first() == expected_transfers.first();
            let same_transfers = same_primary
                && unmatched.len() == expected_transfers.len()
                && expected_transfers.drain(1..).all(|expected| {
                    unmatched[1..]
                        .iter()
                        .position(|actual| *actual == expected)
                        .map(|index| unmatched.swap_remove(index + 1))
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

    pub(super) fn verify_body_digest(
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
    pub(super) fn offers_currency(&self, currency: &str) -> bool {
        self.config
            .currencies
            .iter()
            .any(|offered| same_address(offered, currency))
    }
}
