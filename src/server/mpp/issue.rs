//! Charge challenge issuance.

use super::Mpp;
use crate::error::Result;
#[cfg(feature = "stripe")]
use crate::protocol::core::Base64UrlJson;
use crate::protocol::core::PaymentChallenge;
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::ChargeMethod;

/// Validate the `supportedModes` a charge challenge advertises.
///
/// The verifier rejects credentials whose mode is not listed, so an empty or
/// misspelled list would make the challenge unpayable.
#[cfg(feature = "tempo")]
fn validate_charge_modes(modes: &[&str]) -> Result<()> {
    if modes.is_empty() || modes.iter().any(|mode| !matches!(*mode, "pull" | "push")) {
        return Err(crate::error::MppError::InvalidConfig(
            "supported_modes must be a non-empty list of \"pull\" and/or \"push\"".into(),
        ));
    }
    Ok(())
}

/// Add a fresh `_mpp_nonce` (16 random bytes, base64url without padding) to
/// a route's `opaque`, keeping its other members.
#[cfg(any(feature = "tempo", feature = "stripe"))]
fn with_nonce(
    opaque: Option<crate::protocol::core::Base64UrlJson>,
) -> Result<Option<crate::protocol::core::Base64UrlJson>> {
    let mut members = match opaque.as_ref().map(|opaque| opaque.decode_value()) {
        None => serde_json::Map::new(),
        Some(Ok(serde_json::Value::Object(members))) => members,
        // A route opaque that is not a JSON object has nowhere to carry a
        // nonce; it is issued as configured and matched as raw text.
        Some(_) => return Ok(opaque),
    };
    // The opaque is re-encoded with JCS, which rewrites some numbers (`1.0`,
    // integers above 2^53). Such an opaque is issued as configured, without a
    // nonce, so the route still matches its own Challenges exactly.
    let original = serde_json::Value::Object(members.clone());
    let reencoded = serde_json_canonicalizer::to_string(&original)
        .ok()
        .and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok());
    if reencoded.as_ref() != Some(&original) {
        return Ok(opaque);
    }
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|error| {
        crate::error::MppError::Internal(format!("failed to generate challenge nonce: {error}"))
    })?;
    members.insert(
        super::NONCE_KEY.to_string(),
        serde_json::Value::String(crate::protocol::core::base64url_encode(&nonce)),
    );
    crate::protocol::core::Base64UrlJson::from_value(&serde_json::Value::Object(members)).map(Some)
}

impl<M, S> Mpp<M, S>
where
    M: ChargeMethod,
{
    /// Convert a dollar `amount` to the atomic units of the configured decimals,
    /// as the wire string.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    fn parse_price(&self, amount: &str) -> Result<String> {
        let decimals = u8::try_from(self.config.decimals)
            .map_err(|_| crate::protocol::core::AmountError::Overflow)?;
        Ok(crate::protocol::core::Amount::parse_units(amount.trim(), decimals)?.to_string())
    }

    /// Stamp the configured `opaque` (with a fresh `_mpp_nonce` unless
    /// disabled) and credential `header` onto an issued challenge and
    /// recompute its HMAC id.
    ///
    /// Refuses a secret key shorter than 32 bytes.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    pub(super) fn apply_pinned_opaque(
        &self,
        challenge: PaymentChallenge,
    ) -> Result<PaymentChallenge> {
        self.pin_opaque(challenge, self.config.nonce, false)
    }

    /// [`apply_pinned_opaque`](Self::apply_pinned_opaque) for a Tempo charge
    /// challenge, with a nonce when `nonce` is set: while
    /// `credential_grace` is on, its `opaque` also carries the HMAC-bound
    /// expiry grace marker (`_mppx_expiry_grace`), as mppx's
    /// `CredentialExpiry.issuanceMeta`. Only a challenge issued with the
    /// marker gets the grace.
    #[cfg(feature = "tempo")]
    pub(super) fn apply_charge_opaque(
        &self,
        challenge: PaymentChallenge,
        nonce: bool,
    ) -> Result<PaymentChallenge> {
        self.pin_opaque(challenge, nonce, !self.config.credential_grace.is_zero())
    }

    /// Stamp the route's `opaque`, adding the nonce only when `nonce` is
    /// set (building the request a route expects needs no nonce, so it draws
    /// no random bytes) and the expiry grace marker when `expiry_grace` is.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    fn pin_opaque(
        &self,
        mut challenge: PaymentChallenge,
        nonce: bool,
        expiry_grace: bool,
    ) -> Result<PaymentChallenge> {
        self.check_secret_key()?;
        let opaque = self.config.opaque.clone().or(challenge.opaque.take());
        let opaque =
            crate::protocol::core::expiry_grace::with_expiry_grace(opaque.as_ref(), expiry_grace);
        let opaque = if nonce { with_nonce(opaque)? } else { opaque };
        if opaque.is_none() && self.config.credential_header.is_none() {
            return Ok(challenge);
        }
        challenge.opaque = opaque;
        challenge.header = self.config.credential_header.clone();
        challenge.id = crate::protocol::core::compute_challenge_id_with_header(
            &self.config.secret_key,
            &challenge.realm,
            challenge.method.as_str(),
            challenge.intent.as_str(),
            challenge.request.canonical_raw().as_ref(),
            challenge.expires.as_deref(),
            challenge.digest.as_deref(),
            challenge.opaque.as_ref().map(|o| o.raw()),
            challenge.header.as_deref(),
        );
        Ok(challenge)
    }

    /// Refuse a caller-built Tempo charge that no Credential could pay, as
    /// [`charge_with_options`](Mpp::charge_with_options) refuses it: one whose
    /// `methodDetails` the Tempo verifier cannot read (such as a `chainId`
    /// that is not a number or an empty `splits`), whose `supportedModes` is
    /// not a list of `pull` and `push`, that pairs a server `memo` with
    /// push-only modes, sets one that is not 32 bytes of hex or sets one
    /// without `feePayer: true` or with a body `digest` (see
    /// [`refuse_unpayable_server_memo`](crate::protocol::methods::tempo::refuse_unpayable_server_memo)),
    /// or that is fee-sponsored with an `expires` under
    /// [`FEE_PAYER_MIN_REMAINING_VALIDITY_SECS`](crate::protocol::methods::tempo::FEE_PAYER_MIN_REMAINING_VALIDITY_SECS)
    /// away or on a handler that cannot sponsor. A server memo's `push` mode
    /// is dropped without Zones, as the built-in issuance drops it.
    #[cfg(feature = "tempo")]
    fn check_tempo_request(&self, challenge: &mut PaymentChallenge) -> Result<()> {
        use crate::error::MppError;
        use crate::protocol::methods::tempo::{self, TempoChargeExt};
        if challenge.method.as_str() != tempo::METHOD_NAME {
            return Ok(());
        }
        let mut request: ChargeRequest = challenge.request.decode()?;
        request
            .tempo_method_details()
            .map_err(|e| MppError::InvalidConfig(format!("Challenge cannot be verified: {e}")))?;
        tempo::transfers::get_request_transfers(&request)
            .map_err(|e| MppError::InvalidConfig(format!("Challenge cannot be verified: {e}")))?;
        // The verifier pays a positive charge in a token at an address, even
        // on a handler without a currency allowlist.
        if !request.amount_u256().is_ok_and(|amount| amount.is_zero()) {
            request.currency_address().map_err(|e| {
                MppError::InvalidConfig(format!("Challenge cannot be verified: {e}"))
            })?;
        }
        let modes = request
            .method_details
            .as_ref()
            .and_then(|details| details.get("supportedModes"))
            .filter(|modes| !modes.is_null());
        if let Some(modes) = modes {
            // A value that is not a list of strings reads as no modes.
            let modes: Vec<&str> = modes
                .as_array()
                .into_iter()
                .flatten()
                .map(|mode| mode.as_str().unwrap_or_default())
                .collect();
            validate_charge_modes(&modes)?;
        }
        let before = request
            .method_details
            .as_ref()
            .and_then(|details| details.get("supportedModes"))
            .cloned();
        tempo::exclude_push_for_server_memo(&mut request)?;
        tempo::refuse_sponsored_hash_only(&request)?;
        tempo::refuse_unpayable_server_memo(&request, challenge.digest.as_deref())?;
        let after = request
            .method_details
            .as_ref()
            .and_then(|details| details.get("supportedModes"))
            .cloned();
        if after != before {
            let mut value = challenge.request.decode_value()?;
            if let (Some(details), Some(modes)) = (
                value
                    .get_mut("methodDetails")
                    .and_then(serde_json::Value::as_object_mut),
                after,
            ) {
                details.insert("supportedModes".into(), modes);
            }
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&value)?;
        }
        let sponsored = request
            .method_details
            .as_ref()
            .and_then(|details| details.get("feePayer"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let zero_amount = request.amount_u256().is_ok_and(|amount| amount.is_zero());
        let pull = request
            .method_details
            .as_ref()
            .and_then(|details| details.get("supportedModes"))
            .and_then(serde_json::Value::as_array)
            .is_none_or(|modes| modes.iter().any(|mode| mode.as_str() == Some("pull")));
        if sponsored && !zero_amount && pull && !self.config.can_sponsor {
            return Err(MppError::InvalidConfig(
                "methodDetails.feePayer needs a handler with a fee payer or relay".into(),
            ));
        }
        if let Some(expires) = challenge.expires.as_deref() {
            tempo::ensure_sponsored_expiry_floor(
                &request,
                expires,
                time::OffsetDateTime::now_utc(),
            )?;
        }
        Ok(())
    }

    /// Issue a Challenge built for this handler's method as this handler
    /// does its own: stamp its route `opaque` (with a fresh `_mpp_nonce` unless
    /// [`with_nonce(false)`](Mpp::with_nonce)), credential `header` and the Zone
    /// expiry grace marker onto `challenge`, and sign its id with the handler's
    /// secret key.
    ///
    /// Use it for a custom [`ChargeMethod`] whose request the charge helpers
    /// cannot build, so each `402` still carries a fresh Challenge, as mppx's
    /// `challengeNonce` does. The Challenge takes the handler's realm, an
    /// `expires` five minutes out when it has none, and the handler's pinned
    /// `chainId` and Zones in `methodDetails` when it lacks them, as
    /// `charge_challenge_with_options` does; its method, intent, request,
    /// description and digest are kept. A route `opaque` set with
    /// [`with_opaque`](Mpp::with_opaque) replaces the challenge's own.
    ///
    /// Returns an error, rather than a Challenge this handler would refuse to
    /// verify, for a Challenge that is not a charge, has already expired,
    /// carries its own `opaque` on a handler without one, has a `digest`
    /// that is not a SHA-256 body digest, does not match the handler's method, currencies, recipient,
    /// chain or Zones, or is a Tempo charge no Credential could pay.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    pub fn issue_challenge(&self, mut challenge: PaymentChallenge) -> Result<PaymentChallenge> {
        use crate::error::MppError;
        self.check_secret_key()?;
        // This handler verifies charge Credentials only.
        // The Tempo verifier compares the intent exactly, so only the
        // lowercase `charge` is issued.
        if challenge.intent.as_str() != crate::protocol::intents::INTENT_CHARGE {
            return Err(MppError::InvalidConfig(format!(
                "issue_challenge issues charge Challenges only, not intent '{}'",
                challenge.intent
            )));
        }
        #[cfg(any(feature = "tempo", feature = "stripe"))]
        self.ensure_charge_store()?;
        // Verification compares the echoed opaque with the route's alone.
        if self.config.opaque.is_none() && challenge.opaque.is_some() {
            return Err(MppError::InvalidConfig(
                "a Challenge's own opaque needs with_opaque(...): verification compares it with the route's".into(),
            ));
        }
        challenge.realm = self.config.realm.clone();
        challenge.expires = Some(match challenge.expires.take() {
            Some(expires) => {
                crate::expires::ensure_verifiable(&expires)?;
                // The WWW-Authenticate formatter and Credential parsing
                // accept only the YYYY-MM-DDTHH:MM:SSZ shape.
                if !crate::protocol::core::headers::is_iso8601_timestamp(&expires) {
                    return Err(MppError::InvalidConfig(format!(
                        "expires {expires} must have the form YYYY-MM-DDTHH:MM:SSZ"
                    )));
                }
                // Verification refuses every Credential for an elapsed
                // Challenge, so a template's stale expires is not signed.
                if crate::expires::assert(Some(&expires), None).is_err() {
                    return Err(MppError::InvalidConfig(format!(
                        "expires {expires} has already passed"
                    )));
                }
                expires
            }
            None => crate::expires::minutes(5),
        });
        // A digest no body can match would make every Credential fail.
        if let Some(digest) = challenge.digest.as_deref() {
            if !crate::body_digest::is_sha256(digest) {
                return Err(MppError::InvalidConfig(
                    "digest must be a SHA-256 body digest (sha-256=<base64>): use issue_challenge_with_body".into(),
                ));
            }
        }
        self.pin_request_details(&mut challenge)?;
        #[cfg(feature = "tempo")]
        self.check_tempo_request(&mut challenge)?;
        #[cfg(feature = "tempo")]
        let expiry_grace = !self.config.credential_grace.is_zero();
        #[cfg(not(feature = "tempo"))]
        let expiry_grace = false;
        let opaque = crate::protocol::core::expiry_grace::with_expiry_grace(
            self.config.opaque.as_ref(),
            expiry_grace,
        );
        challenge.opaque = if self.config.nonce {
            with_nonce(opaque)?
        } else {
            opaque
        };
        challenge.header = self.config.credential_header.clone();
        challenge.id = crate::protocol::core::compute_challenge_id_with_header(
            &self.config.secret_key,
            &challenge.realm,
            challenge.method.as_str(),
            challenge.intent.as_str(),
            challenge.request.canonical_raw().as_ref(),
            challenge.expires.as_deref(),
            challenge.digest.as_deref(),
            challenge.opaque.as_ref().map(|o| o.raw()),
            challenge.header.as_deref(),
        );
        // Check the Challenge the way verification checks its Credential.
        let request: ChargeRequest = challenge.request.decode()?;
        let credential = crate::protocol::core::PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0x"),
        );
        self.verify_pinned_fields(&credential, &request, false)
            .map_err(|e| MppError::InvalidConfig(format!("Challenge cannot be verified: {e}")))?;
        Ok(challenge)
    }

    /// Add the handler's pinned `chainId` and Zones to a caller-built
    /// Challenge's `methodDetails` when it lacks them, and refuse Zones a
    /// relay or a method that does not verify Zone Credentials would take, as
    /// [`charge_challenge_with_options`](Self::charge_challenge_with_options)
    /// does.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    fn pin_request_details(&self, challenge: &mut PaymentChallenge) -> Result<()> {
        #[cfg(feature = "tempo")]
        let zones = self.config.zones.as_ref();
        #[cfg(not(feature = "tempo"))]
        let zones: Option<&serde_json::Value> = None;
        let mut request = challenge.request.decode_value()?;
        let mut changed = false;
        if self.config.chain_id.is_some() || zones.is_some() {
            let Some(object) = request.as_object_mut() else {
                return Ok(());
            };
            let details = object
                .entry("methodDetails")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(details) = details.as_object_mut() {
                if let Some(chain_id) = self.config.chain_id {
                    if !details.contains_key("chainId") {
                        details.insert("chainId".into(), serde_json::json!(chain_id));
                        changed = true;
                    }
                }
                if let Some(zones) = zones {
                    if !details.contains_key("zones") {
                        details.insert("zones".into(), zones.clone());
                        changed = true;
                    }
                }
            }
        }
        #[cfg(feature = "tempo")]
        if self.config.relay
            && request
                .get("methodDetails")
                .and_then(|details| details.get("zones"))
                .is_some_and(|zones| !zones.is_null())
        {
            return Err(crate::error::MppError::InvalidConfig(
                "methodDetails.zones cannot be issued for a method that does not verify Zone credentials".into(),
            ));
        }
        // Unbound verification takes a Zone Credential only from a Zone the
        // handler lists, so offer no others.
        #[cfg(feature = "tempo")]
        {
            use crate::protocol::methods::tempo::zone::Zones;
            let parse =
                |zones: &serde_json::Value| serde_json::from_value::<Zones>(zones.clone()).ok();
            if let Some(Zones::Ids(ids)) = zones.and_then(parse) {
                let offered = request
                    .get("methodDetails")
                    .and_then(|details| details.get("zones"))
                    .filter(|zones| !zones.is_null());
                if let Some(offered) = offered {
                    let listed = matches!(
                        parse(offered),
                        Some(Zones::Ids(ref offered)) if offered.iter().all(|id| ids.contains(id))
                    );
                    if !listed {
                        return Err(crate::error::MppError::InvalidConfig(
                            "methodDetails.zones offers Zones this handler does not accept".into(),
                        ));
                    }
                }
            }
        }
        if changed {
            challenge.request = crate::protocol::core::Base64UrlJson::from_value(&request)?;
        }
        Ok(())
    }

    /// [`issue_challenge`](Self::issue_challenge) bound to the request body: the
    /// Challenge's `digest` becomes the body's SHA-256 digest, so a credential
    /// for it verifies only with the same body.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    pub fn issue_challenge_with_body(
        &self,
        mut challenge: PaymentChallenge,
        body: &[u8],
    ) -> Result<PaymentChallenge> {
        challenge.digest = Some(crate::body_digest::compute(body));
        self.issue_challenge(challenge)
    }

    /// Refuse a charge when [`Mpp::create()`] found no replay store configured.
    #[cfg(any(feature = "tempo", feature = "stripe"))]
    fn ensure_charge_store(&self) -> Result<()> {
        let refusal = (self.config.charge_store_refusal.clone())
            .or_else(|| self.method.replay_store_refusal());
        match refusal {
            Some(refusal) => Err(crate::error::MppError::InvalidConfig(refusal)),
            None => Ok(()),
        }
    }

    #[cfg(feature = "tempo")]
    fn require_bound_config(&self) -> Result<(&str, &str)> {
        let currency = self.currency().ok_or_else(|| {
            crate::error::MppError::InvalidConfig(
                "currency not configured — use Mpp::create() or set currency".into(),
            )
        })?;
        let recipient = self.config.recipient.as_deref().ok_or_else(|| {
            crate::error::MppError::InvalidConfig(
                "recipient not configured — use Mpp::create() or set recipient".into(),
            )
        })?;
        Ok((currency, recipient))
    }

    /// Generate one charge challenge per accepted currency, in order.
    ///
    /// Servers created with [`Mpp::create()`] on Tempo mainnet or Moderato
    /// accept OUSD first by default (see [`tempo()`](crate::server::tempo)). Return
    /// every challenge in the 402 response (for example with
    /// [`format_www_authenticate_many()`](crate::protocol::core::format_www_authenticate_many))
    /// so clients can pay with any accepted currency. A credential for any of
    /// these challenges verifies against this handler.
    ///
    /// `amount` is in dollars (e.g., `"0.10"` for 10 cents), converted using
    /// the configured decimals (default: 6). Even a single accepted currency
    /// returns a one-element vector.
    ///
    /// Requires currency and recipient to be bound (via [`Mpp::create()`]).
    #[cfg(feature = "tempo")]
    pub fn charge(&self, amount: &str) -> Result<Vec<PaymentChallenge>> {
        self.charge_with_options(amount, crate::server::ChargeOptions::default())
    }

    /// Generate one body-bound charge challenge per accepted currency.
    ///
    /// See [`charge()`](Self::charge).
    #[cfg(feature = "tempo")]
    pub fn charge_with_body(&self, amount: &str, body: &[u8]) -> Result<Vec<PaymentChallenge>> {
        self.charge_with_options_and_body(amount, crate::server::ChargeOptions::default(), body)
    }

    /// Generate one charge challenge per accepted currency with additional options.
    ///
    /// See [`charge()`](Self::charge).
    #[cfg(feature = "tempo")]
    pub fn charge_with_options(
        &self,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
    ) -> Result<Vec<PaymentChallenge>> {
        self.ensure_charge_store()?;
        self.require_bound_config()?;
        self.config
            .currencies
            .iter()
            .map(|currency| self.charge_for_currency(amount, currency, &options, self.config.nonce))
            .collect()
    }

    /// Generate one body-bound charge challenge per accepted currency.
    ///
    /// See [`charge()`](Self::charge).
    #[cfg(feature = "tempo")]
    pub fn charge_with_options_and_body(
        &self,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
        body: &[u8],
    ) -> Result<Vec<PaymentChallenge>> {
        Ok(self
            .charge_with_options(amount, options)?
            .into_iter()
            .map(|challenge| self.with_body_digest(challenge, body))
            .collect())
    }

    /// Generate a charge challenge for one bound currency, with a nonce when
    /// `nonce` is set.
    #[cfg(feature = "tempo")]
    fn charge_for_currency(
        &self,
        amount: &str,
        currency: &str,
        options: &crate::server::ChargeOptions<'_>,
        nonce: bool,
    ) -> Result<PaymentChallenge> {
        self.ensure_charge_store()?;
        let (_, recipient) = self.require_bound_config()?;
        let base_units = self.parse_price(amount)?;
        let mut request = ChargeRequest {
            amount: base_units,
            currency: currency.to_string(),
            recipient: Some(recipient.to_string()),
            description: options.description.map(|s| s.to_string()),
            external_id: options.external_id.map(|s| s.to_string()),
            mppx_scope: options.mppx_scope.cloned(),
            ..Default::default()
        };
        {
            let mut details = serde_json::Map::new();
            let sponsored = match options.fee_payer {
                Some(false) => false,
                Some(true) => self.config.can_sponsor,
                None => self.config.fee_payer,
            };
            // A charge that excludes pull is paid by a transaction the payer
            // broadcasts (a hash or a Zone withdrawal), never co-signed, and a
            // hash is refused for a sponsored charge (req-tempo-charge-031):
            // advertising sponsorship there would leave it payable by no hash.
            let pull_allowed = options
                .supported_modes
                .is_none_or(|modes| modes.contains(&"pull"));
            if sponsored && pull_allowed {
                details.insert("feePayer".into(), serde_json::json!(true));
            }
            if self.config.machine_token_enabled {
                details.insert("machineTokenEnabled".into(), serde_json::json!(true));
            }
            if let Some(chain_id) = self.config.chain_id {
                details.insert("chainId".into(), serde_json::json!(chain_id));
            }
            if let Some(supported_modes) = options.supported_modes {
                validate_charge_modes(supported_modes)?;
                details.insert("supportedModes".into(), serde_json::json!(supported_modes));
            }
            if let Some(zones) = &self.config.zones {
                details.insert("zones".into(), zones.clone());
            }
            if !details.is_empty() {
                request.method_details = Some(serde_json::Value::Object(details));
            }
        }
        let challenge = crate::protocol::methods::tempo::charge_challenge_with_options(
            &self.config.secret_key,
            &self.config.realm,
            &request,
            options.expires,
            options.description,
        )?;
        self.apply_charge_opaque(challenge, nonce)
    }

    /// Generate a charge challenge with explicit parameters (base units).
    ///
    /// Use this when you want to specify amount, currency, and recipient
    /// per-call instead of using bound defaults. Amount is in base units
    /// (e.g., `"1000000"` for 1 pathUSD).
    #[cfg(feature = "tempo")]
    pub fn charge_challenge(
        &self,
        amount: &str,
        currency: &str,
        recipient: &str,
    ) -> Result<PaymentChallenge> {
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: currency.to_string(),
            recipient: Some(recipient.to_string()),
            ..Default::default()
        };
        self.charge_challenge_with_options(&request, None, None)
    }

    /// Generate a charge challenge with full options (base units).
    #[cfg(feature = "tempo")]
    pub fn charge_challenge_with_options(
        &self,
        request: &ChargeRequest,
        expires: Option<&str>,
        description: Option<&str>,
    ) -> Result<PaymentChallenge> {
        self.ensure_charge_store()?;
        // Verification fails closed on a missing `chainId` when one is pinned,
        // so a caller-built request must carry it like `charge()` requests do.
        // Configured Zones bind credentials to the route the same way, so
        // they are advertised here as `charge()` advertises them.
        let mut request = request.clone();
        if self.config.chain_id.is_some() || self.config.zones.is_some() {
            let details = request
                .method_details
                .get_or_insert_with(|| serde_json::json!({}));
            if let Some(details) = details.as_object_mut() {
                if let Some(chain_id) = self.config.chain_id {
                    details
                        .entry("chainId")
                        .or_insert_with(|| serde_json::json!(chain_id));
                }
                if let Some(zones) = &self.config.zones {
                    details.entry("zones").or_insert_with(|| zones.clone());
                }
            }
        }
        // A relay does not verify Zone credentials, and a payer's Zone
        // withdrawal cannot be undone once the relay rejects its credential.
        if self.config.relay
            && request
                .method_details
                .as_ref()
                .and_then(|details| details.get("zones"))
                .is_some_and(|zones| !zones.is_null())
        {
            return Err(crate::error::MppError::InvalidConfig(
                "methodDetails.zones cannot be issued with relay(...): the relay does not verify Zone credentials".into(),
            ));
        }
        let challenge = crate::protocol::methods::tempo::charge_challenge_with_options(
            &self.config.secret_key,
            &self.config.realm,
            &request,
            expires,
            description,
        )?;
        self.apply_charge_opaque(challenge, self.config.nonce)
    }

    /// The charge request [`charge_with_options()`](Self::charge_with_options)
    /// issues for `amount` and `options`: what a route with that price expects
    /// a credential to have paid.
    ///
    /// Pass it to the `*_with_expected_request` verification methods, for
    /// example to validate without accepting payment or to verify a
    /// body-bound challenge. It names the first accepted currency; credentials
    /// for the other accepted currencies match it too. On a handler that
    /// sponsors fees, a route that does not carries `feePayer: false`.
    #[cfg(feature = "tempo")]
    pub fn expected_charge_request(
        &self,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
    ) -> Result<ChargeRequest> {
        let (currency, _) = self.require_bound_config()?;
        let mut request: ChargeRequest = self
            .charge_for_currency(amount, currency, &options, false)?
            .request
            .decode()?;
        // Verification reads an unset `feePayer` as this handler's default,
        // so a route that opts out of a sponsoring handler says so.
        if self.config.fee_payer {
            if let Some(details) = request
                .method_details
                .get_or_insert_with(|| serde_json::json!({}))
                .as_object_mut()
            {
                details
                    .entry("feePayer")
                    .or_insert(serde_json::Value::Bool(false));
            }
        }
        Ok(request)
    }

    /// The [`ChargeRoute`](crate::server::ChargeRoute) for a route that
    /// charges `amount` with [`charge_with_options()`](Self::charge_with_options):
    /// what [`verify_route()`](Self::verify_route) holds a credential to.
    #[cfg(feature = "tempo")]
    pub fn charge_route(
        &self,
        amount: &str,
        options: crate::server::ChargeOptions<'_>,
    ) -> Result<crate::server::ChargeRoute<'static>> {
        self.expected_charge_request(amount, options)
            .map(crate::server::ChargeRoute::new)
    }

    #[cfg(any(feature = "tempo", feature = "stripe"))]
    fn with_body_digest(&self, mut challenge: PaymentChallenge, body: &[u8]) -> PaymentChallenge {
        let digest = crate::body_digest::compute(body);
        challenge.id = crate::protocol::core::compute_challenge_id_with_header(
            &self.config.secret_key,
            &challenge.realm,
            challenge.method.as_str(),
            challenge.intent.as_str(),
            challenge.request.canonical_raw().as_ref(),
            challenge.expires.as_deref(),
            Some(&digest),
            challenge.opaque.as_ref().map(|o| o.raw()),
            challenge.header.as_deref(),
        );
        challenge.digest = Some(digest);
        challenge
    }
}

// ==================== Stripe charge helpers ====================

#[cfg(feature = "stripe")]
impl<S> Mpp<crate::protocol::methods::stripe::method::ChargeMethod, S> {
    /// Generate a Stripe charge challenge for a dollar amount.
    ///
    /// Creates a `method=stripe`, `intent=charge` challenge with HMAC-bound ID.
    pub fn stripe_charge(&self, amount: &str) -> Result<PaymentChallenge> {
        self.stripe_charge_with_options(amount, crate::server::StripeChargeOptions::default())
    }

    /// Generate a Stripe charge challenge and bind it to the actual request body bytes.
    pub fn stripe_charge_with_body(&self, amount: &str, body: &[u8]) -> Result<PaymentChallenge> {
        self.stripe_charge_with_options_and_body(
            amount,
            crate::server::StripeChargeOptions::default(),
            body,
        )
    }

    /// Generate a Stripe charge challenge with additional options.
    ///
    /// Accepts [`StripeChargeOptions`](crate::server::StripeChargeOptions) for description,
    /// external ID, expiration, and metadata.
    ///
    /// Returns an error while no replay store is chosen: verification would refuse
    /// every Credential for the Challenge.
    pub fn stripe_charge_with_options(
        &self,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
    ) -> Result<PaymentChallenge> {
        self.ensure_charge_store()?;
        self.stripe_charge_for(amount, options, self.config.nonce)
    }

    /// Generate a Stripe charge challenge, with a nonce when `nonce` is set.
    fn stripe_charge_for(
        &self,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
        nonce: bool,
    ) -> Result<PaymentChallenge> {
        use time::{Duration, OffsetDateTime};

        use crate::protocol::methods::stripe::StripeMethodDetails;

        let base_units = self.parse_price(amount)?;
        let currency = self.currency().unwrap_or("usd");

        let details = StripeMethodDetails {
            network_id: self.method.network_id().to_string(),
            payment_method_types: self.method.payment_method_types().to_vec(),
            metadata: options.metadata.cloned(),
            livemode: self.method.livemode(),
        };

        let request = ChargeRequest {
            amount: base_units,
            currency: currency.to_string(),
            description: options.description.map(|s| s.to_string()),
            external_id: options.external_id.map(|s| s.to_string()),
            method_details: Some(serde_json::to_value(&details).map_err(|e| {
                crate::error::MppError::InvalidConfig(format!(
                    "failed to serialize methodDetails: {e}"
                ))
            })?),
            mppx_scope: options.mppx_scope.cloned(),
            ..Default::default()
        };

        let encoded_request = Base64UrlJson::from_typed(&request)?;

        let expires = if let Some(exp) = options.expires {
            crate::expires::ensure_verifiable(exp)?;
            exp.to_string()
        } else {
            let expiry_time = OffsetDateTime::now_utc() + Duration::minutes(5);
            expiry_time
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|e| {
                    crate::error::MppError::InvalidConfig(format!("failed to format expires: {e}"))
                })?
        };

        let id = crate::protocol::core::compute_challenge_id(
            &self.config.secret_key,
            &self.config.realm,
            crate::protocol::methods::stripe::METHOD_NAME,
            crate::protocol::methods::stripe::INTENT_CHARGE,
            encoded_request.raw(),
            Some(&expires),
            None,
            None,
        );

        self.pin_opaque(
            PaymentChallenge {
                id,
                realm: self.config.realm.clone(),
                method: crate::protocol::methods::stripe::METHOD_NAME.into(),
                intent: crate::protocol::methods::stripe::INTENT_CHARGE.into(),
                request: encoded_request,
                expires: Some(expires),
                description: options.description.map(|s| s.to_string()),
                digest: None,
                opaque: None,
                header: None,
                legacy_unicode_escape: false,
            },
            nonce,
            false,
        )
    }

    /// Generate a Stripe charge challenge with options and bind it to the actual request body bytes.
    pub fn stripe_charge_with_options_and_body(
        &self,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
        body: &[u8],
    ) -> Result<PaymentChallenge> {
        let challenge = self.stripe_charge_with_options(amount, options)?;
        Ok(self.with_body_digest(challenge, body))
    }

    /// The charge request
    /// [`stripe_charge_with_options()`](Self::stripe_charge_with_options)
    /// issues for `amount` and `options`: what a route with that price expects
    /// a credential to have paid.
    ///
    /// Pass it to the `*_with_expected_request` verification methods, for
    /// example to validate without accepting payment or to verify a
    /// body-bound challenge.
    pub fn stripe_expected_charge_request(
        &self,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
    ) -> Result<ChargeRequest> {
        self.stripe_charge_for(amount, options, false)?
            .request
            .decode()
    }

    /// The [`ChargeRoute`](crate::server::ChargeRoute) for a route that
    /// charges `amount` with
    /// [`stripe_charge_with_options()`](Self::stripe_charge_with_options):
    /// what [`verify_route()`](Self::verify_route) holds a credential to.
    pub fn stripe_charge_route(
        &self,
        amount: &str,
        options: crate::server::StripeChargeOptions<'_>,
    ) -> Result<crate::server::ChargeRoute<'static>> {
        self.stripe_expected_charge_request(amount, options)
            .map(crate::server::ChargeRoute::new)
    }
}
