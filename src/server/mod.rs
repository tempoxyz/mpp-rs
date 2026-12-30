//! Server-side payment verification.
//!
//! # Simple API
//!
//! ```ignore
//! use mpp::server::{Mpp, tempo, TempoConfig};
//!
//! let mpp = Mpp::create(tempo(TempoConfig {
//!     recipient: "0xabc...123",
//! }).memory_store())?;
//!
//! // Charge $0.10 — everything else has smart defaults
//! let challenges = mpp.charge("0.10")?;
//! ```
//!
//! # Advanced API
//!
//! ```ignore
//! use std::sync::Arc;
//! use mpp::server::{Mpp, tempo_provider, TempoChargeMethod};
//! use mpp::store::MemoryStore;
//!
//! let provider = tempo_provider("https://rpc.moderato.tempo.xyz")?;
//! // The default in-memory store makes credentials single-use within this
//! // instance and its clones; pass a shared store when several instances serve.
//! let method = TempoChargeMethod::new(provider).with_store(Arc::new(MemoryStore::new()));
//! let payment = Mpp::new(method, "api.example.com", "my-server-secret-of-at-least-32-bytes");
//!
//! let challenge = payment.charge_challenge("1000000", "0x...", "0x...")?;
//! let receipt = payment.verify(&credential, &request).await?;
//! ```

pub mod accept_payment;
mod amount;
mod compose;
mod events;
#[cfg(feature = "tempo")]
mod metered;
mod mpp;
mod problem;
pub mod sse;
pub mod transport;

#[cfg(feature = "ws")]
pub mod ws;

#[cfg(all(feature = "ws", feature = "tempo"))]
pub mod ws_session;

#[cfg(feature = "tower")]
pub mod middleware;

#[cfg(feature = "axum")]
pub mod axum;

#[cfg(feature = "tempo")]
mod tempo;

#[cfg(feature = "stripe")]
mod stripe;

pub use crate::protocol::traits::{
    ChargeMethod, ChargeValidation, ErrorCode, SessionMethod, VerificationError,
};
#[allow(deprecated)]
pub use amount::parse_dollar_amount;
pub use amount::AmountError;
#[allow(deprecated)]
pub use compose::compose_verify;
pub use compose::{compose, compose_verify_with_expected_requests, ChargeVerifier};
pub use events::{
    PaymentSuccessContext, ServerEvent, ServerEventKind, ServerEventSubscription, ServerEvents,
};
#[allow(unused_imports)]
pub(crate) use mpp::CredentialGate;
pub use mpp::{ChargeRoute, Mpp, SessionVerifyResult};

// Re-export tempo types at server level for backward compatibility
#[cfg(feature = "tempo")]
pub use tempo::{
    deduct_from_channel, tempo, tempo_provider, SessionChannelStore, SessionMethodConfig,
    StreamCheck, TempoBuilder, TempoChargeExt, TempoChargeMethod, TempoConfig, TempoMethodDetails,
    TempoProvider, TempoRelayConfig, TempoRelayErrorCode, TempoRemoteFeePayer, TempoSessionMethod,
    CHAIN_ID, METHOD_NAME,
};

// Re-export stripe types at server level for backward compatibility
#[cfg(feature = "stripe")]
pub use stripe::{
    stripe, ConnectSettlement, StripeBuilder, StripeChargeMethod, StripeChargeOptions,
    StripeConfig, StripeCredentialPayload, StripeMethodDetails, TransferData,
};

// ==================== Shared Types ====================

/// Options for [`Mpp::session_challenge_with_details()`].
#[derive(Debug, Default)]
pub struct SessionChallengeOptions<'a> {
    /// Unit type label (e.g., "token", "byte", "request"). Optional.
    pub unit_type: Option<&'a str>,
    /// Suggested deposit amount in base units.
    pub suggested_deposit: Option<&'a str>,
    /// Advertise fee sponsorship. Ignored unless the session method sponsors
    /// client transactions (`SessionMethod::supports_fee_payer`).
    pub fee_payer: bool,
    /// Human-readable description.
    pub description: Option<&'a str>,
    /// Custom expiration (ISO 8601). Default: none.
    pub expires: Option<&'a str>,
}

/// Options for [`Mpp::charge_with_options()`].
#[derive(Debug, Default)]
pub struct ChargeOptions<'a> {
    /// Human-readable description.
    pub description: Option<&'a str>,
    /// Merchant reference ID.
    pub external_id: Option<&'a str>,
    /// Custom expiration (ISO 8601). Default: now + 5 minutes.
    pub expires: Option<&'a str>,
    /// Fee sponsorship for this charge, as mppx's `feePayer` route option.
    ///
    /// `None` (the default) sponsors the charge when the handler has a fee
    /// payer (a fee-payer signer, a hosted fee payer, or `fee_payer(true)`
    /// with a relay), `Some(false)` opts this charge out, and `Some(true)`
    /// sponsors it when the handler can. A handler without a fee payer never
    /// advertises `feePayer`.
    pub fee_payer: Option<bool>,
    /// Credential modes advertised to clients: `"pull"` and/or `"push"` (for
    /// example, `&["pull"]`). Credentials of any other mode are rejected.
    pub supported_modes: Option<&'a [&'a str]>,
    /// Framework adapter route/resource/query scope.
    pub mppx_scope: Option<&'a serde_json::Value>,
}

/// The Payment credential in an HTTP request's `Authorization` and
/// `Payment-Authorization` fields, read from the field `selected` as
/// [`select_payment_credential`](crate::protocol::core::select_payment_credential)
/// does: `Err` (`bad-request`) for more than one credential, `None` when
/// absent. Field values that are not visible ASCII are not credentials.
pub(crate) fn credential_from_headers(
    headers: &http_types::HeaderMap,
    selected: &str,
) -> Result<Option<String>, crate::error::MppError> {
    let values = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
    };
    let authorization = values(http_types::header::AUTHORIZATION.as_str());
    let payment_authorization = values(crate::protocol::core::PAYMENT_AUTHORIZATION_HEADER);
    crate::protocol::core::select_payment_credential(authorization, payment_authorization, selected)
        .map(|credential| credential.map(str::to_string))
}

/// The body a body-bound route verifies a Credential against. A request with a
/// body is verified against it. A request without a body binds no digest, as
/// mppx's `digest` route option does, so it is verified without a body unless
/// its Credential echoes a digest (such as one for a Challenge bound to the
/// empty body): that digest is checked against the empty body, as mppx does.
#[cfg(any(feature = "axum", feature = "tower"))]
pub(crate) fn verified_body<'a>(credential: &str, body: &'a [u8]) -> Option<&'a [u8]> {
    if !body.is_empty() {
        return Some(body);
    }
    crate::protocol::core::headers::parse_received_authorization(credential)
        .ok()
        .and_then(|credential| credential.challenge.digest)
        .map(|_| body)
}

/// Runs `f` and returns the level and message of each `tracing` event it
/// emits on this thread.
#[cfg(test)]
pub(crate) fn capture_logs(f: impl FnOnce()) -> Vec<(tracing::Level, String)> {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span;

    type Events = Arc<Mutex<Vec<(tracing::Level, String)>>>;
    struct Capture(Events);
    struct Message(String);
    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), message.0));
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    let events = Events::default();
    tracing::subscriber::with_default(Capture(Arc::clone(&events)), f);
    let events = events.lock().unwrap().clone();
    events
}
