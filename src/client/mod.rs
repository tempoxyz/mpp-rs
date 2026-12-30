//! Client-side payment providers.
//!
//! This module provides the client-side API for creating payment credentials.
//!
//! # Exports
//!
//! - [`PaymentProvider`]: Trait for payment providers
//! - [`Fetch`]: Extension trait for reqwest with `.send_with_payment()` method
//! - [`ReceiptExt`]: Extension trait for reqwest responses with `.payment_receipt()`
//! - [`TempoProvider`]: Tempo blockchain provider (requires `tempo`)
//!
//! # Example
//!
//! ```ignore
//! use mpp::client::{Fetch, ReceiptExt, TempoProvider};
//!
//! let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?;
//! let resp = client.get(url).header("Accept-Payment", "tempo/charge")
//!     .send_with_payment(&provider).await?;
//! let receipt = resp.payment_receipt().transpose()?;
//! ```

#[cfg(feature = "client")]
mod accept_payment_policy;
#[cfg(feature = "client")]
pub(crate) mod challenge_selection;
mod error;
mod events;
mod provider;
pub mod transport;

#[cfg(feature = "ws")]
pub mod ws;

#[cfg(feature = "tempo")]
pub mod tempo;

#[cfg(feature = "client")]
mod charge_client;
#[cfg(feature = "client")]
pub mod directory;
#[cfg(feature = "client")]
mod fetch;
#[cfg(feature = "client")]
pub(crate) mod flow;
#[cfg(feature = "forward-proxy")]
mod forward_proxy;
#[cfg(feature = "client")]
pub(crate) mod on_challenge;
// The pure transition table behind every client payment flow. Public for the
// WebSocket transport crate; not a stable API.
#[cfg(feature = "client")]
#[doc(hidden)]
pub mod payment_lifecycle;
#[cfg(feature = "client")]
mod receipt;
#[cfg(feature = "client")]
pub mod spend;

#[cfg(feature = "middleware")]
mod middleware;

pub use error::HttpError;
pub use flow::{
    is_cross_realm_proof, is_cross_realm_proof_with_trust, send_with_exchange, Exchange, FlowError,
};
pub(crate) use provider::resume_pending_settlement;
#[cfg(any(feature = "tempo", test))]
pub(crate) use provider::sealed;
pub use provider::{
    ManagementFuture, ManagementTransport, MultiProvider, PaymentContext, PaymentEventFuture,
    PaymentProvider, PendingPayment,
};

/// Default number of payment challenge retries after the initial 402 response.
#[cfg(any(feature = "client", feature = "middleware"))]
pub const DEFAULT_MAX_PAYMENT_RETRIES: usize = 3;

#[cfg(feature = "client")]
pub use accept_payment_policy::AcceptPaymentPolicy;

#[cfg(feature = "client")]
pub use events::{
    ChallengeReceivedContext, ClientEvent, ClientEventKind, ClientEventSubscription, ClientEvents,
    CredentialCreatedContext, DepositContext, PaymentFailedContext, PaymentFailureReason,
    PaymentResponseContext, PaymentUpdateContext,
};

#[cfg(feature = "client")]
pub use fetch::PaymentExt as Fetch;

#[cfg(feature = "client")]
pub use on_challenge::ChallengeDecision;

#[cfg(feature = "client")]
pub use receipt::ReceiptExt;

#[cfg(feature = "forward-proxy")]
pub use forward_proxy::ForwardProxy;

#[cfg(feature = "client")]
pub use charge_client::ChargeClient;

#[cfg(feature = "middleware")]
pub use middleware::PaymentMiddleware;

// Re-export Tempo types at client level for convenience
#[cfg(feature = "tempo")]
pub use tempo::session::{channel_ops, TempoSessionProvider};
#[cfg(feature = "tempo")]
pub use tempo::{
    AutoswapConfig, TempoAccountsProvider, TempoClientError, TempoProvider, TempoZone,
};
#[cfg(feature = "tempo")]
pub use tempo_alloy::TempoNetwork;

// Re-export Stripe types at client level for convenience
#[cfg(feature = "stripe")]
pub mod stripe;
#[cfg(feature = "stripe")]
pub use stripe::StripeProvider;

pub(crate) fn payment_credential_header_name(
    challenge: &crate::protocol::core::PaymentChallenge,
) -> reqwest::header::HeaderName {
    reqwest::header::HeaderName::from_bytes(challenge.credential_header().as_bytes())
        .unwrap_or(reqwest::header::AUTHORIZATION)
}

/// Credential fields a server reads a Payment credential from.
const PAYMENT_CREDENTIAL_FIELDS: [reqwest::header::HeaderName; 2] = [
    reqwest::header::AUTHORIZATION,
    reqwest::header::HeaderName::from_static("payment-authorization"),
];

/// Attaches a Payment credential to `name`, as mppx's `setCredentialHeader`
/// does: first drops the Payment members of whichever of `Authorization` and
/// `Payment-Authorization` the credential does not go to, so a retry never
/// carries a stale credential in the field the new challenge does not select.
/// Other members of that field, such as an application's `Bearer` token, are
/// kept. The selected field is replaced, as mppx's `Headers.set` does.
pub(crate) fn set_payment_credential(
    headers: &mut reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
    value: reqwest::header::HeaderValue,
) {
    for field in &PAYMENT_CREDENTIAL_FIELDS {
        // `insert` below replaces the selected field in place, keeping its
        // position among the request's headers.
        if *field == name {
            continue;
        }
        let values: Vec<_> = headers.get_all(field).iter().cloned().collect();
        let mut changed = false;
        let mut kept = Vec::with_capacity(values.len());
        for value in values {
            let Ok(text) = value.to_str() else {
                kept.push(value);
                continue;
            };
            match without_payment_members(text) {
                None => kept.push(value),
                Some(rest) => {
                    changed = true;
                    if let Ok(mut rest) = reqwest::header::HeaderValue::from_str(&rest) {
                        if !rest.is_empty() {
                            rest.set_sensitive(value.is_sensitive());
                            kept.push(rest);
                        }
                    }
                }
            }
        }
        if changed {
            headers.remove(field);
            for value in kept {
                headers.append(field, value);
            }
        }
    }
    headers.insert(name, value);
}

/// Removes the Payment members of a credential field value, matched as servers
/// match them (comma-separated, scheme compared case-insensitively). Returns
/// `None` when the value holds none.
fn without_payment_members(value: &str) -> Option<String> {
    let members = || value.split(',').map(str::trim);
    if !members().any(is_payment_member) {
        return None;
    }
    let mut kept = String::with_capacity(value.len());
    for member in members().filter(|member| !member.is_empty() && !is_payment_member(member)) {
        if !kept.is_empty() {
            kept.push_str(", ");
        }
        kept.push_str(member);
    }
    Some(kept)
}

/// Whether a comma-separated member of a credential field is a Payment
/// credential: the `Payment` scheme, in any case, then whitespace or nothing.
fn is_payment_member(member: &str) -> bool {
    let scheme = crate::protocol::core::PAYMENT_SCHEME;
    member
        .get(..scheme.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        && member[scheme.len()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
}
