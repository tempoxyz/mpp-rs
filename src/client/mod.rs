//! Client-side payment providers.
//!
//! This module provides the client-side API for creating payment credentials.
//!
//! # Exports
//!
//! - [`PaymentProvider`]: Trait for payment providers
//! - [`Fetch`]: Extension trait for reqwest with `.send_with_payment()` method
//! - [`TempoProvider`]: Tempo blockchain provider (requires `tempo`)
//!
//! # Example
//!
//! ```ignore
//! use mpp::client::{Fetch, TempoProvider};
//!
//! let provider = TempoProvider::new(signer, "https://rpc.moderato.tempo.xyz")?;
//! let resp = client.get(url).header("Accept-Payment", "tempo/charge")
//!     .send_with_payment(&provider).await?;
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
pub mod spend;

#[cfg(feature = "middleware")]
mod middleware;

pub use error::HttpError;
pub use flow::{
    is_cross_realm_proof, is_cross_realm_proof_with_trust, send_with_exchange, Exchange, FlowError,
};
pub(crate) use provider::resume_pending_settlement;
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
/// does: first drops the Payment members of `Authorization` and
/// `Payment-Authorization`, so a retry never carries a stale credential in the
/// field the new challenge does not select. Other members, such as an
/// application's `Bearer` token, are kept.
pub(crate) fn set_payment_credential(
    headers: &mut reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
    value: reqwest::header::HeaderValue,
) {
    for field in &PAYMENT_CREDENTIAL_FIELDS {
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
                    if let Ok(rest) = reqwest::header::HeaderValue::from_str(&rest) {
                        if !rest.is_empty() {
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
    let members: Vec<&str> = value.split(',').map(str::trim).collect();
    let is_payment = |member: &&str| {
        member
            .get(..crate::protocol::core::PAYMENT_SCHEME.len())
            .is_some_and(|scheme| {
                scheme.eq_ignore_ascii_case(crate::protocol::core::PAYMENT_SCHEME)
            })
            && member[crate::protocol::core::PAYMENT_SCHEME.len()..]
                .chars()
                .next()
                .is_none_or(char::is_whitespace)
    };
    if !members.iter().any(is_payment) {
        return None;
    }
    Some(
        members
            .into_iter()
            .filter(|member| !member.is_empty() && !is_payment(member))
            .collect::<Vec<_>>()
            .join(", "),
    )
}
