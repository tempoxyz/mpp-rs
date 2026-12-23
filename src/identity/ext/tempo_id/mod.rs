//! Tempo ID (`id.tempo.xyz`) as an identity method, as mppx's
//! `mppx/extensions/identity/tempo`.
//!
//! - **Server:** [`server::try_create`] returns a [`verifier`](server::TempoId::verifier)
//!   and a [`payment_check`](server::TempoId::payment_check). Both check a
//!   Tempo ID access token offline against Tempo ID's keys (issuer, audience,
//!   expiry, allowed client ID, and the DPoP proof when the token is
//!   DPoP-bound). The payment check also refuses, before settlement, a payment
//!   that does not use the `tempo` method, whose `source` is not a Tempo
//!   Account the token grants to the app, or whose account Tempo ID screened
//!   as anything but `clear`. The optional `allow` callback receives the
//!   verified user and decides.
//! - **Client:** [`client::prover`] sends the access token as `Bearer`, or as
//!   `DPoP` with a new ES256 proof for each request, plus the optional ID
//!   token in `Tempo-Id-Token`.
//!
//! - **Issuer:** [`issuer::create`] (with `identity-attestation`) exchanges
//!   an access token for `tempo-id` and `email` attestations, which servers
//!   verify like any issuer's, and `client::attestations` obtains them.
//!
//! The token uses `Authorization`, so create the server with
//! `requires_auth`, so Payment Credentials travel in `Payment-Authorization`.
//!
//! ```no_run
//! # #[cfg(all(feature = "server", feature = "axum"))]
//! # fn example() {
//! use std::sync::Arc;
//! use mpp::identity::ext::tempo_id::server::{self, Config};
//! use mpp::identity::RouteIdentity;
//! use mpp::store::MemoryStore;
//!
//! let tempo_id = server::try_create(
//!     Config::new("app_123")
//!         .audience("https://api.example")
//!         .origin("https://api.example")
//!         .store(Arc::new(MemoryStore::new()))
//!         .allow(|user| user.email_verified == Some(true)),
//! )
//! .expect("an API-specific audience");
//! let identity = RouteIdentity::new().payment(&tempo_id.payment_check);
//! // Router::new().route("/haiku", get(handler)).layer(axum::Extension(identity))
//! # }
//! ```

mod jwt;
mod types;

pub mod server;

#[cfg(feature = "identity-attestation")]
pub mod issuer;

#[cfg(feature = "client")]
pub mod client;

pub use types::{Caller, ComplianceState, DpopKey, Payer};

/// Tempo ID values.
pub mod constants {
    /// Identity type advertised in the 402's `Identity-Required` header.
    pub const TYPE: &str = "tempo-id";
    /// Tempo ID in production: the issuer of every access token.
    pub const ISSUER: &str = "https://id.tempo.xyz";
    /// Path, relative to a Tempo ID attestation issuer's URL, that exchanges a
    /// token for an attestation.
    pub const ATTEST_PATH: &str = "/tempo-id/attest";
    /// Attestation types a Tempo ID attestation issuer signs: the user's
    /// Tempo ID and verified email.
    pub const ATTESTATION_TYPES: &[&str] = &["tempo-id", "email"];
    /// Header that carries the user's ID token, for their email address.
    pub const ID_TOKEN_HEADER: &str = "Tempo-Id-Token";
    /// Seconds a DPoP proof is accepted after its `iat`.
    pub const PROOF_MAX_AGE: i64 = 300;
    /// Seconds of clock skew allowed on token and proof times.
    pub const CLOCK_TOLERANCE: i64 = 60;
}
