//! Core Web Payment Auth protocol types and parsing.
//!
//! This module provides the foundational types and header parsing/formatting
//! functions for the Web Payment Auth protocol (IETF draft-ietf-httpauth-payment).
//!
//! **Zero heavy dependencies** - only serde, serde_json, and thiserror.
//! No alloy, no blockchain-specific types.
//!
//! # Architecture
//!
//! The protocol is organized in layers:
//!
//! - **Core** (this module): Protocol envelope types that work with any payment
//!   method or intent. Generic over method/intent names.
//! - **Intents** (`protocol::intents`): Intent-specific request types like
//!   `ChargeRequest`. Still no blockchain deps.
//! - **Methods** (`protocol::methods`): Method-specific types and helpers.
//!   Feature-gated with blockchain dependencies (e.g., `alloy` for EVM).
//!
//! # Types
//!
//! - [`MethodName`]: Payment method identifier (e.g., "tempo", "base", "stripe")
//! - [`IntentName`]: Payment intent identifier (e.g., "charge", "authorize")
//! - [`Base64UrlJson`]: JSON encoded as base64url (preserves original encoding)
//! - [`PaymentChallenge`]: Challenge from server (WWW-Authenticate header)
//! - [`PaymentCredential`]: Credential from client (Authorization header)
//! - [`Receipt`]: Receipt from server (Payment-Receipt header)
//!
//! # Parsing
//!
//! - [`parse_www_authenticate`]: Parse a single WWW-Authenticate header
//! - [`parse_www_authenticate_all`]: Parse multiple headers (multi-challenge support)
//! - [`parse_authorization`]: Parse Authorization header
//! - [`parse_receipt`]: Parse Payment-Receipt header
//!
//! # Formatting
//!
//! - [`format_www_authenticate`]: Format a single challenge
//! - [`format_www_authenticate_many`]: Format multiple challenges
//! - [`format_authorization`]: Format a credential
//! - [`format_receipt`]: Format a receipt
//!
//! # Examples
//!
//! ```
//! use mpp::protocol::core::*;
//!
//! // Parse a challenge
//! let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJVU0QifQ""#;
//! let challenge = parse_www_authenticate(header).unwrap();
//! println!("Method: {}, Intent: {}", challenge.method, challenge.intent);
//!
//! // Decode the request to a typed struct
//! use mpp::protocol::intents::ChargeRequest;
//! if challenge.intent.is_charge() {
//!     let req: ChargeRequest = challenge.request.decode().unwrap();
//!     println!("Amount: {}", req.amount);
//! }
//!
//! // Create a credential and format it
//! let credential = PaymentCredential::with_source(
//!     challenge.to_echo(),
//!     "did:pkh:eip155:42431:0x123",
//!     PaymentPayload::transaction("0xsigned_tx"),
//! );
//! let auth_header = format_authorization(&credential).unwrap();
//! ```

pub mod accept_payment;
mod amount;
mod auth_params;
mod binding;
pub mod challenge;
mod credential;
pub(crate) mod expiry_grace;
pub mod headers;
mod receipt;
pub mod types;

// Re-export all public types
pub use amount::{Amount, AmountError};
#[cfg(all(feature = "server", any(feature = "tempo", feature = "stripe")))]
pub(crate) use auth_params::validate_realm;
pub(crate) use auth_params::{any_release_finds_payment_scheme, challenge_scheme, members};
#[cfg(feature = "server")]
pub(crate) use binding::constant_time_eq;
#[cfg(any(feature = "tempo", feature = "server"))]
pub(crate) use binding::validate_secret_key;
pub use binding::{
    advertised_credential_header, compute_challenge_id, compute_challenge_id_with_header,
    is_default_credential_header, parse_advertised_credential_header,
};
pub use challenge::{ChallengeEcho, PaymentChallenge};
pub use credential::{PaymentCredential, PaymentPayload};
pub use headers::{
    extract_payment_scheme, format_authorization, format_receipt, format_www_authenticate,
    format_www_authenticate_many, parse_authorization, parse_payable_challenges, parse_receipt,
    parse_www_authenticate, parse_www_authenticate_all, parse_www_authenticate_all_bytes,
    select_payment_credential, with_private_cache_control, AUTHORIZATION_HEADER,
    PAYMENT_AUTHORIZATION_HEADER, PAYMENT_RECEIPT_HEADER, PAYMENT_SCHEME, WWW_AUTHENTICATE_HEADER,
};
pub use receipt::{extract_tx_hash, Receipt};

pub use types::{
    base64url_decode, base64url_encode, Base64UrlJson, IntentName, MethodName, PayloadType,
    PaymentProtocol, ReceiptStatus,
};
