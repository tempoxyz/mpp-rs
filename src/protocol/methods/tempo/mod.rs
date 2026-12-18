//! Tempo-specific types and helpers for Web Payment Auth.
//!
//! This module provides Tempo blockchain-specific implementations.
//! Tempo mainnet uses chain_id 4217; Moderato testnet uses 42431. Both support TIP-20 tokens.
//!
//! # Types
//!
//! - [`TempoMethodDetails`]: Tempo-specific method details (2D nonces, fee payer)
//! - [`TempoChargeExt`]: Extension trait for ChargeRequest with Tempo-specific accessors
//! - [`TempoTransactionRequest`]: Transaction request builder (from tempo-alloy)
//! - [`TempoTransaction`]: Full Tempo transaction type 0x76
//!
//! # Constants
//!
//! - [`CHAIN_ID`]: Tempo mainnet chain ID (4217)
//! - [`MODERATO_CHAIN_ID`]: Tempo Moderato testnet chain ID (42431)
//! - [`METHOD_NAME`]: Payment method name ("tempo")
//!
//! # Challenge Helpers
//!
//! For server-side challenge creation, use the helper functions:
//!
//! ```
//! use mpp::protocol::methods::tempo;
//!
//! // Simple charge challenge with HMAC-bound ID
//! let challenge = tempo::charge_challenge(
//!     "my-server-secret-of-at-least-32-bytes",
//!     "api.example.com",
//!     "1000000",
//!     "0x20c0000000000000000000000000000000000000",
//!     "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
//! ).unwrap();
//!
//! // With full options (fee payer, description, etc.)
//! use mpp::protocol::intents::ChargeRequest;
//! let request = ChargeRequest {
//!     amount: "1000000".into(),
//!     currency: "0x20c0000000000000000000000000000000000000".into(),
//!     recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
//!     method_details: Some(serde_json::json!({"feePayer": true})),
//!     ..Default::default()
//! };
//! let challenge = tempo::charge_challenge_with_options(
//!     "my-server-secret-of-at-least-32-bytes",
//!     "api.example.com",
//!     &request,
//!     None,
//!     Some("API access fee"),
//! ).unwrap();
//! ```
//!
//! # Transaction Format
//!
//! All Tempo payments use TempoTransaction (type 0x76) format. The client builds
//! and signs a TempoTransaction, returns it as a `transaction` credential, and the
//! server submits it via `tempo_sendTransaction`.
//!
//! # Fee Sponsorship
//!
//! When `feePayer: true` is set, the client signs a `0x78` fee payer envelope
//! and the server sponsors it: a local fee payer signer co-signs it, or a
//! hosted fee payer configured on the server ([`RemoteFeePayer`]) co-signs it
//! over `eth_fillTransaction`. The server then simulates and broadcasts the
//! co-signed transaction. Challenges never carry a fee payer URL.
//!
//! ```
//! use mpp::protocol::intents::ChargeRequest;
//! use mpp::protocol::methods::tempo::TempoChargeExt;
//!
//! # let req = ChargeRequest {
//! #     amount: "1000".into(), currency: "0x".into(), recipient: None,
//! #     description: None, external_id: None,
//! #     decimals: None,
//! #     mppx_scope: None,
//! #     method_details: Some(serde_json::json!({
//! #         "feePayer": true
//! #     })),
//! # };
//! if req.fee_payer() {
//!     // Client should build and sign a TempoTransaction (0x76),
//!     // then return it as a "transaction" credential.
//!     // The server will add fee payer signature and broadcast.
//! }
//! ```
//!
//! # Examples
//!
//! ```
//! use mpp::protocol::core::parse_www_authenticate;
//! use mpp::protocol::intents::ChargeRequest;
//! use mpp::protocol::methods::tempo::{TempoChargeExt, CHAIN_ID, MODERATO_CHAIN_ID};
//!
//! let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJVU0QifQ""#;
//! let challenge = parse_www_authenticate(header).unwrap();
//! let req: ChargeRequest = challenge.request.decode().unwrap();
//! assert!(!req.fee_payer());
//! assert_eq!(CHAIN_ID, 4217);
//! assert_eq!(MODERATO_CHAIN_ID, 42431);
//! ```

pub mod charge;
#[cfg(feature = "tempo")]
pub mod configurable_account;

pub(crate) type DynSigner = dyn alloy::signers::Signer + Send + Sync;
pub mod fee_payer_envelope;
#[cfg(all(feature = "tempo", any(feature = "client", feature = "server")))]
pub(crate) mod fee_token;
pub mod machine_token;
pub mod network;
#[cfg(feature = "server")]
pub(crate) mod pre_authorized;
#[cfg(feature = "tempo")]
pub mod precompile_voucher;
pub(crate) mod proof;
pub mod session;
pub mod session_receipt;
pub mod transaction;
pub mod transfers;
pub mod types;
pub mod voucher;
pub mod zone;

#[cfg(feature = "server")]
pub mod method;
#[cfg(feature = "server")]
pub mod relay;
#[cfg(feature = "server")]
pub mod session_method;

pub use charge::TempoChargeExt;
pub use fee_payer_envelope::{FeePayerEnvelope78, TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID};
pub use network::TempoNetwork;
pub use session::{SessionCredentialPayload, TempoSessionExt, TempoSessionMethodDetails};
pub use session_receipt::SessionReceipt;

/// Deprecated: use [`session_receipt`] instead. Remove in next major version.
#[deprecated(since = "0.5.0", note = "renamed to session_receipt")]
pub use session_receipt as stream_receipt;

/// Deprecated: use [`SessionReceipt`] instead. Remove in next major version.
#[deprecated(since = "0.5.0", note = "renamed to SessionReceipt")]
pub type StreamReceipt = SessionReceipt;
#[cfg(feature = "tempo")]
pub use precompile_voucher::{
    compute_precompile_channel_id, compute_precompile_channel_id_with_escrow,
    precompile_voucher_signing_hash, precompile_voucher_signing_hash_with_escrow,
    sign_precompile_voucher, sign_precompile_voucher_with_escrow, PRECOMPILE_DOMAIN_NAME,
    PRECOMPILE_DOMAIN_VERSION, PRECOMPILE_MAX_CUMULATIVE_AMOUNT,
};
pub use transaction::{
    Call, SignatureType, TempoTransaction, TempoTransactionRequest, TEMPO_SEND_TRANSACTION_METHOD,
    TEMPO_TX_TYPE_ID,
};
pub use transfers::{get_transfers, Transfer};
pub use types::{Split, TempoMethodDetails};
#[cfg(feature = "evm")]
pub use voucher::{compute_channel_id, sign_voucher, DOMAIN_NAME, DOMAIN_VERSION};

#[cfg(feature = "server")]
pub use method::{
    ChargeMethod, FeePayerPolicy, FeePayerPolicyOverride, PaymentSimulationError,
    PaymentSimulationPhase, PrepareBroadcastCallback, PrepareBroadcastFuture, RemoteFeePayer,
    RevertedTransactionError,
};
#[cfg(feature = "server")]
pub use relay::{RelayConfig, RelayErrorCode};
#[cfg(feature = "server")]
pub use session_method::{
    ChannelState, ChannelStore, InMemoryChannelStore, SessionMethod, SessionMethodConfig,
};

/// Tempo mainnet chain ID.
pub const CHAIN_ID: u64 = 4217;

/// Tempo Moderato testnet chain ID.
pub const MODERATO_CHAIN_ID: u64 = 42431;

/// Default RPC URL for Tempo mainnet.
pub const DEFAULT_RPC_URL: &str = "https://rpc.tempo.xyz";

/// USDC currency address (USDC.e on Tempo mainnet).
pub const USDC: &str = "0x20C000000000000000000000b9537d11c60E8b50";

/// pathUSD currency address.
pub const PATH_USD: &str = "0x20c0000000000000000000000000000000000000";

/// OpenUSD (OUSD) currency address, deployed at the same address on Tempo
/// mainnet and Moderato.
pub const OUSD: &str = "0x20c0000000000000000000006a37DA5C996874BE";

/// Default currency address for Tempo mainnet (USDC).
pub const DEFAULT_CURRENCY_MAINNET: &str = USDC;

/// Default currency address for Tempo testnet (pathUSD).
pub const DEFAULT_CURRENCY_TESTNET: &str = PATH_USD;

/// Default currency address (USDC on mainnet).
#[deprecated(
    since = "0.6.0",
    note = "use DEFAULT_CURRENCY_MAINNET or DEFAULT_CURRENCY_TESTNET"
)]
pub const DEFAULT_CURRENCY: &str = USDC;

/// Default challenge expiration in minutes.
pub const DEFAULT_EXPIRES_MINUTES: u64 = 5;

/// Least time, in seconds, a fee-sponsored (`feePayer: true`) charge must
/// remain valid, on both sides of the exchange:
///
/// - the server co-signs and broadcasts a sponsored transaction only while its
///   `valid_before` is at least this far away;
/// - the server refuses to issue a sponsored charge challenge whose `expires`
///   is less than this far after issuance;
/// - the client refuses to sign a sponsored challenge that expires in less
///   than this.
///
/// The issuance check only rejects lifetimes no client could use. Delivering
/// and signing the challenge take time out of the same window, so a sponsored
/// challenge issued with close to this lifetime is refused by the client or
/// the co-signer: give sponsored charges more headroom, such as the default
/// expiry.
pub const FEE_PAYER_MIN_REMAINING_VALIDITY_SECS: u64 = 15;

/// Gas a fee sponsor allows a sponsored transaction by default, as mppx's.
#[cfg(feature = "server")]
pub(crate) const FEE_PAYER_MAX_GAS: u64 = 2_000_000;

/// Most gas a fee sponsor allows by default for a transaction that installs an
/// access key, however large its authorization, as mppx's. It covers the
/// largest Tempo ID keys and stays under Tempo's 30,000,000 transaction gas
/// cap.
#[cfg(feature = "server")]
pub(crate) const FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_CEILING: u64 = 20_000_000;

/// Least gas a fee sponsor allows by default for a transaction that installs
/// an access key, as mppx's, so a small key keeps the allowance it had before
/// the cap followed the key's size.
#[cfg(feature = "server")]
pub(crate) const FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_FLOOR: u64 = 8_000_000;

/// Default `max_gas` of a fee sponsor for a transaction that installs the
/// access key `authorization`, as mppx's: [`FEE_PAYER_MAX_GAS`] plus
/// [`key_authorization_gas`], at least
/// [`FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_FLOOR`] and at most
/// [`FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_CEILING`].
#[cfg(feature = "server")]
pub(crate) fn fee_payer_key_authorization_max_gas(
    authorization: &tempo_alloy::primitives::transaction::KeyAuthorization,
) -> u64 {
    FEE_PAYER_MAX_GAS
        .saturating_add(key_authorization_gas(authorization))
        .clamp(
            FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_FLOOR,
            FEE_PAYER_KEY_AUTHORIZATION_MAX_GAS_CEILING,
        )
}

/// Intrinsic gas the Tempo node charges to install `authorization`, apart from
/// verifying its signature, as mppx's `keyAuthorizationGas`: Tempo's
/// `calculate_key_authorization_gas` as of T14, which counts storage slots as
/// T4 does and prices each new slot at 250,000 gas, as T1 and T7 do.
#[cfg(feature = "server")]
pub(crate) fn key_authorization_gas(
    authorization: &tempo_alloy::primitives::transaction::KeyAuthorization,
) -> u64 {
    let len = |n: usize| n as u64;
    // The key, then two slots per spending limit: its remaining amount and its
    // packed maximum, period and period end.
    let mut slots = 1 + 2 * len(authorization.limits.as_ref().map_or(0, Vec::len));
    // Rounded bookkeeping around the scope rows (`call_scope_extra_gas`).
    let mut scope_gas = 5_000u64;
    match authorization.allowed_calls.as_deref() {
        None => {}
        Some([]) => slots += 1,
        Some(scopes) => {
            let targets = len(scopes.len());
            let rules = || scopes.iter().flat_map(|scope| &scope.selector_rules);
            let selectors = len(rules().count());
            let selector_sets = len(scopes
                .iter()
                .filter(|scope| !scope.selector_rules.is_empty())
                .count());
            let constrained_selectors =
                len(rules().filter(|rule| !rule.recipients.is_empty()).count());
            let recipients = len(rules().map(|rule| rule.recipients.len()).sum());
            // The scope mode, each target's value and position plus the target
            // set's length, each selector's value and position plus one
            // selector set length per target with selectors, and each
            // recipient's value and position plus one recipient set length
            // per constrained selector.
            slots += 1
                + 2 * targets
                + 1
                + 2 * selectors
                + selector_sets
                + constrained_selectors
                + 2 * recipients;
            scope_gas += 7_000 * targets + 7_000 * selectors + 5_000 * recipients;
        }
    }
    // A cold SLOAD of the existing key and a 2,000 buffer; a witness costs
    // another SLOAD and an event, an admin key an event.
    let mut gas = 250_000u64
        .saturating_mul(slots)
        .saturating_add(scope_gas)
        .saturating_add(2_100 + 2_000);
    if authorization.witness.is_some() {
        gas = gas.saturating_add(2_100 + 1_500);
    }
    if authorization.is_admin {
        gas = gas.saturating_add(1_500);
    }
    gas
}

/// The access key a Tempo ID installed on mainnet in 0x1fd9d239…4a4163: two
/// limits, four targets, eight selectors and one recipient. Installing it
/// used 9,647,873 gas.
#[cfg(all(test, feature = "server"))]
pub(crate) fn tempo_id_key_authorization(
    key_id: alloy::primitives::Address,
) -> tempo_alloy::primitives::transaction::KeyAuthorization {
    use alloy::primitives::{address, U256};
    use tempo_alloy::primitives::transaction::{
        CallScope, KeyAuthorization, SelectorRule, SignatureType, TokenLimit,
    };

    let path_usd = address!("0x20c0000000000000000000000000000000000000");
    let ousd = address!("0x20c0000000000000000000006a37da5c996874be");
    let escrow = address!("0x4d50500000000000000000000000000000000000");
    let dex = address!("0xdec0000000000000000000000000000000000000");
    let rule = |selector: [u8; 4], recipients: Vec<alloy::primitives::Address>| SelectorRule {
        selector,
        recipients,
    };
    let limit = |token| TokenLimit {
        token,
        limit: U256::from(10_000_000u64),
        period: 0,
    };
    let mut authorization =
        KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, key_id);
    authorization.limits = Some(vec![limit(path_usd), limit(ousd)]);
    authorization.allowed_calls = Some(vec![
        CallScope {
            target: path_usd,
            selector_rules: vec![
                rule([0xa9, 0x05, 0x9c, 0xbb], vec![]),
                rule([0x95, 0x77, 0x7d, 0x59], vec![]),
                rule([0x09, 0x5e, 0xa7, 0xb3], vec![dex]),
            ],
        },
        CallScope {
            target: ousd,
            selector_rules: vec![
                rule([0xa9, 0x05, 0x9c, 0xbb], vec![]),
                rule([0x95, 0x77, 0x7d, 0x59], vec![]),
            ],
        },
        CallScope {
            target: escrow,
            selector_rules: vec![
                rule([0xed, 0xc5, 0x3b, 0x00], vec![]),
                rule([0xdc, 0x48, 0x47, 0x1e], vec![]),
            ],
        },
        CallScope {
            target: dex,
            selector_rules: vec![rule([0xf0, 0x12, 0x2b, 0x75], vec![])],
        },
    ]);
    authorization
}

/// Reject issuing a fee-sponsored charge challenge that expires less than
/// [`FEE_PAYER_MIN_REMAINING_VALIDITY_SECS`] after `now`: no client could pay
/// it before the sponsor's remaining-validity floor rejects the transaction.
pub(crate) fn ensure_sponsored_expiry_floor(
    request: &crate::protocol::intents::ChargeRequest,
    expires: &str,
    now: time::OffsetDateTime,
) -> crate::error::Result<()> {
    let sponsored = request
        .method_details
        .as_ref()
        .and_then(|details| details.get("feePayer"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    // Zero-amount charges are paid with a proof credential, and push-only
    // charges with a transaction the client broadcasts itself: nothing is
    // co-signed, so the floor does not apply (mppx `Charge.request`).
    let zero_amount = request.amount_u256().is_ok_and(|amount| amount.is_zero());
    let push_only = request
        .method_details
        .as_ref()
        .and_then(|details| details.get("supportedModes"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|modes| !modes.iter().any(|mode| mode.as_str() == Some("pull")));
    if !sponsored || zero_amount || push_only {
        return Ok(());
    }
    let expires_at =
        time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
            .map_err(|e| {
                crate::error::MppError::InvalidConfig(format!(
                    "invalid expires for fee-sponsored charge: {e}"
                ))
            })?;
    // Compare the exact remaining lifetime, as the client does before signing
    // and as mpp-go and pympp do at issuance: a lifetime rounded up to the
    // floor is already too short for the client. This is a configuration
    // check, not a payability guarantee: delivery and signing time still count
    // against the client and co-signing floors.
    let expires_in = expires_at - now;
    if expires_in < time::Duration::seconds(FEE_PAYER_MIN_REMAINING_VALIDITY_SECS as i64) {
        return Err(crate::error::MppError::InvalidConfig(format!(
            "fee-sponsored charge challenges must expire at least {FEE_PAYER_MIN_REMAINING_VALIDITY_SECS} seconds after issuance (expires in {:.3}s)",
            expires_in.as_seconds_f64()
        )));
    }
    Ok(())
}

/// Refuse a non-zero charge that sets `methodDetails.feePayer: true` but
/// whose `supportedModes` leaves out `pull` and that accepts no Zone.
///
/// Such a charge can only be paid with a hash Credential, which clients must
/// not send and servers must reject for a sponsored charge
/// (req-tempo-charge-031), so no client could pay it. Handler issuance leaves
/// `feePayer` out of push-only routes; this catches a request built by hand.
pub(crate) fn refuse_sponsored_hash_only(
    request: &crate::protocol::intents::ChargeRequest,
) -> crate::error::Result<()> {
    if request
        .amount_u256()
        .map_or(true, |amount| amount.is_zero())
    {
        return Ok(());
    }
    let Some(serde_json::Value::Object(details)) = request.method_details.as_ref() else {
        return Ok(());
    };
    let sponsored = details.get("feePayer").and_then(serde_json::Value::as_bool) == Some(true);
    // Only Zones the verifier reads, on a charge without splits, which no
    // Zone withdrawal pays.
    let zones = {
        use crate::protocol::methods::tempo::charge::TempoChargeExt;
        request
            .tempo_method_details()
            .is_ok_and(|details| details.zones.is_some() && details.splits.is_none())
    };
    let pull = match details.get("supportedModes") {
        Some(serde_json::Value::Array(modes)) => {
            modes.iter().any(|mode| mode.as_str() == Some("pull"))
        }
        // Omitted, or not a list (left for verification to reject).
        _ => true,
    };
    if sponsored && !pull && !zones {
        return Err(crate::error::MppError::InvalidConfig(
            "a charge with methodDetails.feePayer cannot be paid in push mode: supportedModes must include \"pull\"".into(),
        ));
    }
    Ok(())
}

/// Advertise `supportedModes` without `push` on a non-zero charge whose
/// request sets `methodDetails.memo`.
///
/// A server memo is shared by every payer of a route, so it can't bind a
/// transfer the client broadcast to the client that claims it: verification
/// refuses hash credentials for such a challenge, and the charge spec has the
/// server leave `push` out of `supportedModes` so no client pays one. An
/// omitted `supportedModes` becomes `["pull"]`. A request that lists only
/// `push` is a configuration error, since no credential could pay it.
///
/// A charge that accepts Zones drops `push` too: Zone Credentials are refused
/// for a Challenge with a memo, so no Credential could pay it in `push` mode.
pub(crate) fn exclude_push_for_server_memo(
    request: &mut crate::protocol::intents::ChargeRequest,
) -> crate::error::Result<()> {
    if request
        .amount_u256()
        .map_or(true, |amount| amount.is_zero())
    {
        return Ok(());
    }
    if !transfers::sets_server_memo(request.method_details.as_ref()) {
        return Ok(());
    }
    let Some(serde_json::Value::Object(details)) = request.method_details.as_mut() else {
        return Ok(());
    };
    let modes = match details.get("supportedModes") {
        None | Some(serde_json::Value::Null) => vec![serde_json::json!("pull")],
        Some(serde_json::Value::Array(modes)) => modes
            .iter()
            .filter(|mode| mode.as_str() != Some("push"))
            .cloned()
            .collect(),
        // Not a list: left for verification to reject, as without a memo.
        Some(_) => return Ok(()),
    };
    if !modes.iter().any(|mode| mode.as_str() == Some("pull")) {
        return Err(crate::error::MppError::InvalidConfig(
            "a charge with methodDetails.memo cannot be paid in push mode: supportedModes must include \"pull\"".into(),
        ));
    }
    details.insert("supportedModes".into(), serde_json::Value::Array(modes));
    Ok(())
}

/// Refuse a non-zero charge that sets `methodDetails.memo` unless the memo
/// is 32 bytes of hex outside the MPP attribution format, the charge sets
/// `methodDetails.feePayer: true` and its Challenge has no body `digest`.
///
/// Clients (mppx's and this crate's) pay a server memo on the primary
/// transfer in place of the Challenge's attribution memo. Verification
/// follows the mppx server, which needs that attribution memo on every pull
/// transaction except one the server co-signs for a Challenge without a body
/// digest, so any other server-memo charge would refuse every Credential a
/// stock client sends. (The mppx server issues no server memos.)
pub(crate) fn refuse_unpayable_server_memo(
    request: &crate::protocol::intents::ChargeRequest,
    digest: Option<&str>,
) -> crate::error::Result<()> {
    use crate::error::MppError;
    use crate::protocol::methods::tempo::charge::TempoChargeExt;
    if request
        .amount_u256()
        .map_or(true, |amount| amount.is_zero())
        || !transfers::sets_server_memo(request.method_details.as_ref())
    {
        return Ok(());
    }
    let Ok(Some(memo)) = charge::parse_memo_bytes_checked(transfers::server_memo(request)) else {
        return Err(MppError::InvalidConfig(
            "methodDetails.memo must be 32 bytes of hex".into(),
        ));
    };
    // The client pays the memo as is, and verification refuses an
    // attribution memo that isn't bound to the Challenge it pays.
    if crate::tempo::attribution::is_mpp_memo(&memo) {
        return Err(MppError::InvalidConfig(
            "methodDetails.memo cannot use the MPP attribution memo format".into(),
        ));
    }
    if !request.fee_payer() {
        return Err(MppError::InvalidConfig(
            "a charge with methodDetails.memo must set methodDetails.feePayer: true: clients pay the memo in place of the Challenge's attribution memo, which an unsponsored transaction needs".into(),
        ));
    }
    if digest.is_some() {
        return Err(MppError::InvalidConfig(
            "a charge with methodDetails.memo cannot be bound to a request body: clients pay the memo in place of the Challenge's attribution memo, which a body-bound transaction needs".into(),
        ));
    }
    Ok(())
}

/// Payment method name for Tempo.
pub const METHOD_NAME: &str = "tempo";

/// Charge intent name (re-exported from [`crate::protocol::intents`]).
pub use crate::protocol::intents::INTENT_CHARGE;

/// Session intent name (re-exported from [`crate::protocol::intents`]).
pub use crate::protocol::intents::INTENT_SESSION;

/// Create a Tempo charge challenge with minimal parameters.
///
/// This is the simplest way to create a payment challenge for the Tempo network.
/// For more control over the request (fee payer, expiration, etc.), use
/// [`charge_challenge_with_options`].
///
/// # Arguments
///
/// * `secret_key` - Server secret key for HMAC-bound challenge ID.
///   Enables stateless verification of payment credentials. Should be at
///   least 32 bytes.
/// * `realm` - Protection space / realm (e.g., "api.example.com")
/// * `amount` - Amount in atomic units (e.g., "1000000" for 1 pathUSD)
/// * `currency` - Token address (e.g., pathUSD address)
/// * `recipient` - Recipient address for the payment
///
/// # Examples
///
/// ```
/// use mpp::protocol::methods::tempo;
///
/// let challenge = tempo::charge_challenge(
///     "my-server-secret-of-at-least-32-bytes",
///     "api.example.com",
///     "1000000",
///     "0x20c0000000000000000000000000000000000000",
///     "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
/// ).unwrap();
///
/// assert_eq!(challenge.method.as_str(), "tempo");
/// assert_eq!(challenge.intent.as_str(), "charge");
/// ```
#[must_use = "this returns a new PaymentChallenge and does not have side effects"]
pub fn charge_challenge(
    secret_key: &str,
    realm: &str,
    amount: &str,
    currency: &str,
    recipient: &str,
) -> crate::error::Result<crate::protocol::core::PaymentChallenge> {
    let request = crate::protocol::intents::ChargeRequest {
        amount: amount.to_string(),
        currency: currency.to_string(),
        recipient: Some(recipient.to_string()),
        ..Default::default()
    };

    charge_challenge_with_options(secret_key, realm, &request, None, None)
}

/// Create a Tempo charge challenge with full options.
///
/// Use this when you need more control over the challenge, such as:
/// - Fee sponsorship (`feePayer: true` in method_details)
/// - Custom expiration times
/// - Descriptions or external IDs
///
/// # Arguments
///
/// * `secret_key` - Server secret key for HMAC-bound challenge ID.
///   Enables stateless verification of payment credentials. Should be at
///   least 32 bytes.
/// * `realm` - Protection space / realm (e.g., "api.example.com")
/// * `request` - A fully configured [`ChargeRequest`](crate::protocol::intents::ChargeRequest)
/// * `expires` - Optional challenge expiration (ISO 8601)
/// * `description` - Optional human-readable description
///
/// # Examples
///
/// ```
/// use mpp::protocol::intents::ChargeRequest;
/// use mpp::protocol::methods::tempo;
///
/// let request = ChargeRequest {
///     amount: "1000000".into(),
///     currency: "0x20c0000000000000000000000000000000000000".into(),
///     recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
///     method_details: Some(serde_json::json!({"feePayer": true})),
///     ..Default::default()
/// };
///
/// let challenge = tempo::charge_challenge_with_options(
///     "my-server-secret-of-at-least-32-bytes",
///     "api.example.com",
///     &request,
///     None,
///     Some("API access fee"),
/// ).unwrap();
///
/// assert_eq!(challenge.description, Some("API access fee".to_string()));
/// ```
pub fn charge_challenge_with_options(
    secret_key: &str,
    realm: &str,
    request: &crate::protocol::intents::ChargeRequest,
    expires: Option<&str>,
    description: Option<&str>,
) -> crate::error::Result<crate::protocol::core::PaymentChallenge> {
    use crate::protocol::core::{Base64UrlJson, PaymentChallenge};
    use crate::protocol::methods::tempo::transfers::get_request_transfers;
    use time::{Duration, OffsetDateTime};

    // Apply decimals transform if present (matches TS SDK's parseUnits behavior).
    let mut request = request.clone().with_base_units()?;
    get_request_transfers(&request)?;
    exclude_push_for_server_memo(&mut request)?;
    refuse_sponsored_hash_only(&request)?;
    refuse_unpayable_server_memo(&request, None)?;

    let encoded_request = Base64UrlJson::from_typed(&request)?;

    let default_expires;
    let expires = match expires {
        Some(e) => {
            crate::expires::ensure_verifiable(e)?;
            Some(e)
        }
        None => {
            let expiry_time =
                OffsetDateTime::now_utc() + Duration::minutes(DEFAULT_EXPIRES_MINUTES as i64);
            default_expires = expiry_time
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|e| {
                    crate::error::MppError::InvalidConfig(format!("failed to format expires: {e}"))
                })?;
            Some(default_expires.as_str())
        }
    };
    if let Some(expires) = expires {
        ensure_sponsored_expiry_floor(&request, expires, OffsetDateTime::now_utc())?;
    }

    let id = generate_challenge_id(
        secret_key,
        realm,
        METHOD_NAME,
        INTENT_CHARGE,
        encoded_request.raw(),
        expires,
        None,
        None,
    );

    Ok(PaymentChallenge {
        id,
        realm: realm.to_string(),
        method: METHOD_NAME.into(),
        intent: INTENT_CHARGE.into(),
        request: encoded_request,
        expires: expires.map(|s| s.to_string()),
        description: description.map(|s| s.to_string()),
        digest: None,
        opaque: None,
        header: None,
        legacy_unicode_escape: false,
    })
}

/// Generate a challenge ID using HMAC-SHA256 (cross-SDK compatible).
///
/// This function generates challenge IDs that are compatible with TypeScript and Python SDKs.
/// The algorithm uses HMAC-SHA256 with a pipe-delimited input format.
///
/// # Arguments
///
/// * `secret_key` - Server secret key for HMAC
/// * `realm` - Protection space / realm
/// * `method` - Payment method name
/// * `intent` - Intent name
/// * `request` - Base64url-encoded request JSON
/// * `expires` - Optional expiration timestamp
/// * `digest` - Optional request body digest
///
/// # Returns
///
/// Base64url-encoded HMAC-SHA256 hash (no padding)
///
/// # Example
///
/// ```
/// use mpp::protocol::methods::tempo::generate_challenge_id;
///
/// let id = generate_challenge_id(
///     "my-secret-key",
///     "api.example.com",
///     "tempo",
///     "charge",
///     "eyJhbW91bnQiOiIxMDAwMDAwIn0",
///     None,
///     None,
///     None,
/// );
/// ```
#[allow(clippy::too_many_arguments)]
pub fn generate_challenge_id(
    secret_key: &str,
    realm: &str,
    method: &str,
    intent: &str,
    request: &str,
    expires: Option<&str>,
    digest: Option<&str>,
    opaque: Option<&str>,
) -> String {
    crate::protocol::core::compute_challenge_id(
        secret_key, realm, method, intent, request, expires, digest, opaque,
    )
}

/// Generate a challenge ID from a JSON request value using HMAC-SHA256.
///
/// This is a convenience function that serializes the request to its JCS
/// (RFC 8785) canonical form, base64url encodes it, and generates the challenge
/// ID, so the ID matches the one verification computes.
///
/// # Arguments
///
/// * `secret_key` - Server secret key for HMAC
/// * `realm` - Protection space / realm
/// * `method` - Payment method name
/// * `intent` - Intent name
/// * `request` - Request as a serde_json::Value
/// * `expires` - Optional expiration timestamp
/// * `digest` - Optional request body digest
///
/// # Example
///
/// ```
/// use mpp::protocol::methods::tempo::generate_challenge_id_from_request;
/// use serde_json::json;
///
/// let id = generate_challenge_id_from_request(
///     "my-secret-key",
///     "api.example.com",
///     "tempo",
///     "charge",
///     &json!({
///         "amount": "1000000",
///         "currency": "0x20c0000000000000000000000000000000000000",
///         "recipient": "0x1234567890abcdef1234567890abcdef12345678"
///     }),
///     None,
///     None,
///     None,
/// ).unwrap();
/// ```
#[allow(clippy::too_many_arguments)]
pub fn generate_challenge_id_from_request(
    secret_key: &str,
    realm: &str,
    method: &str,
    intent: &str,
    request: &serde_json::Value,
    expires: Option<&str>,
    digest: Option<&str>,
    opaque: Option<&str>,
) -> crate::error::Result<String> {
    use crate::protocol::core::base64url_encode;

    let request_json = serde_json_canonicalizer::to_string(request)?;
    let request_b64 = base64url_encode(request_json.as_bytes());

    Ok(generate_challenge_id(
        secret_key,
        realm,
        method,
        intent,
        &request_b64,
        expires,
        digest,
        opaque,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key authorization gas is Tempo's intrinsic charge for it, so the
    /// default cap fits the mainnet Tempo ID installation, keeps 8,000,000 for
    /// a key that writes one slot, and never exceeds the ceiling.
    #[cfg(feature = "server")]
    #[test]
    fn test_key_authorization_gas_matches_the_node() {
        use alloy::primitives::Address;
        use tempo_alloy::primitives::transaction::{
            CallScope, KeyAuthorization, SelectorRule, SignatureType,
        };

        // 38 new slots at 250,000 gas, 94,000 of scope bookkeeping for four
        // targets, eight selectors and one recipient, and 4,100 for the key's
        // SLOAD and buffer. The mainnet transaction used 49,773 more for its
        // base cost, signature and transfer.
        let tempo_id = tempo_id_key_authorization(Address::repeat_byte(1));
        assert_eq!(key_authorization_gas(&tempo_id), 9_598_100);
        assert_eq!(fee_payer_key_authorization_max_gas(&tempo_id), 11_598_100);

        // A small key keeps the previous 8,000,000.
        let mut key =
            KeyAuthorization::unrestricted(CHAIN_ID, SignatureType::Secp256k1, Address::ZERO);
        assert_eq!(key_authorization_gas(&key), 259_100);
        assert_eq!(fee_payer_key_authorization_max_gas(&key), 8_000_000);
        key.allowed_calls = Some(vec![]);
        assert_eq!(key_authorization_gas(&key), 509_100);
        key.witness = Some(Default::default());
        assert_eq!(key_authorization_gas(&key), 512_700);
        key.witness = None;

        // A target with no selectors stores no selector set, and each recipient
        // of a constrained selector takes two slots: 15 slots and 36,000 gas of
        // bookkeeping.
        key.allowed_calls = Some(vec![
            CallScope {
                target: Address::repeat_byte(2),
                selector_rules: vec![],
            },
            CallScope {
                target: Address::repeat_byte(3),
                selector_rules: vec![SelectorRule {
                    selector: [0xa9, 0x05, 0x9c, 0xbb],
                    recipients: vec![Address::repeat_byte(4), Address::repeat_byte(5)],
                }],
            },
        ]);
        assert_eq!(key_authorization_gas(&key), 3_790_100);

        // 80 selectors take 166 slots, 41.6M gas.
        key.allowed_calls = Some(vec![CallScope {
            target: Address::repeat_byte(2),
            selector_rules: (0u32..80)
                .map(|i| SelectorRule {
                    selector: i.to_be_bytes(),
                    recipients: vec![],
                })
                .collect(),
        }]);
        assert!(key_authorization_gas(&key) > 41_000_000);
        assert_eq!(fee_payer_key_authorization_max_gas(&key), 20_000_000);
    }

    const TEST_SECRET: &str = "test-secret-key-at-least-32-bytes";

    #[test]
    fn test_challenge_id_is_deterministic() {
        use crate::protocol::intents::ChargeRequest;

        let request = ChargeRequest {
            amount: "1000000".into(),
            currency: "0x20c0000000000000000000000000000000000000".into(),
            recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
            ..Default::default()
        };

        let challenge1 = charge_challenge_with_options(
            TEST_SECRET,
            "api.example.com",
            &request,
            Some("2026-01-01T00:00:00Z"),
            None,
        )
        .unwrap();

        let challenge2 = charge_challenge_with_options(
            TEST_SECRET,
            "api.example.com",
            &request,
            Some("2026-01-01T00:00:00Z"),
            None,
        )
        .unwrap();

        assert_eq!(
            challenge1.id, challenge2.id,
            "Same parameters should produce same challenge ID"
        );
    }

    #[test]
    fn test_challenge_default_expires() {
        let challenge = charge_challenge(
            TEST_SECRET,
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        assert!(
            challenge.expires.is_some(),
            "Challenge should have default expires"
        );
    }

    #[test]
    fn test_challenge_id_differs_for_different_params() {
        let challenge1 = charge_challenge(
            TEST_SECRET,
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        let challenge2 = charge_challenge(
            TEST_SECRET,
            "api.example.com",
            "2000000", // Different amount
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        assert_ne!(
            challenge1.id, challenge2.id,
            "Different parameters should produce different challenge IDs"
        );
    }

    #[test]
    fn test_sponsored_charge_challenge_requires_expiry_floor() {
        use crate::protocol::intents::ChargeRequest;

        let request = |method_details: serde_json::Value| ChargeRequest {
            amount: "1000000".into(),
            currency: "0x20c0000000000000000000000000000000000000".into(),
            recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
            method_details: Some(method_details),
            ..Default::default()
        };
        let sponsored = request(serde_json::json!({ "feePayer": true }));
        let issue = |request: &ChargeRequest, expires: Option<&str>| {
            charge_challenge_with_options(TEST_SECRET, "api.example.com", request, expires, None)
        };

        let error = issue(&sponsored, Some(&crate::expires::seconds(14))).unwrap_err();
        assert!(
            matches!(error, crate::error::MppError::InvalidConfig(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("at least 15 seconds"), "{error}");
        assert!(issue(&sponsored, Some(&crate::expires::seconds(5))).is_err());
        assert!(issue(&sponsored, Some("2020-01-01T00:00:00Z")).is_err());

        // Above the floor, and the default expiry, still issue.
        issue(&sponsored, Some(&crate::expires::seconds(16))).unwrap();
        issue(&sponsored, None).unwrap();

        // The floor is exact: 14.75 seconds is not rounded up to 15, since the
        // client refuses to sign a challenge with under 15 seconds left.
        let now = time::OffsetDateTime::from_unix_timestamp(2_000_000_000).unwrap();
        let expires = "2033-05-18T03:33:35Z"; // 2_000_000_015
        ensure_sponsored_expiry_floor(&sponsored, expires, now).unwrap();
        let error = ensure_sponsored_expiry_floor(
            &sponsored,
            expires,
            now + time::Duration::milliseconds(250),
        )
        .unwrap_err();
        assert!(error.to_string().contains("expires in 14.750s"), "{error}");

        // Zero-amount proof charges are never co-signed, so keep any expiry.
        let mut zero = request(serde_json::json!({ "feePayer": true }));
        zero.amount = "0".into();
        issue(&zero, Some(&crate::expires::seconds(5))).unwrap();

        // A sponsored charge that only a hash could pay is refused; one a
        // Zone withdrawal can pay, or that offers pull, still issues.
        let error = issue(
            &request(serde_json::json!({ "feePayer": true, "supportedModes": ["push"] })),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("feePayer"), "{error}");
        issue(
            &request(serde_json::json!({
                "feePayer": true,
                "supportedModes": ["push"],
                "zones": [3]
            })),
            None,
        )
        .unwrap();
        // Zones the verifier reads as none, or a charge with splits, which no
        // Zone withdrawal pays.
        for details in [
            serde_json::json!({ "feePayer": true, "supportedModes": ["push"], "zones": [{ "chainId": 4217 }] }),
            serde_json::json!({ "feePayer": true, "supportedModes": ["push"], "zones": false }),
            serde_json::json!({
                "feePayer": true,
                "supportedModes": ["push"],
                "zones": [3],
                "splits": [{ "amount": "1", "recipient": "0x0000000000000000000000000000000000000001" }]
            }),
        ] {
            assert!(issue(&request(details.clone()), None).is_err(), "{details}");
        }
        issue(
            &request(serde_json::json!({ "feePayer": true, "supportedModes": ["push", "pull"] })),
            None,
        )
        .unwrap();

        // Unsponsored charges keep any expiry.
        let unsponsored = request(serde_json::json!({ "feePayer": false }));
        issue(&unsponsored, Some(&crate::expires::seconds(5))).unwrap();
        issue(
            &request(serde_json::json!({})),
            Some("2020-01-01T00:00:00Z"),
        )
        .unwrap();
    }

    #[test]
    fn test_charge_challenge_with_options_rejects_unverifiable_expires() {
        use crate::protocol::intents::ChargeRequest;

        let request = ChargeRequest {
            amount: "1000000".into(),
            currency: "0x20c0000000000000000000000000000000000000".into(),
            recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
            ..Default::default()
        };

        // Shape-valid but not a calendar date: parsing accepts it, verification can't.
        let error = charge_challenge_with_options(
            TEST_SECRET,
            "api.example.com",
            &request,
            Some("9999-13-01T00:00:00Z"),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("invalid expires timestamp"));
    }

    #[test]
    fn test_charge_challenge_with_options_rejects_empty_splits() {
        use crate::protocol::intents::ChargeRequest;

        let request = ChargeRequest {
            amount: "1000000".into(),
            currency: "0x20c0000000000000000000000000000000000000".into(),
            recipient: Some("0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2".into()),
            method_details: Some(serde_json::json!({
                "splits": []
            })),
            ..Default::default()
        };

        let error = charge_challenge_with_options(
            TEST_SECRET,
            "api.example.com",
            &request,
            Some("2026-01-01T00:00:00Z"),
            None,
        )
        .unwrap_err();

        assert!(error.to_string().contains("Splits must not be empty"));
    }

    #[test]
    fn test_challenge_id_differs_for_different_realm() {
        let challenge1 = charge_challenge(
            TEST_SECRET,
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        let challenge2 = charge_challenge(
            TEST_SECRET,
            "api.other.com", // Different realm
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        assert_ne!(
            challenge1.id, challenge2.id,
            "Different realms should produce different challenge IDs"
        );
    }

    #[test]
    fn test_challenge_id_format() {
        let challenge = charge_challenge(
            TEST_SECRET,
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        // Base64url-encoded SHA256 hash is 43 characters (256 bits / 6 bits per char, no padding)
        assert_eq!(
            challenge.id.len(),
            43,
            "HMAC ID should be 43 base64url characters"
        );
        assert!(
            challenge
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "ID should only contain base64url characters"
        );
    }

    #[test]
    fn test_challenge_id_differs_for_different_secret() {
        let challenge1 = charge_challenge(
            "secret-one-key-at-least-32-bytes",
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        let challenge2 = charge_challenge(
            "secret-two-key-at-least-32-bytes", // Different secret
            "api.example.com",
            "1000000",
            "0x20c0000000000000000000000000000000000000",
            "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
        )
        .unwrap();

        assert_ne!(
            challenge1.id, challenge2.id,
            "Different secrets should produce different challenge IDs"
        );
    }

    #[test]
    fn test_challenge_id_from_request_binds_canonical_request() {
        // Verification hashes the JCS form of the request, so a float such as
        // 1.0 must hash as 1, matching the ID a server checks.
        use crate::protocol::core::base64url_encode;
        let id = generate_challenge_id_from_request(
            "test-secret-key-12345",
            "api.example.com",
            "tempo",
            "charge",
            &serde_json::json!({"b": 1.0, "a": "1"}),
            None,
            None,
            None,
        )
        .unwrap();
        let canonical = base64url_encode(br#"{"a":"1","b":1}"#);
        assert_eq!(
            id,
            generate_challenge_id(
                "test-secret-key-12345",
                "api.example.com",
                "tempo",
                "charge",
                &canonical,
                None,
                None,
                None,
            )
        );
    }

    /// Cross-SDK compatibility tests using conformance test vectors.
    /// These test cases are from mpp-sdks/conformance/vectors/challenge-id.json
    /// and verify that Rust produces the same challenge IDs as TypeScript and Python.
    mod cross_sdk_compatibility {
        use super::*;
        use serde_json::json;

        #[test]
        fn test_basic_charge() {
            let id = generate_challenge_id_from_request(
                "test-secret-key-12345",
                "api.example.com",
                "tempo",
                "charge",
                &json!({
                    "amount": "1000000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x1234567890abcdef1234567890abcdef12345678"
                }),
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "XmJ98SdsAdzwP9Oa-8In322Uh6yweMO6rywdomWk_V4");
        }

        #[test]
        fn test_with_expires() {
            let id = generate_challenge_id_from_request(
                "test-secret-key-12345",
                "api.example.com",
                "tempo",
                "charge",
                &json!({
                    "amount": "5000000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0xabcdef1234567890abcdef1234567890abcdef12"
                }),
                Some("2026-01-29T12:00:00Z"),
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "EvqUWMPJjqhoVJVG3mhTYVqCa3Mk7bUVd_OjeJGek1A");
        }

        #[test]
        fn test_with_digest() {
            let id = generate_challenge_id_from_request(
                "my-server-secret",
                "payments.example.org",
                "tempo",
                "charge",
                &json!({
                    "amount": "250000",
                    "currency": "USD",
                    "recipient": "0x9999999999999999999999999999999999999999"
                }),
                None,
                Some("sha-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE="),
                None,
            )
            .unwrap();

            assert_eq!(id, "qcJUPoapy4bFLznQjQUutwPLyXW7FvALrWA_sMENgAY");
        }

        #[test]
        fn test_full_challenge() {
            let id = generate_challenge_id_from_request(
                "production-secret-abc123",
                "api.tempo.xyz",
                "tempo",
                "charge",
                &json!({
                    "amount": "10000000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                    "description": "API access fee",
                    "externalId": "order-12345"
                }),
                Some("2026-02-01T00:00:00Z"),
                Some("sha-256=abc123def456"),
                None,
            )
            .unwrap();

            assert_eq!(id, "J6w7zq6nHLnchss3AYbLxNirdpuaV8_Msn37DQSz6Bw");
        }

        #[test]
        fn test_different_secret_different_id() {
            let id = generate_challenge_id_from_request(
                "different-secret-key",
                "api.example.com",
                "tempo",
                "charge",
                &json!({
                    "amount": "1000000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x1234567890abcdef1234567890abcdef12345678"
                }),
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "_o55RP0duNvJYtw9PXnf44mGyY5ajV_wwGzoGdTFuNs");
        }

        #[test]
        fn test_empty_request() {
            let id = generate_challenge_id_from_request(
                "test-key",
                "test.example.com",
                "tempo",
                "authorize",
                &json!({}),
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "MYEC2oq3_B3cHa_My1Lx3NQKn_iUiMfsns6361N0SX0");
        }

        #[test]
        fn test_unicode_in_description() {
            let id = generate_challenge_id_from_request(
                "unicode-test-key",
                "api.example.com",
                "tempo",
                "charge",
                &json!({
                    "amount": "100",
                    "currency": "EUR",
                    "recipient": "0x1111111111111111111111111111111111111111",
                    "description": "Payment for caf\u{00e9} \u{2615}"
                }),
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "1_GKJqATKvVnIUY3f8MFq48bMs18JHz_3CBK8pu52yA");
        }

        #[test]
        fn test_nested_method_details() {
            let id = generate_challenge_id_from_request(
                "nested-test-key",
                "api.tempo.xyz",
                "tempo",
                "charge",
                &json!({
                    "amount": "5000000",
                    "currency": "0x20c0000000000000000000000000000000000000",
                    "recipient": "0x2222222222222222222222222222222222222222",
                    "methodDetails": {
                        "chainId": 42431,
                        "feePayer": true
                    }
                }),
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(id, "VkSq83C7vQFvdX3MqHM7s-N1QOo2nae4F1iHmbV5pgg");
        }
    }
}
