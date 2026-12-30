//! Error types for the mpp library.
//!
//! This module provides:
//! - [`MppError`]: The main error enum for all mpp operations
//! - [`PaymentErrorDetails`]: RFC 9457 Problem Details format for HTTP error responses
//! - [`PaymentError`]: Trait for converting errors to Problem Details

use thiserror::Error;

/// Result type alias for mpp operations.
pub type Result<T> = std::result::Result<T, MppError>;

// ==================== RFC 9457 Problem Details ====================

/// Base URI for core payment-auth problem types.
pub const CORE_PROBLEM_TYPE_BASE: &str = "https://paymentauth.org/problems";

/// Base URI for session/channel problem types.
pub const SESSION_PROBLEM_TYPE_BASE: &str = "https://paymentauth.org/problems/session";

/// Deprecated: use [`SESSION_PROBLEM_TYPE_BASE`] instead. Remove in next major version.
#[deprecated(since = "0.5.0", note = "renamed to SESSION_PROBLEM_TYPE_BASE")]
pub const STREAM_PROBLEM_TYPE_BASE: &str = SESSION_PROBLEM_TYPE_BASE;

/// Problem type suffix for server-side failures.
pub(crate) const INTERNAL_PROBLEM_TYPE_SUFFIX: &str = "internal-payment-error";

/// Detail reported for every `internal-payment-error` problem. The underlying
/// error can carry RPC URLs or store paths, so it is never sent to clients.
const INTERNAL_PROBLEM_DETAIL: &str = "An internal payment error occurred.";

/// Problem type suffix for a payment whose outcome is unknown, as mppx's
/// `PaymentOutcomeUnknownError`.
pub(crate) const PAYMENT_OUTCOME_UNKNOWN_SUFFIX: &str = "payment-outcome-unknown";

/// The detail of a `payment-outcome-unknown` problem, as mppx's message,
/// naming the challenge the Credential paid when it is known.
fn payment_outcome_unknown_detail(challenge_id: Option<&str>) -> String {
    match challenge_id {
        Some(id) => format!(
            "Payment outcome is unknown after sending a credential for challenge \"{id}\". Do not blindly retry."
        ),
        None => "Payment outcome is unknown after sending a credential. Do not blindly retry."
            .to_string(),
    }
}

/// Default hint for payment-required errors.
pub const HINT_PAYMENT_REQUIRED: &str = "Use a supported wallet to pay for this resource using one of the supported payment methods returned in the WWW-Authenticate header. See https://mpp.dev/tools/wallet.md";

/// Default hint for malformed-credential errors.
pub const HINT_MALFORMED_CREDENTIAL: &str = "Use a supported wallet to construct valid credentials for one of the supported payment methods returned in the WWW-Authenticate header. See https://mpp.dev/tools/wallet.md";

/// Default hint for method-unsupported errors.
pub const HINT_METHOD_UNSUPPORTED: &str = HINT_PAYMENT_REQUIRED;

/// RFC 9457 Problem Details structure for payment errors.
///
/// This struct provides a standardized format for HTTP error responses,
/// following [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html).
///
/// # Example
///
/// ```
/// use mpp::error::PaymentErrorDetails;
///
/// let problem = PaymentErrorDetails::core("verification-failed")
///     .with_title("Payment Verification Failed")
///     .with_status(402)
///     .with_detail("Payment verification failed: insufficient amount.");
///
/// // Serialize to JSON for HTTP response body
/// let json = serde_json::to_string(&problem).unwrap();
/// ```
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PaymentErrorDetails {
    /// A URI reference that identifies the problem type.
    #[serde(rename = "type")]
    pub problem_type: String,

    /// A short, human-readable summary of the problem type.
    pub title: String,

    /// The HTTP status code for this problem.
    pub status: u16,

    /// A human-readable explanation specific to this occurrence.
    pub detail: String,

    /// The challenge ID associated with this error, if applicable.
    #[serde(rename = "challengeId", skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,

    /// An optional hint providing guidance on how to resolve this error.
    /// This is an RFC 9457 extension member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,

    /// Where the payer can buy the balance it is missing, such as Tempo
    /// Wallet's MACH funding page, when the problem is a shortfall the payer
    /// can fund. This is an RFC 9457 extension member, `fundingUrl`.
    #[serde(
        rename = "fundingUrl",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub funding_url: Option<String>,

    /// Seconds after which the client may retry, sent as the HTTP
    /// `Retry-After` header on the response carrying this problem, as mppx's
    /// `retryAfter`. `None` sends no header. It is never a problem details
    /// member, so it is not serialized.
    #[serde(skip)]
    pub retry_after: Option<u64>,

    /// Stable, machine-readable error code, as mppx's `code`: lowercase
    /// snake case, namespaced with `.` (`verification_failed`,
    /// `session.insufficient_balance`). This is an RFC 9457 extension member.
    ///
    /// [`new`](Self::new) derives it from the problem type (see
    /// [`code_from_problem_type`]); [`with_code`](Self::with_code) narrows
    /// it. `None` for a type with no code, such as `about:blank`, and when
    /// reading a response from a server that omits it or sends a value other
    /// than a string. Match on it, never on `detail`, which may change in any
    /// release.
    #[serde(
        default,
        deserialize_with = "lenient_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub code: Option<String>,
}

impl PaymentErrorDetails {
    /// Create a new PaymentErrorDetails with a full problem type URI. Its
    /// [`code`](Self::code) is derived from the type.
    pub fn new(type_uri: impl Into<String>) -> Self {
        let problem_type = type_uri.into();
        Self {
            code: code_from_problem_type(&problem_type),
            problem_type,
            title: String::new(),
            status: 402,
            detail: String::new(),
            challenge_id: None,
            hint: None,
            funding_url: None,
            retry_after: None,
        }
    }

    /// Create a PaymentErrorDetails for a core payment-auth problem.
    ///
    /// The full type URI will be `{CORE_PROBLEM_TYPE_BASE}/{suffix}`.
    pub fn core(suffix: impl std::fmt::Display) -> Self {
        Self::new(format!("{}/{}", CORE_PROBLEM_TYPE_BASE, suffix))
    }

    /// Create a PaymentErrorDetails for a session/channel problem.
    ///
    /// The full type URI will be `{SESSION_PROBLEM_TYPE_BASE}/{suffix}`.
    pub fn session(suffix: impl std::fmt::Display) -> Self {
        Self::new(format!("{}/{}", SESSION_PROBLEM_TYPE_BASE, suffix))
    }

    /// Deprecated: use [`PaymentErrorDetails::session`] instead. Remove in next major version.
    #[deprecated(since = "0.5.0", note = "renamed to session()")]
    pub fn stream(suffix: impl std::fmt::Display) -> Self {
        Self::session(suffix)
    }

    /// Set the title.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    /// Set the HTTP status code.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Set the detail message.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    /// Set the associated challenge ID.
    pub fn with_challenge_id(mut self, id: impl Into<String>) -> Self {
        self.challenge_id = Some(id.into());
        self
    }

    /// Set the stable error code, replacing the one derived from the problem
    /// type, such as `credential_replayed` for an `invalid-challenge`
    /// problem that answers a replayed credential.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Set the hint message providing guidance on how to resolve this error.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Set the link where the payer can buy the balance it is missing.
    pub fn with_funding_url(mut self, funding_url: impl Into<String>) -> Self {
        self.funding_url = Some(funding_url.into());
        self
    }

    /// Set when the client may retry, sent as the HTTP `Retry-After` header
    /// (never a problem details member). `after` is rounded up to whole
    /// seconds.
    pub fn with_retry_after(mut self, after: std::time::Duration) -> Self {
        self.retry_after = Some(retry_after_seconds(after));
        self
    }
}

/// Whether a problem document is verification-failed with
/// `details.revertedTransaction`, as mppx's charge server answers a
/// Credential whose transaction reverted on chain. That payment never
/// settles, and a fresh one from the same payer would most likely revert
/// too, spending the sponsor's gas again, so clients don't pay another
/// Challenge on that method after it.
pub(crate) fn reports_reverted_transaction(problem: &serde_json::Value) -> bool {
    let verification_failed = problem
        .get("type")
        .and_then(serde_json::Value::as_str)
        .and_then(|problem_type| problem_type.strip_prefix(CORE_PROBLEM_TYPE_BASE))
        .is_some_and(|suffix| suffix == "/verification-failed");
    verification_failed
        && problem
            .get("details")
            .and_then(|details| details.get("revertedTransaction"))
            .is_some_and(serde_json::Value::is_string)
}

/// Derives a payment problem's stable code from its type URI, as mppx does:
/// `.../problems/session/channel-not-found` becomes
/// `session.channel_not_found`. A type outside the core problems uses its
/// last path segment (`https://example.com/problems/quota-exceeded` becomes
/// `quota_exceeded`). Codes are lowercase, and a query or fragment is ignored.
///
/// Returns `None` for a type with no path segment to name it, such as
/// `about:blank`, a URN or a URI ending in `/`.
///
/// ```
/// use mpp::error::code_from_problem_type;
///
/// assert_eq!(
///     code_from_problem_type("https://paymentauth.org/problems/session/channel-not-found")
///         .as_deref(),
///     Some("session.channel_not_found")
/// );
/// assert_eq!(
///     code_from_problem_type("https://example.com/problems/quota-exceeded").as_deref(),
///     Some("quota_exceeded")
/// );
/// assert_eq!(code_from_problem_type("about:blank"), None);
/// ```
pub fn code_from_problem_type(problem_type: &str) -> Option<String> {
    let uri = problem_type.split(['?', '#']).next().unwrap_or_default();
    let core = uri
        .strip_prefix(CORE_PROBLEM_TYPE_BASE)
        .and_then(|rest| rest.strip_prefix('/'));
    let slug = match core {
        Some(slug) => slug,
        None => {
            // The path after an authority (`scheme://host` or `//host`), else the
            // reference itself; a scheme without an authority, as in `about:blank` or a
            // URN, has no path segment to name the problem.
            let path = match uri.split_once("//") {
                Some((before, rest)) if !before.contains('/') => rest.split_once('/')?.1,
                _ if uri.contains(':') && !uri.contains('/') => return None,
                _ => uri,
            };
            path.rsplit('/').next().unwrap_or(path)
        }
    };
    if slug.is_empty() || slug.ends_with('/') {
        return None;
    }
    Some(
        slug.replace('/', ".")
            .replace('-', "_")
            .to_ascii_lowercase(),
    )
}

/// The newtype struct name serde_json's `RawValue` deserializes through
/// (with its `raw_value` feature): a JSON deserializer asked for it hands
/// back the value's JSON text without converting it.
const SERDE_JSON_RAW_VALUE: &str = "$serde_json::private::RawValue";

/// Reads the Problem Details `code` member, taking a value other than a string
/// as absent: RFC 9457 extension members belong to the server, and the rest of
/// the problem still parses.
fn lenient_code<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    // serde_json converts a number before any visitor sees it and fails on one
    // out of range for f64 (`1e400`), which would fail the whole problem. Asking
    // for its raw value reads the member's text unconverted, as an unknown member
    // is skipped; other deserializers see a newtype struct and read the value.
    deserializer.deserialize_newtype_struct(SERDE_JSON_RAW_VALUE, RawCode)
}

/// Reads a `code` member as serde_json's raw JSON text, or as a value from any
/// other deserializer.
struct RawCode;

impl<'de> serde::de::Visitor<'de> for RawCode {
    type Value = Option<String>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_any(Code)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        match map.next_key::<String>()? {
            Some(key) if key == SERDE_JSON_RAW_VALUE => {
                let raw = map.next_value::<String>()?;
                Ok(serde_json::from_str::<String>(&raw).ok())
            }
            Some(_) => {
                map.next_value::<serde::de::IgnoredAny>()?;
                Code.visit_map(map)
            }
            None => Ok(None),
        }
    }
    fn visit_str<E>(self, code: &str) -> std::result::Result<Self::Value, E> {
        Ok(Some(code.to_owned()))
    }
    fn visit_string<E>(self, code: String) -> std::result::Result<Self::Value, E> {
        Ok(Some(code))
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_any(Code)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        Code.visit_seq(seq)
    }
}

/// Reads a `code` member's value, taking one other than a string as absent.
struct Code;

impl<'de> serde::de::Visitor<'de> for Code {
    type Value = Option<String>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_str<E>(self, code: &str) -> std::result::Result<Self::Value, E> {
        Ok(Some(code.to_owned()))
    }
    fn visit_string<E>(self, code: String) -> std::result::Result<Self::Value, E> {
        Ok(Some(code))
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
    // Skip a nested value without building it, as an unknown member is skipped.
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(None)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        while map
            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
            .is_some()
        {}
        Ok(None)
    }
}

/// The stable [`code`](MppError::code) of the first error with one in
/// `error`'s source chain, starting with `error` itself, as mppx's
/// `Errors.code`: an [`MppError`], a [`CredentialError`], a Tempo
/// `PaymentSimulationError` or a `TempoClientError`. `None` when the chain
/// holds none.
///
/// ```
/// use mpp::error::{code, MppError};
///
/// let error = MppError::CredentialReplayed(None);
/// assert_eq!(code(&error), Some("credential_replayed"));
/// assert_eq!(code(&std::io::Error::other("reset")), None);
/// ```
pub fn code(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    // Bounded, as mppx bounds it, so a cyclic chain stops.
    code_within(Some(error), 16)
}

fn code_within(
    mut current: Option<&(dyn std::error::Error + 'static)>,
    mut depth: usize,
) -> Option<&'static str> {
    while depth > 0 {
        depth -= 1;
        let error = current?;
        if let Some(code) = error.downcast_ref::<MppError>().and_then(MppError::code) {
            return Some(code);
        }
        if let Some(credential) = error.downcast_ref::<CredentialError>() {
            return Some(credential.code());
        }
        #[cfg(all(feature = "server", feature = "tempo"))]
        if let Some(simulation) =
            error.downcast_ref::<crate::protocol::methods::tempo::method::PaymentSimulationError>()
        {
            return Some(simulation.code());
        }
        #[cfg(all(feature = "client", feature = "tempo"))]
        if let Some(code) = error
            .downcast_ref::<crate::client::tempo::TempoClientError>()
            .and_then(crate::client::tempo::TempoClientError::code)
        {
            return Some(code);
        }
        #[cfg(feature = "server")]
        if let Some(verification) =
            error.downcast_ref::<crate::protocol::traits::VerificationError>()
        {
            // A coded cause names the failure more precisely than the verification
            // failure wrapping it; otherwise it has the code its problem details send.
            return code_within(error.source(), depth)
                .or_else(|| MppError::from(verification.clone()).code());
        }
        current = error.source();
    }
    None
}

/// `after` in the whole seconds `Retry-After` carries (RFC 9110), rounded up
/// as mppx rounds `retryAfter`.
pub(crate) fn retry_after_seconds(after: std::time::Duration) -> u64 {
    after
        .as_secs()
        .saturating_add(u64::from(after.subsec_nanos() > 0))
}

/// Trait for errors that can be converted to RFC 9457 Problem Details.
///
/// Implement this trait to enable automatic conversion of payment errors
/// to standardized HTTP error responses.
///
/// # Example
///
/// ```
/// use mpp::error::{PaymentError, PaymentErrorDetails};
///
/// struct MyError {
///     reason: String,
/// }
///
/// impl PaymentError for MyError {
///     fn to_problem_details(&self, challenge_id: Option<&str>) -> PaymentErrorDetails {
///         PaymentErrorDetails::core("my-error")
///             .with_title("MyError")
///             .with_status(402)
///             .with_detail(&self.reason)
///     }
/// }
/// ```
pub trait PaymentError {
    /// Convert this error to RFC 9457 Problem Details format.
    ///
    /// # Arguments
    ///
    /// * `challenge_id` - Optional challenge ID to include in the response
    fn to_problem_details(&self, challenge_id: Option<&str>) -> PaymentErrorDetails;
}

/// The limit an [`MppError::PaymentLimitExceeded`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentLimit {
    /// The most new Credentials one MCP tool call may create (mppx's
    /// `maxPayments`).
    MaxPayments,
    /// The most times one MCP tool call may send a Credential again (mppx's
    /// `maxResends`).
    MaxResends,
}

/// Why a [`PaymentLimit`] refused a payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentLimitReason {
    /// The call already made as many as the limit allows (mppx's `count`).
    Count,
}

/// A serialized Credential an error carries. Its `Debug` output hides it, so
/// that logging the error does not log the Credential.
#[derive(Clone, PartialEq, Eq)]
pub struct SentCredential(String);

impl SentCredential {
    #[cfg(feature = "client")]
    pub(crate) fn new(credential: String) -> Self {
        Self(credential)
    }

    /// The serialized Credential.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SentCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Error, Debug)]
pub enum MppError {
    /// Required amount exceeds user's maximum allowed
    #[error("Required amount ({required}) exceeds maximum allowed ({max})")]
    AmountExceedsMax { required: u128, max: u128 },

    /// Invalid amount format
    #[error("Invalid amount: {0}")]
    InvalidAmount(String),

    /// Configuration is invalid
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// A signed payment may have been accepted. Reconcile its hash before paying again.
    ///
    /// Servers answer it with a 402 `payment-outcome-unknown` problem and no
    /// challenge, as mppx's `PaymentOutcomeUnknownError`: the payment may
    /// still settle, so a client sends the same Credential again rather than
    /// paying twice.
    #[error("push payment outcome unknown (tx {transaction_hash}); reconcile before retrying")]
    PaymentOutcomeUnknown {
        /// Locally computed hash of the transaction whose broadcast was ambiguous.
        transaction_hash: String,
    },

    /// A Zone withdrawal paying a challenge did not settle on Tempo before the
    /// client stopped waiting, as mppx's `ZoneSettlementPendingError`. The
    /// withdrawal cannot be undone and may still settle.
    ///
    /// Pay `challenge` again with the same provider to resume waiting
    /// without withdrawing again, or find the settlement with `sender_tag`
    /// (or one of `sender_tags`) on the Zone's portal. A fresh challenge for the same terms never starts
    /// another withdrawal: from the origin that issued `challenge` it resumes
    /// this one and answers `challenge`; otherwise it fails with this error.
    #[error("Zone {zone_id} withdrawal {}for challenge \"{challenge_id}\" has not settled on Tempo yet. Pay this challenge again to resume waiting: a fresh challenge would withdraw again.", sender_tag_clause(.sender_tag, .sender_tags))]
    ZoneSettlementPending {
        /// The challenge the withdrawal pays, to pay again to resume waiting.
        challenge: Box<crate::protocol::core::PaymentChallenge>,
        /// ID of the challenge the withdrawal pays.
        challenge_id: String,
        /// Sender tag of the withdrawal, as the portal's `WithdrawalProcessed`
        /// event carries it; empty when it was not read, or when a Zone RPC
        /// hid it and more than one candidate remains (see `sender_tags`).
        sender_tag: String,
        /// Sender tags the withdrawal may carry, as mppx's `senderTags`: its
        /// tag alone when known, else every candidate; empty when it was not
        /// read.
        sender_tags: Vec<String>,
        /// ID of the Zone the withdrawal left.
        zone_id: u32,
    },

    /// A Zone withdrawal paying a challenge settled on Tempo, but its payout
    /// bounced (the portal's `WithdrawalProcessed` reports `callbackSuccess`
    /// false): the amount went back to the payer's Zone balance and the
    /// challenge is unpaid, while the withdrawal's fees are spent.
    ///
    /// Paying `challenge_id` again with the same provider withdraws again.
    /// Callers that choose among several offers should not fall back to
    /// another one automatically, since each attempt spends another
    /// withdrawal's fees.
    #[error("Zone {zone_id} withdrawal {sender_tag} for challenge \"{challenge_id}\" bounced on Tempo: its amount was returned to the payer's Zone balance.")]
    ZoneWithdrawalBounced {
        /// ID of the challenge the withdrawal paid.
        challenge_id: String,
        /// Sender tag of the withdrawal, as the portal's `WithdrawalProcessed` event carries it.
        sender_tag: String,
        /// ID of the Zone the withdrawal left.
        zone_id: u32,
    },

    /// A session operation may have been applied; reconcile it before paying again.
    #[error("session payment outcome unknown: {context}; reconcile before retrying")]
    SessionPaymentOutcomeUnknown {
        /// Operation whose delivery or response was uncertain.
        context: String,
    },

    /// A payment of any method may have taken effect, but its outcome is
    /// unknown, so the payer must reconcile it before paying again.
    ///
    /// Providers return this when they cannot prove that no payment happened,
    /// for example when a submission timed out, and have no transaction hash
    /// to report. Clients that try alternative offers stop on it rather than
    /// risk paying twice, and a session top-up that fails with it is treated
    /// like one whose management response was lost: no further top-up is
    /// signed for that channel until it is reconciled.
    #[error("payment outcome unknown{}; reconcile before retrying", reference.as_deref().map(|r| format!(" (ref {r})")).unwrap_or_default())]
    UnknownPaymentOutcome {
        /// Optional provider reference to correlate the payment when reconciling,
        /// such as a payment intent or request ID.
        reference: Option<String>,
    },

    /// The client's `on_challenge` callback declined to pay the selected
    /// Challenge, so nothing was paid. MCP clients return it; HTTP clients
    /// return the server's `402` response instead.
    #[error("Payment declined.")]
    PaymentDeclined,

    /// The client's `on_challenge` callback failed with this error, so nothing
    /// was paid.
    #[error("on_challenge callback failed: {0}")]
    OnChallengeFailed(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// A client limit refused a payment, as mppx's `PaymentLimitExceededError`:
    /// an MCP tool call reached its `max_payments` or `max_resends`. Nothing
    /// was created or sent for `challenge`.
    #[error("{}", match .limit {
        PaymentLimit::MaxPayments => "Tool call reached max_payments, so no new credential was created.",
        PaymentLimit::MaxResends => "Tool call reached max_resends, so the credential was not sent again.",
    })]
    PaymentLimitExceeded {
        /// The limit that refused the payment.
        limit: PaymentLimit,
        /// Why the limit refused it.
        reason: PaymentLimitReason,
        /// The serialized Credential the tool call sent last (an
        /// `Authorization: Payment` value), to reconcile its payment. `None`
        /// when it sent none.
        credential: Option<SentCredential>,
        /// The Challenge the server's last answer asked to pay.
        challenge: Box<crate::protocol::core::PaymentChallenge>,
        /// Why the payment already sent may still settle, when it may: set for
        /// a charge that `max_resends` stopped without the server saying that
        /// it failed. Reconcile it before paying again.
        #[source]
        cause: Option<Box<MppError>>,
    },

    // ==================== HTTP Errors ====================
    /// HTTP request/response error
    #[error("HTTP error: {0}")]
    Http(String),

    /// Chain ID mismatch between the expected (pinned) chain and the one found
    #[error("Chain ID mismatch: expected {expected}, got {got}")]
    ChainIdMismatch { expected: u64, got: u64 },

    /// JSON serialization/deserialization error
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Hex decoding error
    #[cfg(feature = "utils")]
    #[error("Hex decoding error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    /// Base64 decoding error
    #[cfg(feature = "utils")]
    #[error("Base64 decoding error: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    // ==================== Web Payment Auth Errors ====================
    /// Unsupported payment method
    #[error("Unsupported payment method: {0}")]
    UnsupportedPaymentMethod(String),

    /// Missing required header
    #[error("Missing required header: {0}")]
    MissingHeader(String),

    /// Invalid base64url encoding
    #[error("Invalid base64url: {0}")]
    InvalidBase64Url(String),

    /// Receipt is malformed (invalid base64url, bad JSON structure).
    #[error("Receipt is invalid: {0}.")]
    InvalidReceipt(String),

    /// Server-side failure while processing a payment (RPC, store, upstream
    /// API).
    ///
    /// Reported to clients as `internal-payment-error` with a fixed detail;
    /// the message is only part of this error's `Display` output.
    #[error("Internal payment error: {0}")]
    Internal(String),

    /// `error`, answered by HTTP servers with a `Retry-After` header telling
    /// the client when it may retry a temporary failure (such as a
    /// settlement still in progress), as mppx's `retryAfter`. Build it with
    /// [`MppError::with_retry_after`]; clients see the same problem details
    /// as for `error`.
    #[error("{error}")]
    RetryAfter {
        /// The error reported to the client.
        error: Box<MppError>,
        /// Whole seconds sent as `Retry-After`.
        seconds: u64,
    },

    // ==================== RFC 9457 Payment Problems ====================
    // These variants can be converted to RFC 9457 Problem Details format.
    /// Credential is malformed (invalid base64url, bad JSON structure).
    #[error("{}", format_malformed_credential(.0))]
    MalformedCredential(Option<String>),

    /// Challenge ID is unknown, expired, or already used.
    #[error("{}", format_invalid_challenge(.id, .reason))]
    InvalidChallenge {
        id: Option<String>,
        reason: Option<String>,
    },

    /// Payment proof is invalid or verification failed.
    #[error("{}", format_verification_failed(.0))]
    VerificationFailed(Option<String>),

    /// The payment behind the credential was already used, is being settled
    /// by a concurrent request, or its settled transfer is bound to another
    /// challenge.
    ///
    /// Reported as `invalid-challenge` with status 402 and a fresh challenge,
    /// as the core spec requires for a Credential whose Challenge was already
    /// used.
    #[error("{}", format_credential_replayed(.0))]
    CredentialReplayed(Option<String>),

    /// Payment has expired.
    #[error("{}", format_payment_expired(.0))]
    PaymentExpired(Option<String>),

    /// No credential was provided but payment is required.
    #[error("{}", format_payment_required(.realm, .description))]
    PaymentRequired {
        realm: Option<String>,
        description: Option<String>,
    },

    /// Credential payload does not match the expected schema.
    #[error("{}", format_invalid_payload(.0))]
    InvalidPayload(Option<String>),

    /// Request is malformed or contains invalid parameters.
    #[error("{}", format_bad_request(.0))]
    BadRequest(Option<String>),

    /// The server's policy denies access, whether or not the payment is valid,
    /// such as a payer who may not read the resource.
    ///
    /// Servers answer it with a 403 `access-denied` problem, the type identity
    /// rejections use, and no challenge, so a client does not pay again. The
    /// reason is sent to the client.
    #[error("{}", format_access_denied(.0))]
    AccessDenied(Option<String>),

    /// Payment requires additional action (e.g., 3D Secure confirmation).
    #[error("{}", format_payment_action_required(.0))]
    PaymentActionRequired(Option<String>),

    /// Payment amount is insufficient for the requested resource.
    #[error("{}", format_payment_insufficient(.0))]
    PaymentInsufficient(Option<String>),

    // ==================== Session/Channel Errors ====================
    /// Insufficient balance in payment channel.
    #[error("{}", format_insufficient_balance(.0))]
    InsufficientBalance(Option<String>),

    /// Invalid cryptographic signature.
    #[error("{}", format_invalid_signature(.0))]
    InvalidSignature(Option<String>),

    /// Signer does not match expected address.
    #[error("{}", format_signer_mismatch(.0))]
    SignerMismatch(Option<String>),

    /// Voucher amount exceeds channel deposit.
    #[error("{}", format_amount_exceeds_deposit(.0))]
    AmountExceedsDeposit(Option<String>),

    /// Voucher delta is below the minimum threshold.
    #[error("{}", format_delta_too_small(.0))]
    DeltaTooSmall(Option<String>),

    /// Payment channel not found.
    #[error("{}", format_channel_not_found(.0))]
    ChannelNotFound(Option<String>),

    /// Payment channel has been closed.
    #[error("{}", format_channel_closed(.0))]
    ChannelClosed(Option<String>),

    // ==================== Method-Specific Client Errors ====================
    /// Tempo-specific client error (transaction reverts, keychain issues, etc.).
    ///
    /// See [`crate::client::tempo::TempoClientError`] for variants.
    #[cfg(all(feature = "client", feature = "tempo"))]
    #[error("{0}")]
    Tempo(#[from] crate::client::tempo::TempoClientError),

    // ==================== External Library Errors ====================
    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid UTF-8 in response
    #[error("Invalid UTF-8 in response body")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    /// System time error
    #[error("System time error: {0}")]
    SystemTime(#[from] std::time::SystemTimeError),
}

// ==================== Result Extension Trait ====================

/// Extension trait for mapping errors into [`MppError`] with a contextual message.
pub(crate) trait ResultExt<T> {
    /// Map the error into [`MppError::Http`] with the given context prefix.
    fn mpp_http(self, context: &str) -> std::result::Result<T, MppError>;

    /// Map the error into [`MppError::InvalidConfig`] with the given context prefix.
    fn mpp_config(self, context: &str) -> std::result::Result<T, MppError>;
}

impl<T, E: std::fmt::Display> ResultExt<T> for std::result::Result<T, E> {
    fn mpp_http(self, context: &str) -> std::result::Result<T, MppError> {
        self.map_err(|e| MppError::Http(format!("{context}: {e}")))
    }

    fn mpp_config(self, context: &str) -> std::result::Result<T, MppError> {
        self.map_err(|e| MppError::InvalidConfig(format!("{context}: {e}")))
    }
}

// ==================== RFC 9457 Format Helpers ====================

fn format_malformed_credential(reason: &Option<String>) -> String {
    match reason {
        // A reason that ends a sentence keeps one period, as mppx does.
        Some(r) => format!(
            "Credential is malformed: {}.",
            r.strip_suffix('.').unwrap_or(r)
        ),
        None => "Credential is malformed.".to_string(),
    }
}

fn format_invalid_challenge(id: &Option<String>, reason: &Option<String>) -> String {
    let id_part = id
        .as_ref()
        .map(|id| format!(" \"{}\"", id))
        .unwrap_or_default();
    let reason_part = reason
        .as_ref()
        .map(|r| format!(": {}", r))
        .unwrap_or_default();
    format!("Challenge{} is invalid{}.", id_part, reason_part)
}

fn format_verification_failed(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Payment verification failed: {}.", r),
        None => "Payment verification failed.".to_string(),
    }
}

fn format_credential_replayed(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Challenge was already used: {}.", r),
        None => "Challenge was already used.".to_string(),
    }
}

fn format_payment_expired(expires: &Option<String>) -> String {
    match expires {
        Some(e) => format!("Payment expired at {}.", e),
        None => "Payment has expired.".to_string(),
    }
}

fn format_payment_required(realm: &Option<String>, description: &Option<String>) -> String {
    let mut s = "Payment is required".to_string();
    if let Some(r) = realm {
        s.push_str(&format!(" for \"{}\"", r));
    }
    if let Some(d) = description {
        s.push_str(&format!(" ({})", d));
    }
    s.push('.');
    s
}

fn format_invalid_payload(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Credential payload is invalid: {}.", r),
        None => "Credential payload is invalid.".to_string(),
    }
}

fn format_bad_request(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Bad request: {}.", r),
        None => "Bad request.".to_string(),
    }
}

fn format_access_denied(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Access denied: {}.", r.strip_suffix('.').unwrap_or(r)),
        None => "Access denied.".to_string(),
    }
}

fn format_payment_action_required(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Payment requires action: {}.", r),
        None => "Payment requires action.".to_string(),
    }
}

fn format_payment_insufficient(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Payment insufficient: {}.", r),
        None => "Payment amount is insufficient.".to_string(),
    }
}

fn format_insufficient_balance(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Insufficient balance: {}.", r),
        None => "Insufficient balance.".to_string(),
    }
}

fn format_invalid_signature(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Invalid signature: {}.", r),
        None => "Invalid signature.".to_string(),
    }
}

fn format_signer_mismatch(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Signer mismatch: {}.", r),
        None => "Signer is not authorized for this channel.".to_string(),
    }
}

fn format_amount_exceeds_deposit(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Amount exceeds deposit: {}.", r),
        None => "Voucher amount exceeds channel deposit.".to_string(),
    }
}

fn format_delta_too_small(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Delta too small: {}.", r),
        None => "Amount increase below minimum voucher delta.".to_string(),
    }
}

fn format_channel_not_found(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Channel not found: {}.", r),
        None => "No channel with this ID exists.".to_string(),
    }
}

fn format_channel_closed(reason: &Option<String>) -> String {
    match reason {
        Some(r) => format!("Channel closed: {}.", r),
        None => "Channel is closed.".to_string(),
    }
}

/// The sender tag, followed by a space, in a settlement-pending message: the
/// candidate tags joined with "or" when more than one remains, and empty when
/// the tag is unknown.
fn sender_tag_clause(sender_tag: &str, sender_tags: &[String]) -> String {
    if !sender_tag.is_empty() {
        format!("{sender_tag} ")
    } else if sender_tags.is_empty() {
        String::new()
    } else {
        format!("with sender tag {} ", sender_tags.join(" or "))
    }
}

impl MppError {
    /// Create an unsupported payment method error
    pub fn unsupported_method(method: &impl std::fmt::Display) -> Self {
        Self::UnsupportedPaymentMethod(format!("Payment method '{}' is not supported", method))
    }

    // ==================== RFC 9457 Payment Problem Constructors ====================

    /// Create a malformed credential error.
    pub fn malformed_credential(reason: impl Into<String>) -> Self {
        Self::MalformedCredential(Some(reason.into()))
    }

    /// Create a malformed credential error without a reason.
    pub fn malformed_credential_default() -> Self {
        Self::MalformedCredential(None)
    }

    /// Create an invalid challenge error with ID.
    pub fn invalid_challenge_id(id: impl Into<String>) -> Self {
        Self::InvalidChallenge {
            id: Some(id.into()),
            reason: None,
        }
    }

    /// Create an invalid challenge error with reason.
    pub fn invalid_challenge_reason(reason: impl Into<String>) -> Self {
        Self::InvalidChallenge {
            id: None,
            reason: Some(reason.into()),
        }
    }

    /// Create an invalid challenge error with ID and reason.
    pub fn invalid_challenge(id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::InvalidChallenge {
            id: Some(id.into()),
            reason: Some(reason.into()),
        }
    }

    /// Whether this is the error [`parse_payable_challenges`] returns for a
    /// challenge whose server escaped a bound auth-param as `\uXXXX`, which
    /// no Credential can answer.
    ///
    /// [`parse_payable_challenges`]: crate::protocol::core::parse_payable_challenges
    pub fn is_legacy_unicode_escape(&self) -> bool {
        matches!(
            self,
            Self::InvalidChallenge { reason: Some(reason), .. }
                if reason == crate::protocol::core::headers::LEGACY_UNICODE_ESCAPE_REASON
        )
    }

    /// Create an invalid challenge error without details.
    pub fn invalid_challenge_default() -> Self {
        Self::InvalidChallenge {
            id: None,
            reason: None,
        }
    }

    /// Create a verification failed error.
    pub fn verification_failed(reason: impl Into<String>) -> Self {
        Self::VerificationFailed(Some(reason.into()))
    }

    /// Create a verification failed error without a reason.
    pub fn verification_failed_default() -> Self {
        Self::VerificationFailed(None)
    }

    /// Create a payment expired error with expiration timestamp.
    pub fn payment_expired(expires: impl Into<String>) -> Self {
        Self::PaymentExpired(Some(expires.into()))
    }

    /// Create a payment expired error without timestamp.
    pub fn payment_expired_default() -> Self {
        Self::PaymentExpired(None)
    }

    /// Create a payment required error with realm.
    pub fn payment_required_realm(realm: impl Into<String>) -> Self {
        Self::PaymentRequired {
            realm: Some(realm.into()),
            description: None,
        }
    }

    /// Create a payment required error with description.
    pub fn payment_required_description(description: impl Into<String>) -> Self {
        Self::PaymentRequired {
            realm: None,
            description: Some(description.into()),
        }
    }

    /// Create a payment required error with realm and description.
    pub fn payment_required(realm: impl Into<String>, description: impl Into<String>) -> Self {
        Self::PaymentRequired {
            realm: Some(realm.into()),
            description: Some(description.into()),
        }
    }

    /// Create a payment required error without details.
    pub fn payment_required_default() -> Self {
        Self::PaymentRequired {
            realm: None,
            description: None,
        }
    }

    /// Create an invalid payload error.
    pub fn invalid_payload(reason: impl Into<String>) -> Self {
        Self::InvalidPayload(Some(reason.into()))
    }

    /// Create an invalid payload error without a reason.
    pub fn invalid_payload_default() -> Self {
        Self::InvalidPayload(None)
    }

    /// Create a bad request error.
    pub fn bad_request(reason: impl Into<String>) -> Self {
        Self::BadRequest(Some(reason.into()))
    }

    /// Create a bad request error without a reason.
    pub fn bad_request_default() -> Self {
        Self::BadRequest(None)
    }

    /// Create an access denied error, answered with a 403 and no challenge.
    pub fn access_denied(reason: impl Into<String>) -> Self {
        Self::AccessDenied(Some(reason.into()))
    }

    /// Create an access denied error without a reason.
    pub fn access_denied_default() -> Self {
        Self::AccessDenied(None)
    }

    /// Create a payment action required error.
    pub fn payment_action_required(reason: impl Into<String>) -> Self {
        Self::PaymentActionRequired(Some(reason.into()))
    }

    /// Create a payment action required error without a reason.
    pub fn payment_action_required_default() -> Self {
        Self::PaymentActionRequired(None)
    }

    /// Create a payment insufficient error.
    pub fn payment_insufficient(reason: impl Into<String>) -> Self {
        Self::PaymentInsufficient(Some(reason.into()))
    }

    /// Create a payment insufficient error without a reason.
    pub fn payment_insufficient_default() -> Self {
        Self::PaymentInsufficient(None)
    }

    /// Returns the RFC 9457 problem type suffix if this is a payment problem.
    pub fn problem_type_suffix(&self) -> Option<&'static str> {
        match self {
            Self::RetryAfter { error, .. } => error.problem_type_suffix(),
            Self::MalformedCredential(_) => Some("malformed-credential"),
            Self::InvalidChallenge { .. } => Some("invalid-challenge"),
            Self::VerificationFailed(_) => Some("verification-failed"),
            Self::CredentialReplayed(_) => Some("invalid-challenge"),
            Self::PaymentExpired(_) => Some("payment-expired"),
            Self::PaymentRequired { .. } => Some("payment-required"),
            Self::InvalidPayload(_) => Some("invalid-payload"),
            Self::BadRequest(_) => Some("bad-request"),
            Self::AccessDenied(_) => Some("access-denied"),
            Self::UnsupportedPaymentMethod(_) => Some("method-unsupported"),
            Self::PaymentActionRequired(_) => Some("payment-action-required"),
            Self::PaymentInsufficient(_) => Some("payment-insufficient"),
            Self::InsufficientBalance(_) => Some("session/insufficient-balance"),
            Self::InvalidSignature(_) => Some("session/invalid-signature"),
            Self::SignerMismatch(_) => Some("session/signer-mismatch"),
            Self::AmountExceedsDeposit(_) => Some("session/amount-exceeds-deposit"),
            Self::DeltaTooSmall(_) => Some("session/delta-too-small"),
            Self::ChannelNotFound(_) => Some("session/channel-not-found"),
            Self::ChannelClosed(_) => Some("session/channel-finalized"),
            Self::PaymentOutcomeUnknown { .. } => Some(PAYMENT_OUTCOME_UNKNOWN_SUFFIX),
            _ => None,
        }
    }

    /// The stable, machine-readable code of this payment problem, as mppx's
    /// `code`, sent as the problem details `code` member: derived from the
    /// problem type (`verification_failed`, `session.insufficient_balance`),
    /// except `credential_replayed` and `multiple_credentials`, which narrow
    /// the `invalid-challenge` and `bad-request` problems they answer with.
    /// `PaymentOutcomeUnknown` keeps `broadcast_outcome_unknown`, the code of
    /// mppx's `BroadcastOutcomeUnknownError` a client reports for its own
    /// broadcast, while its problem details carry `payment_outcome_unknown`,
    /// as mppx's `PaymentOutcomeUnknownError`.
    /// Errors that are not payment problems have a code when mppx gives
    /// their counterpart one (`payment_limit_exceeded`, `tempo.zone_settlement_pending`,
    /// `tempo.spending_limit_exceeded`, `legacy_unicode_escaped_challenge`),
    /// and `None` otherwise; servers answer them as `internal_payment_error`
    /// whatever their code.
    ///
    /// Match on it, never on the message, which may change in any release.
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            Self::RetryAfter { error, .. } => return error.code(),
            Self::MalformedCredential(_) => "malformed_credential",
            Self::InvalidChallenge { .. } if self.is_legacy_unicode_escape() => {
                "legacy_unicode_escaped_challenge"
            }
            Self::InvalidChallenge { .. } => "invalid_challenge",
            Self::VerificationFailed(_) => "verification_failed",
            Self::CredentialReplayed(_) => "credential_replayed",
            Self::PaymentExpired(_) => "payment_expired",
            Self::PaymentRequired { .. } => "payment_required",
            Self::InvalidPayload(_) => "invalid_payload",
            Self::BadRequest(Some(reason)) if reason == MULTIPLE_CREDENTIALS_REASON => {
                "multiple_credentials"
            }
            Self::BadRequest(_) => "bad_request",
            Self::AccessDenied(_) => "access_denied",
            Self::UnsupportedPaymentMethod(_) => "method_unsupported",
            Self::PaymentActionRequired(_) => "payment_action_required",
            Self::PaymentInsufficient(_) => "payment_insufficient",
            Self::InsufficientBalance(_) => "session.insufficient_balance",
            Self::InvalidSignature(_) => "session.invalid_signature",
            Self::SignerMismatch(_) => "session.signer_mismatch",
            Self::AmountExceedsDeposit(_) => "session.amount_exceeds_deposit",
            Self::DeltaTooSmall(_) => "session.delta_too_small",
            Self::ChannelNotFound(_) => "session.channel_not_found",
            Self::ChannelClosed(_) => "session.channel_finalized",
            Self::PaymentOutcomeUnknown { .. } => "broadcast_outcome_unknown",
            // Operator errors, which are not payment problems.
            Self::PaymentLimitExceeded { .. } => "payment_limit_exceeded",
            Self::ZoneSettlementPending { .. } => "tempo.zone_settlement_pending",
            #[cfg(all(feature = "client", feature = "tempo"))]
            Self::Tempo(error) => return error.code(),
            _ => return None,
        })
    }

    /// Returns true if this error is an RFC 9457 payment problem.
    pub fn is_payment_problem(&self) -> bool {
        self.problem_type_suffix().is_some()
    }

    /// Where the payer can buy the balance it is missing, such as the MACH
    /// funding link a Tempo client reports when the payer is short of MACH.
    pub fn funding_url(&self) -> Option<&str> {
        match self {
            #[cfg(all(feature = "client", feature = "tempo"))]
            Self::Tempo(error) => error.funding_url(),
            Self::RetryAfter { error, .. } => error.funding_url(),
            _ => None,
        }
    }

    /// This error, answered by HTTP servers with a `Retry-After` header
    /// telling the client when it may retry a temporary failure, as mppx's
    /// `retryAfter` option on payment errors. `after` is rounded up to whole
    /// seconds and replaces any delay already set. `Retry-After` is never a
    /// problem details member.
    ///
    /// ```
    /// use std::time::Duration;
    /// use mpp::error::{MppError, PaymentError};
    ///
    /// let error = MppError::verification_failed("settlement pending")
    ///     .with_retry_after(Duration::from_millis(1200));
    /// assert_eq!(error.retry_after(), Some(2));
    /// assert_eq!(error.to_problem_details(None).retry_after, Some(2));
    /// ```
    pub fn with_retry_after(self, after: std::time::Duration) -> Self {
        let error = match self {
            Self::RetryAfter { error, .. } => error,
            error => Box::new(error),
        };
        Self::RetryAfter {
            error,
            seconds: retry_after_seconds(after),
        }
    }

    /// The error a [`with_retry_after`](Self::with_retry_after) wrapper
    /// carries, or `self` when there is none.
    pub(crate) fn without_retry_after(&self) -> &MppError {
        match self {
            Self::RetryAfter { error, .. } => error,
            error => error,
        }
    }

    /// The seconds set with [`with_retry_after`](Self::with_retry_after),
    /// which HTTP servers send as `Retry-After`.
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::RetryAfter { seconds, .. } => Some(*seconds),
            _ => None,
        }
    }
}

impl PaymentError for MppError {
    fn to_problem_details(&self, challenge_id: Option<&str>) -> PaymentErrorDetails {
        if let Self::RetryAfter { error, seconds } = self {
            let mut problem = error.to_problem_details(challenge_id);
            problem.retry_after = Some(*seconds);
            return problem;
        }
        let mut problem = match self {
            // Core payment-auth errors
            Self::MalformedCredential(_) => PaymentErrorDetails::core("malformed-credential")
                .with_title("Malformed Credential")
                .with_status(402)
                .with_hint(HINT_MALFORMED_CREDENTIAL),
            Self::InvalidChallenge { .. } => PaymentErrorDetails::core("invalid-challenge")
                .with_title("Invalid Challenge")
                .with_status(402),
            Self::VerificationFailed(_) => PaymentErrorDetails::core("verification-failed")
                .with_title("Payment Verification Failed")
                .with_status(402),
            Self::CredentialReplayed(_) => PaymentErrorDetails::core("invalid-challenge")
                .with_title("Invalid Challenge")
                .with_status(402),
            Self::PaymentExpired(_) => PaymentErrorDetails::core("payment-expired")
                .with_title("Payment Expired")
                .with_status(402),
            Self::PaymentRequired { .. } => PaymentErrorDetails::core("payment-required")
                .with_title("Payment Required")
                .with_status(402)
                .with_hint(HINT_PAYMENT_REQUIRED),
            Self::InvalidPayload(_) => PaymentErrorDetails::core("invalid-payload")
                .with_title("Invalid Payload")
                .with_status(402),
            Self::BadRequest(_) => PaymentErrorDetails::core("bad-request")
                .with_title("Bad Request")
                .with_status(400),
            Self::AccessDenied(_) => PaymentErrorDetails::core("access-denied")
                .with_title("Access Denied")
                .with_status(403),
            Self::UnsupportedPaymentMethod(_) => PaymentErrorDetails::core("method-unsupported")
                .with_title("Method Unsupported")
                .with_status(400)
                .with_hint(HINT_METHOD_UNSUPPORTED),
            Self::PaymentActionRequired(_) => PaymentErrorDetails::core("payment-action-required")
                .with_title("Payment Action Required")
                .with_status(402),
            Self::PaymentInsufficient(_) => PaymentErrorDetails::core("payment-insufficient")
                .with_title("Payment Insufficient")
                .with_status(402),
            // Session/channel errors
            Self::InsufficientBalance(_) => PaymentErrorDetails::session("insufficient-balance")
                .with_title("Insufficient Balance")
                .with_status(402),
            Self::InvalidSignature(_) => PaymentErrorDetails::session("invalid-signature")
                .with_title("Invalid Signature")
                .with_status(402),
            Self::SignerMismatch(_) => PaymentErrorDetails::session("signer-mismatch")
                .with_title("Signer Mismatch")
                .with_status(402),
            Self::AmountExceedsDeposit(_) => PaymentErrorDetails::session("amount-exceeds-deposit")
                .with_title("Amount Exceeds Deposit")
                .with_status(402),
            Self::DeltaTooSmall(_) => PaymentErrorDetails::session("delta-too-small")
                .with_title("Delta Too Small")
                .with_status(402),
            Self::ChannelNotFound(_) => PaymentErrorDetails::session("channel-not-found")
                .with_title("Channel Not Found")
                .with_status(410),
            Self::ChannelClosed(_) => PaymentErrorDetails::session("channel-finalized")
                .with_title("Channel Finalized")
                .with_status(410),
            Self::PaymentOutcomeUnknown { .. } => {
                PaymentErrorDetails::core(PAYMENT_OUTCOME_UNKNOWN_SUFFIX)
                    .with_title("Payment Outcome Unknown")
                    .with_status(402)
            }
            // Errors that are not payment problems are the server's own
            // failures, reported as the spec's internal-payment-error.
            _ => PaymentErrorDetails::core(INTERNAL_PROBLEM_TYPE_SUFFIX)
                .with_title("Internal Payment Error")
                .with_status(500),
        }
        .with_detail(match self {
            // mppx's message, which names the challenge the Credential paid
            // when there is one; the Display text is for the client's caller.
            Self::PaymentOutcomeUnknown { .. } => payment_outcome_unknown_detail(challenge_id),
            _ if self.is_payment_problem() => self.to_string(),
            _ => INTERNAL_PROBLEM_DETAIL.to_string(),
        });
        // A replay or a second credential answers with its parent's problem
        // type; its code tells it apart. A legacy-escaped challenge's code is
        // for the client's operator, so its problem keeps the type's code.
        // An unknown outcome's code names a client's own broadcast; its
        // problem carries mppx's, derived from the type.
        let code = match self {
            Self::PaymentOutcomeUnknown { .. } => None,
            _ => self.code(),
        };
        if let Some(code) =
            code.filter(|_| self.is_payment_problem() && !self.is_legacy_unicode_escape())
        {
            problem = problem.with_code(code);
        }

        // The session server writes Tempo Wallet's MACH funding link into an
        // insufficient-balance reason; surface it as a member clients can
        // render. Other details can echo requester text, and a client error's
        // typed link names the server's own wallet behind a masked 500, so
        // neither is read.
        #[cfg(feature = "tempo")]
        if let Self::InsufficientBalance(Some(reason)) = self {
            if let Some(url) =
                crate::protocol::methods::tempo::machine_token::funding_url_in(reason)
            {
                problem.funding_url = Some(url.to_owned());
            }
        }

        // Use embedded challenge ID from InvalidChallenge, or the provided one
        let embedded_id = match self {
            Self::InvalidChallenge { id, .. } => id.as_deref(),
            _ => None,
        };
        if let Some(id) = challenge_id.or(embedded_id) {
            problem = problem.with_challenge_id(id);
        }
        problem
    }
}

// ==================== Narrower error types ====================

/// Why a server rejected a request's Payment credential: one variant per
/// problem type the core spec defines for credentials.
///
/// A narrower view of the credential variants of [`MppError`], for code that
/// handles only credential failures. Convert with [`From`] and
/// [`MppError::credential_error`]; both report the same problem details.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialError {
    /// More than one Payment credential in the request (`bad-request`, 400).
    MultipleCredentials,
    /// The credential is not base64url-encoded JSON (`malformed-credential`).
    Malformed(Option<String>),
    /// The challenge id is unknown, or the challenge binding does not match
    /// (`invalid-challenge`).
    InvalidChallenge(Option<String>),
    /// The challenge was already used (`invalid-challenge`).
    Replayed(Option<String>),
    /// The challenge expired (`payment-expired`).
    Expired(Option<String>),
    /// The payload does not match the method's schema (`invalid-payload`).
    InvalidPayload(Option<String>),
    /// The payment proof failed verification (`verification-failed`).
    VerificationFailed(Option<String>),
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        MppError::from(self.clone()).fmt(f)
    }
}

impl std::error::Error for CredentialError {}

impl From<CredentialError> for MppError {
    fn from(error: CredentialError) -> Self {
        match error {
            CredentialError::MultipleCredentials => {
                MppError::bad_request(MULTIPLE_CREDENTIALS_REASON)
            }
            CredentialError::Malformed(reason) => MppError::MalformedCredential(reason),
            CredentialError::InvalidChallenge(reason) => {
                MppError::InvalidChallenge { id: None, reason }
            }
            CredentialError::Replayed(reason) => MppError::CredentialReplayed(reason),
            CredentialError::Expired(expires) => MppError::PaymentExpired(expires),
            CredentialError::InvalidPayload(reason) => MppError::InvalidPayload(reason),
            CredentialError::VerificationFailed(reason) => MppError::VerificationFailed(reason),
        }
    }
}

impl PaymentError for CredentialError {
    fn to_problem_details(&self, challenge_id: Option<&str>) -> PaymentErrorDetails {
        MppError::from(self.clone()).to_problem_details(challenge_id)
    }
}

impl CredentialError {
    /// The stable code of this credential failure, as [`MppError::code`]
    /// reports it, such as `credential_replayed`.
    pub fn code(&self) -> &'static str {
        MppError::from(self.clone())
            .code()
            .unwrap_or("internal_payment_error")
    }
}

/// The reason of the `bad-request` error for a request carrying more than one
/// Payment credential.
pub(crate) const MULTIPLE_CREDENTIALS_REASON: &str =
    "more than one Payment credential in the request";

/// A server or client was configured incorrectly, such as with a secret key
/// shorter than 32 bytes. The narrower form of [`MppError::InvalidConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for MppError {
    fn from(error: ConfigError) -> Self {
        MppError::InvalidConfig(error.0)
    }
}

impl MppError {
    /// This error as a [`CredentialError`], when it is a credential failure.
    pub fn credential_error(&self) -> Option<CredentialError> {
        Some(match self {
            Self::RetryAfter { error, .. } => return error.credential_error(),
            Self::BadRequest(Some(reason)) if reason == MULTIPLE_CREDENTIALS_REASON => {
                CredentialError::MultipleCredentials
            }
            Self::MalformedCredential(reason) => CredentialError::Malformed(reason.clone()),
            Self::InvalidChallenge { reason, .. } => {
                CredentialError::InvalidChallenge(reason.clone())
            }
            Self::CredentialReplayed(reason) => CredentialError::Replayed(reason.clone()),
            Self::PaymentExpired(expires) => CredentialError::Expired(expires.clone()),
            Self::InvalidPayload(reason) => CredentialError::InvalidPayload(reason.clone()),
            Self::VerificationFailed(reason) => CredentialError::VerificationFailed(reason.clone()),
            _ => return None,
        })
    }

    /// This error as a [`ConfigError`], when it is a configuration error.
    pub fn config_error(&self) -> Option<ConfigError> {
        match self {
            Self::InvalidConfig(message) => Some(ConfigError(message.clone())),
            Self::RetryAfter { error, .. } => error.config_error(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_payment_problems_have_stable_codes() {
        let cases = [
            (
                MppError::malformed_credential_default(),
                "malformed_credential",
            ),
            (
                MppError::InvalidChallenge {
                    id: None,
                    reason: None,
                },
                "invalid_challenge",
            ),
            (MppError::VerificationFailed(None), "verification_failed"),
            (MppError::CredentialReplayed(None), "credential_replayed"),
            (MppError::PaymentExpired(None), "payment_expired"),
            (MppError::payment_required_default(), "payment_required"),
            (MppError::InvalidPayload(None), "invalid_payload"),
            (MppError::bad_request_default(), "bad_request"),
            (
                MppError::from(CredentialError::MultipleCredentials),
                "multiple_credentials",
            ),
            (
                MppError::UnsupportedPaymentMethod("x".into()),
                "method_unsupported",
            ),
            (
                MppError::payment_action_required_default(),
                "payment_action_required",
            ),
            (
                MppError::payment_insufficient_default(),
                "payment_insufficient",
            ),
            (
                MppError::InsufficientBalance(None),
                "session.insufficient_balance",
            ),
            (
                MppError::InvalidSignature(None),
                "session.invalid_signature",
            ),
            (MppError::SignerMismatch(None), "session.signer_mismatch"),
            (
                MppError::AmountExceedsDeposit(None),
                "session.amount_exceeds_deposit",
            ),
            (MppError::DeltaTooSmall(None), "session.delta_too_small"),
            (MppError::ChannelNotFound(None), "session.channel_not_found"),
            (MppError::ChannelClosed(None), "session.channel_finalized"),
        ];
        for (error, expected) in cases {
            assert_eq!(error.code(), Some(expected), "{error}");
            let problem = error.to_problem_details(None);
            assert_eq!(problem.code.as_deref(), Some(expected), "{error}");
            let json = serde_json::to_value(&problem).unwrap();
            assert_eq!(json["code"], expected, "{error}");
            // A Retry-After wrapper keeps the code.
            let wrapped = error.with_retry_after(std::time::Duration::from_secs(1));
            assert_eq!(wrapped.code(), Some(expected));
        }

        // Errors that are not payment problems answer as internal-payment-error.
        let internal = MppError::InvalidConfig("x".into());
        assert_eq!(internal.code(), None);
        assert_eq!(
            internal.to_problem_details(None).code.as_deref(),
            Some("internal_payment_error")
        );
        assert_eq!(
            CredentialError::Replayed(None).code(),
            "credential_replayed"
        );
    }

    /// Its code names a client's own broadcast, as mppx's
    /// `BroadcastOutcomeUnknownError`; servers answer it as mppx's
    /// `PaymentOutcomeUnknownError`.
    #[test]
    fn test_payment_outcome_unknown_answers_as_payment_outcome_unknown() {
        let broadcast = MppError::PaymentOutcomeUnknown {
            transaction_hash: "0xabc".into(),
        };
        assert_eq!(broadcast.code(), Some("broadcast_outcome_unknown"));
        assert_eq!(code(&broadcast), Some("broadcast_outcome_unknown"));
        assert!(broadcast.is_payment_problem());
        let problem = broadcast.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            format!("{CORE_PROBLEM_TYPE_BASE}/payment-outcome-unknown")
        );
        assert_eq!(problem.title, "Payment Outcome Unknown");
        assert_eq!(problem.status, 402);
        assert_eq!(problem.code.as_deref(), Some("payment_outcome_unknown"));
        assert_eq!(
            problem.detail,
            "Payment outcome is unknown after sending a credential. Do not blindly retry."
        );
        assert!(problem.challenge_id.is_none());
        assert_eq!(
            broadcast
                .to_problem_details(Some("challenge-123"))
                .challenge_id
                .as_deref(),
            Some("challenge-123")
        );
    }

    #[test]
    fn test_operator_errors_have_codes_but_answer_as_internal() {
        let zone = MppError::ZoneSettlementPending {
            challenge: Box::new(crate::protocol::core::PaymentChallenge::new(
                "challenge-123",
                "api.example.com",
                "tempo",
                "charge",
                crate::protocol::core::Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            )),
            challenge_id: "challenge-123".into(),
            sender_tag: String::new(),
            sender_tags: Vec::new(),
            zone_id: 1,
        };
        assert_eq!(zone.code(), Some("tempo.zone_settlement_pending"));
        // Servers answer an operator error as internal-payment-error.
        let problem = zone.to_problem_details(None);
        assert_eq!(problem.status, 500);
        assert_eq!(problem.code.as_deref(), Some("internal_payment_error"));

        let legacy = MppError::invalid_challenge_reason(
            crate::protocol::core::headers::LEGACY_UNICODE_ESCAPE_REASON,
        );
        assert_eq!(legacy.code(), Some("legacy_unicode_escaped_challenge"));
        // Its problem keeps the invalid-challenge code: the legacy code is for the client.
        assert_eq!(
            legacy.to_problem_details(None).code.as_deref(),
            Some("invalid_challenge")
        );
        assert_eq!(
            MppError::invalid_challenge_reason("other").code(),
            Some("invalid_challenge")
        );

        assert_eq!(MppError::Http("x".into()).code(), None);
    }

    #[cfg(all(feature = "client", feature = "tempo"))]
    #[test]
    fn test_tempo_client_error_codes() {
        let limit = crate::client::tempo::TempoClientError::SpendingLimitExceeded {
            token: "pathUSD".into(),
            limit: "1".into(),
            required: "2".into(),
        };
        assert_eq!(limit.code(), Some("tempo.spending_limit_exceeded"));
        assert_eq!(code(&limit), Some("tempo.spending_limit_exceeded"));
        let error = MppError::from(limit);
        assert_eq!(error.code(), Some("tempo.spending_limit_exceeded"));
        assert_eq!(
            MppError::from(crate::client::tempo::TempoClientError::AccessKeyNotProvisioned).code(),
            None
        );
    }

    #[test]
    fn test_replayed_problem_differs_from_invalid_challenge_only_in_code() {
        let replayed =
            serde_json::to_value(MppError::CredentialReplayed(None).to_problem_details(Some("id")))
                .unwrap();
        let mut invalid = serde_json::to_value(
            MppError::InvalidChallenge {
                id: None,
                reason: None,
            }
            .to_problem_details(Some("id")),
        )
        .unwrap();
        assert_eq!(invalid["code"], "invalid_challenge");
        invalid["code"] = "credential_replayed".into();
        invalid["detail"] = replayed["detail"].clone();
        assert_eq!(replayed, invalid);
    }

    #[test]
    fn test_custom_problem_type_derives_code_from_last_segment() {
        let problem = PaymentErrorDetails::new("https://example.com/problems/quota-exceeded");
        assert_eq!(problem.code.as_deref(), Some("quota_exceeded"));
        assert_eq!(
            PaymentErrorDetails::core("my-error").code.as_deref(),
            Some("my_error")
        );
        assert_eq!(
            PaymentErrorDetails::core("my-error")
                .with_code("legacy_code")
                .code
                .as_deref(),
            Some("legacy_code")
        );
    }

    #[test]
    fn test_problem_types_without_a_path_segment_have_no_code() {
        for problem_type in [
            "about:blank",
            "urn:example:quota",
            "https://example.com",
            "//billing.example",
            "https://example.com/problems/",
            "https://paymentauth.org/problems/",
        ] {
            assert_eq!(code_from_problem_type(problem_type), None, "{problem_type}");
            assert_eq!(PaymentErrorDetails::new(problem_type).code, None);
        }
        let json = serde_json::to_value(PaymentErrorDetails::new("about:blank")).unwrap();
        assert!(json.get("code").is_none(), "{json}");
    }

    #[test]
    fn test_problem_type_code_ignores_query_and_fragment_and_is_lowercase() {
        assert_eq!(
            code_from_problem_type("https://example.com/problems/quota-exceeded?return=/retry")
                .as_deref(),
            Some("quota_exceeded")
        );
        assert_eq!(
            code_from_problem_type("https://paymentauth.org/problems/verification-failed#x")
                .as_deref(),
            Some("verification_failed")
        );
        assert_eq!(
            code_from_problem_type("https://example.test/problems/Quota-Exceeded").as_deref(),
            Some("quota_exceeded")
        );
        assert_eq!(
            code_from_problem_type("quota-exceeded").as_deref(),
            Some("quota_exceeded")
        );
    }

    #[test]
    fn test_problem_details_with_a_non_string_code_deserialize() {
        let nested = format!("{}1{}", "[".repeat(126), "]".repeat(126));
        let long = format!("1{}", "0".repeat(400));
        for code in [
            "4021",
            r#"{"n":1}"#,
            "null",
            nested.as_str(),
            "1e400",
            "-1e400",
            long.as_str(),
        ] {
            let problem: PaymentErrorDetails = serde_json::from_str(&format!(
                r#"{{"type":"https://paymentauth.org/problems/verification-failed","title":"t","status":402,"detail":"d","code":{code}}}"#
            ))
            .unwrap();
            assert_eq!(problem.code, None);
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn test_code_reads_verification_errors() {
        use crate::protocol::traits::VerificationError;
        assert_eq!(
            code(&VerificationError::credential_replayed("used")),
            Some("credential_replayed")
        );
        assert_eq!(
            code(&Wrapped(Box::new(VerificationError::new("bad")))),
            Some("verification_failed")
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn test_code_reads_payment_errors_from_mcp_clients() {
        let error: crate::mcp::client::McpClientError<std::io::Error> =
            MppError::CredentialReplayed(None).into();
        assert_eq!(code(&error), Some("credential_replayed"));
        assert_eq!(
            error.to_string(),
            MppError::CredentialReplayed(None).to_string()
        );
    }

    #[test]
    fn test_problem_details_code_deserializes_from_text_values_and_flattened_structs() {
        let json = r#"{"type":"https://paymentauth.org/problems/verification-failed","title":"t","status":402,"detail":"d","code":"verification\u005ffailed"}"#;
        let problem: PaymentErrorDetails = serde_json::from_str(json).unwrap();
        assert_eq!(problem.code.as_deref(), Some("verification_failed"));
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        let problem: PaymentErrorDetails = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(problem.code.as_deref(), Some("verification_failed"));
        let problem = <PaymentErrorDetails as serde::Deserialize>::deserialize(&value).unwrap();
        assert_eq!(problem.code.as_deref(), Some("verification_failed"));

        #[derive(serde::Deserialize)]
        struct Extended {
            #[serde(flatten)]
            problem: PaymentErrorDetails,
            extra: u8,
        }
        let extended: Extended =
            serde_json::from_str(&json.replace('}', r#","extra":1}"#)).unwrap();
        assert_eq!(
            extended.problem.code.as_deref(),
            Some("verification_failed")
        );
        assert_eq!(extended.extra, 1);
        let extended: Extended = serde_json::from_str(
            &json
                .replace(r#""verification\u005ffailed""#, "[1]")
                .replace('}', r#","extra":1}"#),
        )
        .unwrap();
        assert_eq!(extended.problem.code, None);
    }

    #[test]
    fn test_problem_details_without_code_deserialize() {
        let problem: PaymentErrorDetails = serde_json::from_str(
            r#"{"type":"https://paymentauth.org/problems/verification-failed","title":"t","status":402,"detail":"d"}"#,
        )
        .unwrap();
        assert_eq!(problem.code, None);
    }

    #[derive(Debug)]
    struct Wrapped(Box<dyn std::error::Error + 'static>);

    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("request failed")
        }
    }

    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    #[test]
    fn test_code_finds_first_payment_problem_in_source_chain() {
        let replayed = MppError::CredentialReplayed(None);
        let wrapped = Wrapped(Box::new(Wrapped(Box::new(replayed))));
        assert_eq!(code(&wrapped), Some("credential_replayed"));
        assert_eq!(
            code(&Wrapped(Box::new(CredentialError::MultipleCredentials))),
            Some("multiple_credentials")
        );
        assert_eq!(
            code(&Wrapped(Box::new(std::io::Error::other("reset")))),
            None
        );
        assert_eq!(code(&MppError::InvalidConfig("x".into())), None);
    }

    #[test]
    fn test_credential_error_round_trips_through_mpp_error() {
        for error in [
            CredentialError::Malformed(Some("bad".into())),
            CredentialError::InvalidChallenge(Some("bad".into())),
            CredentialError::Replayed(None),
            CredentialError::Expired(None),
            CredentialError::InvalidPayload(None),
            CredentialError::VerificationFailed(None),
        ] {
            let mpp = MppError::from(error.clone());
            assert_eq!(mpp.credential_error(), Some(error.clone()));
            assert_eq!(
                error.to_problem_details(None).problem_type,
                mpp.to_problem_details(None).problem_type
            );
        }
        let multiple = MppError::from(CredentialError::MultipleCredentials);
        assert_eq!(
            multiple.credential_error(),
            Some(CredentialError::MultipleCredentials)
        );
        // Other bad requests are not credential failures and keep their reason.
        assert_eq!(
            MppError::bad_request("invalid Accept-Payment entry: x").credential_error(),
            None
        );
        assert_eq!(MppError::bad_request_default().credential_error(), None);
        let problem = CredentialError::MultipleCredentials.to_problem_details(None);
        assert!(problem.problem_type.ends_with("/bad-request"));
        assert_eq!(problem.status, 400);
        assert_eq!(
            MppError::from(ConfigError("short key".into())).config_error(),
            Some(ConfigError("short key".into()))
        );
    }

    #[test]
    fn test_problem_titles_are_human_readable() {
        assert_eq!(
            MppError::payment_required_default()
                .to_problem_details(None)
                .title,
            "Payment Required"
        );
        assert_eq!(
            MppError::malformed_credential_default()
                .to_problem_details(None)
                .title,
            "Malformed Credential"
        );
    }

    #[test]
    fn test_amount_exceeds_max_display() {
        let err = MppError::AmountExceedsMax {
            required: 1000,
            max: 500,
        };
        let display = err.to_string();
        assert!(display.contains("Required amount (1000) exceeds maximum allowed (500)"));
    }

    #[test]
    fn test_invalid_amount_display() {
        let err = MppError::InvalidAmount("not a number".to_string());
        assert_eq!(err.to_string(), "Invalid amount: not a number");
    }

    #[test]
    fn test_invalid_config_display() {
        let err = MppError::InvalidConfig("invalid rpc url".to_string());
        assert_eq!(err.to_string(), "Invalid configuration: invalid rpc url");
    }

    #[test]
    fn test_http_display() {
        let err = MppError::Http("404 Not Found".to_string());
        assert_eq!(err.to_string(), "HTTP error: 404 Not Found");
    }

    #[test]
    fn test_unsupported_payment_method_display() {
        let err = MppError::UnsupportedPaymentMethod("bitcoin".to_string());
        assert_eq!(err.to_string(), "Unsupported payment method: bitcoin");
    }

    #[test]
    fn test_invalid_challenge_display() {
        let err = MppError::invalid_challenge_reason("Malformed challenge");
        assert_eq!(
            err.to_string(),
            "Challenge is invalid: Malformed challenge."
        );
    }

    #[test]
    fn test_missing_header_display() {
        let err = MppError::MissingHeader("WWW-Authenticate".to_string());
        assert_eq!(err.to_string(), "Missing required header: WWW-Authenticate");
    }

    #[test]
    fn test_invalid_base64_url_display() {
        let err = MppError::InvalidBase64Url("Invalid padding".to_string());
        assert_eq!(err.to_string(), "Invalid base64url: Invalid padding");
    }

    #[test]
    fn test_challenge_expired_display() {
        let err = MppError::payment_expired("2025-01-15T12:00:00Z");
        assert_eq!(err.to_string(), "Payment expired at 2025-01-15T12:00:00Z.");
    }

    #[test]
    fn test_unsupported_method_constructor() {
        let err = MppError::unsupported_method(&"bitcoin");
        assert!(matches!(err, MppError::UnsupportedPaymentMethod(_)));
        assert!(err.to_string().contains("bitcoin"));
        assert!(err.to_string().contains("not supported"));
    }

    // ==================== RFC 9457 Problem Details Tests ====================

    #[test]
    fn test_problem_details_core() {
        let problem = PaymentErrorDetails::core("test-error")
            .with_title("TestError")
            .with_status(400)
            .with_detail("Something went wrong");

        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/test-error"
        );
        assert_eq!(problem.title, "TestError");
        assert_eq!(problem.status, 400);
        assert_eq!(problem.detail, "Something went wrong");
        assert!(problem.challenge_id.is_none());
    }

    #[test]
    fn test_problem_details_session() {
        let problem = PaymentErrorDetails::session("insufficient-balance")
            .with_title("Insufficient Balance")
            .with_status(402)
            .with_detail("Insufficient balance.");

        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/insufficient-balance"
        );
        assert_eq!(problem.title, "Insufficient Balance");
        assert_eq!(problem.status, 402);
    }

    #[test]
    fn test_problem_details_with_challenge_id() {
        let problem = PaymentErrorDetails::core("test-error")
            .with_title("TestError")
            .with_challenge_id("abc123");

        assert_eq!(problem.challenge_id, Some("abc123".to_string()));
    }

    #[test]
    fn test_problem_details_serialize() {
        let problem = PaymentErrorDetails::core("verification-failed")
            .with_title("Payment Verification Failed")
            .with_status(402)
            .with_detail("Payment verification failed.")
            .with_challenge_id("abc123");

        let json = serde_json::to_string(&problem).unwrap();
        assert!(json.contains("\"type\":"));
        assert!(json.contains("verification-failed"));
        assert!(json.contains("\"challengeId\":\"abc123\""));
        // hint should be omitted when None
        assert!(!json.contains("\"hint\""));
    }

    #[test]
    fn test_problem_details_with_hint() {
        let problem = PaymentErrorDetails::core("payment-required")
            .with_title("Payment Required")
            .with_status(402)
            .with_detail("Payment is required.")
            .with_hint("Use a wallet");

        assert_eq!(problem.hint, Some("Use a wallet".to_string()));

        let json = serde_json::to_string(&problem).unwrap();
        assert!(json.contains("\"hint\":\"Use a wallet\""));
    }

    #[test]
    fn test_payment_required_default_hint() {
        let err = MppError::payment_required_default();
        let problem = err.to_problem_details(None);
        assert_eq!(problem.hint, Some(HINT_PAYMENT_REQUIRED.to_string()));
    }

    #[test]
    fn test_malformed_credential_default_hint() {
        let err = MppError::malformed_credential_default();
        let problem = err.to_problem_details(None);
        assert_eq!(problem.hint, Some(HINT_MALFORMED_CREDENTIAL.to_string()));
    }

    #[test]
    fn test_method_unsupported_default_hint() {
        let err = MppError::unsupported_method(&"lightning");
        let problem = err.to_problem_details(None);
        assert_eq!(problem.hint, Some(HINT_METHOD_UNSUPPORTED.to_string()));
    }

    #[test]
    fn test_other_errors_no_hint() {
        let err = MppError::verification_failed("bad proof");
        let problem = err.to_problem_details(None);
        assert_eq!(problem.hint, None);
    }

    #[test]
    fn test_malformed_credential_error() {
        let err = MppError::malformed_credential_default();
        assert_eq!(err.to_string(), "Credential is malformed.");

        let err = MppError::malformed_credential("invalid base64url");
        assert_eq!(
            err.to_string(),
            "Credential is malformed: invalid base64url."
        );

        let problem = err.to_problem_details(Some("test-id"));
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/malformed-credential"
        );
        assert_eq!(problem.title, "Malformed Credential");
        assert_eq!(problem.challenge_id, Some("test-id".to_string()));
    }

    #[test]
    fn test_invalid_challenge_error() {
        let err = MppError::invalid_challenge_default();
        assert_eq!(err.to_string(), "Challenge is invalid.");

        let err = MppError::invalid_challenge_id("abc123");
        assert_eq!(err.to_string(), "Challenge \"abc123\" is invalid.");

        let err = MppError::invalid_challenge_reason("expired");
        assert_eq!(err.to_string(), "Challenge is invalid: expired.");

        let err = MppError::invalid_challenge("abc123", "already used");
        assert_eq!(
            err.to_string(),
            "Challenge \"abc123\" is invalid: already used."
        );

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/invalid-challenge"
        );
        assert_eq!(problem.challenge_id, Some("abc123".to_string()));
    }

    #[test]
    fn test_verification_failed_error() {
        let err = MppError::verification_failed_default();
        assert_eq!(err.to_string(), "Payment verification failed.");

        let err = MppError::verification_failed("insufficient amount");
        assert_eq!(
            err.to_string(),
            "Payment verification failed: insufficient amount."
        );

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/verification-failed"
        );
        assert_eq!(problem.title, "Payment Verification Failed");
    }

    #[test]
    fn test_payment_expired_error() {
        let err = MppError::payment_expired_default();
        assert_eq!(err.to_string(), "Payment has expired.");

        let err = MppError::payment_expired("2025-01-15T12:00:00Z");
        assert_eq!(err.to_string(), "Payment expired at 2025-01-15T12:00:00Z.");

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/payment-expired"
        );
    }

    #[test]
    fn test_payment_required_error() {
        let err = MppError::payment_required_default();
        assert_eq!(err.to_string(), "Payment is required.");

        let err = MppError::payment_required_realm("api.example.com");
        assert_eq!(
            err.to_string(),
            "Payment is required for \"api.example.com\"."
        );

        let err = MppError::payment_required_description("Premium content access");
        assert_eq!(
            err.to_string(),
            "Payment is required (Premium content access)."
        );

        let err = MppError::payment_required("api.example.com", "Premium access");
        assert_eq!(
            err.to_string(),
            "Payment is required for \"api.example.com\" (Premium access)."
        );

        let problem = err.to_problem_details(Some("chal-id"));
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/payment-required"
        );
        assert_eq!(problem.challenge_id, Some("chal-id".to_string()));
    }

    #[test]
    fn test_bad_request_error() {
        let err = MppError::bad_request_default();
        assert_eq!(err.to_string(), "Bad request.");

        let err = MppError::bad_request("invalid parameters");
        assert_eq!(err.to_string(), "Bad request: invalid parameters.");

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/bad-request"
        );
        assert_eq!(problem.title, "Bad Request");
        assert_eq!(problem.status, 400);
    }

    #[test]
    fn test_unsupported_payment_method_problem_details() {
        let err = MppError::unsupported_method(&"lightning");
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/method-unsupported"
        );
        assert_eq!(problem.title, "Method Unsupported");
        assert_eq!(problem.status, 400);
    }

    #[test]
    fn test_payment_action_required_error() {
        let err = MppError::payment_action_required_default();
        assert_eq!(err.to_string(), "Payment requires action.");

        let err = MppError::payment_action_required("requires_action");
        assert_eq!(err.to_string(), "Payment requires action: requires_action.");

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/payment-action-required"
        );
        assert_eq!(problem.title, "Payment Action Required");
        assert_eq!(problem.status, 402);
    }

    #[test]
    fn test_payment_insufficient_error() {
        let err = MppError::payment_insufficient_default();
        assert_eq!(err.to_string(), "Payment amount is insufficient.");

        let err = MppError::payment_insufficient("expected 1000, received 500");
        assert_eq!(
            err.to_string(),
            "Payment insufficient: expected 1000, received 500."
        );

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/payment-insufficient"
        );
        assert_eq!(problem.title, "Payment Insufficient");
        assert_eq!(problem.status, 402);
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn funding_url_is_read_only_from_insufficient_balance() {
        use crate::protocol::methods::tempo::machine_token::MACH_FUNDING_URL;
        let link = format!("{MACH_FUNDING_URL}&amount=1.00");
        let short = MppError::InsufficientBalance(Some(format!("top up from {link}")));
        assert_eq!(
            short.to_problem_details(None).funding_url.as_deref(),
            Some(link.as_str())
        );
        // A detail that echoes requester text keeps no fundingUrl.
        let echoed = MppError::VerificationFailed(Some(format!("bad memo {link}")));
        assert_eq!(echoed.to_problem_details(None).funding_url, None);
    }

    #[test]
    fn test_insufficient_balance_problem_details() {
        let err = MppError::InsufficientBalance(Some("requested 500, available 100".to_string()));
        assert_eq!(
            err.to_string(),
            "Insufficient balance: requested 500, available 100."
        );
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/insufficient-balance"
        );
        assert_eq!(problem.title, "Insufficient Balance");
        assert_eq!(problem.status, 402);

        let err = MppError::InsufficientBalance(None);
        assert_eq!(err.to_string(), "Insufficient balance.");
    }

    #[test]
    fn test_invalid_signature_problem_details() {
        let err = MppError::InvalidSignature(Some("ECDSA recovery failed".to_string()));
        assert_eq!(err.to_string(), "Invalid signature: ECDSA recovery failed.");
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/invalid-signature"
        );
        assert_eq!(problem.title, "Invalid Signature");
        assert_eq!(problem.status, 402);

        let err = MppError::InvalidSignature(None);
        assert_eq!(err.to_string(), "Invalid signature.");
    }

    #[test]
    fn test_signer_mismatch_problem_details() {
        let err = MppError::SignerMismatch(Some("expected 0x123, got 0x456".to_string()));
        assert_eq!(
            err.to_string(),
            "Signer mismatch: expected 0x123, got 0x456."
        );
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/signer-mismatch"
        );
        assert_eq!(problem.title, "Signer Mismatch");
        assert_eq!(problem.status, 402);

        let err = MppError::SignerMismatch(None);
        assert_eq!(
            err.to_string(),
            "Signer is not authorized for this channel."
        );
    }

    #[test]
    fn test_amount_exceeds_deposit_problem_details() {
        let err = MppError::AmountExceedsDeposit(Some("voucher exceeds deposit".to_string()));
        assert_eq!(
            err.to_string(),
            "Amount exceeds deposit: voucher exceeds deposit."
        );
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/amount-exceeds-deposit"
        );
        assert_eq!(problem.title, "Amount Exceeds Deposit");
        assert_eq!(problem.status, 402);

        let err = MppError::AmountExceedsDeposit(None);
        assert_eq!(err.to_string(), "Voucher amount exceeds channel deposit.");
    }

    #[test]
    fn test_delta_too_small_problem_details() {
        let err = MppError::DeltaTooSmall(Some("increase below minimum".to_string()));
        assert_eq!(err.to_string(), "Delta too small: increase below minimum.");
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/delta-too-small"
        );
        assert_eq!(problem.title, "Delta Too Small");
        assert_eq!(problem.status, 402);

        let err = MppError::DeltaTooSmall(None);
        assert_eq!(
            err.to_string(),
            "Amount increase below minimum voucher delta."
        );
    }

    #[test]
    fn test_non_payment_error_problem_details() {
        let err = MppError::Http("connection refused".to_string());
        assert!(!err.is_payment_problem());
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/internal-payment-error"
        );
        assert_eq!(problem.title, "Internal Payment Error");
        assert_eq!(problem.status, 500);
    }

    #[test]
    fn test_internal_problem_detail_hides_error_text() {
        let message = "error sending request for url (https://rpc.example/v2/SECRETKEY)";
        for err in [
            MppError::Http(message.to_string()),
            MppError::Internal(message.to_string()),
        ] {
            assert!(err.to_string().contains(message));
            let problem = err.to_problem_details(Some("challenge-id"));
            assert_eq!(problem.detail, "An internal payment error occurred.");
            assert_eq!(problem.challenge_id.as_deref(), Some("challenge-id"));
        }
    }

    #[test]
    fn test_channel_not_found_problem_details() {
        let err = MppError::ChannelNotFound(Some("no such channel".to_string()));
        assert_eq!(err.to_string(), "Channel not found: no such channel.");
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/channel-not-found"
        );
        assert_eq!(problem.title, "Channel Not Found");
        assert_eq!(problem.status, 410);

        let err = MppError::ChannelNotFound(None);
        assert_eq!(err.to_string(), "No channel with this ID exists.");
    }

    #[test]
    fn test_channel_closed_problem_details() {
        let err = MppError::ChannelClosed(Some("channel is finalized on-chain".to_string()));
        assert_eq!(
            err.to_string(),
            "Channel closed: channel is finalized on-chain."
        );
        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/session/channel-finalized"
        );
        assert_eq!(problem.title, "Channel Finalized");
        assert_eq!(problem.status, 410);

        let err = MppError::ChannelClosed(None);
        assert_eq!(err.to_string(), "Channel is closed.");
    }

    #[test]
    fn test_invalid_payload_error() {
        let err = MppError::invalid_payload_default();
        assert_eq!(err.to_string(), "Credential payload is invalid.");

        let err = MppError::invalid_payload("missing signature field");
        assert_eq!(
            err.to_string(),
            "Credential payload is invalid: missing signature field."
        );

        let problem = err.to_problem_details(None);
        assert_eq!(
            problem.problem_type,
            "https://paymentauth.org/problems/invalid-payload"
        );
        assert_eq!(problem.title, "Invalid Payload");
    }

    // --- Tempo error wrapping ---

    #[cfg(all(feature = "client", feature = "tempo"))]
    #[test]
    fn test_tempo_error_wraps_through_from() {
        use crate::client::tempo::TempoClientError;

        let tempo_err = TempoClientError::AccessKeyNotProvisioned;
        let mpp_err: MppError = tempo_err.into();
        assert!(matches!(mpp_err, MppError::Tempo(_)));
        assert_eq!(mpp_err.to_string(), "Access key not provisioned on wallet");
    }

    #[test]
    fn retry_after_rounds_up_and_stays_out_of_problem_details() {
        use std::time::Duration;

        let plain = MppError::verification_failed("settlement pending");
        assert_eq!(plain.retry_after(), None);
        assert_eq!(plain.to_problem_details(None).retry_after, None);

        let error = MppError::verification_failed("settlement pending")
            .with_retry_after(Duration::from_secs(5));
        assert_eq!(error.retry_after(), Some(5));
        // Retry-After carries whole, non-negative seconds.
        let rounded = MppError::verification_failed("settlement pending")
            .with_retry_after(Duration::from_millis(1200));
        assert_eq!(rounded.retry_after(), Some(2));
        assert_eq!(
            MppError::verification_failed_default()
                .with_retry_after(Duration::ZERO)
                .retry_after(),
            Some(0)
        );
        // Setting it again replaces the delay instead of nesting.
        let replaced = error.with_retry_after(Duration::from_secs(1));
        assert_eq!(replaced.retry_after(), Some(1));
        assert!(matches!(
            &replaced,
            MppError::RetryAfter { error, .. } if matches!(**error, MppError::VerificationFailed(_))
        ));

        // Clients see the same error and problem details, without a member.
        assert_eq!(replaced.to_string(), plain.to_string());
        assert_eq!(replaced.problem_type_suffix(), Some("verification-failed"));
        assert_eq!(
            replaced.credential_error(),
            Some(CredentialError::VerificationFailed(Some(
                "settlement pending".into()
            )))
        );
        let problem = replaced.to_problem_details(Some("id"));
        assert_eq!(problem.retry_after, Some(1));
        assert_eq!(
            serde_json::to_value(&problem).unwrap(),
            serde_json::to_value(plain.to_problem_details(Some("id"))).unwrap()
        );

        let internal =
            MppError::Internal("rpc unavailable".into()).with_retry_after(Duration::from_secs(30));
        let problem = internal.to_problem_details(None);
        assert_eq!(problem.status, 500);
        assert_eq!(problem.retry_after, Some(30));
        assert_eq!(problem.detail, INTERNAL_PROBLEM_DETAIL);
    }
}
