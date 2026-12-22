//! Header parsing and formatting functions for Web Payment Auth.
//!
//! This module provides functions to parse and format the HTTP headers used
//! in the Web Payment Auth protocol:
//!
//! - `WWW-Authenticate: Payment ...` - Challenge from server
//! - `Authorization: Payment ...` - Credential from client  
//! - `Payment-Receipt: ...` - Receipt from server
//!
//! The parser is implemented without regex for minimal dependencies.

use super::auth_params::{escape_quoted_description, escape_quoted_value, is_token, Tokenizer};
use super::challenge::PaymentChallenge;
use super::credential::PaymentCredential;
use super::receipt::Receipt;
use super::types::{base64url_decode, base64url_encode, Base64UrlJson, IntentName, MethodName};
use crate::error::{MppError, Result};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// Maximum length for base64url-encoded tokens to prevent memory exhaustion DoS.
const MAX_TOKEN_LEN: usize = 16 * 1024;

/// Maximum length of a raw Authorization value, matching mppx.
///
/// A credential echoes its challenge, whose `request` alone may reach
/// [`MAX_TOKEN_LEN`], so credentials need room to expand during JSON and
/// base64url encoding.
pub(crate) const MAX_AUTHORIZATION_LEN: usize = 64 * 1024;

/// Most `Authorization` and `Payment-Authorization` field values one request
/// may carry when selecting its Payment credential.
const MAX_AUTHORIZATION_VALUES: usize = 32;

/// Most bytes of those field values tokenized, in all, when selecting the
/// Payment credential: room for one value at the limit beside another.
const MAX_SCANNED_AUTHORIZATION_LEN: usize = 2 * MAX_AUTHORIZATION_LEN;

/// The reason of the `bad-request` error for a request whose credential
/// fields exceed [`MAX_AUTHORIZATION_VALUES`] or
/// [`MAX_SCANNED_AUTHORIZATION_LEN`].
const TOO_MANY_AUTHORIZATION_VALUES_REASON: &str =
    "too many Authorization or Payment-Authorization field values";

/// Macro to extract a required parameter from the params map.
macro_rules! require_param {
    ($params:expr, $key:literal) => {
        $params.get($key).ok_or_else(|| {
            MppError::invalid_challenge_reason(format!("Missing '{}' field", $key))
        })?
    };
}

/// Extract the `Payment` scheme from an Authorization header that may contain
/// multiple comma-separated schemes (per RFC 9110).
///
/// Returns the `Payment ...` scheme string, or `None` if not found.
/// This matches the TypeScript SDK's `Credential.extractPaymentScheme`,
/// except that text inside a quoted-string of another scheme is not searched.
///
/// Headers longer than 64 KiB are rejected before tokenizing.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::extract_payment_scheme;
///
/// // Single Payment scheme
/// assert!(extract_payment_scheme("Payment eyJhYmMi...").is_some());
///
/// // Mixed schemes (comma-separated per RFC 9110)
/// let header = "Bearer token123, Payment eyJhYmMi...";
/// let payment = extract_payment_scheme(header).unwrap();
/// assert!(payment.starts_with("Payment "));
///
/// // No Payment scheme
/// assert!(extract_payment_scheme("Bearer token123").is_none());
/// ```
pub fn extract_payment_scheme(header: &str) -> Option<&str> {
    if header.len() > MAX_AUTHORIZATION_LEN {
        return None;
    }
    let mut tokens = Tokenizer::new(header);
    while let Some(Ok(token)) = tokens.next() {
        if token.is_payment_scheme() {
            if let Some(credentials) = tokens.credentials() {
                return Some(credentials);
            }
        }
    }
    None
}

/// Pick the Payment credential a request carries, following steps 1 and 2 of
/// the core spec's credential processing.
///
/// Counts Payment credentials across every `Authorization` and
/// `Payment-Authorization` field line and within comma-separated values:
/// more than one is a `bad-request` error, answered with 400 and no
/// challenge. Otherwise returns the credential (its `Payment <token>`
/// fragment, to pass to [`parse_authorization`]) when it is in `selected`,
/// the field the challenge selects. A credential in the other field, or a
/// bare `Payment` with no token, counts as absent.
///
/// A value longer than 64 KiB is not tokenized and carries no credential, as
/// [`extract_payment_scheme`] treats it. Scanning stops at the second
/// credential, and a request with more than 32 values, or more than 128 KiB
/// of values to tokenize, is also a `bad-request` error.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::select_payment_credential;
///
/// let found = select_payment_credential(["Payment abc"], [], "Authorization").unwrap();
/// assert_eq!(found, Some("Payment abc"));
///
/// // A credential in a field the challenge didn't select is ignored.
/// let found = select_payment_credential([], ["Payment abc"], "Authorization").unwrap();
/// assert_eq!(found, None);
///
/// // Two credentials are refused.
/// assert!(select_payment_credential(["Payment a, Payment b"], [], "Authorization").is_err());
/// ```
pub fn select_payment_credential<'a>(
    authorization: impl IntoIterator<Item = &'a str>,
    payment_authorization: impl IntoIterator<Item = &'a str>,
    selected: &str,
) -> Result<Option<&'a str>> {
    let too_many = || MppError::bad_request(TOO_MANY_AUTHORIZATION_VALUES_REASON);
    let fields = authorization
        .into_iter()
        .map(|value| (false, value))
        .chain(payment_authorization.into_iter().map(|value| (true, value)));
    let mut scanned = 0usize;
    // The credential found so far, and whether it is in Payment-Authorization.
    let mut found: Option<(bool, &'a str)> = None;
    for (count, (in_payment_authorization, value)) in fields.enumerate() {
        if count >= MAX_AUTHORIZATION_VALUES {
            return Err(too_many());
        }
        if value.len() > MAX_AUTHORIZATION_LEN {
            continue;
        }
        scanned += value.len();
        if scanned > MAX_SCANNED_AUTHORIZATION_LEN {
            return Err(too_many());
        }
        let mut tokens = Tokenizer::new(value);
        while let Some(token) = tokens.next() {
            match token {
                Ok(token) if token.is_payment_scheme() => {
                    let Some(credential) = tokens.credentials() else {
                        continue;
                    };
                    if found.is_some() {
                        return Err(MppError::bad_request(
                            crate::error::MULTIPLE_CREDENTIALS_REASON,
                        ));
                    }
                    found = Some((in_payment_authorization, credential));
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    let want_payment_authorization = selected.eq_ignore_ascii_case(PAYMENT_AUTHORIZATION_HEADER);
    Ok(found
        .filter(|(in_payment_authorization, _)| {
            *in_payment_authorization == want_payment_authorization
        })
        .map(|(_, credential)| credential))
}

/// Header name for payment challenges (from server)
pub const WWW_AUTHENTICATE_HEADER: &str = "www-authenticate";

/// Header name for payment credentials (from client)
pub const AUTHORIZATION_HEADER: &str = "authorization";

/// Alternate header name for payment credentials when `Authorization` is
/// reserved for ordinary application authentication.
pub const PAYMENT_AUTHORIZATION_HEADER: &str = "Payment-Authorization";

/// Header name for payment receipts (from server)
pub const PAYMENT_RECEIPT_HEADER: &str = "payment-receipt";

/// Scheme identifier for the Payment authentication scheme
pub const PAYMENT_SCHEME: &str = "Payment";

/// Merge a `private` directive into an existing `Cache-Control` value.
///
/// Receipt responses MUST be `Cache-Control: private` (draft-httpauth-payment-00
/// §11.10). Empty/none → `"private"`; already-private → unchanged; otherwise
/// `, private` is appended, preserving other directives. Mirrors mppx.
pub fn with_private_cache_control(value: Option<&str>) -> String {
    match value {
        Some(v) if !v.trim().is_empty() => {
            let has_private = v
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("private"));
            if has_private {
                v.to_string()
            } else {
                format!("{v}, private")
            }
        }
        _ => "private".to_string(),
    }
}

/// Validate an ISO 8601 datetime's shape, as mppx's `datetime()` schema does:
/// `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$`.
///
/// Like mppx, this checks the form only, not the calendar, so a value such as
/// `2025-02-30T12:00:00Z` parses. Expiry checks still parse the value and
/// treat one they cannot read as expired.
pub(crate) fn is_iso8601_timestamp(s: &str) -> bool {
    fn digits(bytes: &[u8]) -> bool {
        !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
    }

    let bytes = s.as_bytes();
    if bytes.len() < 20
        || !digits(&bytes[0..4])
        || bytes[4] != b'-'
        || !digits(&bytes[5..7])
        || bytes[7] != b'-'
        || !digits(&bytes[8..10])
        || bytes[10] != b'T'
        || !digits(&bytes[11..13])
        || bytes[13] != b':'
        || !digits(&bytes[14..16])
        || bytes[16] != b':'
        || !digits(&bytes[17..19])
    {
        return false;
    }

    let rest = &bytes[19..];
    let offset = if rest.ends_with(b"Z") {
        rest.len() - 1
    } else if rest.len() >= 6 {
        let tz = &rest[rest.len() - 6..];
        if !matches!(tz[0], b'+' | b'-')
            || !digits(&tz[1..3])
            || tz[3] != b':'
            || !digits(&tz[4..6])
        {
            return false;
        }
        rest.len() - 6
    } else {
        return false;
    };

    match &rest[..offset] {
        [] => true,
        [b'.', fraction @ ..] => digits(fraction),
        _ => false,
    }
}

/// Validate digest format: `sha-256=` followed by the base64 hash, either bare
/// (as mppx emits it) or as an RFC 9530 byte sequence (`:<base64>:`).
fn is_valid_digest_format(d: &str) -> bool {
    let Some(value) = d.strip_prefix("sha-256=") else {
        return false;
    };
    let value = value
        .strip_prefix(':')
        .and_then(|value| value.strip_suffix(':'))
        .unwrap_or(value);
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
        })
}

/// Validate an intent name. Like mppx, any custom intent is accepted (such as
/// "payment plan"), except an empty one or one containing the "|" that
/// separates the fields the challenge id binds.
fn is_valid_intent_name(value: &str) -> bool {
    !value.is_empty() && !value.contains('|')
}

/// Validate the method identifier grammar: `payment-method-id = 1*LOWERALPHA`.
fn is_valid_method_name(value: &str) -> bool {
    super::types::is_valid_method_id(value)
}

/// Validate that a header `request` is unpadded base64url, as mppx requires.
///
/// Only the `WWW-Authenticate` form is strict: credential echoes and JSON
/// (MCP) Challenges still accept padding, as in mppx.
fn validate_header_request(request_b64: &str) -> Result<()> {
    if is_base64url_nopad(request_b64) {
        Ok(())
    } else {
        Err(MppError::invalid_challenge_reason(
            "Invalid request encoding: expected unpadded base64url",
        ))
    }
}

/// Validate that a `request` parameter is a base64url-encoded JSON object.
fn validate_request(request_b64: &str) -> Result<()> {
    let request_bytes = base64url_decode(request_b64)?;
    // Validate that the decoded bytes are a JSON object (matches TS SDK behavior)
    serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&request_bytes).map_err(
        |e| MppError::invalid_challenge_reason(format!("Invalid JSON in request field: {}", e)),
    )?;
    Ok(())
}

/// Validate the wire form of a challenge's `id` and of the fields the id binds.
///
/// The id is an HMAC over the bound fields joined with `|`, so none of them
/// may contain one. This is the single validator for challenges parsed from
/// `WWW-Authenticate`, deserialized from JSON, and echoed in a credential.
pub(super) fn validate_challenge_fields(
    id: &str,
    intent: &str,
    request: &str,
    expires: Option<&str>,
    digest: Option<&str>,
    opaque: Option<&str>,
) -> Result<()> {
    if id.is_empty() {
        return Err(MppError::invalid_challenge_reason(
            "Empty 'id' parameter".to_string(),
        ));
    }
    if !is_valid_intent_name(intent) {
        return Err(MppError::invalid_challenge_reason(format!(
            "Invalid intent: \"{}\".",
            intent
        )));
    }
    validate_request(request)?;
    if digest.is_some_and(|digest| !is_valid_digest_format(digest)) {
        return Err(MppError::invalid_challenge_reason("Invalid digest format"));
    }
    if expires.is_some_and(|expires| !is_iso8601_timestamp(expires)) {
        return Err(MppError::invalid_challenge_reason(
            "Invalid expires timestamp",
        ));
    }
    if opaque.is_some_and(|opaque| base64url_decode(opaque).is_err()) {
        return Err(MppError::invalid_challenge_reason(
            "Invalid opaque: expected base64url",
        ));
    }
    Ok(())
}

/// Parse a single WWW-Authenticate header into a PaymentChallenge.
///
/// Format: `Payment id="<id>", realm="<realm>", method="<method>", intent="<intent>", request="<base64url-json>"`
///
/// Parsing is case-insensitive for the scheme name per RFC 7235.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::parse_www_authenticate;
///
/// let header = r#"Payment id="abc123", realm="api", method="tempo", intent="charge", request="eyJhbW91bnQiOiIxMDAwMCJ9""#;
/// let challenge = parse_www_authenticate(header).unwrap();
/// assert_eq!(challenge.id, "abc123");
/// ```
pub fn parse_www_authenticate(header: &str) -> Result<PaymentChallenge> {
    // Like mppx's `Challenge.deserialize`, read the first Payment challenge,
    // skipping challenges of other schemes before it (`Basic realm="x", Payment ...`).
    // Its auth-params end at the next scheme (`Payment ..., Bearer realm="y"`).
    let mut tokens = Tokenizer::challenges(header);
    while let Some(Ok(token)) = tokens.next() {
        if token.is_payment_scheme() {
            check_scheme_separator(tokens.rest())?;
            return read_challenge(&mut tokens);
        }
    }
    Err(MppError::invalid_challenge_reason(
        "Expected 'Payment' scheme".to_string(),
    ))
}

/// Checks the separator after a `Payment` challenge scheme, as mppx does:
/// `challenge = auth-scheme [ 1*SP ( token68 / #auth-param ) ]` (RFC 9110
/// §11.3), so a tab may not separate the scheme from its auth-params. A tab
/// after the spaces is OWS only before the comma of an empty list element.
fn check_scheme_separator(rest: &str) -> Result<()> {
    let invalid = || MppError::invalid_challenge_reason("Invalid Payment scheme separator");
    let after_spaces = rest.strip_prefix(' ').ok_or_else(invalid)?;
    let after_spaces = after_spaces.trim_start_matches(' ');
    if after_spaces.starts_with('\t')
        && !after_spaces
            .trim_start_matches([' ', '\t'])
            .starts_with(',')
    {
        return Err(invalid());
    }
    Ok(())
}

/// Whether `c` may appear in a quoted-string: RFC 9110 allows a horizontal
/// tab but no other control character (§5.6.4).
fn is_quoted_string_char(c: char) -> bool {
    !((c < ' ' && c != '\t') || c == '\x7f')
}

/// Reads the auth-params that follow a `Payment` scheme into a challenge.
fn read_challenge(tokens: &mut Tokenizer<'_>) -> Result<PaymentChallenge> {
    read_challenge_flagged(tokens).map(|(challenge, _)| challenge)
}

/// Like [`read_challenge`], and also whether a quoted value of an auth-param
/// the Challenge keeps, other than `description`, held a legacy `\uXXXX`
/// escape.
fn read_challenge_flagged(tokens: &mut Tokenizer<'_>) -> Result<(PaymentChallenge, bool)> {
    // Only OWS (SP and HTAB) may separate the scheme from the list comma
    // before it, as in mppx: CR, LF or FF there is malformed, not a hidden
    // boundary.
    let scheme_start = tokens.token_start();
    if tokens.non_ows_before(scheme_start) {
        return Err(MppError::invalid_challenge_reason(
            "Invalid Payment scheme separator",
        ));
    }
    let mut params = HashMap::new();
    let mut unicode_escape = false;
    while let Some((name, value)) = tokens.param()? {
        // auth-params = auth-param *( OWS "," OWS auth-param )
        if !params.is_empty() && !tokens.after_comma() {
            return Err(MppError::invalid_challenge_reason(
                "Expected ',' between auth-params",
            ));
        }
        // auth-param = token BWS "=" BWS ( token / quoted-string )
        if !is_token(name) {
            // The name is server-supplied and unbounded: leave it out.
            return Err(MppError::invalid_challenge_reason(
                "Invalid auth-param name: expected a token",
            ));
        }
        // Auth-param names are case-insensitive (RFC 9110 §11.2).
        let key = name.to_ascii_lowercase();
        // These are bound by the challenge id or echoed in the Credential;
        // `description` and unrecognized auth-params are neither.
        unicode_escape |= matches!(
            key.as_str(),
            "id" | "realm"
                | "method"
                | "intent"
                | "request"
                | "expires"
                | "digest"
                | "opaque"
                | "header"
        ) && tokens.read_unicode_escape();
        if key == "request" && value.len() > MAX_TOKEN_LEN {
            return Err(MppError::invalid_challenge_reason(format!(
                "Request parameter exceeds maximum length of {} bytes",
                MAX_TOKEN_LEN
            )));
        }
        if params.contains_key(&key) {
            return Err(MppError::invalid_challenge_reason(format!(
                "Duplicate parameter: {}",
                name
            )));
        }
        // Checked after the length and duplicate checks, which reject cheaply.
        // token = 1*tchar, so an empty unquoted value is rejected, as mppx does.
        if !tokens.quoted() && !is_token(&value) {
            return Err(MppError::invalid_challenge_reason(
                "Invalid auth-param value: expected a token or quoted-string",
            ));
        }
        if tokens.quoted() && !value.chars().all(is_quoted_string_char) {
            return Err(MppError::invalid_challenge_reason(
                "Invalid quoted-string value: control character",
            ));
        }
        params.insert(key, value.into_owned());
    }
    // auth-param whitespace is OWS (RFC 9110): SP and HTAB only, as in mppx.
    if tokens.non_ows_since(scheme_start) {
        return Err(MppError::invalid_challenge_reason(
            "Malformed auth-param: whitespace other than SP or HTAB",
        ));
    }
    // A value ends at OWS, then a comma or the end of the field, as in mppx:
    // text after a closing quote is not another auth-param or challenge.
    if !params.is_empty() && tokens.followed_without_comma() {
        return Err(MppError::invalid_challenge_reason(
            "Expected ',' after auth-param",
        ));
    }

    let id = require_param!(params, "id").clone();
    let realm = require_param!(params, "realm").clone();
    let method_raw = require_param!(params, "method").clone();
    if !is_valid_method_name(&method_raw) {
        return Err(MppError::invalid_challenge_reason(format!(
            "Invalid method: \"{}\". Must be lowercase letters a-z per spec.",
            method_raw
        )));
    }
    let method = MethodName::new(method_raw);
    let intent = IntentName::from_wire(require_param!(params, "intent"));
    let request_raw = require_param!(params, "request");
    validate_header_request(request_raw)?;
    let request = Base64UrlJson::from_raw(request_raw);
    let digest = params.get("digest").cloned();
    let expires = params.get("expires").cloned();
    let opaque = params.get("opaque").map(Base64UrlJson::from_raw);

    validate_challenge_fields(
        &id,
        intent.as_str(),
        request.raw(),
        expires.as_deref(),
        digest.as_deref(),
        opaque.as_ref().map(Base64UrlJson::raw),
    )?;

    let challenge = PaymentChallenge {
        id,
        realm,
        method,
        intent,
        request,
        expires,
        description: params.get("description").cloned(),
        digest,
        opaque,
        header: super::parse_advertised_credential_header(
            params.get("header").map(String::as_str),
        )?,
        legacy_unicode_escape: unicode_escape,
    };
    Ok((challenge, unicode_escape))
}

/// Parse all Payment challenges from one or more WWW-Authenticate header values.
///
/// Handles both:
/// - Multiple separate header values (one challenge each)
/// - A single header value containing multiple comma-separated Payment challenges
///   (per RFC 9110 §11.6.1)
///
/// Returns a Vec of Results - one for each Payment challenge found.
/// Non-Payment headers are skipped.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::parse_www_authenticate_all;
///
/// // Separate header values
/// let headers = vec![
///     "Bearer token",
///     "Payment id=\"abc\", realm=\"api\", method=\"tempo\", intent=\"charge\", request=\"e30\"",
///     "Payment id=\"def\", realm=\"api\", method=\"base\", intent=\"charge\", request=\"e30\"",
/// ];
/// let challenges = parse_www_authenticate_all(headers);
/// assert_eq!(challenges.len(), 2);
///
/// // Merged into a single header value
/// let merged = vec![
///     "Payment id=\"abc\", realm=\"api\", method=\"tempo\", intent=\"charge\", request=\"e30\", Payment id=\"def\", realm=\"api\", method=\"base\", intent=\"charge\", request=\"e30\"",
/// ];
/// let challenges = parse_www_authenticate_all(merged);
/// assert_eq!(challenges.len(), 2);
/// ```
///
/// ```
/// use mpp::protocol::core::parse_www_authenticate_all;
///
/// // Single header with multiple challenges
/// let header = concat!(
///     r#"Payment id="a", realm="api", method="tempo", intent="charge", request="e30", "#,
///     r#"Payment id="b", realm="api", method="stripe", intent="charge", request="e30""#,
/// );
/// let challenges = parse_www_authenticate_all(vec![header]);
/// assert_eq!(challenges.len(), 2);
/// ```
pub fn parse_www_authenticate_all<'a>(
    headers: impl IntoIterator<Item = &'a str>,
) -> Vec<Result<PaymentChallenge>> {
    headers.into_iter().flat_map(parse_challenges).collect()
}

/// Parse all Payment challenges from raw `WWW-Authenticate` field values.
///
/// Like [`parse_www_authenticate_all`], but takes the field values as the
/// bytes received on the wire and decodes them as ISO-8859-1 (RFC 9110 §5.5).
/// Servers that send Latin-1 text in a quoted-string as single raw bytes, as
/// mppx does, are not readable as ASCII or UTF-8.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::parse_www_authenticate_all_bytes;
///
/// let header: &[u8] =
///     b"Payment id=\"abc\", realm=\"caf\xe9\", method=\"tempo\", intent=\"charge\", request=\"e30\"";
/// let challenges = parse_www_authenticate_all_bytes([header]);
/// assert_eq!(challenges[0].as_ref().unwrap().realm, "caf\u{e9}");
/// ```
pub fn parse_www_authenticate_all_bytes<'a>(
    headers: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<Result<PaymentChallenge>> {
    headers
        .into_iter()
        .flat_map(|value| parse_challenges(&decode_latin1(value)))
        .collect()
}

/// Parse the Payment challenges of raw `WWW-Authenticate` field values for
/// paying one of them.
///
/// Like [`parse_www_authenticate_all_bytes`], except that a challenge with a
/// legacy `\uXXXX` escape in an auth-param it keeps, other than
/// `description`, is an error
/// (see [`MppError::is_legacy_unicode_escape`]). Servers that escaped
/// characters above U+00FF that way (mppx 0.8.18 to 0.21.1, pympp 0.15 to
/// 0.26, mpp-go 0.4 to 0.9.1) bound the decoded character in the challenge id,
/// while a quoted-pair reads `\u00e9` as `u00e9`. A Credential for such a
/// challenge would echo values the server rejects, after a pushed payment has
/// already moved funds, so clients skip it before paying.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::parse_payable_challenges;
///
/// let header: &[u8] =
///     br#"Payment id="abc", realm="caf\u00e9", method="tempo", intent="charge", request="e30""#;
/// let challenges = parse_payable_challenges([header]);
/// assert!(challenges[0].as_ref().unwrap_err().is_legacy_unicode_escape());
/// ```
pub fn parse_payable_challenges<'a>(
    headers: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<Result<PaymentChallenge>> {
    headers
        .into_iter()
        .flat_map(|value| parse_challenges_flagged(&decode_latin1(value)))
        .map(|result| match result? {
            (challenge, true) => Err(MppError::invalid_challenge(
                challenge.id,
                LEGACY_UNICODE_ESCAPE_REASON,
            )),
            (challenge, false) => Ok(challenge),
        })
        .collect()
}

/// Reason of the error [`parse_payable_challenges`] returns for a challenge
/// with a legacy `\uXXXX` escape in a bound auth-param.
pub(crate) const LEGACY_UNICODE_ESCAPE_REASON: &str = "Legacy unicode-escaped challenge: the server escaped a bound parameter as \\uXXXX; upgrade the server";

/// Parses every `Payment` challenge of one field value.
fn parse_challenges(header: &str) -> Vec<Result<PaymentChallenge>> {
    parse_challenges_flagged(header)
        .into_iter()
        .map(|result| result.map(|(challenge, _)| challenge))
        .collect()
}

/// Parses every `Payment` challenge of one field value, each with whether it
/// held a legacy `\uXXXX` escape in a bound auth-param.
fn parse_challenges_flagged(header: &str) -> Vec<Result<(PaymentChallenge, bool)>> {
    let mut tokens = Tokenizer::challenges(header);
    let mut challenges = Vec::new();
    while let Some(Ok(token)) = tokens.next() {
        if token.is_payment_scheme() {
            challenges.push(
                check_scheme_separator(tokens.rest())
                    .and_then(|()| read_challenge_flagged(&mut tokens)),
            );
        }
    }
    challenges
}

fn decode_latin1(value: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(value) {
        Ok(ascii) if ascii.is_ascii() => Cow::Borrowed(ascii),
        _ => Cow::Owned(value.iter().copied().map(char::from).collect()),
    }
}

/// Format a PaymentChallenge as a WWW-Authenticate header value.
///
/// Format: `Payment id="<id>", realm="<realm>", method="<method>", intent="<intent>", request="<base64url-json>"`
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::{PaymentChallenge, format_www_authenticate};
/// use mpp::protocol::core::types::Base64UrlJson;
///
/// let challenge = PaymentChallenge {
///     id: "abc123".to_string(),
///     realm: "api".to_string(),
///     method: "tempo".into(),
///     intent: "charge".into(),
///     request: Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap(),
///     expires: None,
///     description: None,
///     digest: None,
///     opaque: None,
///     header: None,
///     legacy_unicode_escape: false,
/// };
/// let header = format_www_authenticate(&challenge).unwrap();
/// assert!(header.starts_with("Payment id=\"abc123\""));
/// ```
///
/// # Errors
///
/// Returns an error for challenges that [`parse_www_authenticate`] would
/// reject: an empty `id`, an invalid method or intent name, a `request` that
/// is not an unpadded base64url-encoded JSON object, or a malformed `expires`, `digest`
/// or `opaque`. Quoted values containing CR or LF are rejected too.
pub fn format_www_authenticate(challenge: &PaymentChallenge) -> Result<String> {
    // A parsed legacy-escaped Challenge would be sent on with values its
    // issuer never bound into the ID.
    if challenge.legacy_unicode_escape {
        return Err(MppError::invalid_challenge(
            challenge.id.clone(),
            LEGACY_UNICODE_ESCAPE_REASON,
        ));
    }
    if !is_valid_method_name(challenge.method.as_str()) {
        return Err(MppError::invalid_challenge_reason(format!(
            "Invalid method: \"{}\". Must be lowercase letters a-z per spec.",
            challenge.method
        )));
    }
    validate_header_request(challenge.request.raw())?;
    validate_challenge_fields(
        &challenge.id,
        challenge.intent.as_str(),
        challenge.request.raw(),
        challenge.expires.as_deref(),
        challenge.digest.as_deref(),
        challenge.opaque.as_ref().map(Base64UrlJson::raw),
    )?;

    // Escape all quoted values to prevent header injection
    let mut parts = vec![
        format!("id=\"{}\"", escape_quoted_value(&challenge.id)?),
        format!("realm=\"{}\"", escape_quoted_value(&challenge.realm)?),
        format!(
            "method=\"{}\"",
            escape_quoted_value(challenge.method.as_str())?
        ),
        format!(
            "intent=\"{}\"",
            escape_quoted_value(challenge.intent.as_str())?
        ),
        format!(
            "request=\"{}\"",
            escape_quoted_value(challenge.request.raw())?
        ),
    ];

    if let Some(ref expires) = challenge.expires {
        parts.push(format!("expires=\"{}\"", escape_quoted_value(expires)?));
    }

    if let Some(ref description) = challenge.description {
        parts.push(format!(
            "description=\"{}\"",
            escape_quoted_description(description)?
        ));
    }

    if let Some(ref digest) = challenge.digest {
        parts.push(format!("digest=\"{}\"", escape_quoted_value(digest)?));
    }

    if let Some(header) = super::binding::local_credential_header(challenge.header.as_deref())? {
        parts.push(format!("header=\"{}\"", escape_quoted_value(&header)?));
    }

    if let Some(ref opaque) = challenge.opaque {
        parts.push(format!("opaque=\"{}\"", escape_quoted_value(opaque.raw())?));
    }

    Ok(format!("Payment {}", parts.join(", ")))
}

/// Format multiple challenges as WWW-Authenticate header values.
///
/// Per spec, servers can send multiple headers with different payment options.
///
/// # Examples
///
/// ```
/// use mpp::protocol::core::{PaymentChallenge, format_www_authenticate_many};
/// use mpp::protocol::core::types::Base64UrlJson;
///
/// let challenge = PaymentChallenge {
///     id: "abc123".to_string(),
///     realm: "api".to_string(),
///     method: "tempo".into(),
///     intent: "charge".into(),
///     request: Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap(),
///     expires: None,
///     description: None,
///     digest: None,
///     opaque: None,
///     header: None,
///     legacy_unicode_escape: false,
/// };
/// let headers = format_www_authenticate_many(&[challenge]).unwrap();
/// assert_eq!(headers.len(), 1);
/// ```
pub fn format_www_authenticate_many(challenges: &[PaymentChallenge]) -> Result<Vec<String>> {
    challenges.iter().map(format_www_authenticate).collect()
}

/// Whether `value` uses only the unpadded base64url alphabet
/// (`A-Z a-z 0-9 - _`), as the spec's `base64url-nopad` requires.
fn is_base64url_nopad(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Claim the warning before calling application code. A subscriber that re-enters
/// the parser or unwinds must not block later requests.
fn warn_legacy_once(warned: &AtomicBool, message: &'static str) {
    if warned.swap(true, Ordering::Relaxed) {
        return;
    }
    #[cfg(feature = "server")]
    tracing::warn!("mpp: {message}");
    #[cfg(not(feature = "server"))]
    let _ = message;
}

/// Parse a Payment credential into a PaymentCredential.
///
/// Format: `Payment 1*SP <base64url-nopad-json>`, and nothing else, as
/// mppx's `Credential.deserialize` reads it: the scheme is case-insensitive,
/// but a tab after it, `=` padding and the standard base64 alphabet (`+`, `/`)
/// are rejected. To read the credential from an `Authorization` field value
/// that may list other schemes too, pass it through [`extract_payment_scheme`]
/// first. The SDK's servers keep accepting those legacy encodings from older
/// clients, with a one-time warning.
///
/// Headers longer than 64 KiB are rejected before decoding.
pub fn parse_authorization(header: &str) -> Result<PaymentCredential> {
    parse_credential(header, false)
}

/// Read a Credential already attached to a request or received by a server: like
/// [`parse_authorization`], but also accepting the legacy encodings older
/// clients send (a tab after the scheme, padding, the standard base64
/// alphabet), with a one-time warning, as mppx's `deserializeReceived` does.
#[cfg(any(feature = "client", feature = "server", test))]
pub(crate) fn parse_received_authorization(header: &str) -> Result<PaymentCredential> {
    parse_credential(header, true)
}

fn parse_credential(header: &str, allow_legacy: bool) -> Result<PaymentCredential> {
    // Enforce size limit before tokenizing to prevent memory exhaustion DoS
    if header.len() > MAX_AUTHORIZATION_LEN {
        return Err(MppError::malformed_credential(format!(
            "Authorization header exceeds maximum length of {} bytes",
            MAX_AUTHORIZATION_LEN
        )));
    }

    // credentials = "Payment" 1*SP base64url-nopad, with optional
    // whitespace around the field value.
    let value = header.trim_matches([' ', '\t']);
    let rest = value
        .get(..PAYMENT_SCHEME.len())
        .filter(|scheme| scheme.eq_ignore_ascii_case(PAYMENT_SCHEME))
        .map(|_| &value[PAYMENT_SCHEME.len()..])
        .ok_or_else(|| MppError::malformed_credential("Expected 'Payment' scheme"))?;
    let token = rest.trim_start_matches([' ', '\t']);
    if token.len() == rest.len() || token.is_empty() {
        return Err(MppError::malformed_credential("Expected 'Payment' scheme"));
    }

    let legacy = rest[..rest.len() - token.len()].contains('\t') || !is_base64url_nopad(token);
    if legacy && !allow_legacy {
        return Err(MppError::malformed_credential(
            "Invalid credential encoding: expected 'Payment', spaces and unpadded base64url",
        ));
    }

    let decoded =
        base64url_decode(token).map_err(|_| MppError::malformed_credential("Invalid base64url"))?;
    let mut credential: PaymentCredential = serde_json::from_slice(&decoded)
        .map_err(|e| MppError::malformed_credential(format!("Invalid credential JSON: {}", e)))?;

    // The payload is a required JSON object, as mppx's
    // `Credential.deserialize` requires: arrays and scalars are rejected.
    if !credential.payload.is_object() {
        return Err(MppError::malformed_credential(
            "Invalid credential payload: expected a JSON object",
        ));
    }

    credential.challenge.header = super::parse_advertised_credential_header(
        credential.challenge.header.as_deref(),
    )
    .map_err(|_| {
        MppError::malformed_credential(
            "Unsupported credential header: must be Payment-Authorization",
        )
    })?;

    let echo = &credential.challenge;
    validate_challenge_fields(
        &echo.id,
        echo.intent.as_str(),
        echo.request.raw(),
        echo.expires.as_deref(),
        echo.digest.as_deref(),
        echo.opaque.as_ref().map(Base64UrlJson::raw),
    )
    .map_err(|error| match error {
        MppError::InvalidChallenge {
            reason: Some(reason),
            ..
        } => MppError::malformed_credential(reason),
        error => MppError::malformed_credential(error.to_string()),
    })?;

    if legacy {
        static LEGACY_CREDENTIAL: AtomicBool = AtomicBool::new(false);
        warn_legacy_once(
            &LEGACY_CREDENTIAL,
            "received a nonstandard Payment Credential; use spaces and unpadded base64url",
        );
    }

    Ok(credential)
}

/// Format a PaymentCredential as an Authorization header value.
///
/// Format: `Payment <base64url-json>`
pub fn format_authorization(credential: &PaymentCredential) -> Result<String> {
    let json = serde_json::to_string(credential)?;
    let encoded = base64url_encode(json.as_bytes());
    Ok(format!("Payment {}", encoded))
}

/// Parse a Payment-Receipt header into a Receipt.
///
/// Format: `<base64url-nopad-json>`, as mppx's `Receipt.deserialize` reads
/// it: `=` padding and the standard base64 alphabet (`+`, `/`) are rejected.
/// Use [`Receipt::from_response`](super::Receipt::from_response) to read
/// responses from legacy servers.
pub fn parse_receipt(header: &str) -> Result<Receipt> {
    parse_receipt_inner(header, false)
}

/// Parse a Payment-Receipt header like [`parse_receipt`], but also accept
/// the padding and standard base64 alphabet that legacy servers send, with a
/// one-time warning, as mppx's `Receipt.fromResponse` does.
pub(crate) fn parse_receipt_from_response(header: &str) -> Result<Receipt> {
    parse_receipt_inner(header, true)
}

fn parse_receipt_inner(header: &str, allow_legacy: bool) -> Result<Receipt> {
    // Like mppx, receipts have no size cap: method-specific extension fields
    // may be large.
    let token = header.trim();

    let legacy = !is_base64url_nopad(token);
    if legacy && !allow_legacy {
        return Err(MppError::InvalidReceipt(
            "Invalid receipt encoding: expected unpadded base64url".to_string(),
        ));
    }

    let decoded = base64url_decode(token)?;
    let receipt: Receipt = serde_json::from_slice(&decoded)
        .map_err(|e| MppError::InvalidReceipt(format!("Invalid receipt JSON: {}", e)))?;

    if !is_iso8601_timestamp(&receipt.timestamp) {
        return Err(MppError::InvalidReceipt(
            "Invalid timestamp format: expected ISO 8601".to_string(),
        ));
    }

    if legacy {
        static LEGACY_RECEIPT: AtomicBool = AtomicBool::new(false);
        warn_legacy_once(
            &LEGACY_RECEIPT,
            "received a nonstandard Payment Receipt; use unpadded base64url",
        );
    }

    Ok(receipt)
}

/// Format a Receipt as a Payment-Receipt header value.
///
/// Format: `<base64url-json>`
pub fn format_receipt(receipt: &Receipt) -> Result<String> {
    let json = serde_json::to_string(receipt)?;
    Ok(base64url_encode(json.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::challenge::tests::test_challenge;
    use crate::protocol::core::types::{PayloadType, ReceiptStatus};
    use crate::protocol::core::PaymentPayload;

    #[cfg(feature = "server")]
    #[test]
    fn legacy_warning_survives_a_subscriber_panic() {
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        struct PanickingSubscriber;
        impl Subscriber for PanickingSubscriber {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, _: &Event<'_>) {
                panic!("subscriber failed")
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        let warned = AtomicBool::new(false);
        tracing::subscriber::with_default(PanickingSubscriber, || {
            assert!(std::panic::catch_unwind(|| warn_legacy_once(&warned, "legacy")).is_err());
            warn_legacy_once(&warned, "legacy");
        });
    }

    #[test]
    fn test_with_private_cache_control() {
        // No existing value → "private".
        assert_eq!(with_private_cache_control(None), "private");
        // Empty / whitespace-only existing value → "private".
        assert_eq!(with_private_cache_control(Some("")), "private");
        assert_eq!(with_private_cache_control(Some("   ")), "private");
        // Other directives preserved, `private` appended.
        assert_eq!(
            with_private_cache_control(Some("no-store")),
            "no-store, private"
        );
        assert_eq!(
            with_private_cache_control(Some("public, max-age=60")),
            "public, max-age=60, private"
        );
        // Already private → returned unchanged (no duplicate).
        assert_eq!(with_private_cache_control(Some("private")), "private");
        assert_eq!(
            with_private_cache_control(Some("private, max-age=0")),
            "private, max-age=0"
        );
        // Detection is case-insensitive and whitespace-tolerant.
        assert_eq!(with_private_cache_control(Some("  PRIVATE ")), "  PRIVATE ");
    }

    #[test]
    fn test_parse_www_authenticate() {
        let challenge = test_challenge();
        let header = format_www_authenticate(&challenge).unwrap();
        let parsed = parse_www_authenticate(&header).unwrap();

        assert_eq!(parsed.id, "abc123");
        assert_eq!(parsed.realm, "api");
        assert_eq!(parsed.method.as_str(), "tempo");
        assert_eq!(parsed.intent.as_str(), "charge");
        assert_eq!(parsed.expires, Some("2024-01-01T00:00:00Z".to_string()));

        // Verify request decodes correctly
        let request: serde_json::Value = parsed.request.decode_value().unwrap();
        assert_eq!(request["amount"], "10000");
    }

    #[test]
    fn test_parse_www_authenticate_rejects_invalid_expires_timestamp() {
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", expires="not-a-date""#;

        let err = parse_www_authenticate(header).unwrap_err();

        assert!(err.to_string().contains("Invalid expires timestamp"));
    }

    #[test]
    fn test_is_iso8601_timestamp_matches_mppx_shape() {
        for valid in [
            "2025-01-06T12:00:00Z",
            "2025-01-06T12:00:00.123Z",
            "2025-01-06T12:00:00+05:30",
            "2025-01-06T12:00:00.5-08:00",
            "2025-02-30T12:00:00Z",
            "2025-13-45T25:61:61Z",
        ] {
            assert!(is_iso8601_timestamp(valid), "{valid}");
        }
        for invalid in [
            "not-a-date",
            "2025-01-06",
            "2025-01-06T12:00:00",
            "2025-01-06t12:00:00Z",
            "2025-01-06 12:00:00Z",
            "2025-01-06T12:00:00z",
            "2025-01-06T12:00:00.Z",
            "2025-01-06T12:00Z",
            "2025-01-06T12:00:00+0530",
            "2025-01-06T12:00:00+05:30Z",
            "20250-01-06T12:00:00Z",
            "2025-01-06T12:00:00Z ",
            "２025-01-06T12:00:00Z",
        ] {
            assert!(!is_iso8601_timestamp(invalid), "{invalid}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_accepts_calendar_invalid_expires_like_mppx() {
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", expires="2025-02-30T12:00:00Z""#;

        let parsed = parse_www_authenticate(header).unwrap();

        assert_eq!(parsed.expires.as_deref(), Some("2025-02-30T12:00:00Z"));
        // An expiry that cannot be read as a date stays fail-closed.
        assert!(parsed.is_expired());
        assert!(parsed.expires_at().is_none());
    }

    #[test]
    fn test_parse_receipt_accepts_calendar_invalid_timestamp_like_mppx() {
        let json = r#"{"method":"tempo","reference":"0xabc","status":"success","timestamp":"2025-02-30T12:00:00Z"}"#;
        let wire = base64url_encode(json.as_bytes());

        let receipt = parse_receipt(&wire).unwrap();

        assert_eq!(receipt.timestamp, "2025-02-30T12:00:00Z");
    }

    #[test]
    fn test_parse_www_authenticate_case_insensitive() {
        let header =
            r#"payment id="test", realm="api", method="tempo", intent="charge", request="e30""#;
        let parsed = parse_www_authenticate(header).unwrap();
        assert_eq!(parsed.id, "test");

        let header2 =
            r#"PAYMENT id="test2", realm="api", method="tempo", intent="charge", request="e30""#;
        let parsed2 = parse_www_authenticate(header2).unwrap();
        assert_eq!(parsed2.id, "test2");
    }

    #[test]
    fn test_parse_www_authenticate_leading_whitespace() {
        let header =
            r#"  Payment id="test", realm="api", method="tempo", intent="charge", request="e30""#;
        let parsed = parse_www_authenticate(header).unwrap();
        assert_eq!(parsed.id, "test");
    }

    #[test]
    fn test_parse_www_authenticate_with_description() {
        let mut challenge = test_challenge();
        challenge.description = Some("Pay \"here\" now".to_string());
        let header = format_www_authenticate(&challenge).unwrap();

        assert!(header.contains("description=\"Pay \\\"here\\\" now\""));

        let parsed = parse_www_authenticate(&header).unwrap();
        assert_eq!(parsed.description, Some("Pay \"here\" now".to_string()));
    }

    #[test]
    fn test_parse_www_authenticate_rejects_unterminated_quoted_string() {
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", description="oops"#;

        let err = parse_www_authenticate(header).unwrap_err();
        assert!(err.to_string().contains("Unterminated quoted-string"));
    }

    #[test]
    fn test_parse_www_authenticate_rejects_control_characters_in_quoted_values() {
        for value in ["a\u{1}b", "a\nb", "a\u{7f}b", "a\\\u{1}b"] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", description="{value}""#
            );
            let err = parse_www_authenticate(&header).unwrap_err();
            assert!(
                err.to_string().contains("control character"),
                "{value:?}: {err}"
            );
        }

        let header = "Payment id=\"abc\", realm=\"api\", method=\"tempo\", intent=\"charge\", request=\"e30\", description=\"a\tb\"";
        assert_eq!(
            parse_www_authenticate(header)
                .unwrap()
                .description
                .as_deref(),
            Some("a\tb")
        );
    }

    #[test]
    fn test_parse_www_authenticate_checks_scheme_separator() {
        let params = r#"id="abc", realm="api", method="tempo", intent="charge", request="e30""#;
        for separator in ["\t", " \t", "  \t "] {
            let header = format!("Payment{separator}{params}");
            let err = parse_www_authenticate(&header).unwrap_err();
            assert!(
                err.to_string().contains("Invalid Payment scheme separator"),
                "{separator:?}: {err}"
            );
        }
        for separator in [" ", "   "] {
            let header = format!("Payment{separator}{params}");
            assert_eq!(
                parse_www_authenticate(&header).unwrap().id,
                "abc",
                "{separator:?}"
            );
        }
        let header = format!("Payment \t, {params}");
        assert_eq!(parse_www_authenticate(&header).unwrap().id, "abc");

        let tab = format!("Payment\t{params}");
        let space = format!("Payment {params}");
        let results = parse_www_authenticate_all([tab.as_str(), space.as_str()]);
        assert_eq!(results.len(), 2);
        assert!(results[0].is_err());
        assert_eq!(results[1].as_ref().unwrap().id, "abc");
    }

    #[test]
    fn test_parse_www_authenticate_all() {
        let headers = vec![
            "Bearer token",
            r#"Payment id="a", realm="api", method="tempo", intent="charge", request="e30""#,
            "Basic xyz",
            r#"Payment id="b", realm="api", method="base", intent="charge", request="e30""#,
        ];

        let results = parse_www_authenticate_all(headers);
        assert_eq!(results.len(), 2);

        let first = results[0].as_ref().unwrap();
        assert_eq!(first.id, "a");

        let second = results[1].as_ref().unwrap();
        assert_eq!(second.id, "b");
    }

    #[test]
    fn test_parse_www_authenticate_all_merged() {
        // Two Payment schemes in a single comma-separated header value
        let merged = r#"Payment id="a", realm="api", method="tempo", intent="charge", request="e30", Payment id="b", realm="api", method="stripe", intent="charge", request="e30""#;
        let results = parse_www_authenticate_all(vec![merged]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].as_ref().unwrap().id, "a");
        assert_eq!(results[0].as_ref().unwrap().method.as_str(), "tempo");
        assert_eq!(results[1].as_ref().unwrap().id, "b");
        assert_eq!(results[1].as_ref().unwrap().method.as_str(), "stripe");
    }

    #[test]
    fn test_format_www_authenticate_many() {
        let c1 = test_challenge();
        let mut c2 = test_challenge();
        c2.id = "def456".to_string();
        c2.method = "base".into();

        let headers = format_www_authenticate_many(&[c1, c2]).unwrap();
        assert_eq!(headers.len(), 2);
        assert!(headers[0].contains("abc123"));
        assert!(headers[1].contains("def456"));
    }

    #[test]
    fn test_parse_authorization() {
        let challenge = test_challenge();
        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x123",
            PaymentPayload::transaction("0xabc"),
        );

        let header = format_authorization(&credential).unwrap();
        let parsed = parse_authorization(&header).unwrap();

        assert_eq!(parsed.challenge.id, "abc123");
        assert_eq!(
            parsed.source,
            Some("did:pkh:eip155:42431:0x123".to_string())
        );
        let charge_payload: PaymentPayload = parsed.charge_payload().unwrap();
        assert_eq!(charge_payload.signed_tx(), Some("0xabc"));
        assert_eq!(charge_payload.payload_type(), PayloadType::Transaction);
    }

    #[test]
    fn test_parse_receipt() {
        let receipt = Receipt {
            status: ReceiptStatus::Success,
            method: "tempo".into(),
            timestamp: "2024-01-01T00:00:00Z".to_string(),
            reference: "0xabc123".to_string(),
            external_id: None,
            subscription_id: None,
            funding_currency: None,
            extensions: serde_json::Map::new(),
        };

        let header = format_receipt(&receipt).unwrap();
        let parsed = parse_receipt(&header).unwrap();

        assert_eq!(parsed.status, ReceiptStatus::Success);
        assert_eq!(parsed.method.as_str(), "tempo");
        assert_eq!(parsed.reference, "0xabc123");
    }

    #[test]
    fn test_receipt_subscription_id_round_trip() {
        let receipt = Receipt {
            status: ReceiptStatus::Success,
            method: "tempo".into(),
            timestamp: "2024-01-01T00:00:00Z".to_string(),
            reference: "0xabc123".to_string(),
            external_id: None,
            subscription_id: Some("sub_123".to_string()),
            funding_currency: None,
            extensions: serde_json::Map::new(),
        };

        let header = format_receipt(&receipt).unwrap();
        let parsed = parse_receipt(&header).unwrap();

        assert_eq!(parsed.subscription_id.as_deref(), Some("sub_123"));
    }

    #[test]
    fn test_parse_receipt_preserves_foreign_subscription_id() {
        // A receipt produced by a non-Rust SDK (e.g. mppx) carrying subscriptionId
        // must survive parsing rather than being silently dropped.
        let json = r#"{"status":"success","method":"tempo","timestamp":"2024-01-01T00:00:00Z","reference":"0xabc123","subscriptionId":"sub_123"}"#;
        let header = base64url_encode(json.as_bytes());

        let parsed = parse_receipt(&header).unwrap();

        assert_eq!(parsed.subscription_id.as_deref(), Some("sub_123"));
    }

    #[test]
    fn test_receipt_preserves_method_extension_fields() {
        let json = r#"{"status":"success","method":"tempo","timestamp":"2024-01-01T00:00:00Z","reference":"0xabc123","originTxHash":"0xdef456"}"#;
        let parsed = parse_receipt(&base64url_encode(json.as_bytes())).unwrap();

        assert_eq!(parsed.extensions["originTxHash"], "0xdef456");

        let reparsed = parse_receipt(&format_receipt(&parsed).unwrap()).unwrap();
        assert_eq!(reparsed.extensions["originTxHash"], "0xdef456");
    }

    #[test]
    fn test_parse_invalid_scheme() {
        let result = parse_www_authenticate("Basic realm=\"test\"");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_missing_required_field() {
        let result = parse_www_authenticate("Payment id=\"abc\", realm=\"api\"");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_authorization_missing_payment_scheme() {
        let result = parse_authorization("Bearer abc123");
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_parse_authorization_invalid_base64url() {
        let result = parse_authorization("Payment !");
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_parse_authorization_invalid_json() {
        let token = base64url_encode(b"not valid json");
        let result = parse_authorization(&format!("Payment {}", token));
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_parse_authorization_missing_challenge_fields() {
        let json = r#"{"challenge":{"id":"abc"},"payload":{}}"#;
        let token = base64url_encode(json.as_bytes());
        let result = parse_authorization(&format!("Payment {}", token));
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_credential_roundtrip_with_optional_fields() {
        let mut challenge = test_challenge();
        challenge.expires = Some("2025-06-01T00:00:00Z".to_string());
        challenge.digest = Some("sha-256=abc123".to_string());

        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x123",
            PaymentPayload::transaction("0xabc"),
        );

        let header = format_authorization(&credential).unwrap();
        let parsed = parse_authorization(&header).unwrap();

        assert_eq!(
            parsed.challenge.expires,
            Some("2025-06-01T00:00:00Z".to_string())
        );
        assert_eq!(parsed.challenge.digest, Some("sha-256=abc123".to_string()));
    }

    #[test]
    fn test_credential_roundtrip_without_source() {
        let challenge = test_challenge();
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::transaction("0xabc"));

        let header = format_authorization(&credential).unwrap();
        let parsed = parse_authorization(&header).unwrap();

        assert!(parsed.source.is_none());
    }

    #[test]
    fn test_parse_authorization_rejects_null_source() {
        // mppx's Credential.deserialize takes an absent source or a string.
        let json = r#"{"challenge":{"id":"0","realm":"api.example.com","method":"a","intent":"a","request":"e30"},"payload":{},"source":null}"#;
        let header = format!("Payment {}", base64url_encode(json.as_bytes()));

        let error = parse_authorization(&header).unwrap_err();
        assert!(
            error.to_string().contains("Invalid credential JSON"),
            "{error}"
        );
        assert_eq!(
            header,
            "Payment eyJjaGFsbGVuZ2UiOnsiaWQiOiIwIiwicmVhbG0iOiJhcGkuZXhhbXBsZS5jb20iLCJtZXRob2QiOiJhIiwiaW50ZW50IjoiYSIsInJlcXVlc3QiOiJlMzAifSwicGF5bG9hZCI6e30sInNvdXJjZSI6bnVsbH0"
        );

        let without = json.replace(r#","source":null"#, "");
        let header = format!("Payment {}", base64url_encode(without.as_bytes()));
        assert!(parse_authorization(&header).unwrap().source.is_none());
    }

    #[test]
    fn test_parse_authorization_rejects_non_object_payload() {
        // mppx's Credential.deserialize requires a JSON object payload.
        let challenge =
            r#"{"id":"0","realm":"api.example.com","method":"a","intent":"a","request":"e30"}"#;
        for payload in ["[]", "[1]", "null", "1", "\"x\"", "true"] {
            let json = format!(r#"{{"challenge":{challenge},"payload":{payload}}}"#);
            let header = format!("Payment {}", base64url_encode(json.as_bytes()));
            let error = parse_authorization(&header).unwrap_err();
            assert!(
                error.to_string().contains("Invalid credential payload"),
                "{payload}: {error}"
            );
        }

        let json = format!(r#"{{"challenge":{challenge},"payload":{{}}}}"#);
        let header = format!("Payment {}", base64url_encode(json.as_bytes()));
        assert_eq!(
            parse_authorization(&header).unwrap().payload,
            serde_json::json!({})
        );
    }

    #[test]
    fn test_parse_authorization_rejects_null_echo_fields() {
        // mppx's Challenge schema takes these fields absent or as strings.
        for field in ["expires", "digest", "description", "opaque"] {
            let json = format!(
                r#"{{"challenge":{{"id":"0","realm":"api.example.com","method":"a","intent":"a","request":"e30","{field}":null}},"payload":{{}}}}"#
            );
            let header = format!("Payment {}", base64url_encode(json.as_bytes()));
            let error = parse_authorization(&header).unwrap_err();
            assert!(
                error.to_string().contains("Invalid credential JSON"),
                "{field}: {error}"
            );
        }

        let json = r#"{"challenge":{"id":"0","realm":"api.example.com","method":"a","intent":"a","request":"e30"},"payload":{}}"#;
        let header = format!("Payment {}", base64url_encode(json.as_bytes()));
        let echo = parse_authorization(&header).unwrap().challenge;
        assert!(echo.expires.is_none());
        assert!(echo.digest.is_none());
        assert!(echo.description.is_none());
        assert!(echo.opaque.is_none());
    }

    #[test]
    fn test_parse_receipt_invalid_status() {
        let json = r#"{"status":"failed","method":"tempo","timestamp":"2024-01-01T00:00:00Z","reference":"0xabc"}"#;
        let token = base64url_encode(json.as_bytes());
        let result = parse_receipt(&token);
        assert!(matches!(result, Err(MppError::InvalidReceipt(_))));
    }

    #[test]
    fn test_parse_authorization_invalid_digest_format() {
        let mut challenge = test_challenge();
        challenge.digest = Some("invalid-digest-format".to_string());

        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x123",
            PaymentPayload::transaction("0xabc"),
        );

        // Manually serialize with the invalid digest intact
        let json = serde_json::to_string(&credential).unwrap();
        let token = base64url_encode(json.as_bytes());
        let result = parse_authorization(&format!("Payment {}", token));
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_parse_authorization_rejects_non_sha256_digest() {
        let mut challenge = test_challenge();
        challenge.digest = Some("sha-512=abc123".to_string());

        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x123",
            PaymentPayload::transaction("0xabc"),
        );

        let json = serde_json::to_string(&credential).unwrap();
        let token = base64url_encode(json.as_bytes());
        let result = parse_authorization(&format!("Payment {}", token));
        assert!(matches!(result, Err(MppError::MalformedCredential(_))));
    }

    #[test]
    fn test_parse_www_authenticate_invalid_digest_format() {
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", digest="invalid-digest-format""#;
        let result = parse_www_authenticate(header);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_www_authenticate_rejects_non_sha256_digest() {
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", digest="sha-512=abc""#;
        let result = parse_www_authenticate(header);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_www_authenticate_invalid_request_json() {
        // "not json" base64url-encoded is "bm90IGpzb24"
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="bm90IGpzb24""#;
        let result = parse_www_authenticate(header);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_www_authenticate_rejects_oversized_request_parameter() {
        let oversized_request = "a".repeat(MAX_TOKEN_LEN + 1);
        let header = format!(
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="{}""#,
            oversized_request
        );

        let err = parse_www_authenticate(&header).unwrap_err();
        assert!(err.to_string().contains("Request parameter exceeds"));
    }

    #[test]
    fn test_parse_www_authenticate_accepts_request_parameter_at_the_limit() {
        let json = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_TOKEN_LEN / 4 * 3 - 8));
        let request = base64url_encode(json.as_bytes());
        assert_eq!(request.len(), MAX_TOKEN_LEN);

        for value in [format!("\"{request}\""), request.clone()] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request={value}"#
            );
            let challenge = parse_www_authenticate(&header).unwrap();
            assert_eq!(challenge.request.raw(), request);
        }
    }

    #[test]
    fn test_authorization_rejects_oversized_input_before_extraction() {
        for header in [
            format!("Bearer {}, Payment abc", "a".repeat(MAX_AUTHORIZATION_LEN)),
            "Basic a,".repeat(MAX_AUTHORIZATION_LEN),
            format!("{}Payment abc", " ".repeat(MAX_AUTHORIZATION_LEN)),
            format!("Payment {}", "a".repeat(MAX_AUTHORIZATION_LEN)),
        ] {
            assert!(extract_payment_scheme(&header).is_none());
            let err = parse_authorization(&header).unwrap_err();
            assert!(err.to_string().contains("exceeds maximum length"));
        }
    }

    #[test]
    fn test_oversized_field_values_carry_no_credential() {
        let oversized = format!("Bearer {}, Payment abc", "a".repeat(MAX_AUTHORIZATION_LEN));
        let found = select_payment_credential([oversized.as_str()], [], "Authorization").unwrap();
        assert_eq!(found, None);
        let found = select_payment_credential(
            [oversized.as_str()],
            ["Payment abc"],
            "Payment-Authorization",
        )
        .unwrap();
        assert_eq!(found, Some("Payment abc"));
    }

    #[test]
    fn test_credential_selection_bounds_the_values_it_scans() {
        // Up to the value limit, values without a credential are scanned.
        let bearers = vec!["Bearer token"; MAX_AUTHORIZATION_VALUES - 1];
        let found =
            select_payment_credential(bearers, ["Payment abc"], "Payment-Authorization").unwrap();
        assert_eq!(found, Some("Payment abc"));

        // One more value is refused, oversized ones included.
        let oversized = "a".repeat(MAX_AUTHORIZATION_LEN + 1);
        let mut values = vec!["Bearer token"; MAX_AUTHORIZATION_VALUES];
        values[0] = oversized.as_str();
        let err = select_payment_credential(values, ["Payment abc"], "Payment-Authorization")
            .unwrap_err();
        assert!(matches!(err, MppError::BadRequest(_)), "{err}");

        // Values under the per-value limit are refused once their total
        // exceeds what is tokenized in all.
        let large = format!("Bearer {}", "a".repeat(MAX_AUTHORIZATION_LEN - 7));
        assert_eq!(large.len(), MAX_AUTHORIZATION_LEN);
        let found =
            select_payment_credential([large.as_str(), large.as_str()], [], "Authorization")
                .unwrap();
        assert_eq!(found, None);
        let err = select_payment_credential(
            [large.as_str(), large.as_str()],
            ["Payment abc"],
            "Payment-Authorization",
        )
        .unwrap_err();
        assert!(matches!(err, MppError::BadRequest(_)), "{err}");
    }

    #[test]
    fn test_credential_selection_stops_at_the_second_credential() {
        // The second credential is refused before later values are read: the
        // values after it, which would exceed the limits, are never reached.
        let large = "a".repeat(MAX_AUTHORIZATION_LEN);
        let values = ["Payment a", "Payment b", large.as_str(), large.as_str()];
        let multiple = MppError::bad_request(crate::error::MULTIPLE_CREDENTIALS_REASON).to_string();
        let err = select_payment_credential(values, [], "Authorization").unwrap_err();
        assert_eq!(err.to_string(), multiple);
        // A credential in each field is two credentials too.
        let err =
            select_payment_credential(["Payment a"], ["Payment b"], "Authorization").unwrap_err();
        assert_eq!(err.to_string(), multiple);
        // A bare Payment carries no credential and does not count.
        let found =
            select_payment_credential(["Payment, Payment abc"], [], "Authorization").unwrap();
        assert_eq!(found, Some("Payment abc"));
        // A stray quote between two credentials does not hide the second:
        // credential lists read a quote as part of a word.
        let err = select_payment_credential([r#"Payment a, x"y, Payment b"#], [], "Authorization")
            .unwrap_err();
        assert_eq!(err.to_string(), multiple);
        assert_eq!(
            extract_payment_scheme(r#"Bearer "t, Payment abc"#),
            Some("Payment abc")
        );
    }

    #[test]
    fn test_authorization_accepts_credential_echoing_request_at_the_limit() {
        let mut challenge = test_challenge();
        challenge.request =
            Base64UrlJson::from_value(&serde_json::json!({ "data": "a".repeat(12277) })).unwrap();
        assert_eq!(challenge.request.raw().len(), MAX_TOKEN_LEN);
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::transaction("0xabc"));

        let header = format_authorization(&credential).unwrap();
        assert!(header.len() > MAX_TOKEN_LEN);
        assert_eq!(extract_payment_scheme(&header), Some(header.as_str()));
        let parsed = parse_authorization(&header).unwrap();
        assert_eq!(parsed.challenge.request.raw(), challenge.request.raw());
    }

    #[test]
    fn test_authorization_accepts_credential_at_the_limit() {
        let credential = PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        );
        let prefix = format_authorization(&credential).unwrap();
        let mut json =
            String::from_utf8(base64url_decode(&prefix["Payment ".len()..]).unwrap()).unwrap();
        let padded_len = (MAX_AUTHORIZATION_LEN - "Payment ".len()) / 4 * 3;
        json.push_str(&" ".repeat(padded_len - json.len()));
        let header = format!("Payment {}", base64url_encode(json.as_bytes()));
        assert_eq!(header.len(), MAX_AUTHORIZATION_LEN);

        assert_eq!(extract_payment_scheme(&header), Some(header.as_str()));
        let parsed = parse_authorization(&header).unwrap();
        assert_eq!(parsed.challenge.id, credential.challenge.id);
    }

    #[test]
    fn test_roundtrip_preserves_request() {
        let original_request = serde_json::json!({
            "amount": "5000",
            "currency": "0xabc",
            "nested": {"key": "value"}
        });
        let mut challenge = test_challenge();
        challenge.request = Base64UrlJson::from_value(&original_request).unwrap();

        let header = format_www_authenticate(&challenge).unwrap();
        let parsed = parse_www_authenticate(&header).unwrap();

        // The raw b64 should be preserved exactly
        assert_eq!(parsed.request.raw(), challenge.request.raw());

        // And should decode to the same value
        let decoded: serde_json::Value = parsed.request.decode_value().unwrap();
        assert_eq!(decoded, original_request);
    }

    #[test]
    fn test_extract_payment_scheme_single() {
        let header = "Payment eyJhYmMi";
        let result = extract_payment_scheme(header);
        assert!(result.is_some());
        assert!(result.unwrap().starts_with("Payment "));
    }

    #[test]
    fn test_extract_payment_scheme_mixed() {
        let header = "Bearer token123, Payment eyJhYmMi";
        let result = extract_payment_scheme(header);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), "Payment eyJhYmMi");
    }

    #[test]
    fn test_extract_payment_scheme_not_found() {
        assert!(extract_payment_scheme("Bearer token123").is_none());
        assert!(extract_payment_scheme("Basic abc123").is_none());
    }

    #[test]
    fn test_extract_payment_scheme_case_insensitive() {
        let header = "Bearer xxx, payment eyJhYmMi";
        let result = extract_payment_scheme(header);
        assert!(result.is_some());
    }

    #[test]
    fn test_extract_payment_scheme_accepts_tab() {
        assert_eq!(
            extract_payment_scheme("Bearer xxx, pAyMeNt\teyJhYmMi"),
            Some("pAyMeNt\teyJhYmMi")
        );
        assert!(extract_payment_scheme("PaymentX eyJhYmMi").is_none());
    }

    #[test]
    fn test_extract_payment_scheme_ignores_quoted_text() {
        assert_eq!(
            extract_payment_scheme(r#"Digest username="a, Payment b", Payment abc=="#),
            Some("Payment abc==")
        );
        assert!(extract_payment_scheme(r#"Digest username="a, Payment b""#).is_none());
    }

    #[test]
    fn test_extract_payment_scheme_requires_a_token() {
        assert!(extract_payment_scheme("Payment ").is_none());
        assert_eq!(
            extract_payment_scheme("Payment , Payment abc"),
            Some("Payment abc")
        );
    }

    #[test]
    fn test_parse_authorization_mixed_schemes() {
        let challenge = test_challenge();
        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x123",
            PaymentPayload::transaction("0xabc"),
        );
        let formatted = format_authorization(&credential).unwrap();

        // Prepend a Bearer scheme to simulate mixed Authorization
        let mixed = format!("Bearer some-token, {}", formatted);
        let parsed = parse_authorization(extract_payment_scheme(&mixed).unwrap()).unwrap();
        assert_eq!(parsed.challenge.id, "abc123");
    }

    #[test]
    fn test_parse_authorization_rejects_text_around_the_credential() {
        let formatted = format_authorization(&PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        ))
        .unwrap();
        let token = &formatted["Payment ".len()..];
        for accepted in [
            formatted.clone(),
            format!("payment {token}"),
            format!("Payment  {token}"),
            format!(" Payment {token} "),
        ] {
            assert!(parse_authorization(&accepted).is_ok(), "{accepted:?}");
        }
        // A tab after the scheme is a legacy encoding only servers accept.
        let tab = format!("Payment\t{token}");
        assert!(parse_authorization(&tab).is_err());
        assert!(parse_received_authorization(&tab).is_ok());
        for rejected in [
            format!("{formatted}, Basic realm=\"x\""),
            format!("Bearer abc, {formatted}"),
            format!(",{formatted}"),
            format!("Payment {token} x"),
            format!("Payment{token}"),
            "Payment ".to_string(),
            "Payment".to_string(),
        ] {
            assert!(parse_authorization(&rejected).is_err(), "{rejected:?}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_requires_commas_between_params() {
        for header in [
            r#"Payment id="0" method=a realm="" intent="a" request="e30""#,
            r#"Payment id=0 realm="\," method="a" intent="a" request=e30"#,
            r#"Payment id="0", realm="api" method="tempo", intent="charge", request="e30""#,
        ] {
            let error = parse_www_authenticate(header).unwrap_err().to_string();
            assert!(error.contains("Expected ','"), "{header}: {error}");
            let all = parse_www_authenticate_all([header]);
            let error = all[0].as_ref().unwrap_err().to_string();
            assert!(error.contains("Expected ','"), "{header}: {error}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_non_token_names_and_values() {
        for (header, reason) in [
            (
                r#"Payment id=\,", realm="api", method="tempo", intent="charge", request="e30""#,
                "Invalid auth-param value",
            ),
            (
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", d"escription="x""#,
                "Invalid auth-param name",
            ),
            (
                r#"Payment id=a:b, realm="api", method="tempo", intent="charge", request="e30""#,
                "Invalid auth-param value",
            ),
            (
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request=e30=e30"#,
                "Invalid auth-param value",
            ),
        ] {
            let error = parse_www_authenticate(header).unwrap_err().to_string();
            assert!(error.contains(reason), "{header}: {error}");
        }
        let header =
            "Payment id=a!#$%&'*+-.^_`|~9, realm=api, method=tempo, intent=charge, request=e30";
        assert_eq!(
            parse_www_authenticate(header).unwrap().id,
            "a!#$%&'*+-.^_`|~9"
        );
    }

    #[test]
    fn test_parse_www_authenticate_rejects_duplicate_params() {
        let header = r#"Payment id="a", realm="api", method="tempo", intent="charge", request="e30", id="b""#;
        let err = parse_www_authenticate(header).unwrap_err();
        assert!(err.to_string().contains("Duplicate parameter"));
    }

    #[test]
    fn test_parse_www_authenticate_accepts_mixed_case_param_names() {
        let header =
            r#"Payment ID="abc123", Realm="api", Method="tempo", Intent="charge", Request="e30""#;
        let challenge = parse_www_authenticate(header).unwrap();
        assert_eq!(challenge.id, "abc123");
        assert_eq!(challenge.realm, "api");
        assert_eq!(challenge.method.as_str(), "tempo");
        assert_eq!(challenge.intent.as_str(), "charge");
    }

    #[test]
    fn test_parse_www_authenticate_rejects_case_variant_duplicate_params() {
        let header = r#"Payment id="a", realm="api", method="tempo", intent="charge", request="e30", ID="b""#;
        let err = parse_www_authenticate(header).unwrap_err();
        assert!(err.to_string().contains("Duplicate parameter: ID"));
    }

    #[test]
    fn test_parse_www_authenticate_rejects_empty_id() {
        let header =
            r#"Payment id="", realm="api", method="tempo", intent="charge", request="e30""#;
        let err = parse_www_authenticate(header).unwrap_err();
        assert!(err.to_string().contains("Empty 'id'"));
    }

    #[test]
    fn test_parse_www_authenticate_accepts_canonical_method_names() {
        for method in ["tempo", "stripe", "evm", "a"] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="{method}", intent="charge", request="e30""#
            );
            let challenge = parse_www_authenticate(&header).unwrap();
            assert_eq!(challenge.method.as_str(), method);
        }
    }

    #[test]
    fn test_format_www_authenticate_rejects_non_lowercase_alpha_methods() {
        for method in ["x402", "tempo-v2", "a:b", "a_b"] {
            let mut challenge = test_challenge();
            challenge.method = MethodName::new(method);
            let err = format_www_authenticate(&challenge).unwrap_err();
            assert!(err.to_string().contains("Invalid method"), "{method}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_invalid_method_name_digit_prefix() {
        let header =
            r#"Payment id="abc", realm="api", method="1tempo", intent="charge", request="e30""#;
        let err = parse_www_authenticate(header).unwrap_err();
        assert!(err.to_string().contains("Invalid method"));
    }

    #[test]
    fn test_parse_www_authenticate_rejects_invalid_method_names() {
        for method in [
            "", "123", "-tempo", ":tempo", "_tempo", "*", "tempo!", "Tempo", "x402", "tempo2",
            "tempo-v2", "a:b", "a_b", "a1:b_2-c",
        ] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="{method}", intent="charge", request="e30""#
            );
            let err = parse_www_authenticate(&header).unwrap_err();
            assert!(err.to_string().contains("Invalid method"));
        }
    }

    #[test]
    fn test_parse_www_authenticate_reads_quoted_pairs() {
        // A quoted-pair (RFC 9110 §5.6.4) is the character after the
        // backslash: \uXXXX is the text uXXXX, not an escape.
        for (escaped, expected) in [
            (
                r"em dash \u2014 and coffee \u2615",
                "em dash u2014 and coffee u2615",
            ),
            (r"grinning \ud83d\ude00 face", "grinning ud83dude00 face"),
            ("café naïve", "café naïve"),
            (r"not an escape \\u2014", r"not an escape \u2014"),
            (r"short \u12 tail", "short u12 tail"),
            (r"ascii api\u0061", "ascii apiu0061"),
            (r"\a\b \é", "ab é"),
        ] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", description="{escaped}""#
            );
            let challenge = parse_www_authenticate(&header).unwrap();
            assert_eq!(
                challenge.description.as_deref(),
                Some(expected),
                "{escaped}"
            );
        }
    }

    #[test]
    fn test_parse_www_authenticate_reads_quoted_pairs_in_every_param() {
        let header = r#"Payment id="ch\_1", realm="merchant\u2014api.example.com", method="te\mpo", intent="char\ge", request="e\30", expires="2030-01-01T00:00:00\Z", digest="sha-256=:\a:", opaque="e\30""#;
        let challenge = parse_www_authenticate(header).unwrap();
        assert_eq!(challenge.id, "ch_1");
        assert_eq!(challenge.realm, "merchantu2014api.example.com");
        assert_eq!(challenge.method.as_str(), "tempo");
        assert_eq!(challenge.intent.as_str(), "charge");
        assert_eq!(challenge.request.raw(), "e30");
        assert_eq!(challenge.expires.as_deref(), Some("2030-01-01T00:00:00Z"));
        assert_eq!(challenge.digest.as_deref(), Some("sha-256=:a:"));
        assert_eq!(
            challenge.opaque.as_ref().map(Base64UrlJson::raw),
            Some("e30")
        );
    }

    #[test]
    fn test_parse_payable_challenges_refuses_legacy_unicode_escapes() {
        // Older servers wrote characters above U+00FF in bound auth-params as
        // \uXXXX. A quoted-pair still reads them as uXXXX, but a Credential
        // would echo values the challenge id does not bind.
        for (param, value) in [
            ("realm", r"caf\u00e9.example.com"),
            ("realm", r"merchant\u2014api.example.com"),
            ("realm", r"lower hex \u00E9 and \uabcd"),
            ("id", r"ch\u00e9"),
        ] {
            let header = test_header_with(param, value);
            let parsed = parse_www_authenticate(&header).unwrap();
            assert!(!format!("{parsed:?}").contains('\\'), "{param}={value}");
            let results = parse_payable_challenges([header.as_bytes()]);
            assert_eq!(results.len(), 1, "{param}={value}");
            let error = results[0].as_ref().unwrap_err();
            assert!(error.is_legacy_unicode_escape(), "{param}={value}: {error}");
            assert!(
                error
                    .to_string()
                    .contains("Legacy unicode-escaped challenge"),
                "{error}"
            );
        }
    }

    #[test]
    fn test_parsed_legacy_unicode_escape_is_refused_for_paying_and_sending() {
        // Code that parses the header itself still gets the quoted-pair
        // reading, flagged, and every Credential and header path refuses it.
        let legacy = parse_www_authenticate(&test_header_with("realm", r"caf\u00e9")).unwrap();
        assert_eq!(legacy.realm, "cafu00e9");
        assert!(legacy.legacy_unicode_escape);
        for error in [
            legacy.ensure_payable().unwrap_err(),
            legacy.validate_for_charge("tempo").unwrap_err(),
            format_www_authenticate(&legacy).unwrap_err(),
        ] {
            assert!(error.is_legacy_unicode_escape(), "{error}");
        }
        let all = parse_www_authenticate_all([test_header_with("id", r"ch\u00e9").as_str()]);
        assert!(all[0].as_ref().unwrap().legacy_unicode_escape);

        // Quoted-pairs that are not the legacy escape, an escape in
        // `description`, and Challenges read from JSON are not flagged.
        for (param, value) in [("realm", r"slash \\u00e9"), ("description", r"\u2014")] {
            let parsed = parse_www_authenticate(&test_header_with(param, value)).unwrap();
            assert!(!parsed.legacy_unicode_escape, "{param}={value}");
            parsed.ensure_payable().unwrap();
        }
        let json: PaymentChallenge =
            serde_json::from_value(serde_json::to_value(&legacy).unwrap()).unwrap();
        assert!(!json.legacy_unicode_escape);
        assert!(!serde_json::to_string(&legacy).unwrap().contains("legacy"));
    }

    #[test]
    fn test_parse_payable_challenges_reads_other_quoted_pairs() {
        for (param, value, expected) in [
            ("realm", r#"quote \" here"#, r#"quote " here"#),
            ("realm", r"slash \\ here", r"slash \ here"),
            ("realm", r"escaped slash \\u00e9", r"escaped slash \u00e9"),
            ("realm", r"short \u12 tail", "short u12 tail"),
            ("realm", r"not hex \u12g4", "not hex u12g4"),
            ("description", r"em dash \u2014", "api"),
            ("ext", r"unbound \u00e9", "api"),
        ] {
            let header = test_header_with(param, value);
            let results = parse_payable_challenges([header.as_bytes()]);
            let challenge = results[0]
                .as_ref()
                .unwrap_or_else(|error| panic!("{param}={value}: {error}"));
            assert_eq!(challenge.realm, expected, "{param}={value}");
        }
    }

    #[test]
    fn test_parse_payable_challenges_skips_only_the_escaped_offer() {
        let legacy = test_header_with("realm", r"caf\u00e9");
        let plain = test_header_with("realm", "api").replace(r#"id="abc""#, r#"id="plain""#);
        let results = parse_payable_challenges([format!("{legacy}, {plain}").as_bytes()]);
        assert_eq!(results.len(), 2);
        assert!(results[0].as_ref().unwrap_err().is_legacy_unicode_escape());
        assert_eq!(results[1].as_ref().unwrap().id, "plain");
        // Errors that are not about the escape keep their own reason.
        let broken = parse_payable_challenges([b"Payment id=\"x\"".as_slice()]);
        assert!(!broken[0].as_ref().unwrap_err().is_legacy_unicode_escape());
    }

    /// A challenge header whose `param` auth-param is the quoted `raw` text.
    fn test_header_with(param: &str, raw: &str) -> String {
        let mut params = vec![
            ("id", "abc"),
            ("realm", "api"),
            ("method", "tempo"),
            ("intent", "charge"),
            ("request", "e30"),
        ];
        match params.iter_mut().find(|(name, _)| *name == param) {
            Some(entry) => entry.1 = raw,
            None => params.push((param, raw)),
        }
        let params: Vec<_> = params
            .iter()
            .map(|(name, value)| format!(r#"{name}="{value}""#))
            .collect();
        format!("Payment {}", params.join(", "))
    }

    #[test]
    fn test_format_www_authenticate_escapes_description_as_utf16() {
        let mut challenge = test_challenge();
        challenge.description = Some("Payment \u{2014} coffee \u{2615} \u{1f600}".to_string());

        let header = format_www_authenticate(&challenge).unwrap();

        assert!(header.contains(r#"description="Payment \u2014 coffee \u2615 \ud83d\ude00""#));
        let parsed = parse_www_authenticate(&header).unwrap();
        assert_eq!(
            parsed.description.as_deref(),
            Some("Payment u2014 coffee u2615 ud83dude00")
        );
        assert_eq!(parsed.realm, challenge.realm);
        assert_eq!(parsed.method, challenge.method);
        assert_eq!(parsed.intent, challenge.intent);
    }

    #[test]
    fn test_format_www_authenticate_emits_valid_header_values() {
        for text in [
            "caf\u{e9} \u{a3}5",
            "\u{a0}\u{ff}",
            "tab\there",
            "1 \u{d7} Classmatic \u{2014} General Admission \u{1f39f}\u{fe0f}",
        ] {
            let mut challenge = test_challenge();
            challenge.description = Some(text.to_string());

            let header = format_www_authenticate(&challenge).unwrap();
            assert!(
                header
                    .bytes()
                    .all(|byte| byte == b'\t' || (0x20..=0x7e).contains(&byte)),
                "{header:?}"
            );
            let value = axum::http::HeaderValue::from_str(&header).unwrap();
            parse_www_authenticate(value.to_str().unwrap()).unwrap();
        }
    }

    #[test]
    fn test_format_www_authenticate_rejects_control_characters_in_description() {
        // An escape would change the text and a quoted-string can't carry
        // control characters, so the description refuses them like every
        // other parameter.
        for text in ["bell\u{7}", "\u{1f}", "\u{0}", "del\u{7f}", "c1\u{80}"] {
            let mut challenge = test_challenge();
            challenge.description = Some(text.to_string());

            let error = format_www_authenticate(&challenge).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("Header value contains a character outside printable ASCII"),
                "{text:?}: {error}"
            );
        }
    }

    #[test]
    fn test_format_www_authenticate_rejects_text_quoted_pairs_cannot_carry() {
        // Bound values must parse back unchanged, and a quoted-pair carries
        // only printable ASCII and HTAB.
        for text in [
            "caf\u{e9}",
            "bell\u{7}",
            "nul\u{0}",
            "del\u{7f}",
            "a\u{2014}b",
        ] {
            let mut challenge = test_challenge();
            challenge.realm = text.to_string();
            assert!(format_www_authenticate(&challenge).is_err(), "{text:?}");
        }

        let mut challenge = test_challenge();
        challenge.realm = "tab\there \"q\" \\ ~".to_string();
        let header = format_www_authenticate(&challenge).unwrap();
        assert_eq!(
            parse_www_authenticate(&header).unwrap().realm,
            challenge.realm
        );
    }

    #[test]
    fn test_format_www_authenticate_rejects_line_breaks() {
        for text in ["Line one\r\nLine two", "Line one\nLine two", "Line one\r"] {
            let mut challenge = test_challenge();
            challenge.description = Some(text.to_string());
            assert!(format_www_authenticate(&challenge).is_err(), "{text:?}");
        }
    }

    #[test]
    fn test_parse_receipt_accepts_large_extension() {
        let extension = "x".repeat(MAX_TOKEN_LEN);
        let json = format!(
            r#"{{"status":"success","method":"tempo","timestamp":"2024-01-01T00:00:00Z","reference":"0xabc","proof":"{extension}"}}"#
        );
        let header = base64url_encode(json.as_bytes());
        assert!(header.len() > MAX_TOKEN_LEN);

        let receipt = parse_receipt(&header).unwrap();
        assert_eq!(receipt.extensions["proof"], extension.as_str());
    }

    #[test]
    fn test_parse_www_authenticate_reads_first_payment_challenge() {
        // mppx's Challenge.deserialize reads the first Payment challenge in the
        // field value, after challenges of other schemes.
        let challenge =
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30""#;
        for prefix in [r#"Basic realm="x", "#, "Bearer, ", "Bearer abc==, "] {
            let header = format!("{prefix}{challenge}");
            assert_eq!(
                parse_www_authenticate(&header).unwrap().id,
                "abc",
                "{header}"
            );
        }

        let header = format!(
            r#"{challenge}, Payment id="second", realm="api", method="tempo", intent="charge", request="e30""#
        );
        assert_eq!(parse_www_authenticate(&header).unwrap().id, "abc");

        for header in [
            r#"Bearer realm="x""#,
            r#"Bearer error_description="use Payment challenge""#,
        ] {
            assert!(parse_www_authenticate(header).is_err(), "{header}");
        }
    }

    #[test]
    fn test_custom_intent_round_trips() {
        // mppx treats intent as an unrestricted string.
        let header = r#"Payment id="abc", realm="api", method="tempo", intent="payment plan", request="e30""#;
        let challenge = parse_www_authenticate(header).unwrap();
        assert_eq!(challenge.intent.as_str(), "payment plan");

        let formatted = format_www_authenticate(&challenge).unwrap();
        let reparsed = parse_www_authenticate(&formatted).unwrap();
        assert_eq!(reparsed.intent.as_str(), "payment plan");
    }

    #[test]
    fn test_format_www_authenticate_rejects_unparsable_challenges() {
        let mut empty_id = test_challenge();
        empty_id.id = String::new();

        let mut invalid_method = test_challenge();
        invalid_method.method = "a b".into();

        let mut invalid_base64 = test_challenge();
        invalid_base64.request = Base64UrlJson::from_raw("not-valid!!!");

        let mut invalid_json = test_challenge();
        invalid_json.request = Base64UrlJson::from_raw("bm90IGpzb24");

        let mut request_not_object = test_challenge();
        request_not_object.request = Base64UrlJson::from_raw("W10");

        let mut invalid_opaque = test_challenge();
        invalid_opaque.opaque = Some(Base64UrlJson::from_raw("a|b"));

        for challenge in [
            empty_id,
            invalid_method,
            invalid_base64,
            invalid_json,
            request_not_object,
            invalid_opaque,
        ] {
            assert!(
                format_www_authenticate(&challenge).is_err(),
                "{challenge:?}"
            );
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_padded_or_standard_base64_request() {
        // Unpadded base64url of {"amount":"9","memo":"??>"} contains `_`, so its
        // standard-alphabet form differs only by `/` and still decodes to JSON.
        let unpadded = "eyJhbW91bnQiOiI5IiwibWVtbyI6Ij8_PiJ9";
        let standard = unpadded.replace('_', "/");
        let padded = "eyJhbW91bnQiOiI5In0=";
        for request_b64 in [standard.as_str(), padded, "eyJhbW91bnQiOiI5In0=="] {
            let header = format!(
                r#"Payment id="test-123", realm="api.example.com", method="tempo", intent="charge", request="{request_b64}""#,
            );
            let error = parse_www_authenticate(&header).unwrap_err().to_string();
            assert!(
                error.contains("Invalid request encoding"),
                "{request_b64}: {error}"
            );
        }

        let header = format!(
            r#"Payment id="test-123", realm="api.example.com", method="tempo", intent="charge", request="{unpadded}""#,
        );
        assert!(parse_www_authenticate(&header).is_ok());
    }

    #[test]
    fn test_format_www_authenticate_rejects_padded_request() {
        let mut challenge = test_challenge();
        challenge.request = Base64UrlJson::from_raw("eyJhbW91bnQiOiI5In0=");
        let error = format_www_authenticate(&challenge).unwrap_err().to_string();
        assert!(error.contains("Invalid request encoding"), "{error}");
    }

    #[test]
    fn test_parsers_reject_leading_padding() {
        let receipt = base64url_encode(
            br#"{"method":"tempo","reference":"0xabc","status":"success","timestamp":"2026-01-29T12:00:00Z"}"#,
        );
        assert!(parse_receipt(&receipt).is_ok());
        assert!(parse_receipt(&format!("={receipt}")).is_err());

        let credential = format_authorization(&PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        ))
        .unwrap();
        let token = &credential["Payment ".len()..];
        assert!(parse_authorization(&credential).is_ok());
        assert!(parse_authorization(&format!("Payment ={token}")).is_err());
    }

    /// Legacy encodings of one credential: a tab after the scheme, padding
    /// and the standard base64 alphabet, as tempoxyz/mpp-tools' ABNF fuzzer
    /// finds them.
    fn legacy_credentials() -> Vec<String> {
        let mut credential = PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        );
        let header = format_authorization(&credential).unwrap();
        // "~~~???" encodes to both '-' and '_' in base64url.
        credential.payload = serde_json::json!({"text": "~~~???"});
        let standard = format_authorization(&credential)
            .unwrap()
            .replace('-', "+")
            .replace('_', "/");
        assert!(standard.contains('+') && standard.contains('/'));
        let token = &header["Payment ".len()..];
        let padded = format!("{header}{}", "=".repeat((4 - token.len() % 4) % 4));
        assert_ne!(padded, header, "test credential needs padding");
        vec![header.replacen(' ', "\t", 1), padded, standard]
    }

    #[test]
    fn test_parse_authorization_rejects_legacy_encodings() {
        for value in legacy_credentials() {
            let error = parse_authorization(&value).unwrap_err().to_string();
            assert!(error.contains("Invalid credential encoding"), "{error}");
        }
    }

    #[test]
    fn test_parse_received_authorization_accepts_legacy_encodings() {
        for value in legacy_credentials() {
            let credential = parse_received_authorization(&value).unwrap();
            assert_eq!(credential.challenge.id, "abc123");
        }
    }

    #[test]
    fn test_parse_authorization_accepts_spaces_and_any_scheme_case() {
        let header = format_authorization(&PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        ))
        .unwrap();
        let value = header.replacen("Payment ", "pAyMeNt   ", 1);
        assert_eq!(parse_authorization(&value).unwrap().challenge.id, "abc123");
    }

    #[test]
    fn test_parse_receipt_rejects_legacy_encodings() {
        let receipt = Receipt {
            status: ReceiptStatus::Success,
            method: "tempo".into(),
            timestamp: "2025-01-21T12:00:00.000Z".to_string(),
            reference: "0x1234".to_string(),
            external_id: Some("~~~???".to_string()),
            subscription_id: None,
            funding_currency: None,
            extensions: serde_json::Map::new(),
        };
        let header = format_receipt(&receipt).unwrap();
        let padded = format!("{header}{}", "=".repeat((4 - header.len() % 4) % 4));
        assert_ne!(padded, header, "test receipt needs padding");
        let standard = header.replace('-', "+").replace('_', "/");
        assert_ne!(standard, header);
        for value in [padded, standard] {
            let error = parse_receipt(&value).unwrap_err().to_string();
            assert!(error.contains("Invalid receipt encoding"), "{error}");
            assert_eq!(
                Receipt::from_response(&value).unwrap().external_id,
                receipt.external_id
            );
        }
        assert_eq!(
            Receipt::from_response(&header).unwrap().external_id,
            receipt.external_id
        );
    }

    #[test]
    fn test_parse_receipt_rejects_non_iso8601_timestamp() {
        // {"method":"tempo","reference":"0xabc","status":"success","timestamp":"Jan 29 2026 12:00"}
        // base64url encoded
        let wire = "eyJtZXRob2QiOiJ0ZW1wbyIsInJlZmVyZW5jZSI6IjB4YWJjIiwic3RhdHVzIjoic3VjY2VzcyIsInRpbWVzdGFtcCI6IkphbiAyOSAyMDI2IDEyOjAwIn0";
        let err = parse_receipt(wire).unwrap_err();
        assert!(matches!(err, MppError::InvalidReceipt(_)));
        assert!(err.to_string().contains("timestamp"));
    }

    #[test]
    fn test_parse_www_authenticate_all_multi_challenge() {
        let header = concat!(
            r#"Payment id="t1", realm="api", method="tempo", intent="charge", request="e30", "#,
            r#"Payment id="s1", realm="api", method="stripe", intent="charge", request="e30""#,
        );
        let results = parse_www_authenticate_all(vec![header]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].as_ref().unwrap().method.as_str(), "tempo");
        assert_eq!(results[1].as_ref().unwrap().method.as_str(), "stripe");
    }

    #[test]
    fn test_parse_www_authenticate_all_ignores_non_payment_schemes() {
        // Bearer and other non-Payment schemes should be silently ignored
        let headers = vec![
            "Bearer token123",
            r#"Payment id="t1", realm="api", method="tempo", intent="charge", request="e30""#,
            "Basic dXNlcjpwYXNz",
        ];
        let results = parse_www_authenticate_all(headers);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].as_ref().unwrap().method.as_str(), "tempo");

        // Mixed in a single header value: Bearer prefix followed by Payment challenge
        let mixed = concat!(
            "Bearer token123, ",
            r#"Payment id="s1", realm="api", method="stripe", intent="charge", request="e30""#,
        );
        let results = parse_www_authenticate_all(vec![mixed]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].as_ref().unwrap().method.as_str(), "stripe");
    }

    fn second_challenge_header() -> &'static str {
        r#"Payment id="second", realm="api.example.com", method="tempo", intent="charge", request="e30""#
    }

    #[test]
    fn test_parse_www_authenticate_all_ignores_scheme_like_text_in_quoted_values() {
        type Field = (
            fn(&mut PaymentChallenge, &str),
            fn(&PaymentChallenge) -> &str,
        );
        let description: Field = (
            |c, v| c.description = Some(v.to_string()),
            |c| c.description.as_deref().unwrap(),
        );
        let id: Field = (|c, v| c.id = v.to_string(), |c| &c.id);
        let realm: Field = (|c, v| c.realm = v.to_string(), |c| &c.realm);

        let cases = [
            (description, "Agentcash card payment test"),
            (description, "Payment at the start"),
            (description, r#"Use "Payment now", then retry \"#),
            (description, "comma, Payment fake challenge"),
            (id, "id with Payment text"),
            (realm, "Payment realm"),
        ];

        for ((set, get), value) in cases {
            let mut first = test_challenge();
            first.id = "first".to_string();
            set(&mut first, value);
            let header = format!(
                "{}, {}",
                format_www_authenticate(&first).unwrap(),
                second_challenge_header()
            );

            let results = parse_www_authenticate_all([header.as_str()]);
            assert_eq!(results.len(), 2, "{value:?}: {results:?}");
            assert_eq!(get(results[0].as_ref().unwrap()), value);
            assert_eq!(results[1].as_ref().unwrap().id, "second");
        }
    }

    #[test]
    fn test_parse_www_authenticate_all_among_other_schemes() {
        let header = format!(
            "Bearer error_description=\"use Payment challenge\", {}, \
             Digest realm=\"fallback Payment realm\", {}",
            r#"Payment id="first", realm="api.example.com", method="stripe", intent="charge", request="e30""#,
            second_challenge_header().replacen("Payment ", "pAyMeNt  ", 1),
        );

        let ids: Vec<_> = parse_www_authenticate_all([header.as_str()])
            .into_iter()
            .map(|result| result.unwrap().id)
            .collect();
        assert_eq!(ids, ["first", "second"]);
    }

    #[test]
    fn test_parse_www_authenticate_all_ignores_payment_inside_other_scheme() {
        for header in [
            r#"Bearer error_description="use Payment challenge""#,
            r#"Bearer realm="x, Payment id=evil, realm=api, method=tempo, intent=charge, request=e30, x=y""#,
        ] {
            assert!(parse_www_authenticate_all([header]).is_empty(), "{header}");
        }
    }

    #[test]
    fn test_payment_inside_stray_quoted_string_is_not_a_scheme() {
        // A quote where a scheme or word would start opens a quoted-string,
        // as in mppx's scan for schemes, so a Payment inside it is not a
        // scheme.
        let payment =
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30""#;
        for header in [
            format!(r#""Basic realm="x", {payment}"#),
            format!(r#""unterminated, {payment}"#),
        ] {
            assert!(parse_www_authenticate(&header).is_err(), "{header}");
            assert!(
                parse_www_authenticate_all([header.as_str()]).is_empty(),
                "{header}"
            );
        }
        // A closed quoted-string before the scheme leaves it a scheme.
        let header = format!(r#""Basic realm", {payment}"#);
        assert_eq!(parse_www_authenticate(&header).unwrap().id, "abc");
        // A quoted auth-param name is still an invalid name, not the end of
        // the challenge.
        let error = parse_www_authenticate(&format!(r#"{payment}, "junk"=x"#))
            .unwrap_err()
            .to_string();
        assert!(error.contains("Invalid auth-param name"), "{error}");
        // Before `=`, a quoted-string is still read whole, so a scheme inside
        // it is not one.
        let unquoted = payment.replace('"', "");
        for header in [
            format!(r#""a, {unquoted}"=1"#),
            format!(r#""a, {unquoted}" = 1"#),
        ] {
            assert!(parse_www_authenticate(&header).is_err(), "{header}");
            assert!(
                parse_www_authenticate_all([header.as_str()]).is_empty(),
                "{header}"
            );
        }
    }

    #[test]
    fn test_parsers_agree_on_param_named_payment() {
        let header = r#"Payment id="abc", payment ="x", realm="api", method="tempo", intent="charge", request="e30""#;
        assert_eq!(parse_www_authenticate(header).unwrap().id, "abc");
        let all = parse_www_authenticate_all([header]);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].as_ref().unwrap().id, "abc");
    }

    #[test]
    fn test_parsers_agree_on_text_before_the_scheme() {
        let challenge =
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30""#;
        // ASCII whitespace and empty list elements are skipped, other text is not.
        for (prefix, accepted) in [
            (" \t", true),
            (", ", true),
            ("\u{b}", false),
            ("\u{a0}", false),
        ] {
            let header = format!("{prefix}{challenge}");
            assert_eq!(
                parse_www_authenticate(&header).is_ok(),
                accepted,
                "{header:?}"
            );
            assert_eq!(
                parse_www_authenticate_all([header.as_str()]).len(),
                usize::from(accepted),
                "{header:?}"
            );
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_non_ows_whitespace() {
        for header in [
            "Payment id=a,\u{c}realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a,\nrealm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api,\r\n method=tempo, intent=charge, request=e30",
            "Payment id\u{c}=a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=\u{c}a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a\u{c}, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30\n",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30,\nBearer x",
            // Unicode whitespace is not a tchar, so it is rejected too.
            "Payment id\u{a0}=a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=\u{a0}a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a,\u{2028}realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a\u{b}, realm=api, method=tempo, intent=charge, request=e30",
            "Payment\u{a0}id=a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, opaque\u{a0}=e30",
        ] {
            assert!(parse_www_authenticate(header).is_err(), "{header:?}");
            assert!(
                parse_www_authenticate_all([header])
                    .iter()
                    .all(Result::is_err),
                "{header:?}"
            );
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_non_ows_boundary_before_payment() {
        for separator in ["\u{c}", "\n", " \r\n ", "\u{c},", ",\u{c},", "\n, "] {
            let header = format!(
                "Basic realm=\"other\",{separator}Payment id=a, realm=api, method=tempo, intent=charge, request=e30"
            );
            let err = parse_www_authenticate(&header).unwrap_err();
            assert!(
                err.to_string().contains("Invalid Payment scheme separator"),
                "{header:?}: {err}"
            );
            let all = parse_www_authenticate_all([header.as_str()]);
            assert_eq!(all.len(), 1, "{header:?}");
            assert!(all[0].is_err(), "{header:?}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_all_checks_padding_once_beside_line_breaks() {
        // A CR, LF or FF elsewhere in the field doesn't make each Payment
        // Challenge read its own SP/HTAB padding again: positions are found
        // once, and every Challenge still parses or fails on its own bytes.
        let padding: String = (0..2048)
            .map(|i| if i % 3 == 0 { '\t' } else { ' ' })
            .collect();
        let challenge = format!(
            "Payment id=a,{padding}realm=api,{padding}method=tempo,{padding}intent=charge,{padding}request=e30"
        );
        let header = format!(
            "Basic realm=\"x\r\nx\", {}",
            vec![challenge.as_str(); 48].join(", ")
        );
        let all = parse_www_authenticate_all([header.as_str()]);
        assert_eq!(all.len(), 48);
        assert!(all.iter().all(Result::is_ok));

        let broken = format!(
            "{header}, Payment id=b,{padding}\nrealm=api, method=tempo, intent=charge, request=e30"
        );
        let all = parse_www_authenticate_all([broken.as_str()]);
        assert_eq!(all.len(), 49);
        assert!(all[..48].iter().all(Result::is_ok));
        assert!(all[48]
            .as_ref()
            .unwrap_err()
            .to_string()
            .contains("whitespace other than SP or HTAB"));
    }

    #[test]
    fn test_parse_www_authenticate_ends_params_at_tchar_scheme() {
        for header in [
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, Custom.Auth realm=\"x\"",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, My+Scheme abc==",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, X~Auth",
        ] {
            assert_eq!(parse_www_authenticate(header).unwrap().id, "a", "{header:?}");
            let all = parse_www_authenticate_all([header]);
            assert_eq!(all.len(), 1, "{header:?}");
            assert!(all[0].is_ok(), "{header:?}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_accepts_tchar_extension_params() {
        for header in [
            "Payment id=a, x.vendor=v, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, x~y=\"z\", realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, x.vendor =v, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, ext.v=1",
        ] {
            let parsed = parse_www_authenticate(header).unwrap();
            assert_eq!((parsed.id.as_str(), parsed.realm.as_str()), ("a", "api"));
            let all = parse_www_authenticate_all([header]);
            assert_eq!(all.len(), 1, "{header:?}");
            assert!(all[0].is_ok(), "{header:?}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_accepts_whitespace_around_equals() {
        let header =
            "Payment id = \"abc\", realm= \"api\", method =\"tempo\", intent\t=\t\"charge\", request = e30";
        let parsed = parse_www_authenticate(header).unwrap();
        assert_eq!(parsed.id, "abc");
        assert_eq!(parsed.realm, "api");
        assert_eq!(parsed.method.as_str(), "tempo");
        assert_eq!(parsed.intent.as_str(), "charge");
        assert_eq!(parsed.request.raw(), "e30");
    }

    #[test]
    fn test_parse_www_authenticate_rejects_empty_unquoted_value() {
        for tail in [
            "description=",
            "description=,",
            "description=,\t",
            "ext=, digest=\"x\"",
        ] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", {tail}"#
            );
            assert!(parse_www_authenticate(&header).is_err(), "{header:?}");
            let all = parse_www_authenticate_all([header.as_str()]);
            assert!(all[0].is_err(), "{header:?}");
        }
        let quoted = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", description="""#;
        assert_eq!(
            parse_www_authenticate(quoted)
                .unwrap()
                .description
                .as_deref(),
            Some("")
        );
    }

    #[test]
    fn test_parse_www_authenticate_rejects_text_after_last_quote() {
        for header in [
            r#"Payment id="abc", method="tempo", intent="charge", request="e30", realm="api"x.example.com""#,
            r#"Payment id="abc", method="tempo", intent="charge", request="e30", realm="api" x"#,
        ] {
            assert!(parse_www_authenticate(header).is_err(), "{header:?}");
        }
        // Another challenge after a comma is still read.
        let two = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", Basic realm="x""#;
        assert!(parse_www_authenticate_all([two])[0].is_ok());
    }

    #[test]
    fn test_parse_www_authenticate_advertises_payment_authorization_header() {
        let header = concat!(
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", "#,
            r#"request="e30", header="Payment-Authorization""#,
        );
        let parsed = parse_www_authenticate(header).unwrap();
        assert_eq!(parsed.header.as_deref(), Some("Payment-Authorization"));
        assert_eq!(parsed.credential_header(), "Payment-Authorization");
    }

    #[test]
    fn test_parse_www_authenticate_validates_raw_credential_header() {
        let base =
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30""#;
        let cases: [(Option<&str>, Option<&str>); 6] = [
            (None, None),
            (Some("Payment-Authorization"), Some("Payment-Authorization")),
            (Some("payment-authorization"), Some("payment-authorization")),
            (Some("Authorization"), None),
            (Some(""), None),
            (Some("X-Payment"), None),
        ];
        for (raw, expected) in cases {
            let header = match raw {
                Some(raw) => format!(r#"{base}, header="{raw}""#),
                None => base.to_string(),
            };
            match (raw, parse_www_authenticate(&header)) {
                (None, Ok(parsed)) => {
                    assert!(parsed.header.is_none());
                    assert_eq!(parsed.credential_header(), "Authorization");
                }
                (Some(_), Ok(parsed)) if expected.is_some() => {
                    assert_eq!(parsed.header.as_deref(), expected, "{raw:?}");
                    assert_eq!(parsed.credential_header(), "Payment-Authorization");
                }
                (Some(raw), Err(err)) if expected.is_none() => {
                    let message = err.to_string();
                    assert!(
                        message.contains("challenges may only select Payment-Authorization"),
                        "{raw:?}: {message}"
                    );
                    assert!(!message.contains("X-Payment"), "{message}");
                }
                (raw, result) => panic!("{raw:?}: unexpected {result:?}"),
            }
        }
    }

    #[test]
    fn test_parse_www_authenticate_all_keeps_valid_challenge_beside_unsupported_header() {
        for unsupported in ["Authorization", "", "X-Payment"] {
            let header = format!(
                concat!(
                    r#"Payment id="bad", realm="api", method="tempo", intent="charge", request="e30", header="{}", "#,
                    r#"Payment id="good", realm="api", method="tempo", intent="charge", request="e30""#,
                ),
                unsupported
            );
            let all = parse_www_authenticate_all([header.as_str()]);
            assert_eq!(all.len(), 2, "{unsupported:?}");
            assert!(all[0].is_err(), "{unsupported:?}");
            assert_eq!(all[1].as_ref().unwrap().id, "good", "{unsupported:?}");
        }
    }

    #[test]
    fn test_parse_www_authenticate_rejects_unsupported_credential_header() {
        for name in [
            "not a header",
            "Cookie",
            "Proxy-Authorization",
            "Content-Length",
            "X-Payment-Authorization",
        ] {
            let header = format!(
                r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="e30", header="{name}""#,
            );
            let err = parse_www_authenticate(&header).unwrap_err();
            assert!(
                err.to_string().contains("Unsupported credential header"),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn test_parse_www_authenticate_keeps_credential_header_spelling() {
        let header = concat!(
            r#"Payment id="abc", realm="api", method="tempo", intent="charge", "#,
            r#"request="e30", header="payment-authorization""#,
        );
        let parsed = parse_www_authenticate(header).unwrap();
        assert_eq!(parsed.header.as_deref(), Some("payment-authorization"));
        assert_eq!(parsed.credential_header(), "Payment-Authorization");
        assert_eq!(
            parsed.to_echo().header.as_deref(),
            Some("payment-authorization")
        );
    }

    #[test]
    fn test_lowercase_bound_credential_header_round_trips() {
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1"})).unwrap();
        let issued = PaymentChallenge::with_secret_key_full(
            "secret",
            "api",
            "tempo",
            "charge",
            request,
            None,
            None,
            None,
            None,
            Some("payment-authorization"),
        );
        assert_eq!(issued.header.as_deref(), Some("payment-authorization"));

        let www_authenticate = format_www_authenticate(&issued).unwrap();
        assert!(www_authenticate.contains(r#"header="payment-authorization""#));
        let received = parse_www_authenticate(&www_authenticate).unwrap();
        assert_eq!(received.credential_header(), "Payment-Authorization");

        let credential = PaymentCredential::new(received.to_echo(), PaymentPayload::hash("0x1"));
        let verified = parse_authorization(&format_authorization(&credential).unwrap()).unwrap();
        assert_eq!(
            verified.challenge.header.as_deref(),
            Some("payment-authorization")
        );
        let echo = &verified.challenge;
        let recomputed = crate::protocol::core::compute_challenge_id_with_header(
            "secret",
            &echo.realm,
            echo.method.as_str(),
            echo.intent.as_str(),
            echo.request.raw(),
            echo.expires.as_deref(),
            echo.digest.as_deref(),
            echo.opaque.as_ref().map(Base64UrlJson::raw),
            echo.header.as_deref(),
        );
        assert_eq!(recomputed, issued.id);
    }

    #[test]
    fn test_format_www_authenticate_rejects_unsupported_credential_header() {
        for name in ["Cookie", "X-Payment", ""] {
            let mut challenge = test_challenge();
            challenge.header = Some(name.to_string());
            assert!(format_www_authenticate(&challenge).is_err(), "{name:?}");
        }
    }

    #[test]
    fn test_format_www_authenticate_credential_header_shorthand() {
        for name in ["Authorization", "authorization"] {
            let mut challenge = test_challenge();
            challenge.header = Some(name.to_string());
            let formatted = format_www_authenticate(&challenge).unwrap();
            assert!(!formatted.contains("header="), "{name}: {formatted}");
        }
        for name in ["Payment-Authorization", "PAYMENT-AUTHORIZATION"] {
            let mut challenge = test_challenge();
            challenge.header = Some(name.to_string());
            let formatted = format_www_authenticate(&challenge).unwrap();
            assert!(
                formatted.contains(&format!(r#"header="{name}""#)),
                "{name}: {formatted}"
            );
        }
        let built = test_challenge().with_header("Payment-Authorization");
        assert!(format_www_authenticate(&built)
            .unwrap()
            .contains(r#"header="Payment-Authorization""#));
    }

    #[test]
    fn test_parse_authorization_rejects_echoed_default_credential_header() {
        for name in ["Authorization", ""] {
            assert!(
                matches!(
                    parse_wire_challenge_as_echo(&wire_challenge(&[("header", name)])),
                    Err(MppError::MalformedCredential(_))
                ),
                "{name:?}"
            );
        }
        let echoed =
            parse_wire_challenge_as_echo(&wire_challenge(&[("header", "payment-authorization")]))
                .unwrap();
        assert_eq!(
            echoed.challenge.header.as_deref(),
            Some("payment-authorization")
        );
    }

    #[test]
    fn test_parse_authorization_rejects_unsupported_credential_header() {
        let mut challenge = test_challenge();
        challenge.header = Some("Cookie".to_string());
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::transaction("0xabc"));
        // Formatting refuses the value, so encode it as a peer could.
        assert!(format_authorization(&credential).is_err());
        let mut json = serde_json::to_value(PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        ))
        .unwrap();
        json["challenge"]["header"] = "Cookie".into();
        let header = format!(
            "Payment {}",
            base64url_encode(serde_json::to_string(&json).unwrap().as_bytes())
        );
        assert!(matches!(
            parse_authorization(&header),
            Err(MppError::MalformedCredential(_))
        ));
    }

    fn wire_challenge(overrides: &[(&str, &str)]) -> serde_json::Value {
        let mut challenge = serde_json::json!({
            "id": "abc",
            "realm": "api",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
        });
        for (key, value) in overrides {
            challenge[*key] = (*value).into();
        }
        challenge
    }

    fn parse_wire_challenge_as_header(challenge: &serde_json::Value) -> Result<PaymentChallenge> {
        let params: Vec<String> = challenge
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| format!("{key}=\"{}\"", value.as_str().unwrap()))
            .collect();
        parse_www_authenticate(&format!("Payment {}", params.join(", ")))
    }

    fn parse_wire_challenge_as_echo(challenge: &serde_json::Value) -> Result<PaymentCredential> {
        let credential = serde_json::json!({
            "challenge": challenge,
            "payload": {"type": "transaction", "signature": "0xabc"},
        });
        parse_authorization(&format!(
            "Payment {}",
            base64url_encode(credential.to_string().as_bytes())
        ))
    }

    #[test]
    fn test_bound_fields_are_validated_on_every_wire_path() {
        for case in [
            ("id", ""),
            ("intent", ""),
            ("intent", "charge|x"),
            // `[]`
            ("request", "W10"),
            ("request", "e30|e30"),
            // `not json`
            ("request", "bm90IGpzb24"),
            ("expires", "tomorrow"),
            ("expires", "2025-01-15T12:00:00Z|x"),
            ("digest", "sha-512=abc"),
            ("digest", "sha-256=X|Payment-Authorization"),
            ("opaque", "Payment-Authorization|"),
            ("opaque", "not base64url"),
        ] {
            let challenge = wire_challenge(&[case]);
            assert!(
                parse_wire_challenge_as_header(&challenge).is_err(),
                "header: {case:?}"
            );
            assert!(
                serde_json::from_value::<PaymentChallenge>(challenge.clone()).is_err(),
                "serde: {case:?}"
            );
            assert!(
                matches!(
                    parse_wire_challenge_as_echo(&challenge),
                    Err(MppError::MalformedCredential(_))
                ),
                "echo: {case:?}"
            );
        }
    }

    #[test]
    fn test_bound_fields_are_not_normalized() {
        let challenge = wire_challenge(&[
            ("intent", "Charge-2"),
            ("expires", "2025-01-15T12:00:00Z"),
            (
                "digest",
                "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
            ),
            ("opaque", "eyJwaSI6InBpXzEyMyJ9"),
            ("header", "Payment-Authorization"),
        ]);
        let from_header = parse_wire_challenge_as_header(&challenge).unwrap();
        let from_serde: PaymentChallenge = serde_json::from_value(challenge.clone()).unwrap();
        let echo = parse_wire_challenge_as_echo(&challenge).unwrap().challenge;

        assert_eq!(from_header.intent.as_str(), "Charge-2");
        assert_eq!(from_serde.intent.as_str(), "Charge-2");
        assert_eq!(echo.intent.as_str(), "Charge-2");
        assert_eq!(
            serde_json::to_value(&from_header).unwrap(),
            serde_json::to_value(&from_serde).unwrap()
        );
        assert_eq!(serde_json::to_value(&from_serde).unwrap(), challenge);
    }

    #[test]
    fn test_deserialized_challenge_header_matches_header_parser() {
        let challenge = wire_challenge(&[("header", "Cookie")]);
        assert!(parse_wire_challenge_as_header(&challenge).is_err());
        assert!(serde_json::from_value::<PaymentChallenge>(challenge).is_err());

        for name in ["Authorization", ""] {
            let challenge = wire_challenge(&[("header", name)]);
            assert!(
                parse_wire_challenge_as_header(&challenge).is_err(),
                "{name:?}"
            );
            assert!(
                serde_json::from_value::<PaymentChallenge>(challenge).is_err(),
                "{name:?}"
            );
        }

        let challenge = wire_challenge(&[("header", "payment-authorization")]);
        let from_header = parse_wire_challenge_as_header(&challenge).unwrap();
        let from_serde: PaymentChallenge = serde_json::from_value(challenge).unwrap();
        assert_eq!(from_header.header.as_deref(), Some("payment-authorization"));
        assert_eq!(from_serde.header, from_header.header);
    }

    /// Without field validation the `|`-joined HMAC input is ambiguous: a
    /// challenge bound to `Payment-Authorization` has the same id as one whose
    /// opaque is `Payment-Authorization|`.
    #[test]
    fn test_parse_authorization_rejects_shifted_hmac_slots() {
        let signed = PaymentChallenge::with_secret_key_full(
            "shifted-slot-secret",
            "api",
            "tempo",
            "charge",
            Base64UrlJson::from_raw("e30"),
            None,
            None,
            None,
            None,
            Some("Payment-Authorization"),
        );
        let shifted_id = crate::protocol::core::compute_challenge_id(
            "shifted-slot-secret",
            "api",
            "tempo",
            "charge",
            "e30",
            None,
            None,
            Some("Payment-Authorization|"),
        );
        assert_eq!(signed.id, shifted_id);

        let shifted = wire_challenge(&[("id", &signed.id), ("opaque", "Payment-Authorization|")]);
        assert!(parse_wire_challenge_as_echo(&shifted).is_err());
    }

    #[test]
    fn test_credential_echo_includes_description() {
        let mut challenge = test_challenge();
        challenge.description = Some("Pay for caf\u{e9}".to_string());
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::transaction("0xabc"));
        let header = format_authorization(&credential).unwrap();

        let wire: serde_json::Value =
            serde_json::from_slice(&base64url_decode(&header[8..]).unwrap()).unwrap();
        assert_eq!(wire["challenge"]["description"], "Pay for caf\u{e9}");
        assert_eq!(
            parse_authorization(&header).unwrap().challenge.description,
            challenge.description
        );

        // Without a description the field is omitted.
        let credential = PaymentCredential::new(
            test_challenge().to_echo(),
            PaymentPayload::transaction("0xabc"),
        );
        let header = format_authorization(&credential).unwrap();
        let wire: serde_json::Value =
            serde_json::from_slice(&base64url_decode(&header[8..]).unwrap()).unwrap();
        assert!(wire["challenge"].get("description").is_none());
    }

    #[test]
    fn test_parse_authorization_accepts_legacy_object_opaque() {
        let opaque =
            Base64UrlJson::from_value(&serde_json::json!({"pi": "pi_3abc123XYZ"})).unwrap();
        let challenge = PaymentChallenge::with_secret_key_full(
            "legacy-opaque-secret",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_raw("eyJhbW91bnQiOiIxMDAwIn0"),
            None,
            None,
            None,
            Some(opaque),
            None,
        );
        let credential = |opaque: serde_json::Value| {
            let json = serde_json::json!({
                "challenge": {
                    "id": challenge.id,
                    "realm": "api.example.com",
                    "method": "tempo",
                    "intent": "charge",
                    "request": "eyJhbW91bnQiOiIxMDAwIn0",
                    "opaque": opaque,
                },
                "payload": {"type": "transaction", "signature": "0x1234"},
            });
            format!("Payment {}", base64url_encode(json.to_string().as_bytes()))
        };

        let echo = parse_authorization(&credential(serde_json::json!({"pi": "pi_3abc123XYZ"})))
            .unwrap()
            .challenge;
        let opaque = echo.opaque.as_ref().map(|opaque| opaque.raw());
        assert_eq!(opaque, Some("eyJwaSI6InBpXzNhYmMxMjNYWVoifQ"));
        assert_eq!(
            echo.id,
            crate::protocol::core::compute_challenge_id(
                "legacy-opaque-secret",
                &echo.realm,
                echo.method.as_str(),
                echo.intent.as_str(),
                echo.request.raw(),
                None,
                None,
                opaque,
            )
        );

        assert!(parse_authorization(&credential(serde_json::json!({"pi": 123}))).is_err());
        assert!(parse_authorization(&credential(serde_json::json!(["pi"]))).is_err());
    }

    #[test]
    fn test_credential_echo_roundtrip_includes_header() {
        let mut challenge = test_challenge();
        challenge.header = Some("Payment-Authorization".to_string());
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::transaction("0xabc"));
        let header = format_authorization(&credential).unwrap();
        let parsed = parse_authorization(&header).unwrap();
        assert_eq!(
            parsed.challenge.header.as_deref(),
            Some("Payment-Authorization")
        );
    }
}
