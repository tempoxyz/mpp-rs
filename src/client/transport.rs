//! Client-side transport abstraction.
//!
//! Abstracts how challenges are received and credentials are sent
//! across different transport protocols (HTTP, WebSocket, MCP, etc.).
//!
//! This matches the mppx `Transport` interface from `mppx/client`.
//!
//! # Built-in transports
//!
//! - [`http()`]: HTTP transport (Authorization/WWW-Authenticate headers)
//!
//! # Custom transports
//!
//! Implement [`Transport`] for custom protocols:
//!
//! ```ignore
//! use mpp::client::transport::{Transport};
//! use mpp::protocol::core::PaymentChallenge;
//!
//! struct MyTransport;
//!
//! impl Transport for MyTransport {
//!     type Request = MyRequest;
//!     type Response = MyResponse;
//!
//!     fn name(&self) -> &str { "custom" }
//!     // ...
//! }
//! ```

use crate::error::MppError;
use crate::protocol::core::PaymentChallenge;

/// Client-side transport trait.
///
/// Abstracts how the client detects payment-required responses, extracts
/// challenges, and attaches credentials to requests.
pub trait Transport: Send + Sync {
    /// The outgoing request type.
    type Request;
    /// The incoming response type.
    type Response;

    /// Transport name for identification (e.g., "http", "ws", "mcp").
    fn name(&self) -> &str;

    /// Check if a response indicates payment is required.
    fn is_payment_required(&self, response: &Self::Response) -> bool;

    /// Extract the payment challenge from a payment-required response.
    fn get_challenge(&self, response: &Self::Response) -> Result<PaymentChallenge, MppError>;

    /// Attach a credential string to a request.
    ///
    /// The credential is placed in the HTTP field selected by `challenge`
    /// (`Authorization` by default, or `Payment-Authorization` when
    /// advertised). Without `challenge`, a Payment credential's own echoed
    /// challenge selects the field, as in mppx.
    fn set_credential(
        &self,
        request: Self::Request,
        credential: &str,
        challenge: Option<&PaymentChallenge>,
    ) -> Self::Request;
}

/// Reqwest HTTP transport for client-side payment handling.
///
/// - Detects payment required via 402 status
/// - Selects the first valid Payment challenge across repeated or combined headers
/// - Sends credentials in the field their challenge selects (`Authorization`
///   by default), dropping any stale Payment credential first
///
/// This is the default transport, matching mppx's `Transport.http()`.
pub struct HttpTransport;

/// Create an HTTP transport instance.
pub fn http() -> HttpTransport {
    HttpTransport
}

impl Transport for HttpTransport {
    type Request = reqwest::RequestBuilder;
    type Response = reqwest::Response;

    fn name(&self) -> &str {
        "http"
    }

    fn is_payment_required(&self, response: &Self::Response) -> bool {
        response.status() == reqwest::StatusCode::PAYMENT_REQUIRED
    }

    fn get_challenge(&self, response: &Self::Response) -> Result<PaymentChallenge, MppError> {
        let headers = response
            .headers()
            .get_all(reqwest::header::WWW_AUTHENTICATE);
        if headers.iter().next().is_none() {
            return Err(MppError::MissingHeader("WWW-Authenticate".to_string()));
        }
        // A challenge escaped by an older server is skipped like an unusable
        // offer, and reported when no other challenge remains.
        let mut legacy_escape = None;
        for result in crate::protocol::core::parse_payable_challenges(
            headers.iter().map(|header| header.as_bytes()),
        ) {
            match result {
                Ok(challenge) => return Ok(challenge),
                Err(error) if error.is_legacy_unicode_escape() => {
                    legacy_escape.get_or_insert(error);
                }
                Err(_) => {}
            }
        }
        Err(legacy_escape.unwrap_or_else(|| {
            MppError::MalformedCredential(Some("no valid Payment challenge".into()))
        }))
    }

    fn set_credential(
        &self,
        request: Self::Request,
        credential: &str,
        challenge: Option<&PaymentChallenge>,
    ) -> Self::Request {
        // A Payment credential echoes its challenge, so callers that attach one
        // without passing the challenge still send it in the field that
        // challenge selects (`Payment-Authorization`).
        let header = match challenge {
            Some(challenge) => challenge.credential_header(),
            None => credential_header(credential),
        };
        // Retries need a cloneable request; one that cannot be cloned or built
        // gets the field as before, and reports any build error when sent.
        let Some((client, Ok(mut built))) = request.try_clone().map(|clone| clone.build_split())
        else {
            return request.header(header, credential);
        };
        let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(header.as_bytes()),
            reqwest::header::HeaderValue::from_str(credential),
        ) else {
            return request.header(header, credential);
        };
        crate::client::set_payment_credential(built.headers_mut(), name, value);
        reqwest::RequestBuilder::from_parts(client, built)
    }
}

/// Returns the field the challenge a serialized Payment credential echoes
/// selects, or `Authorization` for any other value.
fn credential_header(credential: &str) -> &'static str {
    match crate::protocol::core::headers::parse_received_authorization(credential) {
        Ok(parsed)
            if crate::protocol::core::advertised_credential_header(
                parsed.challenge.header.as_deref(),
            )
            .is_some() =>
        {
            crate::protocol::core::PAYMENT_AUTHORIZATION_HEADER
        }
        _ => "Authorization",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serialized_credential(header: Option<&str>) -> String {
        use crate::protocol::core::{format_authorization, Base64UrlJson, PaymentCredential};
        let request = Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap();
        let mut challenge = PaymentChallenge::new("id", "api", "tempo", "charge", request);
        if let Some(header) = header {
            challenge = challenge.with_header(header);
        }
        let credential =
            PaymentCredential::new(challenge.to_echo(), serde_json::json!({"hash": "0x01"}));
        format_authorization(&credential).unwrap()
    }

    fn sent_headers(request: reqwest::RequestBuilder) -> reqwest::header::HeaderMap {
        request.build().unwrap().headers().clone()
    }

    #[test]
    fn legacy_credential_preserves_bearer_and_selected_header() {
        let credential =
            serialized_credential(Some("Payment-Authorization")).replacen(' ', "\t", 1);
        let request = reqwest::Client::new()
            .get("http://localhost/")
            .bearer_auth("app");
        let headers = sent_headers(http().set_credential(request, &credential, None));
        assert_eq!(headers["authorization"], "Bearer app");
        assert_eq!(headers["payment-authorization"], credential.as_str());
    }

    #[test]
    fn test_set_credential_uses_header_its_challenge_selects() {
        let client = reqwest::Client::new();
        let credential = serialized_credential(Some("Payment-Authorization"));
        let headers =
            sent_headers(http().set_credential(client.get("http://localhost/"), &credential, None));
        assert_eq!(headers["payment-authorization"], credential.as_str());
        assert!(headers.get("authorization").is_none());

        let credential = serialized_credential(None);
        let headers =
            sent_headers(http().set_credential(client.get("http://localhost/"), &credential, None));
        assert_eq!(headers["authorization"], credential.as_str());

        let credential = serialized_credential(Some("Authorization"));
        let headers =
            sent_headers(http().set_credential(client.get("http://localhost/"), &credential, None));
        assert_eq!(headers["authorization"], credential.as_str());
        assert!(headers.get("payment-authorization").is_none());

        let headers = sent_headers(http().set_credential(
            client.get("http://localhost/"),
            "custom-credential",
            None,
        ));
        assert_eq!(headers["authorization"], "custom-credential");
    }

    #[test]
    fn test_set_credential_clears_stale_payment_credential() {
        let client = reqwest::Client::new();
        let stale = serialized_credential(Some("Payment-Authorization"));
        let fresh = serialized_credential(None);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Payment-Authorization", &stale),
                &fresh,
                None,
            ),
        );
        assert_eq!(headers["authorization"], fresh.as_str());
        assert!(headers.get("payment-authorization").is_none());
    }

    #[test]
    fn test_set_credential_drops_only_payment_members_in_any_case() {
        let client = reqwest::Client::new();
        let fresh = serialized_credential(None);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Authorization", "payment stale")
                    .header("Payment-Authorization", "Bearer app, PAYMENT stale"),
                &fresh,
                None,
            ),
        );
        assert_eq!(headers["authorization"], fresh.as_str());
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        assert_eq!(headers["payment-authorization"], "Bearer app");
    }

    #[test]
    fn test_set_credential_keeps_non_payment_payment_authorization() {
        let client = reqwest::Client::new();
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Payment-Authorization", "Bearer app"),
                &serialized_credential(None),
                None,
            ),
        );
        assert_eq!(headers["payment-authorization"], "Bearer app");
    }

    #[test]
    fn test_set_credential_keeps_sensitive_flag_of_kept_members() {
        let client = reqwest::Client::new();
        let mut mixed = reqwest::header::HeaderValue::from_static("Bearer app, Payment stale");
        mixed.set_sensitive(true);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Payment-Authorization", mixed),
                &serialized_credential(None),
                None,
            ),
        );
        assert_eq!(headers["payment-authorization"], "Bearer app");
        assert!(headers["payment-authorization"].is_sensitive());
    }

    #[test]
    fn test_set_credential_replaces_selected_field_in_place() {
        let client = reqwest::Client::new();
        let stale = serialized_credential(None);
        let other = serialized_credential(Some("Payment-Authorization"));
        let fresh = serialized_credential(None);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Authorization", &stale)
                    .header("X-Other", &other),
                &fresh,
                None,
            ),
        );
        let (first, value) = headers.iter().next().unwrap();
        assert_eq!(first, reqwest::header::AUTHORIZATION);
        assert_eq!(value, fresh.as_str());
    }

    #[test]
    fn test_set_credential_replaces_bearer_in_selected_field() {
        // As mppx's `setCredentialHeader` (`headers.set`), the selected field
        // carries only the Payment credential: other members are dropped.
        let client = reqwest::Client::new();
        let fresh = serialized_credential(None);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Authorization", "Bearer app"),
                &fresh,
                None,
            ),
        );
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        assert_eq!(headers["authorization"], fresh.as_str());
        assert!(headers.get("payment-authorization").is_none());
    }

    #[test]
    fn test_set_credential_keeps_field_without_payment_members() {
        let client = reqwest::Client::new();
        let commas = ",".repeat(1024);
        let headers = sent_headers(
            http().set_credential(
                client
                    .get("http://localhost/")
                    .header("Payment-Authorization", &commas),
                &serialized_credential(None),
                None,
            ),
        );
        assert_eq!(headers["payment-authorization"], commas.as_str());
    }

    #[test]
    fn test_http_transport_name() {
        let transport = http();
        assert_eq!(transport.name(), "http");
    }
    #[test]
    fn test_http_transport_selects_first_valid_payment_offer() {
        let first =
            r#"Payment id="first", realm="api", method="tempo", intent="charge", request="e30""#;
        let second = first.replace("first", "second");
        for values in [
            vec![first.to_string()],
            vec![format!("{first}, {second}")],
            vec![first.to_string(), second.clone()],
            vec!["Bearer realm=api".into(), first.to_string()],
            vec![format!("Payment id=broken, {first}")],
        ] {
            let mut response = axum::http::Response::builder().status(402);
            for value in values {
                response = response.header("WWW-Authenticate", value);
            }
            let response = reqwest::Response::from(response.body("").unwrap());
            assert_eq!(http().get_challenge(&response).unwrap().id, "first");
        }
    }

    #[test]
    fn test_http_transport_refuses_legacy_unicode_escaped_challenge() {
        let legacy = r#"Payment id="legacy", realm="caf\u00e9", method="tempo", intent="charge", request="e30""#;
        let plain = legacy
            .replace("legacy", "plain")
            .replace(r"caf\u00e9", "api");
        let response = |values: &[&str]| {
            let mut response = axum::http::Response::builder().status(402);
            for value in values {
                response = response.header("WWW-Authenticate", *value);
            }
            reqwest::Response::from(response.body("").unwrap())
        };
        let error = http().get_challenge(&response(&[legacy])).unwrap_err();
        assert!(error.is_legacy_unicode_escape(), "{error}");
        let challenge = http().get_challenge(&response(&[legacy, &plain])).unwrap();
        assert_eq!(challenge.id, "plain");
    }

    #[test]
    fn test_http_transport_decodes_latin1_field_values() {
        let response = axum::http::Response::builder()
            .status(402)
            .header(
                "WWW-Authenticate",
                axum::http::HeaderValue::from_bytes(
                    b"Payment id=\"latin1\", realm=\"caf\xe9\", method=\"tempo\", intent=\"charge\", request=\"e30\"",
                )
                .unwrap(),
            )
            .body("")
            .unwrap();
        let challenge = http()
            .get_challenge(&reqwest::Response::from(response))
            .unwrap();
        assert_eq!(challenge.realm, "caf\u{e9}");
    }

    #[test]
    fn test_http_transport_rejects_missing_or_invalid_offers() {
        for value in [None, Some("Bearer realm=api"), Some("Payment id=broken")] {
            let mut response = axum::http::Response::builder().status(402);
            if let Some(value) = value {
                response = response.header("WWW-Authenticate", value);
            }
            let response = reqwest::Response::from(response.body("").unwrap());
            assert!(http().get_challenge(&response).is_err());
        }
    }
}
