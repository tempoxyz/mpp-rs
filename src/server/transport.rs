//! Server-side transport abstraction.
//!
//! Abstracts how challenges are issued and credentials are received
//! across different transport protocols (HTTP, WebSocket, MCP, etc.).
//!
//! This matches the mppx `Transport` interface from `mppx/server`.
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
//! use mpp::server::transport::{Transport, ChallengeContext};
//! use mpp::protocol::core::{PaymentChallenge, PaymentCredential, Receipt};
//!
//! struct MyTransport;
//!
//! impl Transport for MyTransport {
//!     type Input = MyRequest;
//!     type ChallengeOutput = MyResponse;
//!     type ReceiptOutput = MyResponse;
//!
//!     fn name(&self) -> &str { "custom" }
//!     // ...
//! }
//! ```

use crate::error::{MppError, PaymentError};
use crate::protocol::core::{
    with_private_cache_control, PaymentChallenge, PaymentCredential, Receipt,
};

/// Context passed to [`Transport::respond_challenge`].
pub struct ChallengeContext<'a, I> {
    /// The payment challenge to send to the client.
    pub challenge: &'a PaymentChallenge,
    /// The original transport input (e.g., HTTP request).
    pub input: &'a I,
    /// The payment error that triggered the challenge, if any, sent
    /// as the RFC 9457 problem; a bare challenge sends `payment-required`.
    pub error: Option<&'a MppError>,
}

/// Context passed to [`Transport::respond_receipt`].
pub struct ReceiptContext<'a, R> {
    /// The challenge ID this receipt corresponds to.
    pub challenge_id: &'a str,
    /// The payment receipt.
    pub receipt: &'a Receipt,
    /// The application response to attach the receipt to.
    pub response: R,
}

/// Server-side transport trait.
///
/// Abstracts how the server extracts credentials from incoming requests,
/// issues payment challenges, and attaches receipts to responses.
pub trait Transport: Send + Sync {
    /// The incoming request/message type (e.g., `http::Request<Body>`).
    type Input;
    /// The response type for payment challenges (e.g., `http::Response<Body>`).
    type ChallengeOutput;
    /// The response type after attaching a receipt.
    type ReceiptOutput;

    /// Transport name for identification (e.g., "http", "ws", "mcp").
    fn name(&self) -> &str;

    /// Extract a payment credential from the transport input.
    ///
    /// Returns `Ok(Some(credential))` if a valid credential is present,
    /// `Ok(None)` if no credential was provided (trigger challenge),
    /// or `Err` if the credential is malformed.
    fn get_credential(&self, input: &Self::Input) -> Result<Option<PaymentCredential>, MppError>;

    /// Create a transport response for a payment challenge.
    fn respond_challenge(&self, ctx: ChallengeContext<'_, Self::Input>) -> Self::ChallengeOutput;

    /// Attach a receipt to a successful response.
    fn respond_receipt(&self, ctx: ReceiptContext<'_, Self::ReceiptOutput>) -> Self::ReceiptOutput;
}

/// HTTP transport for server-side payment handling.
///
/// - Reads credentials from `Authorization`, or from `Payment-Authorization`
///   when constructed with [`HttpTransport::requires_auth`]
/// - Issues challenges via `WWW-Authenticate` header with 402 status, with
///   `Retry-After` when the error sets one ([`MppError::with_retry_after`])
/// - Attaches receipts via `Payment-Receipt` header
///
/// This is the default transport, matching mppx's `Transport.http()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpTransport {
    requires_auth: bool,
}

/// Create an HTTP transport instance.
pub fn http() -> HttpTransport {
    HttpTransport {
        requires_auth: false,
    }
}

impl HttpTransport {
    /// Use `Payment-Authorization` for Payment credentials so `Authorization`
    /// remains available for application authentication.
    pub fn requires_auth(mut self, enabled: bool) -> Self {
        self.requires_auth = enabled;
        self
    }

    fn credential_header(&self) -> &'static str {
        if self.requires_auth {
            crate::protocol::core::PAYMENT_AUTHORIZATION_HEADER
        } else {
            http_types::header::AUTHORIZATION.as_str()
        }
    }
}

impl Transport for HttpTransport {
    type Input = http_types::Request<()>;
    type ChallengeOutput = http_types::Response<String>;
    type ReceiptOutput = http_types::Response<String>;

    fn name(&self) -> &str {
        "http"
    }

    fn get_credential(&self, input: &Self::Input) -> Result<Option<PaymentCredential>, MppError> {
        // More than one Payment credential is a bad-request error; one in the
        // field the challenge did not select, or a bare "Payment", is absent.
        let Some(payment) =
            crate::server::credential_from_headers(input.headers(), self.credential_header())?
        else {
            return Ok(None);
        };
        crate::protocol::core::headers::parse_received_authorization(&payment).map(Some)
    }

    fn respond_challenge(&self, ctx: ChallengeContext<'_, Self::Input>) -> Self::ChallengeOutput {
        let www_auth = crate::protocol::core::format_www_authenticate(ctx.challenge)
            .ok()
            .and_then(|value| http_types::HeaderValue::from_str(&value).ok());

        let fallback;
        let error = match (&www_auth, ctx.error) {
            (None, _) => {
                fallback = MppError::Internal("Failed to format challenge".into());
                &fallback
            }
            (Some(_), Some(error)) => error,
            (Some(_), None) => {
                fallback = MppError::PaymentRequired {
                    realm: None,
                    description: ctx.challenge.description.clone(),
                };
                &fallback
            }
        };
        let mut problem = error.to_problem_details(None);
        let status = http_types::StatusCode::from_u16(problem.status)
            .unwrap_or(http_types::StatusCode::INTERNAL_SERVER_ERROR);
        // More than one credential is a bad request, answered without a
        // challenge. So is an unknown payment outcome: the payment may still
        // settle, so a client may only send the same Credential again (mppx).
        let retryable = !status.is_server_error()
            && status != http_types::StatusCode::FORBIDDEN
            && !matches!(
                error.without_retry_after(),
                MppError::BadRequest(_) | MppError::PaymentOutcomeUnknown { .. }
            );
        // Name the challenge only when it is sent in `WWW-Authenticate`.
        if www_auth.is_some() && retryable {
            problem = problem.with_challenge_id(ctx.challenge.id.as_str());
            // The hint quotes the offer and says how to recover, as mppx's does.
            problem =
                super::problem::with_payment_hint(problem, std::slice::from_ref(ctx.challenge));
        }

        let body = serde_json::to_string(&problem).unwrap_or_default();
        let mut resp = http_types::Response::new(body);
        *resp.status_mut() = status;
        // Terminal failures carry no challenge, so clients do not pay again.
        if let Some(www_auth) = www_auth.filter(|_| retryable) {
            resp.headers_mut()
                .insert(http_types::header::WWW_AUTHENTICATE, www_auth);
        }
        resp.headers_mut().insert(
            http_types::header::CONTENT_TYPE,
            http_types::HeaderValue::from_static("application/problem+json"),
        );

        // Add Cache-Control: no-store to prevent caching of challenges
        resp.headers_mut().insert(
            http_types::header::CACHE_CONTROL,
            http_types::HeaderValue::from_static("no-store"),
        );
        // Tells the client when it may retry a temporary failure (core spec,
        // Retry Behavior), as mppx's HTTP transport does.
        if let Some(seconds) = problem.retry_after {
            resp.headers_mut().insert(
                http_types::header::RETRY_AFTER,
                http_types::HeaderValue::from(seconds),
            );
        }

        resp
    }

    fn respond_receipt(&self, ctx: ReceiptContext<'_, Self::ReceiptOutput>) -> Self::ReceiptOutput {
        let receipt_header =
            crate::protocol::core::format_receipt(ctx.receipt).unwrap_or_else(|_| String::new());

        let mut resp = ctx.response;

        // Receipt responses MUST be Cache-Control: private (spec §11.10),
        // merged across any existing directives.
        let existing_cc = resp
            .headers()
            .get_all(http_types::header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        let cache_control = with_private_cache_control(Some(existing_cc.as_str()));
        if let Ok(value) = http_types::HeaderValue::from_str(&cache_control) {
            resp.headers_mut()
                .insert(http_types::header::CACHE_CONTROL, value);
        }

        if let Ok(value) = http_types::HeaderValue::from_str(&receipt_header) {
            resp.headers_mut()
                .insert(crate::protocol::core::PAYMENT_RECEIPT_HEADER, value);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_transport_name() {
        let transport = http();
        assert_eq!(transport.name(), "http");
    }

    #[test]
    fn test_http_get_credential_none() {
        let transport = http();
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();
        let result = transport.get_credential(&req).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_http_get_credential_non_payment_auth() {
        let transport = http();
        let req = http_types::Request::builder()
            .uri("/test")
            .header("Authorization", "Bearer some-token")
            .body(())
            .unwrap();
        let result = transport.get_credential(&req).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_http_get_credential_valid_payment() {
        let transport = http();

        // Build a valid Payment authorization header
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let credential = crate::protocol::core::PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0xdeadbeef"),
        );
        let auth_header = crate::protocol::core::format_authorization(&credential).unwrap();

        let req = http_types::Request::builder()
            .uri("/test")
            .header("Authorization", &auth_header)
            .body(())
            .unwrap();

        let result = transport.get_credential(&req).unwrap();
        assert!(result.is_some(), "should parse valid Payment credential");
        let parsed = result.unwrap();
        assert_eq!(parsed.challenge.id, "test-id");
    }

    #[test]
    fn test_http_get_credential_from_payment_authorization() {
        let transport = http().requires_auth(true);

        let mut challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        challenge.header = Some("Payment-Authorization".to_string());
        let credential = crate::protocol::core::PaymentCredential::new(
            challenge.to_echo(),
            crate::protocol::core::PaymentPayload::hash("0xdeadbeef"),
        );
        let auth_header = crate::protocol::core::format_authorization(&credential).unwrap();

        let req = http_types::Request::builder()
            .uri("/test")
            .header("Authorization", "Bearer ordinary-authentication")
            .header("Payment-Authorization", &auth_header)
            .body(())
            .unwrap();

        let result = transport.get_credential(&req).unwrap();
        assert!(
            result.is_some(),
            "should parse Payment-Authorization credential"
        );
        let parsed = result.unwrap();
        assert_eq!(parsed.challenge.id, "test-id");
    }

    #[test]
    fn test_http_respond_challenge() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: None,
        });

        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert!(resp
            .headers()
            .get(http_types::header::WWW_AUTHENTICATE)
            .is_some());
        assert!(resp.body().contains("payment-required"));
    }

    #[test]
    fn test_http_respond_challenge_rejects_control_character_in_description() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        )
        .with_description("bell\u{7}");
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: None,
        });

        // A quoted-string can't carry the control character and an escape
        // would change the text, so the Challenge can't be formatted.
        assert_eq!(resp.status(), http_types::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
    }

    #[test]
    fn test_http_respond_challenge_unformattable_challenge() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: None,
        });

        assert_eq!(resp.status(), http_types::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        let body: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert!(body.get("challengeId").is_none());
    }

    #[test]
    fn test_http_respond_challenge_sends_retry_after_when_set() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();
        let respond = |error: Option<&MppError>| {
            transport.respond_challenge(ChallengeContext {
                challenge: &challenge,
                input: &req,
                error,
            })
        };

        let pending = MppError::verification_failed("settlement pending")
            .with_retry_after(std::time::Duration::from_secs(5));
        let resp = respond(Some(&pending));
        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert_eq!(resp.headers()[http_types::header::RETRY_AFTER], "5");
        assert!(resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        // Retry-After is a header, never a problem details member; the hint
        // says how long to wait.
        let mut body: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert!(body["hint"]
            .as_str()
            .unwrap()
            .contains("Wait at least 5 seconds"));
        let plain = MppError::verification_failed("settlement pending");
        let mut plain_body: serde_json::Value =
            serde_json::from_str(respond(Some(&plain)).body()).unwrap();
        body.as_object_mut().unwrap().remove("hint");
        plain_body.as_object_mut().unwrap().remove("hint");
        assert_eq!(body, plain_body);

        let internal = MppError::Internal("rpc unavailable".into())
            .with_retry_after(std::time::Duration::from_secs(30));
        let resp = respond(Some(&internal));
        assert_eq!(resp.status(), http_types::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(resp.headers()[http_types::header::RETRY_AFTER], "30");

        for error in [
            None,
            Some(MppError::verification_failed("amount mismatch")),
            Some(MppError::Internal("rpc unavailable".into())),
        ] {
            let resp = respond(error.as_ref());
            assert!(!resp.headers().contains_key(http_types::header::RETRY_AFTER));
        }
    }

    #[test]
    fn test_http_respond_challenge_internal_error_omits_challenge_id() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();
        let error = MppError::Internal("rpc unavailable".into());

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: Some(&error),
        });

        assert_eq!(resp.status(), http_types::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        let body: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert!(body.get("challengeId").is_none());
    }

    /// As mppx's `answers an unknown payment outcome with a 402 problem and no
    /// challenge`.
    #[test]
    fn test_http_respond_challenge_payment_outcome_unknown_has_no_challenge() {
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .header("Accept", "text/html")
            .body(())
            .unwrap();
        let error = MppError::PaymentOutcomeUnknown {
            transaction_hash: "0xabc".into(),
        };

        let resp = http().respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: Some(&error),
        });

        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert!(!resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        assert!(!resp.headers().contains_key(http_types::header::RETRY_AFTER));
        assert_eq!(
            resp.headers()[http_types::header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(
            resp.headers()[http_types::header::CACHE_CONTROL],
            "no-store"
        );
        let body: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert_eq!(
            body["type"],
            "https://paymentauth.org/problems/payment-outcome-unknown"
        );
        assert_eq!(body["title"], "Payment Outcome Unknown");
        assert_eq!(body["status"], 402);
        assert_eq!(body["code"], "payment_outcome_unknown");
        // Nothing to pay: no challenge is named or quoted.
        assert!(body.get("challengeId").is_none());
        assert!(body.get("hint").is_none());
    }

    #[test]
    fn test_http_respond_challenge_replay_is_invalid_challenge() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();
        let error = MppError::CredentialReplayed(Some("already processed".into()));

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: Some(&error),
        });

        // A replay is answered like any invalid challenge: 402 with a fresh one.
        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert!(resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        let body: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert!(body["type"]
            .as_str()
            .unwrap()
            .ends_with("/invalid-challenge"));
        assert_eq!(body["challengeId"], "test-id");
    }

    #[test]
    fn test_http_get_credential_follows_core_spec_selection() {
        let request = |headers: &[(&str, &str)]| {
            let mut builder = http_types::Request::builder().uri("/test");
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            builder.body(()).unwrap()
        };
        let transport = http();
        // A bare "Payment" with no token is absent.
        assert!(transport
            .get_credential(&request(&[("Authorization", "Payment")]))
            .unwrap()
            .is_none());
        // A credential in the field the challenge did not select is ignored.
        assert!(transport
            .get_credential(&request(&[("Payment-Authorization", "Payment abc")]))
            .unwrap()
            .is_none());
        // A token that is not base64url JSON is malformed.
        assert!(matches!(
            transport.get_credential(&request(&[("Authorization", "Payment !!!")])),
            Err(MppError::MalformedCredential(_))
        ));
        // More than one credential, across fields or comma-joined, is a bad request.
        for headers in [
            &[
                ("Authorization", "Payment abc"),
                ("Payment-Authorization", "Payment def"),
            ][..],
            &[("Authorization", "Payment abc, Payment def")][..],
            &[
                ("Authorization", "Payment abc"),
                ("Authorization", "Payment def"),
            ][..],
        ] {
            assert!(matches!(
                transport.get_credential(&request(headers)),
                Err(MppError::BadRequest(_))
            ));
        }
        // A Bearer credential next to the Payment one is not a Payment credential.
        assert!(matches!(
            http().requires_auth(true).get_credential(&request(&[
                ("Authorization", "Bearer app-token"),
                ("Payment-Authorization", "Payment !!!"),
            ])),
            Err(MppError::MalformedCredential(_))
        ));
    }

    #[test]
    fn test_http_respond_challenge_with_error() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        let error = MppError::VerificationFailed(Some("bad signature".into()));
        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: Some(&error),
        });

        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert!(resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        assert_eq!(
            resp.headers()
                .get(http_types::header::CONTENT_TYPE)
                .unwrap(),
            "application/problem+json"
        );
        let problem: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert_eq!(
            problem["type"],
            "https://paymentauth.org/problems/verification-failed"
        );
        assert_eq!(problem["status"], 402);
        assert_eq!(problem["challengeId"], "test-id");
        assert!(problem["detail"]
            .as_str()
            .unwrap()
            .contains("bad signature"));
    }

    #[test]
    fn test_http_respond_challenge_uses_error_status() {
        let transport = http();
        let challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        // Like mppx, the response takes the problem's status.
        let error = MppError::ChannelNotFound(Some("unknown channel".into()));
        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: Some(&error),
        });

        assert_eq!(resp.status(), http_types::StatusCode::GONE);
        assert!(resp
            .headers()
            .contains_key(http_types::header::WWW_AUTHENTICATE));
        let problem: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert_eq!(problem["status"], 410);
    }

    #[test]
    fn test_http_respond_challenge_bare_is_payment_required_problem() {
        let transport = http();
        let mut challenge = PaymentChallenge::new(
            "test-id",
            "test.example.com",
            "tempo",
            "charge",
            crate::protocol::core::Base64UrlJson::from_value(
                &serde_json::json!({"amount": "1000"}),
            )
            .unwrap(),
        );
        challenge.description = Some("Premium access".into());
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();

        let resp = transport.respond_challenge(ChallengeContext {
            challenge: &challenge,
            input: &req,
            error: None,
        });

        assert_eq!(resp.status(), http_types::StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            resp.headers()
                .get(http_types::header::CONTENT_TYPE)
                .unwrap(),
            "application/problem+json"
        );
        let problem: serde_json::Value = serde_json::from_str(resp.body()).unwrap();
        assert_eq!(
            problem["type"],
            "https://paymentauth.org/problems/payment-required"
        );
        assert_eq!(problem["status"], 402);
        assert_eq!(problem["detail"], "Payment is required (Premium access).");
        assert_eq!(problem["challengeId"], "test-id");
    }

    #[test]
    fn test_http_respond_receipt() {
        let transport = http();
        let receipt = Receipt::success("tempo", "0xabc123");

        let resp = http_types::Response::builder()
            .status(http_types::StatusCode::OK)
            .body("ok".to_string())
            .unwrap();

        let resp = transport.respond_receipt(ReceiptContext {
            challenge_id: "ch-1",
            receipt: &receipt,
            response: resp,
        });

        assert_eq!(resp.status(), http_types::StatusCode::OK);
        assert!(resp
            .headers()
            .get(crate::protocol::core::PAYMENT_RECEIPT_HEADER)
            .is_some());
        // Per spec, receipt responses must be Cache-Control: private.
        assert_eq!(
            resp.headers()
                .get(http_types::header::CACHE_CONTROL)
                .unwrap(),
            "private"
        );
    }

    #[test]
    fn test_http_respond_receipt_merges_existing_cache_control() {
        let transport = http();
        let receipt = Receipt::success("tempo", "0xabc123");

        let resp = http_types::Response::builder()
            .status(http_types::StatusCode::OK)
            .header(http_types::header::CACHE_CONTROL, "no-store")
            .body("ok".to_string())
            .unwrap();

        let resp = transport.respond_receipt(ReceiptContext {
            challenge_id: "ch-1",
            receipt: &receipt,
            response: resp,
        });

        // Existing directive preserved, `private` appended (not overwritten).
        assert_eq!(
            resp.headers()
                .get(http_types::header::CACHE_CONTROL)
                .unwrap(),
            "no-store, private"
        );
    }

    #[test]
    fn test_http_respond_receipt_merges_multiple_cache_control_values() {
        let transport = http();
        let receipt = Receipt::success("tempo", "0xabc123");

        // Two separate Cache-Control header lines (both valid HTTP).
        let resp = http_types::Response::builder()
            .status(http_types::StatusCode::OK)
            .header(http_types::header::CACHE_CONTROL, "no-cache")
            .header(http_types::header::CACHE_CONTROL, "max-age=60")
            .body("ok".to_string())
            .unwrap();

        let resp = transport.respond_receipt(ReceiptContext {
            challenge_id: "ch-1",
            receipt: &receipt,
            response: resp,
        });

        // Both existing directives preserved (not dropped) and `private` added,
        // collapsed into a single normalized header value.
        let values: Vec<_> = resp
            .headers()
            .get_all(http_types::header::CACHE_CONTROL)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(values, vec!["no-cache, max-age=60, private"]);
    }
}
