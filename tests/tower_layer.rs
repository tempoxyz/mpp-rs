//! Tower payment layers mounted on an axum router through the public API only,
//! the way a downstream crate uses them.

#![cfg(all(feature = "tower", feature = "tempo"))]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use mpp::server::middleware::{PaymentBodyLayer, PaymentLayer, PaymentVerifier};
use mpp::server::Mpp;
use mpp::{
    format_authorization, parse_www_authenticate, ChargeMethod, ChargeRequest, MppError,
    PaymentCredential, PaymentPayload, Receipt, VerificationError, PAYMENT_RECEIPT_HEADER,
    WWW_AUTHENTICATE_HEADER,
};
use tower::ServiceExt;

#[derive(Clone)]
struct MockMethod;

impl ChargeMethod for MockMethod {
    fn method(&self) -> &str {
        "tempo"
    }

    async fn broadcast(
        &self,
        _credential: &PaymentCredential,
        _request: &ChargeRequest,
    ) -> Result<Receipt, VerificationError> {
        Ok(Receipt::success("tempo", "0xabc123"))
    }
}

fn mpp() -> Mpp<MockMethod> {
    Mpp::new_with_config(
        MockMethod,
        "test-realm",
        "test-secret-key-at-least-32-bytes",
        "0x20c0000000000000000000000000000000000000",
        "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
    )
}

fn request(
    method: &str,
    uri: &str,
    authorization: Option<&str>,
    body: &'static str,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(authorization) = authorization {
        builder = builder.header(header::AUTHORIZATION, authorization);
    }
    builder.body(Body::from(body)).unwrap()
}

/// Answers the 402 challenge in `response` with a credential for it.
fn pay(response: &Response<Body>) -> String {
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let challenge = response.headers()[WWW_AUTHENTICATE_HEADER]
        .to_str()
        .unwrap();
    let challenge = parse_www_authenticate(challenge).unwrap();
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    format_authorization(&credential).unwrap()
}

#[tokio::test]
async fn payment_layer_gates_axum_route() {
    let app = Router::new()
        .route("/premium", get(|| async { "paid" }))
        .route_layer(PaymentLayer::charge(&mpp(), "0.10").unwrap());

    let response = app
        .clone()
        .oneshot(request("GET", "/premium", None, ""))
        .await
        .unwrap();
    let authorization = pay(&response);

    let response = app
        .clone()
        .oneshot(request("GET", "/premium", Some(&authorization), ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(PAYMENT_RECEIPT_HEADER));

    // `route_layer` only gates matched routes.
    let response = app
        .oneshot(request("GET", "/missing", None, ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn payment_layer_gates_whole_axum_router() {
    let app = Router::new()
        .route("/premium", get(|| async { "paid" }))
        .layer(PaymentLayer::charge(&mpp(), "0.10").unwrap());

    let response = app
        .clone()
        .oneshot(request("GET", "/premium", None, ""))
        .await
        .unwrap();
    let authorization = pay(&response);

    let response = app
        .oneshot(request("GET", "/premium", Some(&authorization), ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn payment_body_layer_gates_axum_route() {
    let app = Router::new()
        .route("/search", post(|body: String| async move { body }))
        .route_layer(PaymentBodyLayer::charge(&mpp(), "0.10").unwrap());

    let response = app
        .clone()
        .oneshot(request("POST", "/search", None, "query"))
        .await
        .unwrap();
    let authorization = pay(&response);

    let response = app
        .clone()
        .oneshot(request("POST", "/search", Some(&authorization), "query"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"query");

    // The credential is bound to the body it was issued for.
    let response = app
        .oneshot(request("POST", "/search", Some(&authorization), "other"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
}

/// Fails every credential with the error it builds.
struct Refusing(fn() -> MppError);

impl PaymentVerifier for Refusing {
    fn challenge(&self) -> Result<String, String> {
        Ok(
            r#"Payment id="fresh", realm="r", method="tempo", intent="charge", request="e30""#
                .to_string(),
        )
    }

    fn verify(
        &self,
        _credential: &str,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send>> {
        unreachable!("the layers verify through verify_credential")
    }

    fn verify_credential(
        &self,
        _credential: &str,
        _body: Option<&[u8]>,
    ) -> Pin<Box<dyn Future<Output = Result<String, MppError>> + Send>> {
        let error = (self.0)();
        Box::pin(async move { Err(error) })
    }
}

#[tokio::test]
async fn verifier_can_deny_access_without_a_challenge() {
    let denied: fn() -> MppError = || MppError::access_denied("payer is not allowed");
    let replayed: fn() -> MppError = || MppError::CredentialReplayed(None);
    for (error, status, problem_type) in [
        (denied, StatusCode::FORBIDDEN, "access-denied"),
        (replayed, StatusCode::PAYMENT_REQUIRED, "invalid-challenge"),
    ] {
        for body_layer in [false, true] {
            let label = format!("{problem_type}, body layer: {body_layer}");
            let handled = Arc::new(AtomicUsize::new(0));
            let counter = handled.clone();
            let app = Router::new().route(
                "/premium",
                post(move || async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    "paid"
                }),
            );
            let app = if body_layer {
                let layer = PaymentBodyLayer::new(Refusing(error));
                app.route_layer(layer.with_problem_details(Body::from))
            } else {
                let layer = PaymentLayer::new(Refusing(error));
                app.route_layer(layer.with_problem_details(Body::from))
            };

            let response = app
                .oneshot(request("POST", "/premium", Some("Payment e30"), "query"))
                .await
                .unwrap();

            assert_eq!(handled.load(Ordering::SeqCst), 0, "{label}");
            assert_eq!(response.status(), status, "{label}");
            assert_eq!(
                response.headers().contains_key(WWW_AUTHENTICATE_HEADER),
                status == StatusCode::PAYMENT_REQUIRED,
                "{label}"
            );
            assert!(!response.headers().contains_key(PAYMENT_RECEIPT_HEADER));
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                problem["type"],
                format!("https://paymentauth.org/problems/{problem_type}"),
                "{label}"
            );
            if status == StatusCode::FORBIDDEN {
                assert_eq!(
                    problem,
                    serde_json::json!({
                        "type": "https://paymentauth.org/problems/access-denied",
                        "title": "Access Denied",
                        "status": 403,
                        "detail": "Access denied: payer is not allowed.",
                        "code": "access_denied",
                    }),
                    "{label}"
                );
            }
        }
    }
}
