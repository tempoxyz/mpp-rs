use super::*;
use crate::protocol::core::Base64UrlJson;

fn test_challenge() -> PaymentChallenge {
    PaymentChallenge::new(
        "test-id",
        "test-realm",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({"amount": "1000"})).unwrap(),
    )
}

struct MockChallenger {
    accept: bool,
}

impl ChargeChallenger for MockChallenger {
    fn challenge(
        &self,
        amount: &str,
        _options: ChallengeOptions,
    ) -> Result<PaymentChallenge, String> {
        Ok(PaymentChallenge::new(
            "mock-id",
            "mock-realm",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({"amount": amount})).unwrap(),
        ))
    }

    fn verify_payment(
        &self,
        _credential_str: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        let accept = self.accept;
        Box::pin(async move {
            if accept {
                Ok(Receipt {
                    status: crate::protocol::core::ReceiptStatus::Success,
                    method: crate::protocol::core::MethodName::new("tempo"),
                    timestamp: "2025-01-01T00:00:00Z".into(),
                    reference: "0xabc".into(),
                    external_id: None,
                    subscription_id: None,
                    funding_currency: None,
                    extensions: serde_json::Map::new(),
                })
            } else {
                Err("payment rejected".into())
            }
        })
    }

    fn verify_payment_for_amount_and_scope(
        &self,
        credential_str: &str,
        amount: &str,
        _mppx_scope: Option<serde_json::Value>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        self.verify_payment_for_amount(credential_str, amount)
    }
}

struct BodyAwareChallenger {
    seen_challenge_body: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    seen_verify_body: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl ChargeChallenger for BodyAwareChallenger {
    fn challenge(
        &self,
        amount: &str,
        _options: ChallengeOptions,
    ) -> Result<PaymentChallenge, String> {
        Ok(PaymentChallenge::new(
            "mock-id",
            "mock-realm",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({"amount": amount})).unwrap(),
        ))
    }

    fn challenge_with_body(
        &self,
        amount: &str,
        options: ChallengeOptions,
        body: &[u8],
    ) -> Result<PaymentChallenge, String> {
        *self.seen_challenge_body.lock().unwrap() = Some(body.to_vec());
        let mut challenge = self.challenge(amount, options)?;
        challenge.digest = Some(crate::body_digest::compute(body));
        Ok(challenge)
    }

    fn verify_payment(
        &self,
        _credential_str: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        Box::pin(std::future::ready(Err(
            "legacy verifier should not be called".into(),
        )))
    }

    fn verify_payment_for_amount_with_body(
        &self,
        _credential_str: &str,
        _amount: &str,
        body: &[u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        *self.seen_verify_body.lock().unwrap() = Some(body.to_vec());
        Box::pin(std::future::ready(Ok(Receipt {
            status: crate::protocol::core::ReceiptStatus::Success,
            method: crate::protocol::core::MethodName::new("tempo"),
            timestamp: "2025-01-01T00:00:00Z".into(),
            reference: "0xbody-aware".into(),
            external_id: None,
            subscription_id: None,
            funding_currency: None,
            extensions: serde_json::Map::new(),
        })))
    }

    fn verify_payment_for_amount_scope_and_body(
        &self,
        credential_str: &str,
        amount: &str,
        _mppx_scope: Option<serde_json::Value>,
        body: &[u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        self.verify_payment_for_amount_with_body(credential_str, amount, body)
    }
}

#[derive(Debug)]
struct OneCent;
impl ChargeConfig for OneCent {
    fn amount() -> &'static str {
        "0.01"
    }
}

#[test]
fn test_payment_required_into_response() {
    let resp = PaymentRequired(test_challenge()).into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
}

#[test]
fn test_unformattable_challenge_returns_500_without_challenge() {
    let mut challenge = test_challenge();
    challenge.realm = "a\nb".to_string();
    let resp = PaymentRequired(challenge).into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
}

#[tokio::test]
async fn test_payment_required_has_problem_body() {
    use http_body_util::BodyExt;

    let mut challenge = test_challenge();
    challenge.description = Some("Premium access".into());
    let resp = PaymentRequired(challenge).into_response();
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        problem["type"],
        "https://paymentauth.org/problems/payment-required"
    );
    assert_eq!(problem["status"], 402);
    assert_eq!(problem["detail"], "Payment is required (Premium access).");
    assert_eq!(problem["challengeId"], "test-id");
}

#[test]
fn test_rejection_challenge_returns_402_with_header() {
    let rejection = MppChargeRejection::Challenge(PaymentRequired(test_challenge()));
    let resp = rejection.into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
}

#[test]
fn test_rejection_verification_failed_returns_402_with_header() {
    let rejection = MppChargeRejection::VerificationFailed(PaymentRequired(test_challenge()));
    let resp = rejection.into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
}

#[test]
fn test_rejection_internal_error() {
    let rejection = MppChargeRejection::InternalError("oops".into());
    let resp = rejection.into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
}

/// A server-side failure is logged for the operator but not sent to the client.
#[tokio::test]
async fn test_rejection_internal_error_logs_reason_without_sending_it() {
    use http_body_util::BodyExt;

    let reason = "tempo has no store configured";
    let mut resp = None;
    let logs = crate::server::capture_logs(|| {
        resp = Some(MppChargeRejection::InternalError(reason.into()).into_response());
    });
    assert!(
        logs.iter()
            .any(|(level, message)| *level == tracing::Level::ERROR && message.contains(reason)),
        "{logs:?}"
    );
    let resp = resp.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&body).contains(reason));

    let logs = crate::server::capture_logs(|| {
        let _ = MppChargeRejection::from_error(MppError::InvalidConfig(reason.into()), || {
            Ok(Vec::new())
        });
    });
    assert!(
        logs.iter()
            .any(|(level, message)| *level == tracing::Level::ERROR && message.contains(reason)),
        "{logs:?}"
    );
}

#[test]
fn test_payment_problem_new_drops_offers_for_bad_request() {
    let error = MppError::bad_request("more than one Payment credential in the request");
    let problem = PaymentProblem::new(&error, vec![test_challenge()]);
    assert_eq!(problem.problem.status, 400);
    assert!(problem.problem.challenge_id.is_none());
    assert!(problem.offers.is_empty());

    let resp = problem.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(!resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
}

#[test]
fn test_rejection_problem_sends_retry_after_when_set() {
    let pending = MppError::verification_failed("settlement pending")
        .with_retry_after(std::time::Duration::from_secs(5));
    let resp =
        MppChargeRejection::from_error(pending, || Ok(vec![test_challenge()])).into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(resp.headers()[header::RETRY_AFTER], "5");
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));

    let internal = MppError::Internal("rpc unavailable".into())
        .with_retry_after(std::time::Duration::from_secs(30));
    let resp =
        MppChargeRejection::from_error(internal, || Ok(vec![test_challenge()])).into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(resp.headers()[header::RETRY_AFTER], "30");

    let resp =
        MppChargeRejection::from_error(MppError::verification_failed("amount mismatch"), || {
            Ok(vec![test_challenge()])
        })
        .into_response();
    assert!(!resp.headers().contains_key(header::RETRY_AFTER));
}

#[test]
fn test_rejection_problem_challenges_only_when_paying_again_helps() {
    let cases = [
        (
            MppError::verification_failed("amount mismatch"),
            StatusCode::PAYMENT_REQUIRED,
            true,
            "verification-failed",
        ),
        // A replay is an invalid challenge, answered with a fresh one.
        (
            MppError::CredentialReplayed(Some("Transaction hash has already been used".into())),
            StatusCode::PAYMENT_REQUIRED,
            true,
            "invalid-challenge",
        ),
        (
            MppError::bad_request("more than one Payment credential in the request"),
            StatusCode::BAD_REQUEST,
            false,
            "bad-request",
        ),
        (
            MppError::access_denied("payer is not allowed"),
            StatusCode::FORBIDDEN,
            false,
            "access-denied",
        ),
        // The payment may still settle: a client may only send the same
        // Credential again, as in mppx.
        (
            MppError::PaymentOutcomeUnknown {
                transaction_hash: "0xabc".into(),
            },
            StatusCode::PAYMENT_REQUIRED,
            false,
            "payment-outcome-unknown",
        ),
    ];
    for (error, status, challenged, suffix) in cases {
        let label = format!("{error:?}");
        let rejection = MppChargeRejection::from_error(error, || Ok(vec![test_challenge()]));
        let MppChargeRejection::Problem(problem) = &rejection else {
            panic!("{label}: expected a problem rejection");
        };
        assert_eq!(
            problem.problem.problem_type,
            format!("{}/{suffix}", crate::error::CORE_PROBLEM_TYPE_BASE),
            "{label}"
        );
        assert_eq!(
            problem.problem.challenge_id.is_some(),
            challenged,
            "{label}"
        );

        let resp = rejection.into_response();
        assert_eq!(resp.status(), status, "{label}");
        assert_eq!(
            resp.headers().contains_key(WWW_AUTHENTICATE_HEADER),
            challenged,
            "{label}"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
    }
}

#[test]
fn test_custom_amount() {
    struct FiveDollars;
    impl ChargeConfig for FiveDollars {
        fn amount() -> &'static str {
            "5.00"
        }
    }
    assert_eq!(FiveDollars::amount(), "5.00");
}

#[test]
fn test_config_defaults() {
    assert_eq!(OneCent::description(), None);
}

#[test]
fn test_config_overrides() {
    struct Premium;
    impl ChargeConfig for Premium {
        fn amount() -> &'static str {
            "10.00"
        }
        fn description() -> Option<&'static str> {
            Some("Premium access")
        }
    }
    assert_eq!(Premium::amount(), "10.00");
    assert_eq!(Premium::description(), Some("Premium access"));
}

#[test]
fn test_request_realm_uses_hostname_without_port() {
    let request = http_types::Request::builder()
        .uri("/paid")
        .header(header::HOST, "Api.Example.Test:8443")
        .body(())
        .unwrap();
    let (parts, _) = request.into_parts();
    assert_eq!(
        request_realm_from_parts(&parts).as_deref(),
        Some("api.example.test")
    );

    let request = http_types::Request::builder()
        .uri("https://Other.Example.Test:443/paid")
        .header(header::HOST, "api.example.test")
        .body(())
        .unwrap();
    let (parts, _) = request.into_parts();
    assert_eq!(
        request_realm_from_parts(&parts).as_deref(),
        Some("other.example.test")
    );

    let request = http_types::Request::builder()
        .uri("/paid")
        .body(())
        .unwrap();
    let (parts, _) = request.into_parts();
    assert_eq!(request_realm_from_parts(&parts), None);
}

#[test]
fn test_with_receipt_attaches_header() {
    use crate::protocol::core::{MethodName, ReceiptStatus};

    let receipt = Receipt {
        status: ReceiptStatus::Success,
        method: MethodName::new("tempo"),
        timestamp: "2025-01-01T00:00:00Z".into(),
        reference: "0xabc".into(),
        external_id: None,
        subscription_id: None,
        funding_currency: None,
        extensions: serde_json::Map::new(),
    };

    let resp = WithReceipt {
        receipt,
        body: "ok",
    }
    .into_response();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key(PAYMENT_RECEIPT_HEADER));
    // Per spec, receipt responses must be Cache-Control: private.
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private"
    );
}

#[test]
fn test_with_receipt_does_not_attach_header_to_error_response() {
    use crate::protocol::core::{MethodName, ReceiptStatus};

    for status in [
        StatusCode::FOUND,
        StatusCode::FORBIDDEN,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let receipt = Receipt {
            status: ReceiptStatus::Success,
            method: MethodName::new("tempo"),
            timestamp: "2025-01-01T00:00:00Z".into(),
            reference: "0xabc".into(),
            external_id: None,
            subscription_id: None,
            funding_currency: None,
            extensions: serde_json::Map::new(),
        };
        let resp = WithReceipt {
            receipt,
            body: (status, "error"),
        }
        .into_response();

        assert_eq!(resp.status(), status);
        assert!(!resp.headers().contains_key(PAYMENT_RECEIPT_HEADER));
        assert!(!resp.headers().contains_key(header::CACHE_CONTROL));
    }
}

#[test]
fn test_with_receipt_preserves_existing_cache_control() {
    use crate::protocol::core::{MethodName, ReceiptStatus};

    let receipt = Receipt {
        status: ReceiptStatus::Success,
        method: MethodName::new("tempo"),
        timestamp: "2025-01-01T00:00:00Z".into(),
        reference: "0xabc".into(),
        external_id: None,
        subscription_id: None,
        funding_currency: None,
        extensions: serde_json::Map::new(),
    };
    let mut body = "ok".into_response();
    body.headers_mut()
        .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
    body.headers_mut().append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=60"),
    );

    let resp = WithReceipt { receipt, body }.into_response();

    assert!(resp.headers().contains_key(PAYMENT_RECEIPT_HEADER));
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=60, private"
    );
}

#[test]
fn test_mock_challenger_generates_challenge() {
    let challenger = MockChallenger { accept: true };
    let challenge = challenger
        .challenge("0.50", ChallengeOptions::default())
        .unwrap();
    assert_eq!(challenge.id, "mock-id");
}

#[tokio::test]
async fn test_mock_challenger_verify_accept() {
    let challenger = MockChallenger { accept: true };
    let result = challenger.verify_payment("Payment eyJ...").await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap().reference, "0xabc");
}

#[tokio::test]
async fn test_mock_challenger_verify_reject() {
    let challenger = MockChallenger { accept: false };
    let result = challenger.verify_payment("Payment eyJ...").await;
    assert!(result.is_err());
}

async fn run_extractor<C: ChargeConfig>(
    challenger: impl ChargeChallenger,
    auth_header: Option<&str>,
) -> Result<MppCharge<C>, MppChargeRejection> {
    run_extractor_with_uri::<C>(challenger, auth_header, "/test").await
}

async fn run_extractor_with_uri<C: ChargeConfig>(
    challenger: impl ChargeChallenger,
    auth_header: Option<&str>,
    uri: &str,
) -> Result<MppCharge<C>, MppChargeRejection> {
    let state: Arc<dyn ChargeChallenger> = Arc::new(challenger);
    let mut builder = http_types::Request::builder().uri(uri);
    if let Some(auth) = auth_header {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let req = builder.body(()).unwrap();
    let (mut parts, _body) = req.into_parts();
    MppCharge::<C>::from_request_parts(&mut parts, &state).await
}

#[tokio::test]
async fn test_extractor_binds_axum_matched_route_scope() {
    use axum::routing::get;
    use tower::ServiceExt;

    #[derive(Clone)]
    struct ScopeCaptureChallenger {
        seen_scope: Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    }

    impl ChargeChallenger for ScopeCaptureChallenger {
        fn challenge(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            *self.seen_scope.lock().unwrap() = options.mppx_scope;
            Ok(PaymentChallenge::new(
                "mock-id",
                "mock-realm",
                "tempo",
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({"amount": amount})).unwrap(),
            ))
        }

        fn verify_payment(
            &self,
            _credential_str: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            Box::pin(std::future::ready(Err("unused".into())))
        }
    }

    async fn paid(_charge: MppCharge<OneCent>) -> &'static str {
        "paid"
    }

    let seen_scope = Arc::new(std::sync::Mutex::new(None));
    let state: Arc<dyn ChargeChallenger> = Arc::new(ScopeCaptureChallenger {
        seen_scope: seen_scope.clone(),
    });
    let app = axum::Router::new()
        .route("/paid/{id}", get(paid))
        .with_state(state);

    let response = app
        .oneshot(
            http_types::Request::builder()
                .uri("/paid/one?view=full")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(
        seen_scope.lock().unwrap().as_ref(),
        Some(&serde_json::json!({
            "route": "/paid/{id}",
            "resource": "/paid/one",
            "query": "view=full",
        }))
    );
}

async fn run_body_extractor<C: ChargeConfig>(
    challenger: impl ChargeChallenger,
    auth_header: Option<&str>,
    body: &'static str,
) -> Result<MppChargeWithBody<C>, MppChargeRejection> {
    let state: Arc<dyn ChargeChallenger> = Arc::new(challenger);
    let mut builder = Request::builder().uri("/test");
    if let Some(auth) = auth_header {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let req = builder.body(axum_core::body::Body::from(body)).unwrap();
    MppChargeWithBody::<C>::from_request(req, &state).await
}

#[tokio::test]
async fn test_extractor_no_auth_returns_challenge() {
    let result = run_extractor::<OneCent>(MockChallenger { accept: true }, None).await;
    let err = result.unwrap_err();
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
}

#[tokio::test]
async fn test_extractor_valid_payment_returns_receipt() {
    let result = run_extractor::<OneCent>(
        MockChallenger { accept: true },
        Some("Payment eyJmYWtlIjp0cnVlfQ"),
    )
    .await;
    let charge = result.unwrap();
    assert_eq!(charge.receipt.reference, "0xabc");
}

#[tokio::test]
async fn test_extractor_fails_closed_when_challenger_does_not_verify_scope() {
    use crate::protocol::core::headers::format_authorization;
    use crate::protocol::core::{PaymentCredential, PaymentPayload};

    struct LegacyChallenger;

    impl ChargeChallenger for LegacyChallenger {
        fn challenge(
            &self,
            amount: &str,
            _options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            Ok(PaymentChallenge::new(
                "mock-id",
                "mock-realm",
                "tempo",
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({"amount": amount})).unwrap(),
            ))
        }

        fn verify_payment(
            &self,
            _credential_str: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            Box::pin(std::future::ready(Ok(Receipt {
                status: crate::protocol::core::ReceiptStatus::Success,
                method: crate::protocol::core::MethodName::new("tempo"),
                timestamp: "2025-01-01T00:00:00Z".into(),
                reference: "0xlegacy".into(),
                external_id: None,
                subscription_id: None,
                funding_currency: None,
                extensions: serde_json::Map::new(),
            })))
        }
    }

    // A well-formed credential for this challenger's own (unscoped) challenge.
    let challenge = LegacyChallenger
        .challenge("0.01", ChallengeOptions::default())
        .unwrap();
    let auth = format_authorization(&PaymentCredential::new(
        challenge.to_echo(),
        PaymentPayload::hash("0xabc"),
    ))
    .unwrap();

    let err = run_extractor::<OneCent>(LegacyChallenger, Some(&auth))
        .await
        .unwrap_err();
    assert!(matches!(err, MppChargeRejection::Problem(_)));
    assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);

    let err = run_body_extractor::<OneCent>(LegacyChallenger, Some(&auth), "{}")
        .await
        .unwrap_err();
    assert!(matches!(err, MppChargeRejection::Problem(_)));
    assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
}

// Binds the framework scope into the challenge request and implements only
// the required verifier, relying on the default scope check.
struct ScopedChallenger;

impl ChargeChallenger for ScopedChallenger {
    fn challenge(
        &self,
        amount: &str,
        options: ChallengeOptions,
    ) -> Result<PaymentChallenge, String> {
        let mut request = serde_json::json!({"amount": amount});
        if let Some(description) = options.description {
            request["description"] = description.into();
        }
        if let Some(scope) = options.mppx_scope {
            request["_mppx_scope"] = scope;
        }
        Ok(PaymentChallenge::new(
            "mock-id",
            "mock-realm",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&request).unwrap(),
        ))
    }

    fn challenge_with_body(
        &self,
        amount: &str,
        options: ChallengeOptions,
        body: &[u8],
    ) -> Result<PaymentChallenge, String> {
        let mut challenge = self.challenge(amount, options)?;
        // A stand-in for the body's content digest: the body bytes in hex.
        let hex: String = body.iter().map(|byte| format!("{byte:02x}")).collect();
        challenge.digest = Some(format!("sha-256={hex}"));
        Ok(challenge)
    }

    fn verify_payment(
        &self,
        _credential_str: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>> {
        Box::pin(std::future::ready(Ok(Receipt {
            status: crate::protocol::core::ReceiptStatus::Success,
            method: crate::protocol::core::MethodName::new("tempo"),
            timestamp: "2025-01-01T00:00:00Z".into(),
            reference: "0xscoped".into(),
            external_id: None,
            subscription_id: None,
            funding_currency: None,
            extensions: serde_json::Map::new(),
        })))
    }
}

#[tokio::test]
async fn test_custom_challenger_verifies_scoped_credential_by_default() {
    use crate::protocol::core::headers::{format_authorization, parse_www_authenticate};
    use crate::protocol::core::{PaymentCredential, PaymentPayload};
    use axum::routing::get;
    use tower::ServiceExt;

    async fn paid(_charge: MppCharge<OneCent>) -> &'static str {
        "paid"
    }

    let state: Arc<dyn ChargeChallenger> = Arc::new(ScopedChallenger);
    let app = axum::Router::new()
        .route("/premium", get(paid))
        .route("/other", get(paid))
        .with_state(state);
    let get_with = |uri: &str, auth: Option<&str>| {
        let mut builder = http_types::Request::builder().uri(uri);
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(axum::body::Body::empty()).unwrap()
    };

    let response = app
        .clone()
        .oneshot(get_with("/premium", None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let challenge = parse_www_authenticate(
        response.headers()[WWW_AUTHENTICATE_HEADER]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let credential = PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xabc"));
    let auth = format_authorization(&credential).unwrap();

    let response = app
        .clone()
        .oneshot(get_with("/premium", Some(&auth)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app.oneshot(get_with("/other", Some(&auth))).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
}

#[tokio::test]
async fn test_custom_challenger_default_accepts_credential_with_description() {
    use axum::routing::get;
    use tower::ServiceExt;

    struct Described;
    impl ChargeConfig for Described {
        fn amount() -> &'static str {
            "0.01"
        }
        fn description() -> Option<&'static str> {
            Some("Premium content")
        }
    }

    async fn paid(_charge: MppCharge<Described>) -> &'static str {
        "paid"
    }
    async fn paid_with_body(_charge: MppChargeWithBody<Described>) -> &'static str {
        "paid"
    }

    let state: Arc<dyn ChargeChallenger> = Arc::new(ScopedChallenger);
    let app = axum::Router::new()
        .route("/premium", get(paid).post(paid_with_body))
        .with_state(state);
    let request = |method: &str, auth: Option<&str>| {
        let mut builder = http_types::Request::builder()
            .method(method)
            .uri("/premium");
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(axum::body::Body::from("{}")).unwrap()
    };

    for method in ["GET", "POST"] {
        let response = app.clone().oneshot(request(method, None)).await.unwrap();
        let auth = credential_for(&response);
        let response = app
            .clone()
            .oneshot(request(method, Some(&auth)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{method}");
    }
}

/// Pays the challenge in a 402 response by echoing it in a credential.
fn credential_for(response: &axum::response::Response) -> String {
    use crate::protocol::core::headers::{format_authorization, parse_www_authenticate};
    use crate::protocol::core::{PaymentCredential, PaymentPayload};

    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let challenge = parse_www_authenticate(
        response.headers()[WWW_AUTHENTICATE_HEADER]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    format_authorization(&PaymentCredential::new(
        challenge.to_echo(),
        PaymentPayload::hash("0xabc"),
    ))
    .unwrap()
}

#[tokio::test]
async fn test_custom_challenger_default_rejects_credential_for_other_amount() {
    use axum::routing::get;
    use tower::ServiceExt;

    struct OneDollarItem;
    impl ChargeConfig for OneDollarItem {
        fn amount() -> &'static str {
            "1.00"
        }
    }

    async fn cheap(_charge: MppCharge<OneCent>) -> &'static str {
        "cheap"
    }
    async fn expensive(_charge: MppCharge<OneDollarItem>) -> &'static str {
        "expensive"
    }

    // Same path and query, so the same framework scope, but different prices.
    let state: Arc<dyn ChargeChallenger> = Arc::new(ScopedChallenger);
    let app = axum::Router::new()
        .route("/item", get(cheap).post(expensive))
        .with_state(state);
    let request = |method: &str, auth: Option<&str>| {
        let mut builder = http_types::Request::builder().method(method).uri("/item");
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(axum::body::Body::empty()).unwrap()
    };

    let response = app.clone().oneshot(request("GET", None)).await.unwrap();
    let cheap_auth = credential_for(&response);

    let response = app
        .clone()
        .oneshot(request("GET", Some(&cheap_auth)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .oneshot(request("POST", Some(&cheap_auth)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
}

#[tokio::test]
async fn test_custom_challenger_default_rejects_credential_for_other_body() {
    use axum::routing::post;
    use tower::ServiceExt;

    async fn paid(_charge: MppChargeWithBody<OneCent>) -> &'static str {
        "paid"
    }

    let state: Arc<dyn ChargeChallenger> = Arc::new(ScopedChallenger);
    let app = axum::Router::new()
        .route("/upload", post(paid))
        .with_state(state);
    let request = |body: &'static str, auth: Option<&str>| {
        let mut builder = http_types::Request::builder().method("POST").uri("/upload");
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        builder.body(axum::body::Body::from(body)).unwrap()
    };

    let response = app.clone().oneshot(request("a", None)).await.unwrap();
    let auth = credential_for(&response);

    let response = app
        .clone()
        .oneshot(request("b", Some(&auth)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);

    let response = app.oneshot(request("a", Some(&auth))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_extractor_invalid_payment_returns_challenge_for_retry() {
    let result = run_extractor::<OneCent>(
        MockChallenger { accept: false },
        Some("Payment eyJmYWtlIjp0cnVlfQ"),
    )
    .await;
    let err = result.unwrap_err();
    assert!(matches!(err, MppChargeRejection::Problem(_)));
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    assert!(resp.headers().contains_key(WWW_AUTHENTICATE_HEADER));
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
}

#[tokio::test]
async fn test_extractor_wrong_scheme_returns_challenge() {
    let result =
        run_extractor::<OneCent>(MockChallenger { accept: true }, Some("Bearer some-token")).await;
    let err = result.unwrap_err();
    assert!(matches!(err, MppChargeRejection::Challenge(_)));
}

#[tokio::test]
async fn test_extractor_custom_amount() {
    #[derive(Debug)]
    struct TenCents;
    impl ChargeConfig for TenCents {
        fn amount() -> &'static str {
            "0.10"
        }
    }

    let result = run_extractor::<TenCents>(MockChallenger { accept: true }, None).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_extractor_challenge_failure_returns_internal_error() {
    struct FailingChallenger;
    impl ChargeChallenger for FailingChallenger {
        fn challenge(
            &self,
            _amount: &str,
            _options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            Err("config error".into())
        }
        fn verify_payment(
            &self,
            _credential_str: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            Box::pin(std::future::ready(Err("unused".into())))
        }
    }

    let state: Arc<dyn ChargeChallenger> = Arc::new(FailingChallenger);
    let req = http_types::Request::builder()
        .uri("/test")
        .body(())
        .unwrap();
    let (mut parts, _body) = req.into_parts();
    let result = MppCharge::<OneCent>::from_request_parts(&mut parts, &state).await;
    let err = result.unwrap_err();
    assert!(matches!(err, MppChargeRejection::InternalError(_)));
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn test_extractor_malformed_payment_credential_returns_verification_failed() {
    let result = run_extractor::<OneCent>(
        MockChallenger { accept: false },
        Some("Payment !!not-base64!!"),
    )
    .await;
    let err = result.unwrap_err();
    assert!(matches!(err, MppChargeRejection::Problem(_)));
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
}

#[tokio::test]
async fn test_body_extractor_challenge_binds_request_body() {
    let seen_challenge_body = Arc::new(std::sync::Mutex::new(None));
    let seen_verify_body = Arc::new(std::sync::Mutex::new(None));
    let result = run_body_extractor::<OneCent>(
        BodyAwareChallenger {
            seen_challenge_body: seen_challenge_body.clone(),
            seen_verify_body,
        },
        None,
        r#"{"query":"paid"}"#,
    )
    .await;

    let err = result.unwrap_err();
    let challenge = match err {
        MppChargeRejection::Challenge(PaymentRequired(challenge)) => challenge,
        other => panic!("expected challenge rejection, got {other:?}"),
    };
    assert_eq!(
        challenge.digest.as_deref(),
        Some(crate::body_digest::compute(br#"{"query":"paid"}"#).as_str())
    );
    assert_eq!(
        seen_challenge_body.lock().unwrap().as_deref(),
        Some(br#"{"query":"paid"}"#.as_slice())
    );
}

#[tokio::test]
async fn test_body_extractor_verifies_and_preserves_request_body() {
    let seen_challenge_body = Arc::new(std::sync::Mutex::new(None));
    let seen_verify_body = Arc::new(std::sync::Mutex::new(None));
    let result = run_body_extractor::<OneCent>(
        BodyAwareChallenger {
            seen_challenge_body,
            seen_verify_body: seen_verify_body.clone(),
        },
        Some("Payment eyJmYWtlIjp0cnVlfQ"),
        r#"{"query":"paid"}"#,
    )
    .await;

    let charge = result.unwrap();
    assert_eq!(charge.receipt.reference, "0xbody-aware");
    assert_eq!(charge.body.as_ref(), br#"{"query":"paid"}"#);
    assert_eq!(
        seen_verify_body.lock().unwrap().as_deref(),
        Some(br#"{"query":"paid"}"#.as_slice())
    );
}

#[tokio::test]
async fn test_body_extractor_binds_no_digest_without_a_body() {
    let seen_challenge_body = Arc::new(std::sync::Mutex::new(None));
    let result = run_body_extractor::<OneCent>(
        BodyAwareChallenger {
            seen_challenge_body: seen_challenge_body.clone(),
            seen_verify_body: Arc::new(std::sync::Mutex::new(None)),
        },
        None,
        "",
    )
    .await;

    let challenge = match result.unwrap_err() {
        MppChargeRejection::Challenge(PaymentRequired(challenge)) => challenge,
        other => panic!("expected challenge rejection, got {other:?}"),
    };
    assert_eq!(challenge.digest, None);
    assert_eq!(seen_challenge_body.lock().unwrap().as_deref(), None);
}

#[tokio::test]
async fn test_body_extractor_checks_an_echoed_digest_against_an_empty_body() {
    use crate::protocol::core::headers::format_authorization;
    use crate::protocol::core::{PaymentCredential, PaymentPayload};

    let seen_verify_body = Arc::new(std::sync::Mutex::new(None));
    let challenger = BodyAwareChallenger {
        seen_challenge_body: Arc::new(std::sync::Mutex::new(None)),
        seen_verify_body: seen_verify_body.clone(),
    };
    // A Challenge bound to the empty body, as earlier releases issued.
    let challenge = challenger
        .challenge_with_body("0.01", ChallengeOptions::default(), b"")
        .unwrap();
    let auth = format_authorization(&PaymentCredential::new(
        challenge.to_echo(),
        PaymentPayload::hash("0xabc"),
    ))
    .unwrap();

    let charge = run_body_extractor::<OneCent>(challenger, Some(&auth), "")
        .await
        .unwrap();
    assert_eq!(charge.receipt.reference, "0xbody-aware");
    assert_eq!(
        seen_verify_body.lock().unwrap().as_deref(),
        Some(b"".as_slice())
    );
}

async fn post_to_body_extractor(body: axum_core::body::Body) -> StatusCode {
    use axum::routing::post;
    use tower::ServiceExt;

    async fn paid(_charge: MppChargeWithBody<OneCent>) {}

    let state: Arc<dyn ChargeChallenger> = Arc::new(MockChallenger { accept: true });
    let app = axum::Router::new()
        .route("/paid", post(paid))
        .layer(axum_core::extract::DefaultBodyLimit::max(1024))
        .with_state(state);

    let req = Request::builder()
        .method("POST")
        .uri("/paid")
        .body(body)
        .unwrap();
    app.oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn test_body_extractor_respects_default_body_limit() {
    use futures_util::StreamExt;

    let chunks = futures_util::stream::iter(0..).map(|i| {
        assert!(i < 4, "body read past the limit");
        Ok::<_, std::convert::Infallible>(Bytes::from_static(&[0; 512]))
    });
    let status = post_to_body_extractor(axum_core::body::Body::from_stream(chunks)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn test_body_extractor_body_read_error_returns_400() {
    let chunks = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("reset"))]);
    let status = post_to_body_extractor(axum_core::body::Body::from_stream(chunks)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_extractor_uses_route_aware_verification_path() {
    struct RouteAwareChallenger {
        seen_amount: Arc<std::sync::Mutex<Option<String>>>,
    }

    impl ChargeChallenger for RouteAwareChallenger {
        fn challenge(
            &self,
            amount: &str,
            _options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            Ok(PaymentChallenge::new(
                "mock-id",
                "mock-realm",
                "tempo",
                "charge",
                Base64UrlJson::from_value(&serde_json::json!({"amount": amount})).unwrap(),
            ))
        }

        fn verify_payment(
            &self,
            _credential_str: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            Box::pin(std::future::ready(Err(
                "legacy verifier should not be called".into(),
            )))
        }

        fn verify_payment_for_amount(
            &self,
            _credential_str: &str,
            amount: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            *self.seen_amount.lock().unwrap() = Some(amount.to_string());
            Box::pin(std::future::ready(Ok(Receipt {
                status: crate::protocol::core::ReceiptStatus::Success,
                method: crate::protocol::core::MethodName::new("tempo"),
                timestamp: "2025-01-01T00:00:00Z".into(),
                reference: "0xroute-aware".into(),
                external_id: None,
                subscription_id: None,
                funding_currency: None,
                extensions: serde_json::Map::new(),
            })))
        }

        fn verify_payment_for_amount_and_scope(
            &self,
            credential_str: &str,
            amount: &str,
            _mppx_scope: Option<serde_json::Value>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            self.verify_payment_for_amount(credential_str, amount)
        }
    }

    let seen_amount = Arc::new(std::sync::Mutex::new(None));
    let result = run_extractor::<OneCent>(
        RouteAwareChallenger {
            seen_amount: seen_amount.clone(),
        },
        Some("Payment eyJmYWtlIjp0cnVlfQ"),
    )
    .await;

    let charge = result.unwrap();
    assert_eq!(charge.receipt.reference, "0xroute-aware");
    assert_eq!(seen_amount.lock().unwrap().as_deref(), Some("0.01"));
}

// Framework route-replay conformance: exercise the real extractor
// (`MppCharge<C>`) and per-route amount selection against the production
// binding logic, matching the two-price axum-extractor example.
#[cfg(feature = "tempo")]
mod route_replay {
    use super::*;
    use crate::protocol::core::headers::format_authorization;
    use crate::protocol::core::{PaymentCredential, PaymentPayload};
    use crate::protocol::intents::ChargeRequest;
    use crate::protocol::traits::VerificationError;
    use crate::server::{ChargeMethod, Mpp};
    use std::future::Future;

    #[derive(Debug)]
    struct OneDollar;
    impl ChargeConfig for OneDollar {
        fn amount() -> &'static str {
            "1.00"
        }
    }

    // Chain-free charge method so verification never needs RPC.
    #[derive(Clone)]
    struct SuccessMethod;

    #[allow(clippy::manual_async_fn)]
    impl ChargeMethod for SuccessMethod {
        fn method(&self) -> &str {
            "tempo"
        }
        fn broadcast(
            &self,
            _credential: &PaymentCredential,
            _request: &ChargeRequest,
        ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
            async { Ok(Receipt::success("tempo", "0xtxhash")) }
        }
    }

    // Faithful challenger delegating to the production binding logic.
    #[derive(Clone)]
    struct RealBindingChallenger {
        mpp: Mpp<SuccessMethod>,
    }

    impl RealBindingChallenger {
        fn new() -> Self {
            Self {
                mpp: Mpp::new_with_config(
                    SuccessMethod,
                    "MPP Payment",
                    "test-secret-key-at-least-32-bytes",
                    "0x20c0000000000000000000000000000000000000",
                    "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2",
                ),
            }
        }
    }

    impl ChargeChallenger for RealBindingChallenger {
        fn challenge(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            self.mpp
                .charge_with_options(
                    amount,
                    crate::server::ChargeOptions {
                        description: options.description,
                        mppx_scope: options.mppx_scope.as_ref(),
                        ..Default::default()
                    },
                )
                .map(|mut offers| offers.remove(0))
                .map_err(|e| e.to_string())
        }

        fn verify_payment(
            &self,
            credential_str: &str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            let credential = match parse_authorization(credential_str) {
                Ok(c) => c,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let mpp = self.mpp.clone();
            Box::pin(async move {
                mpp.broadcast_credential(&credential)
                    .await
                    .map_err(|e| e.to_string())
            })
        }

        fn verify_payment_for_amount(
            &self,
            credential_str: &str,
            amount: &str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            let credential = match parse_authorization(credential_str) {
                Ok(c) => c,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let expected = match self
                .mpp
                .charge(amount)
                .map(|mut offers| offers.remove(0))
                .and_then(|c| c.request.decode())
            {
                Ok(req) => req,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let mpp = self.mpp.clone();
            Box::pin(async move {
                mpp.verify_credential_with_expected_request(&credential, &expected)
                    .await
                    .map_err(|e| e.to_string())
            })
        }

        fn verify_payment_for_amount_and_scope(
            &self,
            credential_str: &str,
            amount: &str,
            mppx_scope: Option<serde_json::Value>,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            let credential = match parse_authorization(credential_str) {
                Ok(c) => c,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let expected = match self
                .mpp
                .charge_with_options(
                    amount,
                    crate::server::ChargeOptions {
                        mppx_scope: mppx_scope.as_ref(),
                        ..Default::default()
                    },
                )
                .map(|mut offers| offers.remove(0))
                .and_then(|c| c.request.decode())
            {
                Ok(req) => req,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let mpp = self.mpp.clone();
            Box::pin(async move {
                mpp.verify_credential_with_expected_request(&credential, &expected)
                    .await
                    .map_err(|e| e.to_string())
            })
        }
    }

    // Mint an `Authorization: Payment …` string for the given route amount.
    fn scope_for_uri(uri: &str) -> serde_json::Value {
        let req = http_types::Request::builder().uri(uri).body(()).unwrap();
        let (parts, _body) = req.into_parts();
        mppx_scope_from_parts(&parts).unwrap()
    }

    fn mint_credential(challenger: &RealBindingChallenger, amount: &str) -> String {
        mint_scoped_credential(challenger, amount, "/test")
    }

    fn mint_scoped_credential(
        challenger: &RealBindingChallenger,
        amount: &str,
        uri: &str,
    ) -> String {
        let challenge = challenger
            .challenge(
                amount,
                ChallengeOptions {
                    mppx_scope: Some(scope_for_uri(uri)),
                    ..Default::default()
                },
            )
            .unwrap();
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
        format_authorization(&credential).unwrap()
    }

    #[tokio::test]
    async fn test_extractor_accepts_credential_on_matching_route() {
        let challenger = RealBindingChallenger::new();
        let auth = mint_credential(&challenger, OneCent::amount());

        let charge = run_extractor::<OneCent>(challenger, Some(&auth))
            .await
            .expect("credential minted for the route must verify");
        assert_eq!(charge.receipt.reference, "0xtxhash");
    }

    #[tokio::test]
    async fn test_extractor_rejects_cross_route_credential_replay() {
        let challenger = RealBindingChallenger::new();
        // Mint for the cheap route, replay on the expensive route.
        let auth = mint_credential(&challenger, OneCent::amount());

        let err = run_extractor::<OneDollar>(challenger, Some(&auth))
            .await
            .expect_err("cross-route replay must be rejected");
        assert!(matches!(err, MppChargeRejection::Problem(_)));
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }

    #[tokio::test]
    async fn test_extractor_selects_per_route_amount() {
        let challenger = RealBindingChallenger::new();
        // A credential minted at $1.00 is accepted by the premium route...
        let auth = mint_credential(&challenger, OneDollar::amount());
        assert!(run_extractor::<OneDollar>(challenger.clone(), Some(&auth))
            .await
            .is_ok());
        // ...but rejected by the cheap route, proving the extractor passes
        // each route's own `ChargeConfig::amount()` to verification.
        let err = run_extractor::<OneCent>(challenger, Some(&auth))
            .await
            .expect_err("premium credential must not satisfy the cheap route");
        assert!(matches!(err, MppChargeRejection::Problem(_)));
    }

    #[tokio::test]
    async fn test_extractor_rejects_cross_resource_credential_replay() {
        let challenger = RealBindingChallenger::new();
        let auth = mint_scoped_credential(&challenger, OneCent::amount(), "/paid/one?view=full");

        let err = run_extractor_with_uri::<OneCent>(challenger, Some(&auth), "/paid/two?view=full")
            .await
            .expect_err("same-price cross-resource replay must be rejected");
        assert!(matches!(err, MppChargeRejection::Problem(_)));
        assert_eq!(err.into_response().status(), StatusCode::PAYMENT_REQUIRED);
    }
}

#[cfg(feature = "tempo")]
mod currency_offers {
    use super::*;
    use crate::protocol::core::headers::{format_authorization, parse_www_authenticate_all};
    use crate::protocol::core::{PaymentCredential, PaymentPayload};
    use crate::protocol::intents::ChargeRequest;
    use crate::protocol::methods::tempo::{CHAIN_ID, OUSD, PATH_USD, USDC};
    use crate::protocol::traits::VerificationError;
    use crate::server::{tempo, ChargeMethod, Mpp, TempoConfig};
    use std::future::Future;

    #[cfg(feature = "stripe")]
    use crate::server::{stripe, StripeConfig};

    const RECIPIENT: &str = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2";

    #[derive(Clone)]
    struct SuccessMethod;

    #[allow(clippy::manual_async_fn)]
    impl ChargeMethod for SuccessMethod {
        fn method(&self) -> &str {
            "tempo"
        }
        fn broadcast(
            &self,
            _credential: &PaymentCredential,
            _request: &ChargeRequest,
        ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
            async { Ok(Receipt::success("tempo", "0xtxhash")) }
        }
    }

    /// RPC-free challenger mirroring the Tempo `ChargeChallenger` binding.
    #[derive(Clone)]
    struct OffersChallenger {
        mpp: Mpp<SuccessMethod>,
    }

    impl OffersChallenger {
        fn new(currencies: &[&str]) -> Self {
            Self {
                mpp: Mpp::new_with_config(
                    SuccessMethod,
                    "MPP Payment",
                    "test-secret-key-at-least-32-bytes",
                    "",
                    RECIPIENT,
                )
                .with_currencies(currencies.iter().map(|c| c.to_string()).collect()),
            }
        }

        fn options(options: &ChallengeOptions) -> crate::server::ChargeOptions<'_> {
            crate::server::ChargeOptions {
                description: options.description,
                mppx_scope: options.mppx_scope.as_ref(),
                ..Default::default()
            }
        }
    }

    impl ChargeChallenger for OffersChallenger {
        fn challenge(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            self.mpp
                .charge_with_options(amount, Self::options(&options))
                .map(|mut offers| offers.remove(0))
                .map_err(|e| e.to_string())
        }

        fn verify_payment(
            &self,
            credential_str: &str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            self.verify_payment_for_amount_and_scope(credential_str, "0.01", None)
        }

        fn verify_payment_for_amount_and_scope(
            &self,
            credential_str: &str,
            amount: &str,
            mppx_scope: Option<serde_json::Value>,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            let credential = match parse_authorization(credential_str) {
                Ok(c) => c,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            // Same as the Tempo binding: expected request from the preferred offer.
            let options = ChallengeOptions {
                mppx_scope,
                ..Default::default()
            };
            let expected = match self
                .mpp
                .charge_with_options(amount, Self::options(&options))
                .map(|mut offers| offers.remove(0))
                .and_then(|c| c.request.decode::<ChargeRequest>())
            {
                Ok(req) => req,
                Err(e) => return Box::pin(std::future::ready(Err(e.to_string()))),
            };
            let mpp = self.mpp.clone();
            Box::pin(async move {
                mpp.verify_credential_with_expected_request(&credential, &expected)
                    .await
                    .map_err(|e| e.to_string())
            })
        }

        fn challenges(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<Vec<PaymentChallenge>, String> {
            self.mpp
                .charge_with_options(amount, Self::options(&options))
                .map_err(|e| e.to_string())
        }
    }

    fn currencies_of(challenges: &[PaymentChallenge]) -> Vec<String> {
        challenges
            .iter()
            .map(|c| c.request.decode::<ChargeRequest>().unwrap().currency)
            .collect()
    }

    fn response_offers(rejection: MppChargeRejection) -> Vec<PaymentChallenge> {
        let resp = rejection.into_response();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let values: Vec<&str> = resp
            .headers()
            .get_all(WWW_AUTHENTICATE_HEADER)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        let challenges: Vec<PaymentChallenge> = parse_www_authenticate_all(values.clone())
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        // One header per offer.
        assert_eq!(values.len(), challenges.len());
        challenges
    }

    fn scoped_auth(challenger: &OffersChallenger, currency: &str) -> String {
        let req = http_types::Request::builder()
            .uri("/test")
            .body(())
            .unwrap();
        let (parts, _body) = req.into_parts();
        let challenges = challenger
            .challenges(
                OneCent::amount(),
                ChallengeOptions {
                    mppx_scope: mppx_scope_from_parts(&parts),
                    ..Default::default()
                },
            )
            .unwrap();
        let challenge = challenges
            .iter()
            .find(|c| c.request.decode::<ChargeRequest>().unwrap().currency == currency)
            .unwrap();
        let credential =
            PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
        format_authorization(&credential).unwrap()
    }

    #[tokio::test]
    async fn test_extractor_returns_every_offer_in_order() {
        let err = run_extractor::<OneCent>(OffersChallenger::new(&[OUSD, USDC]), None)
            .await
            .unwrap_err();
        assert!(matches!(err, MppChargeRejection::Offers(_)));
        let offers = response_offers(err);
        assert_eq!(currencies_of(&offers), [OUSD, USDC]);
        assert!(offers
            .iter()
            .all(|c| c.verify("test-secret-key-at-least-32-bytes")));
    }

    #[tokio::test]
    async fn test_extractor_single_offer_keeps_challenge_variant() {
        let err = run_extractor::<OneCent>(OffersChallenger::new(&[PATH_USD]), None)
            .await
            .unwrap_err();
        let MppChargeRejection::Challenge(PaymentRequired(challenge)) = err else {
            panic!("single offer should use the Challenge variant: {err:?}");
        };
        assert_eq!(currencies_of(&[challenge]), [PATH_USD]);
    }

    #[tokio::test]
    async fn test_extractor_accepts_credential_for_each_offer() {
        let challenger = OffersChallenger::new(&[OUSD, USDC]);
        for currency in [OUSD, USDC] {
            let auth = scoped_auth(&challenger, currency);
            let charge = run_extractor::<OneCent>(challenger.clone(), Some(&auth))
                .await
                .unwrap_or_else(|err| panic!("{currency} credential rejected: {err:?}"));
            assert_eq!(charge.receipt.reference, "0xtxhash");
        }
    }

    #[tokio::test]
    async fn test_extractor_rejects_non_offered_currency_with_all_offers() {
        // Credential minted by a server that offered pathUSD, replayed against
        // a server (same secret/realm) that only accepts OUSD and USDC.e.
        let auth = scoped_auth(&OffersChallenger::new(&[PATH_USD]), PATH_USD);
        let err = run_extractor::<OneCent>(OffersChallenger::new(&[OUSD, USDC]), Some(&auth))
            .await
            .unwrap_err();
        assert!(matches!(err, MppChargeRejection::Problem(_)));
        assert_eq!(currencies_of(&response_offers(err)), [OUSD, USDC]);
    }

    #[tokio::test]
    async fn test_tempo_challenger_reports_typed_problems() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .rpc_url("http://127.0.0.1:1")
            .chain_id(CHAIN_ID)
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let unpaid = run_extractor::<OneCent>(mpp.clone(), None)
            .await
            .unwrap_err();
        let offer = response_offers(unpaid).remove(0);
        let authorization = |challenge: &PaymentChallenge| {
            let credential =
                PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
            format_authorization(&credential).unwrap()
        };
        let rejected = |rejection| match rejection {
            MppChargeRejection::Problem(rejected) => rejected,
            other => panic!("unexpected rejection: {other:?}"),
        };

        let mut forged = offer.clone();
        forged.id = "forged".to_string();
        let err = run_extractor::<OneCent>(mpp.clone(), Some(&authorization(&forged)))
            .await
            .unwrap_err();
        let problem = rejected(err);
        assert!(problem.problem.problem_type.ends_with("/invalid-challenge"));
        assert_eq!(currencies_of(&problem.offers), [OUSD, USDC]);

        // The chain ID lookup hits an unreachable RPC.
        let err = run_extractor::<OneCent>(mpp, Some(&authorization(&offer)))
            .await
            .unwrap_err();
        let problem = rejected(err);
        assert_eq!(problem.problem.status, 500);
        assert!(problem.offers.is_empty());
    }

    #[tokio::test]
    async fn test_default_realm_binds_challenge_and_verification_to_http_hostname() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .rpc_url("http://127.0.0.1:1")
            .chain_id(CHAIN_ID)
            .trusted_hosts(["api.example.test", "other.example.test"])
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let first = response_offers(
            run_extractor_with_uri::<OneCent>(mpp.clone(), None, "https://api.example.test/test")
                .await
                .unwrap_err(),
        )
        .remove(0);
        assert_eq!(first.realm, "api.example.test");
        assert_eq!(mpp.realm(), "localhost");

        let credential =
            PaymentCredential::new(first.to_echo(), PaymentPayload::hash("0xdeadbeef"));
        let authorization = format_authorization(&credential).unwrap();
        let wrong_host = run_extractor_with_uri::<OneCent>(
            mpp.clone(),
            Some(&authorization),
            "https://other.example.test/test",
        )
        .await
        .unwrap_err();
        let MppChargeRejection::Problem(problem) = wrong_host else {
            panic!("expected a payment problem for a credential from another hostname");
        };
        assert!(problem.problem.problem_type.ends_with("/invalid-challenge"));
        assert_eq!(problem.offers[0].realm, "other.example.test");

        // The matching hostname passes realm verification and reaches the
        // intentionally unreachable RPC provider.
        let same_host = run_extractor_with_uri::<OneCent>(
            mpp,
            Some(&authorization),
            "https://api.example.test/test",
        )
        .await
        .unwrap_err();
        let MppChargeRejection::Problem(problem) = same_host else {
            panic!("expected the unreachable RPC to fail verification");
        };
        assert_eq!(problem.problem.status, 500);
    }

    #[tokio::test]
    async fn test_untrusted_host_cannot_choose_proof_realm() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .trusted_hosts(["api.example.test"])
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let offer = response_offers(
            run_extractor_with_uri::<OneCent>(mpp, None, "https://attacker.example.test/test")
                .await
                .unwrap_err(),
        )
        .remove(0);
        assert_eq!(offer.realm, "localhost");
    }

    #[tokio::test]
    async fn test_explicit_realm_overrides_http_hostname() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .realm("configured.example.test")
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let offer = response_offers(
            run_extractor_with_uri::<OneCent>(mpp, None, "https://api.example.test/test")
                .await
                .unwrap_err(),
        )
        .remove(0);
        assert_eq!(offer.realm, "configured.example.test");
    }

    #[cfg(feature = "stripe")]
    #[tokio::test]
    async fn test_stripe_default_realm_uses_http_hostname() {
        let mpp = Mpp::create_stripe(
            stripe(StripeConfig {
                secret_key: "sk_test_not_sent",
                network_id: "internal",
                payment_method_types: &["card"],
                currency: "usd",
                decimals: 2,
            })
            .memory_store()
            .trusted_hosts(["billing.example.test"])
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let offer = response_offers(
            run_extractor_with_uri::<OneCent>(mpp, None, "https://billing.example.test/paid")
                .await
                .unwrap_err(),
        )
        .remove(0);
        assert_eq!(offer.realm, "billing.example.test");
    }

    /// Sends `request` to a router whose state is the `Mpp` itself, with one
    /// `MppCharge` route and one `MppChargeWithBody` route.
    async fn serve_with_mpp_state<M, S>(
        mpp: Mpp<M, S>,
        request: http_types::Request<axum::body::Body>,
    ) -> axum::response::Response
    where
        Mpp<M, S>: ChargeChallenger + Clone,
    {
        use axum::routing::{get, post};
        use tower::ServiceExt;

        async fn paid(charge: MppCharge<OneCent>) -> WithReceipt<&'static str> {
            WithReceipt {
                receipt: charge.receipt,
                body: "paid",
            }
        }
        async fn paid_body(_charge: MppChargeWithBody<OneCent>) -> &'static str {
            "paid"
        }

        let app: axum::Router = axum::Router::new()
            .route("/paid", get(paid))
            .route("/paid-body", post(paid_body))
            .with_state(mpp);
        app.oneshot(request).await.unwrap()
    }

    fn header_offers(resp: &axum::response::Response) -> Vec<PaymentChallenge> {
        parse_www_authenticate_all(
            resp.headers()
                .get_all(WWW_AUTHENTICATE_HEADER)
                .iter()
                .map(|v| v.to_str().unwrap()),
        )
        .into_iter()
        .map(|r| r.unwrap())
        .collect()
    }

    #[tokio::test]
    async fn test_tempo_mpp_works_as_router_state() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .chain_id(CHAIN_ID)
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();

        let resp = serve_with_mpp_state(
            mpp.clone(),
            http_types::Request::builder()
                .uri("/paid")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(currencies_of(&header_offers(&resp)), [OUSD, USDC]);

        let resp = serve_with_mpp_state(
            mpp,
            http_types::Request::builder()
                .method("POST")
                .uri("/paid-body")
                .body(axum::body::Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(!header_offers(&resp).is_empty());
    }

    #[cfg(feature = "stripe")]
    #[tokio::test]
    async fn test_stripe_mpp_works_as_router_state() {
        let mpp = Mpp::create_stripe(
            stripe(StripeConfig {
                secret_key: "sk_test_not_sent",
                network_id: "internal",
                payment_method_types: &["card"],
                currency: "usd",
                decimals: 2,
            })
            .memory_store()
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();

        let resp = serve_with_mpp_state(
            mpp,
            http_types::Request::builder()
                .uri("/paid")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        let offers = header_offers(&resp);
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].method.as_str(), "stripe");
    }

    #[tokio::test]
    async fn test_tempo_challenger_offers_mainnet_defaults() {
        let mpp = Mpp::create(
            tempo(TempoConfig {
                recipient: RECIPIENT,
            })
            .memory_store()
            .chain_id(CHAIN_ID)
            .secret_key("test-secret-key-at-least-32-bytes"),
        )
        .unwrap();
        let challenger: Arc<dyn ChargeChallenger> = Arc::new(mpp);

        let offers = challenger
            .challenges("0.01", ChallengeOptions::default())
            .unwrap();
        assert_eq!(currencies_of(&offers), [OUSD, USDC]);
        let single = challenger
            .challenge("0.01", ChallengeOptions::default())
            .unwrap();
        assert_eq!(currencies_of(&[single]), [OUSD]);

        let body_offers = challenger
            .challenges_with_body("0.01", ChallengeOptions::default(), b"{}")
            .unwrap();
        assert_eq!(currencies_of(&body_offers), [OUSD, USDC]);
        let digest = crate::body_digest::compute(b"{}");
        assert!(body_offers
            .iter()
            .all(|c| c.digest.as_deref() == Some(digest.as_str())));

        let err = run_extractor::<OneCent>(ArcChallenger(challenger.clone()), None)
            .await
            .unwrap_err();
        assert_eq!(currencies_of(&response_offers(err)), [OUSD, USDC]);

        let err = run_body_extractor::<OneCent>(ArcChallenger(challenger), None, "{}")
            .await
            .unwrap_err();
        assert!(matches!(err, MppChargeRejection::Offers(_)));
        let offers = response_offers(err);
        assert_eq!(currencies_of(&offers), [OUSD, USDC]);
        assert!(offers
            .iter()
            .all(|c| c.digest.as_deref() == Some(digest.as_str())));
    }

    #[test]
    fn test_payment_offers_response_headers() {
        let challenger = OffersChallenger::new(&[OUSD, USDC]);
        let offers = challenger
            .challenges("0.01", ChallengeOptions::default())
            .unwrap();
        let resp = PaymentOffers(offers).into_response();
        assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            resp.headers()
                .get_all(WWW_AUTHENTICATE_HEADER)
                .iter()
                .count(),
            2
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
    }

    /// Forwards to a shared challenger so tests can reuse one `Arc`.
    struct ArcChallenger(Arc<dyn ChargeChallenger>);

    impl ChargeChallenger for ArcChallenger {
        fn challenge(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            self.0.challenge(amount, options)
        }

        fn verify_payment(
            &self,
            credential_str: &str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<Receipt, String>> + Send>> {
            self.0.verify_payment(credential_str)
        }

        fn challenges(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<Vec<PaymentChallenge>, String> {
            self.0.challenges(amount, options)
        }

        fn challenges_with_body(
            &self,
            amount: &str,
            options: ChallengeOptions,
            body: &[u8],
        ) -> Result<Vec<PaymentChallenge>, String> {
            self.0.challenges_with_body(amount, options, body)
        }
    }
}

mod https_only {
    use super::*;

    /// [`MockChallenger`] in HTTPS-only mode.
    struct HttpsOnly(MockChallenger);

    impl ChargeChallenger for HttpsOnly {
        fn challenge(
            &self,
            amount: &str,
            options: ChallengeOptions,
        ) -> Result<PaymentChallenge, String> {
            self.0.challenge(amount, options)
        }

        fn verify_payment(
            &self,
            credential_str: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Receipt, String>> + Send>>
        {
            self.0.verify_payment(credential_str)
        }

        fn require_https(&self) -> bool {
            true
        }
    }

    async fn run(headers: &[(&str, &str)]) -> Result<MppCharge<OneCent>, MppChargeRejection> {
        let state: Arc<dyn ChargeChallenger> = Arc::new(HttpsOnly(MockChallenger { accept: true }));
        let mut builder = http_types::Request::builder().uri("/test");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (mut parts, _body) = builder.body(()).unwrap().into_parts();
        MppCharge::<OneCent>::from_request_parts(&mut parts, &state).await
    }

    #[tokio::test]
    async fn test_plain_http_is_400_without_challenge() {
        for headers in [
            &[("Host", "10.0.0.1:8080")][..],
            &[
                ("Host", "api.example.com"),
                ("Authorization", "Payment abc"),
            ][..],
            &[("Host", "localhost"), ("X-Forwarded-Proto", "http")][..],
        ] {
            let response = run(headers).await.unwrap_err().into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE_HEADER));
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap()
                .to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(body["type"].as_str().unwrap().ends_with("/bad-request"));
            assert!(body["detail"]
                .as_str()
                .unwrap()
                .contains("Payment requires HTTPS"));
        }
    }

    /// An origin-form request over a TLS connection the server terminates
    /// itself, marked with `Tls`, gets a Challenge.
    #[tokio::test]
    async fn test_tls_marker_gets_a_challenge() {
        let state: Arc<dyn ChargeChallenger> = Arc::new(HttpsOnly(MockChallenger { accept: true }));
        let (mut parts, _body) = http_types::Request::builder()
            .uri("/test")
            .header("Host", "api.example.com")
            .extension(crate::https::Tls)
            .body(())
            .unwrap()
            .into_parts();
        let response = MppCharge::<OneCent>::from_request_parts(&mut parts, &state)
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
        assert!(response.headers().contains_key(WWW_AUTHENTICATE_HEADER));
    }

    #[tokio::test]
    async fn test_https_and_loopback_get_a_challenge() {
        for headers in [
            &[("Host", "127.0.0.1:8080")][..],
            &[("Host", "10.0.0.1"), ("X-Forwarded-Proto", "https")][..],
        ] {
            let response = run(headers).await.unwrap_err().into_response();
            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
            assert!(response.headers().contains_key(WWW_AUTHENTICATE_HEADER));
        }
    }
}

mod core_spec_credentials {
    use super::*;

    async fn run_with_headers(
        headers: &[(&str, &str)],
    ) -> Result<MppCharge<OneCent>, MppChargeRejection> {
        let state: Arc<dyn ChargeChallenger> = Arc::new(MockChallenger { accept: true });
        let mut builder = http_types::Request::builder().uri("/test");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let (mut parts, _body) = builder.body(()).unwrap().into_parts();
        MppCharge::<OneCent>::from_request_parts(&mut parts, &state).await
    }

    async fn body_json(response: axum_core::response::Response) -> serde_json::Value {
        let bytes = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn test_more_than_one_credential_is_400_without_challenge() {
        for headers in [
            &[
                ("Authorization", "Payment abc"),
                ("Payment-Authorization", "Payment def"),
            ][..],
            &[("Authorization", "Payment abc, Payment def")][..],
        ] {
            let response = run_with_headers(headers).await.unwrap_err().into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(!response.headers().contains_key(WWW_AUTHENTICATE_HEADER));
            let body = body_json(response).await;
            assert!(body["type"].as_str().unwrap().ends_with("/bad-request"));
        }
    }

    #[tokio::test]
    async fn test_unselected_field_and_bare_scheme_count_as_absent() {
        for headers in [
            &[("Payment-Authorization", "Payment abc")][..],
            &[("Authorization", "Payment")][..],
        ] {
            let response = run_with_headers(headers).await.unwrap_err().into_response();
            assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
            assert!(response.headers().contains_key(WWW_AUTHENTICATE_HEADER));
            let body = body_json(response).await;
            assert!(body["type"]
                .as_str()
                .unwrap()
                .ends_with("/payment-required"));
            assert_eq!(body["title"], "Payment Required");
        }
    }
}

#[test]
fn test_route_binding_accepts_either_spelling_of_the_same_digest() {
    use crate::protocol::core::headers::format_authorization;
    use crate::protocol::core::{PaymentCredential, PaymentPayload};

    let scope = serde_json::json!("GET /paid");
    let challenge_with = |digest: String| {
        let mut challenge = PaymentChallenge::new(
            "mock-id",
            "mock-realm",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "10000",
                "_mppx_scope": scope,
            }))
            .unwrap(),
        );
        challenge.digest = Some(digest);
        challenge
    };
    let body = b"{\"query\":\"paid\"}";
    let current = crate::body_digest::compute(body);
    // The bare spelling an earlier release issued for the same body.
    let bare = format!(
        "sha-256={}",
        current
            .strip_prefix("sha-256=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap()
    );
    let credential = PaymentCredential::new(
        challenge_with(bare).to_echo(),
        PaymentPayload::hash("0xabc"),
    );
    let auth = format_authorization(&credential).unwrap();

    assert_eq!(
        check_route_binding(&auth, &scope, Ok(challenge_with(current))),
        Ok(())
    );
    assert!(check_route_binding(
        &auth,
        &scope,
        Ok(challenge_with(crate::body_digest::compute(b"other")))
    )
    .is_err());
}

#[test]
fn test_route_binding_compares_unrecognized_digests_as_written() {
    use crate::protocol::core::headers::format_authorization;
    use crate::protocol::core::{PaymentCredential, PaymentPayload};

    let scope = serde_json::json!("GET /paid");
    let challenge_with = |digest: &str| {
        let mut challenge = PaymentChallenge::new(
            "mock-id",
            "mock-realm",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "10000",
                "_mppx_scope": scope,
            }))
            .unwrap(),
        );
        challenge.digest = Some(digest.to_string());
        challenge
    };
    let credential = PaymentCredential::new(
        challenge_with("sha-256=:=:").to_echo(),
        PaymentPayload::hash("0xabc"),
    );
    let auth = format_authorization(&credential).unwrap();
    assert_eq!(
        check_route_binding(&auth, &scope, Ok(challenge_with("sha-256=:=:"))),
        Ok(())
    );
    assert!(check_route_binding(&auth, &scope, Ok(challenge_with("sha-256=:==:"))).is_err());
}
