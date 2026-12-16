//! The Axum extractors with a route identity.

use std::sync::atomic::{AtomicUsize, Ordering};

use http_body_util::BodyExt;

use super::*;
use crate::identity::{
    from_fn, BoxFuture, Handle, IdentityRequest, PaymentCheck, PaymentCheckInput, Rejection,
    Requirement, RouteIdentity, Verification,
};
use crate::protocol::core::headers::format_authorization;
use crate::protocol::core::{Base64UrlJson, PaymentCredential, PaymentPayload};

#[derive(Debug)]
struct OneCent;
impl ChargeConfig for OneCent {
    fn amount() -> &'static str {
        "0.01"
    }
}

/// Accepts every credential, counting verifications.
struct CountingChallenger {
    verified: Arc<AtomicUsize>,
    header: &'static str,
}

impl ChargeChallenger for CountingChallenger {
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
        let verified = self.verified.clone();
        Box::pin(async move {
            // Counted when polled: settlement happens here, not when the future is created.
            verified.fetch_add(1, Ordering::SeqCst);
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

    fn credential_header(&self) -> &str {
        self.header
    }
}

/// Accepts only payments whose source is `did:allowed`.
struct SourceCheck {
    requires: Vec<Requirement>,
}

impl PaymentCheck for SourceCheck {
    type Value = String;

    fn requires(&self) -> &[Requirement] {
        &self.requires
    }

    fn verify<'a>(&'a self, input: PaymentCheckInput<'a>) -> BoxFuture<'a, Verification<String>> {
        let source = input
            .credential
            .and_then(|credential| credential.source.clone());
        Box::pin(async move {
            match source.as_deref() {
                Some("did:allowed") => Verification::Valid("did:allowed".to_owned()),
                _ => Rejection::forbidden("This payer may not call this API.").into(),
            }
        })
    }
}

fn api_key() -> Handle<impl crate::identity::Verifier<Value = String>> {
    from_fn(|request: &IdentityRequest| {
        let key = request.header("x-api-key").map(str::to_owned);
        async move {
            match key.as_deref() {
                None => Ok(None),
                Some("good") => Ok(Some("customer-1".to_owned())),
                Some(_) => Err(Rejection::forbidden("Unknown API key.")),
            }
        }
    })
}

fn source_check() -> Handle<SourceCheck> {
    Handle::new(SourceCheck {
        requires: vec![Requirement::new("kyc").with_issuer("https://kyc.example")],
    })
}

fn credential(header: &'static str, source: Option<&str>) -> String {
    let challenger = CountingChallenger {
        verified: Arc::default(),
        header,
    };
    let challenge = challenger
        .challenge("0.01", ChallengeOptions::default())
        .unwrap();
    let mut credential = PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xabc"));
    credential.source = source.map(str::to_owned);
    format_authorization(&credential).unwrap()
}

async fn extract(
    identity: Option<RouteIdentity>,
    header: &'static str,
    headers: &[(&'static str, String)],
) -> (Result<MppCharge<OneCent>, MppChargeRejection>, usize) {
    let verified = Arc::new(AtomicUsize::new(0));
    let challenger: Arc<dyn ChargeChallenger> = Arc::new(CountingChallenger {
        verified: verified.clone(),
        header,
    });
    let mut builder = http_types::Request::builder().uri("https://api.example/paid");
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let (mut parts, ()) = builder.body(()).unwrap().into_parts();
    if let Some(identity) = identity {
        parts.extensions.insert(identity);
    }
    let result = MppCharge::<OneCent>::from_request_parts(&mut parts, &challenger).await;
    (result, verified.load(Ordering::SeqCst))
}

#[tokio::test]
async fn request_verifier_rejects_before_any_402() {
    let identity = RouteIdentity::new().verifier(api_key());
    let (result, verified) = extract(Some(identity.clone()), "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(WWW_AUTHENTICATE_HEADER).is_none());
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(verified, 0);

    let (result, _) = extract(
        Some(identity),
        "Authorization",
        &[("x-api-key", "bad".into())],
    )
    .await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body["type"],
        "https://paymentauth.org/problems/access-denied"
    );
    assert_eq!(body["detail"], "Unknown API key.");
}

#[tokio::test]
async fn request_rejection_of_a_push_credential_does_not_claim_no_settlement() {
    for header in ["Authorization", "Payment-Authorization"] {
        let identity = RouteIdentity::new().verifier(api_key());
        let (result, verified) = extract(
            Some(identity),
            header,
            &[
                ("x-api-key", "bad".into()),
                (header, credential(header, None)),
            ],
        )
        .await;
        let response = result.unwrap_err().into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(verified, 0);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["detail"], "Unknown API key.");
    }
}

#[tokio::test]
async fn verifiers_see_the_uri_before_router_nesting() {
    // Rejects with the path it saw, so the response shows it.
    let path = from_fn(|request: &IdentityRequest| {
        let path = request.uri().path().to_owned();
        async move { Err::<Option<()>, _>(Rejection::forbidden(path)) }
    });
    let challenger: Arc<dyn ChargeChallenger> = Arc::new(CountingChallenger {
        verified: Arc::default(),
        header: "Authorization",
    });
    let (mut parts, ()) = http_types::Request::builder()
        .uri("/paid")
        .body(())
        .unwrap()
        .into_parts();
    parts
        .extensions
        .insert(axum::extract::OriginalUri("/api/paid".parse().unwrap()));
    parts.extensions.insert(RouteIdentity::new().verifier(path));
    let result = MppCharge::<OneCent>::from_request_parts(&mut parts, &challenger).await;
    let body = result
        .unwrap_err()
        .into_response()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["detail"], "/api/paid.");
}

#[tokio::test]
async fn verified_identity_reaches_the_handler() {
    let key = api_key();
    let identity = RouteIdentity::new().verifier(&key);
    let (result, _) = extract(
        Some(identity.clone()),
        "Authorization",
        &[("x-api-key", "good".into())],
    )
    .await;
    // Identified, unpaid: a 402.
    assert_eq!(
        result.unwrap_err().into_response().status(),
        StatusCode::PAYMENT_REQUIRED
    );

    let (result, verified) = extract(
        Some(identity),
        "Authorization",
        &[
            ("x-api-key", "good".into()),
            ("authorization", credential("Authorization", None)),
        ],
    )
    .await;
    let charge = result.unwrap();
    assert_eq!(
        charge.identity.get(&key).map(String::as_str),
        Some("customer-1")
    );
    assert_eq!(verified, 1);
}

#[tokio::test]
async fn every_402_lists_the_payment_check_requirements() {
    let identity = RouteIdentity::new().payment(source_check());
    let (result, _) = extract(Some(identity), "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(
        response.headers()["identity-required"],
        r#"kyc;issuer="https://kyc.example""#
    );
    assert!(response.headers().get(WWW_AUTHENTICATE_HEADER).is_some());

    // Without a route identity, no header.
    let (result, _) = extract(None, "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert!(response.headers().get("identity-required").is_none());
}

#[tokio::test]
async fn payment_check_refuses_before_settlement_without_a_fresh_402() {
    let check = source_check();
    let identity = RouteIdentity::new().payment(&check);
    let (result, verified) = extract(
        Some(identity.clone()),
        "Authorization",
        &[(
            "authorization",
            credential("Authorization", Some("did:other")),
        )],
    )
    .await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(WWW_AUTHENTICATE_HEADER).is_none());
    assert_eq!(verified, 0, "a refused payer's credential must not settle");

    let (result, verified) = extract(
        Some(identity),
        "Authorization",
        &[(
            "authorization",
            credential("Authorization", Some("did:allowed")),
        )],
    )
    .await;
    let charge = result.unwrap();
    assert_eq!(
        charge.identity.payment(&check).map(String::as_str),
        Some("did:allowed")
    );
    assert_eq!(verified, 1);
}

#[tokio::test]
async fn unreadable_credential_is_refused_before_settlement() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // A Credential whose method an earlier grammar accepted (invoice-v2), which
    // a custom challenger could still decode and settle.
    let header = credential("Authorization", None);
    let encoded = header.strip_prefix("Payment ").unwrap();
    let mut json: serde_json::Value =
        serde_json::from_slice(&engine.decode(encoded).unwrap()).unwrap();
    json["challenge"]["method"] = "invoice-v2".into();
    let legacy = format!(
        "Payment {}",
        engine.encode(serde_json::to_vec(&json).unwrap())
    );

    let identity = RouteIdentity::new().verifier(api_key());
    let (result, verified) = extract(
        Some(identity),
        "Authorization",
        &[("x-api-key", "good".into()), ("authorization", legacy)],
    )
    .await;
    let response = result.unwrap_err().into_response();
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(verified, 0, "an unreadable credential must not settle");
}

#[tokio::test]
async fn authorization_verifiers_need_requires_auth() {
    struct Bearer;
    impl crate::identity::Verifier for Bearer {
        type Value = ();
        fn reads_authorization(&self) -> bool {
            true
        }
        fn verify<'a>(&'a self, _request: &'a IdentityRequest) -> BoxFuture<'a, Verification<()>> {
            Box::pin(std::future::ready(Verification::Valid(())))
        }
    }
    let identity = RouteIdentity::new().verifier(Handle::new(Bearer));
    let (result, _) = extract(Some(identity.clone()), "Authorization", &[]).await;
    assert!(matches!(
        result.unwrap_err(),
        MppChargeRejection::InternalError(_)
    ));

    // With Payment-Authorization, the bearer verifier passes and the route asks for payment.
    let (result, _) = extract(Some(identity), "Payment-Authorization", &[]).await;
    assert_eq!(
        result.unwrap_err().into_response().status(),
        StatusCode::PAYMENT_REQUIRED
    );
}

/// Binds a `proof-request` header to the 402's Challenges, listing `allowed`.
struct ProofRequestCheck {
    requires: Vec<Requirement>,
    allowed: Vec<http_types::HeaderName>,
    header: &'static str,
    /// A second value to send under `header`.
    extra: Option<&'static str>,
}

impl PaymentCheck for ProofRequestCheck {
    type Value = ();

    fn requires(&self) -> &[Requirement] {
        &self.requires
    }

    fn verify<'a>(&'a self, _input: PaymentCheckInput<'a>) -> BoxFuture<'a, Verification<()>> {
        Box::pin(async { Verification::Valid(()) })
    }

    fn response_headers(&self) -> &[http_types::HeaderName] {
        &self.allowed
    }

    fn challenge<'a>(
        &'a self,
        challenges: &'a [PaymentChallenge],
    ) -> BoxFuture<'a, Option<http_types::HeaderMap>> {
        let ids = challenges
            .iter()
            .map(|challenge| challenge.id.as_str())
            .collect::<Vec<_>>()
            .join(",");
        Box::pin(async move {
            let mut headers = http_types::HeaderMap::new();
            headers.insert(self.header, HeaderValue::from_str(&ids).unwrap());
            if let Some(extra) = self.extra {
                headers.append(self.header, HeaderValue::from_static(extra));
            }
            Some(headers)
        })
    }
}

fn proof_request_check(
    requires: Vec<Requirement>,
    header: &'static str,
) -> Handle<ProofRequestCheck> {
    Handle::new(ProofRequestCheck {
        requires,
        allowed: vec![http_types::HeaderName::from_static("proof-request")],
        header,
        extra: None,
    })
}

#[tokio::test]
async fn payment_check_adds_its_headers_to_every_402() {
    let identity = RouteIdentity::new().payment(proof_request_check(
        vec![Requirement::new("kyc")],
        "proof-request",
    ));
    let (result, _) = extract(Some(identity), "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(response.headers()["proof-request"], "mock-id");
    assert_eq!(response.headers()["identity-required"], "kyc");
    assert!(response.headers().get(WWW_AUTHENTICATE_HEADER).is_some());
}

#[tokio::test]
async fn payment_check_adds_its_headers_without_requirements() {
    let identity = RouteIdentity::new().payment(proof_request_check(Vec::new(), "proof-request"));
    let (result, _) = extract(Some(identity), "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    assert_eq!(response.headers()["proof-request"], "mock-id");
    assert!(response.headers().get("identity-required").is_none());
}

#[tokio::test]
async fn payment_check_keeps_every_value_of_a_header() {
    let identity = RouteIdentity::new().payment(Handle::new(ProofRequestCheck {
        requires: Vec::new(),
        allowed: vec![http_types::HeaderName::from_static("proof-request")],
        header: "proof-request",
        extra: Some("second"),
    }));
    let (result, _) = extract(Some(identity), "Authorization", &[]).await;
    let response = result.unwrap_err().into_response();
    assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
    let values = response
        .headers()
        .get_all("proof-request")
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(values, ["mock-id", "second"]);
}

#[tokio::test]
async fn payment_check_headers_must_be_listed() {
    let identity =
        RouteIdentity::new().payment(proof_request_check(Vec::new(), "www-authenticate"));
    let (result, _) = extract(Some(identity), "Authorization", &[]).await;
    let rejection = result.unwrap_err();
    assert!(
        matches!(&rejection, MppChargeRejection::InternalError(reason) if reason.contains("www-authenticate")),
        "{rejection:?}"
    );
    let response = rejection.into_response();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.headers().get(WWW_AUTHENTICATE_HEADER).is_none());
}
