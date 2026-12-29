//! Credential-to-route binding: a Credential issued for one route is
//! rejected on a route with other terms, for every method, through every
//! entry point, and a method sees the route's request, not the Credential's
//! echo.

use super::*;
use crate::server::ChargeRoute;

#[cfg(feature = "tempo")]
const CURRENCY: &str = "0x20c0000000000000000000000000000000000000";
#[cfg(feature = "tempo")]
const RECIPIENT: &str = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2";

#[cfg(feature = "tempo")]
fn tempo_mpp() -> Mpp<TempoSuccessMethod> {
    Mpp::new_with_config(
        TempoSuccessMethod,
        "MPP Payment",
        TEST_SECRET,
        CURRENCY,
        RECIPIENT,
    )
}

#[cfg(feature = "tempo")]
fn tempo_credential(challenge: &crate::protocol::core::PaymentChallenge) -> PaymentCredential {
    PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"))
}

fn assert_binding_error(error: &VerificationError, expected: &str) {
    assert_eq!(error.code, Some(ErrorCode::InvalidChallenge), "{error}");
    assert!(error.message.contains(expected), "{}", error.message);
}

// ── Tempo ──────────────────────────────────────────────────────────

#[cfg(feature = "tempo")]
#[tokio::test]
async fn tempo_route_accepts_the_credential_issued_for_it() {
    let mpp = tempo_mpp();
    let challenge = mpp.charge("0.10").unwrap().remove(0);
    let route = mpp.charge_route("0.10", Default::default()).unwrap();

    let receipt = mpp
        .verify_route(&tempo_credential(&challenge), &route)
        .await
        .unwrap();
    assert!(receipt.is_success());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn tempo_route_rejects_a_credential_issued_for_other_terms() {
    let mpp = tempo_mpp();
    let issued = || ChargeOptions {
        external_id: Some("order-1"),
        ..Default::default()
    };
    let challenge = mpp.charge_with_options("0.10", issued()).unwrap().remove(0);
    let credential = tempo_credential(&challenge);
    assert!(mpp
        .verify_route(&credential, &mpp.charge_route("0.10", issued()).unwrap())
        .await
        .is_ok());

    let scope = serde_json::json!({ "route": "/other" });
    let with = |options: ChargeOptions<'_>| mpp.charge_route("0.10", options).unwrap();
    let routes = [
        (
            "amount",
            mpp.charge_route("0.20", issued()).unwrap(),
            "Amount mismatch",
        ),
        (
            "external ID",
            with(ChargeOptions {
                external_id: Some("order-2"),
                ..Default::default()
            }),
            "External ID mismatch",
        ),
        (
            "no external ID",
            with(ChargeOptions::default()),
            "External ID mismatch",
        ),
        (
            "scope",
            with(ChargeOptions {
                external_id: Some("order-1"),
                mppx_scope: Some(&scope),
                ..Default::default()
            }),
            "scope mismatch",
        ),
    ];
    for (what, route, message) in routes {
        let error = mpp.verify_route(&credential, &route).await.unwrap_err();
        assert_binding_error(&error, message);
        eprintln!("{what}: {}", error.message);
    }

    // The request is edited field by field on a route built by hand.
    let mut expected = mpp
        .charge_route("0.10", issued())
        .unwrap()
        .expected()
        .clone();
    expected.recipient = Some("0x0000000000000000000000000000000000000001".into());
    let error = mpp
        .verify_route(&credential, &ChargeRoute::new(expected))
        .await
        .unwrap_err();
    assert_binding_error(&error, "Recipient mismatch");

    let mut expected = mpp
        .charge_route("0.10", issued())
        .unwrap()
        .expected()
        .clone();
    expected.currency = "0x20c0000000000000000000000000000000000001".into();
    let error = mpp
        .verify_route(&credential, &ChargeRoute::new(expected))
        .await
        .unwrap_err();
    assert_binding_error(&error, "Currency mismatch");

    let mut expected = mpp
        .charge_route("0.10", issued())
        .unwrap()
        .expected()
        .clone();
    expected
        .method_details
        .get_or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .unwrap()
        .insert("memo".into(), format!("0x{}", "11".repeat(32)).into());
    let error = mpp
        .verify_route(&credential, &ChargeRoute::new(expected))
        .await
        .unwrap_err();
    assert_binding_error(&error, "memo or splits");

    let mut expected = mpp
        .charge_route("0.10", issued())
        .unwrap()
        .expected()
        .clone();
    expected
        .method_details
        .get_or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .unwrap()
        .insert("chainId".into(), 1.into());
    let error = mpp
        .verify_route(&credential, &ChargeRoute::new(expected))
        .await
        .unwrap_err();
    assert_binding_error(&error, "chainId");
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn tempo_route_rejects_another_realm_and_a_changed_body() {
    let mpp = tempo_mpp();
    let other_realm = Mpp::new_with_config(
        TempoSuccessMethod,
        "Other Realm",
        TEST_SECRET,
        CURRENCY,
        RECIPIENT,
    );
    let challenge = other_realm.charge("0.10").unwrap().remove(0);
    let error = mpp
        .verify_route(
            &tempo_credential(&challenge),
            &mpp.charge_route("0.10", Default::default()).unwrap(),
        )
        .await
        .unwrap_err();
    assert_binding_error(&error, "not issued by this server");

    let body = br#"{"prompt":"a"}"#;
    let challenge = mpp.charge_with_body("0.10", body).unwrap().remove(0);
    let credential = tempo_credential(&challenge);
    let route = mpp.charge_route("0.10", Default::default()).unwrap();
    assert!(mpp
        .verify_route(&credential, &route.clone().with_body(body))
        .await
        .is_ok());
    let error = mpp
        .verify_route(&credential, &route.clone().with_body(br#"{"prompt":"b"}"#))
        .await
        .unwrap_err();
    assert_binding_error(&error, "body digest mismatch");
    let error = mpp.verify_route(&credential, &route).await.unwrap_err();
    assert_binding_error(&error, "body digest present");
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn tempo_route_rejects_an_expired_challenge() {
    let mpp = tempo_mpp();
    let expires = (time::OffsetDateTime::now_utc() - time::Duration::minutes(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let options = || ChargeOptions {
        expires: Some(&expires),
        ..Default::default()
    };
    let challenge = mpp
        .charge_with_options("0.10", options())
        .unwrap()
        .remove(0);
    let error = mpp
        .verify_route(
            &tempo_credential(&challenge),
            &mpp.charge_route("0.10", options()).unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, Some(ErrorCode::Expired), "{error}");
}

/// The cheaper route's credential never reaches the method on any entry point
/// that takes the route's expected request.
#[cfg(feature = "tempo")]
#[tokio::test]
async fn every_route_entry_point_binds_to_the_route() {
    let mpp = tempo_mpp();
    let cheap = mpp.charge("0.01").unwrap().remove(0);
    let credential = tempo_credential(&cheap);
    let dear = mpp
        .expected_charge_request("1", Default::default())
        .unwrap();
    let dear_route = ChargeRoute::new(dear.clone());

    let results = [
        mpp.validate_credential_with_expected_request(&credential, &dear)
            .await
            .map(|_| ()),
        mpp.broadcast_credential_with_expected_request(&credential, &dear)
            .await
            .map(|_| ()),
        mpp.verify_credential_with_expected_request(&credential, &dear)
            .await
            .map(|_| ()),
        mpp.verify_credential_with_expected_request_gated(&credential, &dear, None, None)
            .await
            .map(|_| ()),
        mpp.verify_route(&credential, &dear_route).await.map(|_| ()),
    ];
    for result in results {
        assert_binding_error(&result.unwrap_err(), "Amount mismatch");
    }

    // The same entry points accept the route's own request.
    let cheap_request = mpp
        .expected_charge_request("0.01", Default::default())
        .unwrap();
    assert!(mpp
        .broadcast_credential_with_expected_request(&credential, &cheap_request)
        .await
        .is_ok());
}

/// An echoed request that no longer matches its Challenge ID is refused by
/// every entry point, bound to a route or not, before the method runs.
#[cfg(feature = "tempo")]
#[tokio::test]
async fn every_entry_point_refuses_an_edited_challenge() {
    let mpp = tempo_mpp();
    let cheap = mpp.charge("0.01").unwrap().remove(0);
    let mut credential = tempo_credential(&cheap);
    let mut request: ChargeRequest = cheap.request.decode().unwrap();
    request.amount = "1".into();
    credential.challenge.request = Base64UrlJson::from_typed(&request).unwrap();
    // A route that expects the edited terms, so only the Challenge ID can
    // tell the credential apart.
    let route = request.clone();

    let results = [
        mpp.broadcast_credential(&credential).await.map(|_| ()),
        mpp.validate_credential(&credential).await.map(|_| ()),
        mpp.broadcast_credential_with_body(&credential, b"{}")
            .await
            .map(|_| ()),
        mpp.broadcast(&credential, &request).await.map(|_| ()),
        mpp.broadcast(&credential, &route).await.map(|_| ()),
        mpp.broadcast_credential_with_expected_request(&credential, &route)
            .await
            .map(|_| ()),
    ];
    for result in results {
        assert_binding_error(&result.unwrap_err(), "not issued by this server");
    }
}

// ── Stripe ─────────────────────────────────────────────────────────

#[cfg(feature = "stripe")]
#[tokio::test]
async fn stripe_route_rejects_a_credential_issued_for_other_terms() {
    use crate::server::StripeChargeOptions;

    let mpp = super::stripe::test_stripe_mpp();
    let issued = || StripeChargeOptions {
        external_id: Some("order-1"),
        ..Default::default()
    };
    let challenge = mpp.stripe_charge_with_options("0.10", issued()).unwrap();
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        serde_json::json!({ "spt": "spt_test_route" }),
    );

    let metadata = std::collections::HashMap::from([("plan".to_string(), "pro".to_string())]);
    let routes = [
        (
            mpp.stripe_charge_route("1.00", issued()).unwrap(),
            "Amount mismatch",
        ),
        (
            mpp.stripe_charge_route(
                "0.10",
                StripeChargeOptions {
                    external_id: Some("order-2"),
                    ..Default::default()
                },
            )
            .unwrap(),
            "External ID mismatch",
        ),
        (
            mpp.stripe_charge_route(
                "0.10",
                StripeChargeOptions {
                    external_id: Some("order-1"),
                    metadata: Some(&metadata),
                    ..Default::default()
                },
            )
            .unwrap(),
            "metadata",
        ),
    ];
    // Rejected before the Stripe API is reached.
    for (route, message) in routes {
        let error = mpp.verify_route(&credential, &route).await.unwrap_err();
        assert_binding_error(&error, message);
    }

    let mut expected = mpp
        .stripe_charge_route("0.10", issued())
        .unwrap()
        .expected()
        .clone();
    expected.currency = "eur".into();
    let error = mpp
        .verify_route(&credential, &ChargeRoute::new(expected))
        .await
        .unwrap_err();
    assert_binding_error(&error, "Currency mismatch");
}

// ── Any method ─────────────────────────────────────────────────────

fn mock_credential(request: &ChargeRequest) -> PaymentCredential {
    let encoded = Base64UrlJson::from_typed(request).unwrap();
    let expires = (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let id = crate::protocol::core::compute_challenge_id(
        TEST_SECRET,
        "api.example.com",
        "mock",
        "charge",
        encoded.raw(),
        Some(&expires),
        None,
        None,
    );
    PaymentCredential::new(
        ChallengeEcho {
            id,
            realm: "api.example.com".into(),
            method: "mock".into(),
            intent: "charge".into(),
            request: encoded,
            expires: Some(expires),
            description: None,
            digest: None,
            opaque: None,
            header: None,
        },
        PaymentPayload::hash("0x123"),
    )
}

/// The method settles the route's request. Where the echo spells a value
/// differently but equivalently (leading zeros, address case), the method
/// still reads the route's spelling.
#[tokio::test]
async fn method_receives_the_route_request_not_the_echo() {
    let seen = Arc::new(Mutex::new(None));
    let mpp = Mpp::new(
        RecordingMethod {
            seen_request: seen.clone(),
        },
        "api.example.com",
        TEST_SECRET,
    );
    let route_request = ChargeRequest {
        amount: "1000".into(),
        currency: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd".into(),
        recipient: Some("0x1111111111111111111111111111111111111111".into()),
        description: Some("route description".into()),
        ..Default::default()
    };
    let echoed = ChargeRequest {
        amount: "01000".into(),
        currency: "0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD".into(),
        description: Some("echoed description".into()),
        ..route_request.clone()
    };
    let credential = mock_credential(&echoed);

    mpp.verify_route(&credential, &ChargeRoute::new(route_request.clone()))
        .await
        .unwrap();
    let seen = seen.lock().unwrap().take().unwrap();
    assert_eq!(
        serde_json::to_value(&seen).unwrap(),
        serde_json::to_value(&route_request).unwrap()
    );
}

#[tokio::test]
async fn route_rejects_other_terms_before_the_method_runs() {
    let seen = Arc::new(Mutex::new(None));
    let mpp = Mpp::new(
        RecordingMethod {
            seen_request: seen.clone(),
        },
        "api.example.com",
        TEST_SECRET,
    );
    let issued = test_request();
    let credential = mock_credential(&issued);
    let other = |edit: &dyn Fn(&mut ChargeRequest)| {
        let mut request = issued.clone();
        edit(&mut request);
        ChargeRoute::new(request)
    };
    let routes = [
        (other(&|r| r.amount = "2000".into()), "Amount mismatch"),
        (other(&|r| r.currency = "0x999".into()), "Currency mismatch"),
        (other(&|r| r.recipient = None), "Recipient mismatch"),
        (
            other(&|r| r.external_id = Some("order-2".into())),
            "External ID mismatch",
        ),
        (
            other(&|r| r.mppx_scope = Some(serde_json::json!({"route": "/b"}))),
            "scope mismatch",
        ),
    ];
    for (route, message) in routes {
        let error = mpp.verify_route(&credential, &route).await.unwrap_err();
        assert_binding_error(&error, message);
    }
    assert!(seen.lock().unwrap().is_none(), "the method must not run");

    mpp.verify_route(&credential, &ChargeRoute::new(issued))
        .await
        .unwrap();
    assert!(seen.lock().unwrap().is_some());
}
