use super::*;

// ==================== Stripe tests ====================

#[cfg(feature = "stripe")]
pub(super) fn test_stripe_mpp() -> Mpp<crate::protocol::methods::stripe::method::ChargeMethod> {
    use crate::server::{stripe, StripeConfig};

    Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id: "test-net",
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .memory_store()
        .secret_key(TEST_SECRET),
    )
    .expect("failed to create stripe mpp")
}

#[cfg(feature = "stripe")]
#[tokio::test]
async fn test_stripe_verify_charge_rejects_credential_paid_for_cheaper_route() {
    let mpp = test_stripe_mpp();
    let cheap = mpp.stripe_charge("0.10").unwrap();
    let credential = PaymentCredential::new(
        cheap.to_echo(),
        serde_json::json!({ "spt": "spt_test_cheap" }),
    );

    // Rejected before the Stripe API is reached.
    let err = mpp
        .stripe_verify_charge(&credential, "1.00")
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge));
    assert!(err.message.contains("Amount mismatch"), "{}", err.message);

    let expected = mpp
        .stripe_expected_charge_request("0.10", Default::default())
        .unwrap();
    assert_eq!(expected.amount, "10");
    assert_eq!(expected.currency, "usd");
}

#[cfg(feature = "stripe")]
fn test_stripe_mpp_with_network(
    network_id: &'static str,
) -> Mpp<crate::protocol::methods::stripe::method::ChargeMethod> {
    use crate::server::{stripe, StripeConfig};

    Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id,
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .memory_store()
        .secret_key(TEST_SECRET),
    )
    .expect("failed to create stripe mpp")
}

#[cfg(feature = "stripe")]
#[tokio::test]
async fn test_stripe_verify_charge_rejects_credential_issued_for_another_network() {
    // Same secret and price, different Business Network: the Challenge ID
    // verifies, but the Credential was issued for another network.
    let issuer = test_stripe_mpp_with_network("other-net");
    let challenge = issuer.stripe_charge("1.00").unwrap();
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        serde_json::json!({ "spt": "spt_test_other_network" }),
    );

    // Rejected before the Stripe API is reached.
    let err = test_stripe_mpp()
        .stripe_verify_charge(&credential, "1.00")
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge));
    assert!(
        err.message
            .contains("credential networkId does not match this route's requirements"),
        "{}",
        err.message
    );
}

#[cfg(feature = "stripe")]
#[tokio::test]
async fn test_stripe_verify_charge_rejects_credential_issued_with_other_metadata() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let issued: std::collections::HashMap<String, String> =
        [("plan".to_string(), "basic".to_string())].into();
    let expected: std::collections::HashMap<String, String> =
        [("plan".to_string(), "pro".to_string())].into();
    let challenge = mpp
        .stripe_charge_with_options(
            "1.00",
            StripeChargeOptions {
                metadata: Some(&issued),
                ..Default::default()
            },
        )
        .unwrap();
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        serde_json::json!({ "spt": "spt_test_other_metadata" }),
    );

    for metadata in [Some(&expected), None] {
        let err = mpp
            .stripe_verify_charge_with_options(
                &credential,
                "1.00",
                StripeChargeOptions {
                    metadata,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::InvalidChallenge));
        assert!(
            err.message
                .contains("credential metadata does not match this route's requirements"),
            "{}",
            err.message
        );
    }
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_composed_twin_offers_dispatch_by_metadata() {
    use crate::server::StripeChargeOptions;

    // Two routes of one handler that differ only in metadata: a Credential
    // issued for the one that sets it is not taken by the one that doesn't.
    let mpp = test_stripe_mpp();
    let metadata: std::collections::HashMap<String, String> =
        [("plan".to_string(), "pro".to_string())].into();
    let with = || StripeChargeOptions {
        metadata: Some(&metadata),
        ..Default::default()
    };
    let challenge = mpp.stripe_charge_with_options("1.00", with()).unwrap();
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        serde_json::json!({ "spt": "spt_test_twin" }),
    );

    let plain = mpp
        .stripe_expected_charge_request("1.00", Default::default())
        .unwrap();
    let twin = mpp.stripe_expected_charge_request("1.00", with()).unwrap();
    assert!(!mpp.issued_challenge_for(&credential, &plain));
    assert!(mpp.issued_challenge_for(&credential, &twin));
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_caller_built_expected_request_defaults_to_own_network() {
    use crate::protocol::traits::ChargeMethod as _;

    let mpp = test_stripe_mpp();
    // A hand-built expected request with no methodDetails.
    let expected = ChargeRequest {
        amount: "100".into(),
        currency: "usd".into(),
        ..Default::default()
    };
    let issued = |network: &str| ChargeRequest {
        amount: "100".into(),
        currency: "usd".into(),
        method_details: Some(serde_json::json!({
            "networkId": network,
            "paymentMethodTypes": ["card"],
        })),
        ..Default::default()
    };

    assert!(mpp
        .method
        .validate_expected_request(&issued("test-net"), &expected)
        .is_ok());
    let err = mpp
        .method
        .validate_expected_request(&issued("other-net"), &expected)
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge));
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_expected_request_binds_network_and_metadata() {
    use crate::protocol::traits::ChargeMethod as _;

    let mpp = test_stripe_mpp();
    let request = |details: serde_json::Value| ChargeRequest {
        amount: "100".into(),
        currency: "usd".into(),
        method_details: Some(details),
        ..Default::default()
    };
    let expected = request(serde_json::json!({
        "networkId": "test-net",
        "paymentMethodTypes": ["card"],
        "metadata": { "plan": "pro" },
    }));

    // Payment method types are not part of the binding.
    let same = request(serde_json::json!({
        "networkId": "test-net",
        "paymentMethodTypes": ["card", "link"],
        "metadata": { "plan": "pro" },
    }));
    assert!(mpp
        .method
        .validate_expected_request(&same, &expected)
        .is_ok());

    for other in [
        serde_json::json!({ "networkId": "other-net", "metadata": { "plan": "pro" } }),
        serde_json::json!({ "metadata": { "plan": "pro" } }),
        serde_json::json!({ "networkId": "test-net" }),
        serde_json::json!({ "networkId": "test-net", "metadata": {} }),
        serde_json::json!({ "networkId": "test-net", "metadata": { "plan": "basic" } }),
    ] {
        let err = mpp
            .method
            .validate_expected_request(&request(other.clone()), &expected)
            .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::InvalidChallenge), "{other}");
    }

    // An explicit null is the same as an absent member.
    let without = request(serde_json::json!({ "networkId": "test-net" }));
    let null = request(serde_json::json!({ "networkId": "test-net", "metadata": null }));
    assert!(mpp
        .method
        .validate_expected_request(&null, &without)
        .is_ok());
}

#[cfg(feature = "stripe")]
#[test]
fn test_create_stripe_rejects_short_secret_key() {
    use crate::server::{stripe, StripeConfig};

    let err = Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id: "test-net",
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .secret_key(&"k".repeat(31)),
    )
    .err()
    .expect("31-byte key");
    assert!(err.to_string().contains("at least 32 bytes"), "{err}");
}

#[cfg(feature = "stripe")]
#[test]
fn test_create_stripe_rejects_non_ascii_realm() {
    use crate::server::{stripe, StripeConfig};

    let err = Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id: "test-net",
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .realm("Caf\u{e9} API")
        .secret_key(&"k".repeat(32)),
    )
    .err()
    .expect("non-ASCII realm");
    assert!(err.to_string().contains("Invalid realm"), "{err}");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_challenge_has_method_details() {
    let mpp = test_stripe_mpp();
    let challenge = mpp.stripe_charge("1.00").unwrap();

    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    let details = &request["methodDetails"];
    assert_eq!(details["networkId"], "test-net");
    assert_eq!(details["paymentMethodTypes"], serde_json::json!(["card"]));
    assert_eq!(challenge.method.as_str(), "stripe");
    assert_eq!(challenge.intent.as_str(), "charge");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_options_description() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let challenge = mpp
        .stripe_charge_with_options(
            "0.50",
            StripeChargeOptions {
                description: Some("test desc"),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.description, Some("test desc".to_string()));
    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    assert_eq!(request["description"], "test desc");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_options_external_id() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let challenge = mpp
        .stripe_charge_with_options(
            "0.50",
            StripeChargeOptions {
                external_id: Some("order-42"),
                ..Default::default()
            },
        )
        .unwrap();

    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    assert_eq!(request["externalId"], "order-42");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_options_metadata() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let mut metadata = std::collections::HashMap::new();
    metadata.insert("key1".to_string(), "val1".to_string());

    let challenge = mpp
        .stripe_charge_with_options(
            "0.50",
            StripeChargeOptions {
                metadata: Some(&metadata),
                ..Default::default()
            },
        )
        .unwrap();

    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    assert_eq!(request["methodDetails"]["metadata"]["key1"], "val1");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_options_custom_expires() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let challenge = mpp
        .stripe_charge_with_options(
            "0.50",
            StripeChargeOptions {
                expires: Some("2099-01-01T00:00:00Z"),
                ..Default::default()
            },
        )
        .unwrap();

    assert_eq!(challenge.expires, Some("2099-01-01T00:00:00Z".to_string()));
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_delegates_to_with_options() {
    let mpp = test_stripe_mpp();
    let challenge = mpp.stripe_charge("0.10").unwrap();

    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    assert!(request["methodDetails"].is_object());
    assert!(challenge.description.is_none());
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_body_binds_request_body_digest() {
    let mpp = test_stripe_mpp();
    let body = br#"{"query":"paid"}"#;
    let challenge = mpp.stripe_charge_with_body("0.10", body).unwrap();

    let digest = crate::body_digest::compute(body);
    assert_eq!(challenge.digest.as_deref(), Some(digest.as_str()));
    assert!(challenge.verify(TEST_SECRET));

    let mut tampered = challenge.clone();
    tampered.digest = Some(crate::body_digest::compute(br#"{"query":"tampered"}"#));
    assert!(!tampered.verify(TEST_SECRET));
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_with_options_and_body_preserves_options() {
    use crate::server::StripeChargeOptions;

    let mpp = test_stripe_mpp();
    let body = br#"{"query":"paid"}"#;
    let challenge = mpp
        .stripe_charge_with_options_and_body(
            "0.50",
            StripeChargeOptions {
                description: Some("body-bound stripe charge"),
                external_id: Some("order-42"),
                ..Default::default()
            },
            body,
        )
        .unwrap();

    let digest = crate::body_digest::compute(body);
    assert_eq!(challenge.digest.as_deref(), Some(digest.as_str()));
    assert_eq!(
        challenge.description.as_deref(),
        Some("body-bound stripe charge")
    );
    assert!(challenge.verify(TEST_SECRET));
    let request: serde_json::Value = challenge.request.decode_value().expect("decode request");
    assert_eq!(request["externalId"], "order-42");
}

#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_says_livemode_when_configured() {
    use crate::protocol::methods::stripe::StripeMethodDetails;
    use crate::server::{stripe, StripeConfig};

    let details = |mpp: &Mpp<crate::protocol::methods::stripe::method::ChargeMethod>| {
        let challenge = mpp.stripe_charge("0.10").unwrap();
        let request: ChargeRequest = challenge.request.decode().unwrap();
        request.method_details.unwrap()
    };

    let mpp = Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id: "test-net",
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .livemode(false)
        .memory_store()
        .secret_key(TEST_SECRET),
    )
    .unwrap();
    let with = details(&mpp);
    assert_eq!(with["livemode"], serde_json::json!(false));
    let parsed: StripeMethodDetails = serde_json::from_value(with).unwrap();
    assert_eq!(parsed.livemode, Some(false));

    let without = details(&test_stripe_mpp());
    assert!(without.get("livemode").is_none(), "{without}");
}

/// A handler without a replay store refuses to issue a Stripe charge, whether
/// built with `create_stripe` or around a method, because verification would
/// refuse every Credential.
#[cfg(feature = "stripe")]
#[test]
fn test_stripe_charge_is_refused_without_a_store() {
    use crate::protocol::methods::stripe::method::ChargeMethod as StripeChargeMethod;
    use crate::server::{stripe, StripeConfig};

    let is_refusal = |result: crate::error::Result<PaymentChallenge>, start: &str| {
        let err = result.unwrap_err();
        assert!(
            matches!(&err, crate::error::MppError::InvalidConfig(msg) if msg.starts_with(start)),
            "{err}"
        );
    };

    let created = Mpp::create_stripe(
        stripe(StripeConfig {
            secret_key: "sk_test_mock",
            network_id: "test-net",
            payment_method_types: &["card"],
            currency: "usd",
            decimals: 2,
        })
        .secret_key(TEST_SECRET),
    )
    .unwrap();
    let start = "stripe has no replay store configured";
    is_refusal(created.stripe_charge("1.00"), start);
    is_refusal(created.stripe_charge_with_body("1.00", b"{}"), start);
    is_refusal(
        created.stripe_charge_with_options("1.00", Default::default()),
        start,
    );
    is_refusal(
        created.stripe_charge_with_options_and_body("1.00", Default::default(), b"{}"),
        start,
    );

    let method = || StripeChargeMethod::new("sk_test_mock", "test-net", vec!["card".into()]);
    is_refusal(
        Mpp::new(method(), "api.example.com", TEST_SECRET).stripe_charge("1.00"),
        "No replay store is configured for the Stripe charge method",
    );
    let chosen = Mpp::new(method().with_memory_store(), "api.example.com", TEST_SECRET);
    assert!(chosen.stripe_charge("1.00").is_ok());
}
