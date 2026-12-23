use super::*;

// ── Core spec behaviors: nonce, secret length, check order ────────────

#[cfg(feature = "tempo")]
fn spec_mpp() -> Mpp<TempoSuccessMethod> {
    Mpp::new_with_config(
        TempoSuccessMethod,
        "api.example.com",
        TEST_SECRET,
        "0x20c0000000000000000000000000000000000000",
        TEST_RECIPIENT,
    )
}

#[cfg(feature = "tempo")]
fn nonce_of(challenge: &PaymentChallenge) -> Option<String> {
    let opaque = challenge.opaque.as_ref()?.decode_value().ok()?;
    opaque.get("_mpp_nonce")?.as_str().map(str::to_string)
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_challenges_carry_a_fresh_nonce_by_default() {
    let mpp = spec_mpp();
    assert!(mpp.nonce());
    let first = mpp.charge("0.10").unwrap().remove(0);
    let second = mpp.charge("0.10").unwrap().remove(0);
    let nonce = nonce_of(&first).unwrap();
    // 16 random bytes, base64url without padding.
    assert_eq!(nonce.len(), 22);
    assert_eq!(
        crate::protocol::core::base64url_decode(&nonce)
            .unwrap()
            .len(),
        16
    );
    assert_ne!(Some(nonce), nonce_of(&second));
    assert_ne!(first.id, second.id);
    assert!(first.verify(TEST_SECRET));

    let credential = PaymentCredential::new(first.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp.verify_charge(&credential, "0.10").await.is_ok());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_nonce_keeps_route_opaque_and_can_be_disabled() {
    let mpp = spec_mpp().with_opaque(route_opaque());
    let challenge = mpp.charge("0.10").unwrap().remove(0);
    let opaque = challenge.opaque.as_ref().unwrap().decode_value().unwrap();
    assert_eq!(opaque["route"], "a");
    assert!(opaque.get("_mpp_nonce").is_some());
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp.verify_charge(&credential, "0.10").await.is_ok());

    let request = ChargeRequest {
        amount: "100000".into(),
        currency: "0x20c0000000000000000000000000000000000000".into(),
        recipient: Some(TEST_RECIPIENT.into()),
        ..Default::default()
    };
    let issue = || {
        spec_mpp()
            .with_nonce(false)
            .charge_challenge_with_options(&request, Some("2099-01-01T00:00:00Z"), None)
            .unwrap()
    };
    let plain = issue();
    assert!(plain.opaque.is_none());
    assert_eq!(plain.id, issue().id);
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_verification_ignores_legacy_mppx_nonce() {
    let mpp = spec_mpp().with_nonce(false).with_opaque(route_opaque());
    let mut challenge = mpp.charge("0.10").unwrap().remove(0);
    challenge.opaque = Some(
        Base64UrlJson::from_value(&serde_json::json!({"route": "a", "_mppx_nonce": "abc"}))
            .unwrap(),
    );
    challenge.id = crate::protocol::core::compute_challenge_id(
        TEST_SECRET,
        &challenge.realm,
        challenge.method.as_str(),
        challenge.intent.as_str(),
        challenge.request.raw(),
        challenge.expires.as_deref(),
        None,
        challenge.opaque.as_ref().map(|o| o.raw()),
    );
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp.verify_charge(&credential, "0.10").await.is_ok());

    // Any other extra member still fails the route match.
    challenge.opaque = Some(
        Base64UrlJson::from_value(&serde_json::json!({"route": "b", "_mpp_nonce": "abc"})).unwrap(),
    );
    challenge.id = crate::protocol::core::compute_challenge_id(
        TEST_SECRET,
        &challenge.realm,
        challenge.method.as_str(),
        challenge.intent.as_str(),
        challenge.request.raw(),
        challenge.expires.as_deref(),
        None,
        challenge.opaque.as_ref().map(|o| o.raw()),
    );
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let err = mpp.verify_charge(&credential, "0.10").await.unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge));
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_short_secret_is_refused() {
    let short = "0123456789abcdef0123456789abcde"; // 31 bytes
    assert!(Mpp::try_new(TempoSuccessMethod, "api.example.com", short).is_err());
    assert!(Mpp::try_new(TempoSuccessMethod, "api.example.com", TEST_SECRET).is_ok());

    let mpp = Mpp::new_with_config(
        TempoSuccessMethod,
        "api.example.com",
        short,
        "0x20c0000000000000000000000000000000000000",
        TEST_RECIPIENT,
    );
    assert!(matches!(
        mpp.charge("0.10"),
        Err(crate::error::MppError::InvalidConfig(_))
    ));

    // A credential bound with the short key is refused too.
    let issuer = spec_mpp();
    let challenge = issuer.charge("0.10").unwrap().remove(0);
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp.verify_charge(&credential, "0.10").await.is_err());
    let err = mpp.broadcast_credential(&credential).await.unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::Internal));
    assert!(err.message.contains("32 bytes"), "{}", err.message);
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_binding_mismatch_is_reported_before_expiry() {
    let mpp = spec_mpp().with_nonce(false);
    let request = ChargeRequest {
        amount: "100000".into(),
        currency: "0x20c0000000000000000000000000000000000000".into(),
        recipient: Some(TEST_RECIPIENT.into()),
        ..Default::default()
    };
    let past = "2020-01-01T00:00:00Z";
    // An expired challenge this server issued for another realm.
    let other_realm = Mpp::new_with_config(
        TempoSuccessMethod,
        "other.example.com",
        TEST_SECRET,
        "0x20c0000000000000000000000000000000000000",
        TEST_RECIPIENT,
    )
    .with_nonce(false);
    let mut challenge = other_realm
        .charge_challenge_with_options(&request, Some("2099-01-01T00:00:00Z"), None)
        .unwrap();
    challenge.expires = Some(past.into());
    challenge.id = crate::protocol::core::compute_challenge_id(
        TEST_SECRET,
        "api.example.com",
        challenge.method.as_str(),
        challenge.intent.as_str(),
        challenge.request.raw(),
        Some(past),
        None,
        None,
    );
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let err = mpp.verify_charge(&credential, "0.10").await.unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge), "{err}");

    // The same challenge for this realm is reported as expired.
    challenge.realm = "api.example.com".into();
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let err = mpp.verify_charge(&credential, "0.10").await.unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::Expired), "{err}");
}

/// A route opaque with numbers JCS keeps as written is issued with the default
/// nonce, and the handler accepts its own Challenges.
#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_numeric_route_opaque_with_nonce_verifies_its_own_challenges() {
    let opaque = Base64UrlJson::from_raw(crate::protocol::core::base64url_encode(
        br#"{"price":1,"rate":0.5,"n":-3,"big":9007199254740991,"tier":"a"}"#,
    ));
    let mpp = spec_mpp().with_opaque(opaque);
    assert!(mpp.nonce());
    let challenge = mpp.charge("0.10").unwrap().remove(0);
    let issued = challenge.opaque.as_ref().unwrap().decode_value().unwrap();
    assert!(issued.get("_mpp_nonce").is_some(), "{issued}");
    assert_eq!(issued["price"], 1);
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let result = mpp.verify_charge(&credential, "0.10").await;
    assert!(result.is_ok(), "{result:?}");
}

/// A route opaque that is an empty object, another JSON value, raw JSON with
/// numbers JCS would rewrite, or not JSON at all is issued and matched with the nonce on and off, so a handler accepts
/// its own Challenges.
#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_any_route_opaque_verifies_its_own_challenges() {
    let opaques = [
        Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
        Base64UrlJson::from_value(&serde_json::json!("route-a")).unwrap(),
        Base64UrlJson::from_value(&serde_json::json!(["a", 1])).unwrap(),
        Base64UrlJson::from_raw("bm90LWpzb24"),
        // Raw JSON whose numbers JCS rewrites when the nonce is added.
        Base64UrlJson::from_raw(crate::protocol::core::base64url_encode(
            br#"{"price":1.0,"big":9007199254740993}"#,
        )),
    ];
    for opaque in opaques {
        for nonce in [true, false] {
            let mpp = spec_mpp().with_nonce(nonce).with_opaque(opaque.clone());
            let challenge = mpp.charge("0.10").unwrap().remove(0);
            let credential =
                PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
            let result = mpp.verify_charge(&credential, "0.10").await;
            assert!(result.is_ok(), "{} nonce={nonce}: {result:?}", opaque.raw());
        }
    }

    // A route opaque JCS would rewrite is issued as configured, without a
    // nonce, and another route whose integer differs beyond 2^53 is refused.
    let big = |n: &str| {
        Base64UrlJson::from_raw(crate::protocol::core::base64url_encode(
            format!(r#"{{"big":{n}}}"#).as_bytes(),
        ))
    };
    let route_a = spec_mpp().with_opaque(big("9007199254740993"));
    let challenge = route_a.charge("0.10").unwrap().remove(0);
    assert_eq!(challenge.opaque, Some(big("9007199254740993")));
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let route_b = spec_mpp().with_opaque(big("9007199254740992"));
    let err = route_b
        .verify_charge(&credential, "0.10")
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge), "{err}");

    // A different raw opaque still fails the route match.
    let mpp = spec_mpp()
        .with_nonce(false)
        .with_opaque(Base64UrlJson::from_raw("bm90LWpzb24"));
    let mut challenge = mpp.charge("0.10").unwrap().remove(0);
    challenge.opaque = Some(Base64UrlJson::from_raw("b3RoZXI"));
    challenge.id = crate::protocol::core::compute_challenge_id(
        TEST_SECRET,
        &challenge.realm,
        challenge.method.as_str(),
        challenge.intent.as_str(),
        challenge.request.raw(),
        challenge.expires.as_deref(),
        None,
        challenge.opaque.as_ref().map(|o| o.raw()),
    );
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    let err = mpp.verify_charge(&credential, "0.10").await.unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::InvalidChallenge), "{err}");
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_issue_challenge_gives_a_custom_challenge_a_fresh_nonce_and_id() {
    let mpp = spec_mpp().with_opaque(route_opaque());
    let request = Base64UrlJson::from_value(&serde_json::json!({
        "amount": "100000",
        "currency": "0x20c0000000000000000000000000000000000000",
        "recipient": TEST_RECIPIENT,
    }))
    .unwrap();
    let mut built =
        PaymentChallenge::new("unsigned", "api.example.com", "tempo", "charge", request);
    built.expires = Some("2099-01-01T00:00:00Z".into());
    let first = mpp.issue_challenge(built.clone()).unwrap();
    let second = mpp.issue_challenge(built.clone()).unwrap();
    assert_ne!(first.id, second.id);
    assert_ne!(nonce_of(&first), nonce_of(&second));
    assert_eq!(
        first.opaque.as_ref().unwrap().decode_value().unwrap()["route"],
        "a"
    );
    assert!(first.verify(TEST_SECRET));
    let credential = PaymentCredential::new(first.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp.verify_charge(&credential, "0.10").await.is_ok());

    let plain = spec_mpp().with_nonce(false);
    assert_eq!(
        plain.issue_challenge(built.clone()).unwrap().id,
        plain.issue_challenge(built).unwrap().id
    );
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_issue_challenge_with_body_binds_the_body_digest() {
    let mpp = spec_mpp();
    let request = Base64UrlJson::from_value(&serde_json::json!({
        "amount": "100000",
        "currency": "0x20c0000000000000000000000000000000000000",
        "recipient": TEST_RECIPIENT,
    }))
    .unwrap();
    let mut built =
        PaymentChallenge::new("unsigned", "api.example.com", "tempo", "charge", request);
    built.expires = Some("2099-01-01T00:00:00Z".into());
    let challenge = mpp.issue_challenge_with_body(built, b"hello").unwrap();
    assert!(crate::body_digest::verify(
        challenge.digest.as_deref().unwrap(),
        b"hello"
    ));
    assert!(challenge.verify(TEST_SECRET));
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    assert!(mpp
        .broadcast_credential_with_body(&credential, b"tampered")
        .await
        .is_err());
    assert!(mpp
        .broadcast_credential_with_body(&credential, b"hello")
        .await
        .is_ok());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_issue_challenge_gives_a_custom_challenge_the_handlers_terms() {
    use crate::protocol::core::expiry_grace::has_expiry_grace;
    use crate::protocol::methods::tempo::zone::Zones;

    let mpp = success_mpp_from(
        offers_builder()
            .chain_id(CHAIN_ID)
            .zones(Zones::ids([3]).unwrap())
            .credential_grace(std::time::Duration::from_secs(60)),
    );
    // A request built without the handler's chainId and Zones.
    let mut request = serde_json::to_value(
        mpp.expected_charge_request("0.10", crate::server::ChargeOptions::default())
            .unwrap(),
    )
    .unwrap();
    let details = request["methodDetails"].as_object_mut().unwrap();
    details.remove("chainId");
    details.remove("zones");
    let built = PaymentChallenge::new(
        "unsigned",
        "other.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&request).unwrap(),
    );
    let challenge = mpp.issue_challenge(built).unwrap();
    assert_eq!(challenge.realm, mpp.realm());
    assert!(challenge.expires.is_some());
    let issued = challenge.request.decode_value().unwrap();
    assert_eq!(issued["methodDetails"]["chainId"], CHAIN_ID);
    assert_eq!(issued["methodDetails"]["zones"], serde_json::json!([3]));
    assert!(has_expiry_grace(challenge.opaque.as_ref()));
    let credential =
        PaymentCredential::new(challenge.to_echo(), PaymentPayload::hash("0xdeadbeef"));
    mpp.verify_charge(&credential, "0.10").await.unwrap();
}

#[cfg(feature = "tempo")]
#[test]
fn test_issue_challenge_refuses_a_challenge_its_handler_rejects() {
    let request = |details: serde_json::Value| {
        let mut request = serde_json::json!({
            "amount": "100000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": TEST_RECIPIENT,
        });
        if !details.is_null() {
            request["methodDetails"] = details;
        }
        Base64UrlJson::from_value(&request).unwrap()
    };
    let built = |intent: &str, details: serde_json::Value| {
        PaymentChallenge::new(
            "unsigned",
            "api.example.com",
            "tempo",
            intent,
            request(details),
        )
    };
    let mpp = spec_mpp();
    assert!(mpp
        .issue_challenge(built("charge", serde_json::Value::Null))
        .is_ok());

    // Its own opaque, which verification compares with the route's (none).
    let mut own_opaque = built("charge", serde_json::Value::Null);
    own_opaque.opaque =
        Some(Base64UrlJson::from_value(&serde_json::json!({"order": "42"})).unwrap());
    assert!(mpp.issue_challenge(own_opaque).is_err());
    // A session, which charge verification refuses.
    assert!(mpp
        .issue_challenge(built("session", serde_json::Value::Null))
        .is_err());
    assert!(mpp
        .issue_challenge_with_body(built("session", serde_json::Value::Null), b"{}")
        .is_err());
    // An expiry that is not a timestamp.
    let mut invalid = built("charge", serde_json::Value::Null);
    invalid.expires = Some("2025-02-30T12:00:00Z".into());
    assert!(mpp.issue_challenge(invalid).is_err());
    // An RFC 3339 expiry the WWW-Authenticate formatter refuses.
    for expires in ["2099-01-01 00:00:00Z", "2099-01-01t00:00:00Z"] {
        let mut spaced = built("charge", serde_json::Value::Null);
        spaced.expires = Some(expires.into());
        assert!(mpp.issue_challenge(spaced).is_err(), "{expires}");
    }
    // A positive charge in a currency that is not a token address, on a
    // handler without a currency allowlist.
    let mut unlisted = spec_mpp();
    std::sync::Arc::make_mut(&mut unlisted.config).currencies = Vec::new();
    let mut ticker = built("charge", serde_json::Value::Null);
    ticker.request = Base64UrlJson::from_value(&serde_json::json!({
        "amount": "100000",
        "currency": "USD",
        "recipient": TEST_RECIPIENT,
    }))
    .unwrap();
    assert!(unlisted.issue_challenge(ticker).is_err());
    assert!(unlisted
        .issue_challenge(built("charge", serde_json::Value::Null))
        .is_ok());
    // Another recipient.
    let mut other = built("charge", serde_json::Value::Null);
    other.request = Base64UrlJson::from_value(&serde_json::json!({
        "amount": "100000",
        "currency": "0x20c0000000000000000000000000000000000000",
        "recipient": "0x0000000000000000000000000000000000000001",
    }))
    .unwrap();
    assert!(mpp.issue_challenge(other).is_err());
    // Zones for a method that does not verify Zone Credentials.
    let mut relayed = spec_mpp();
    std::sync::Arc::make_mut(&mut relayed.config).relay = true;
    assert!(relayed
        .issue_challenge(built("charge", serde_json::json!({ "zones": [3] })))
        .is_err());
    // A handler that refuses charges.
    let mut refusing = spec_mpp();
    std::sync::Arc::make_mut(&mut refusing.config).charge_store_refusal =
        Some("default store".into());
    assert!(refusing
        .issue_challenge(built("charge", serde_json::Value::Null))
        .is_err());
}

#[cfg(feature = "tempo")]
#[test]
fn test_issue_challenge_refuses_zones_the_handler_does_not_list() {
    use crate::protocol::methods::tempo::zone::Zones;

    let mpp = success_mpp_from(
        offers_builder()
            .chain_id(CHAIN_ID)
            .zones(Zones::ids([3]).unwrap()),
    );
    let built = |zones: serde_json::Value| {
        let mut request = serde_json::to_value(
            mpp.expected_charge_request("0.10", crate::server::ChargeOptions::default())
                .unwrap(),
        )
        .unwrap();
        request["methodDetails"]["zones"] = zones;
        PaymentChallenge::new(
            "unsigned",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&request).unwrap(),
        )
    };
    assert!(mpp.issue_challenge(built(serde_json::json!([3]))).is_ok());
    assert!(mpp.issue_challenge(built(serde_json::json!([4]))).is_err());
    assert!(mpp
        .issue_challenge(built(serde_json::json!([3, 4])))
        .is_err());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_issue_challenge_refuses_tempo_details_the_verifier_cannot_pay() {
    let built = |details: serde_json::Value| {
        PaymentChallenge::new(
            "unsigned",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "100000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": TEST_RECIPIENT,
                "methodDetails": details,
            }))
            .unwrap(),
        )
    };
    let mpp = spec_mpp();
    for modes in [
        serde_json::json!([]),
        serde_json::json!(["Push"]),
        serde_json::json!("push"),
        serde_json::json!([1]),
    ] {
        assert!(
            mpp.issue_challenge(built(serde_json::json!({ "supportedModes": modes })))
                .is_err(),
            "{modes}"
        );
    }
    assert!(mpp
        .issue_challenge(built(serde_json::json!({ "supportedModes": ["push"] })))
        .is_ok());

    // A chainId the Tempo verifier cannot read as a number.
    let pinned = success_mpp_from(offers_builder().chain_id(CHAIN_ID));
    let with_chain_id = |chain_id: serde_json::Value| {
        let mut request = serde_json::to_value(
            pinned
                .expected_charge_request("0.10", crate::server::ChargeOptions::default())
                .unwrap(),
        )
        .unwrap();
        request["methodDetails"]["chainId"] = chain_id;
        PaymentChallenge::new(
            "unsigned",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&request).unwrap(),
        )
    };
    assert!(pinned
        .issue_challenge(with_chain_id(serde_json::json!(CHAIN_ID.to_string())))
        .is_err());
    assert!(pinned
        .issue_challenge(with_chain_id(serde_json::json!(CHAIN_ID)))
        .is_ok());
}

#[cfg(feature = "tempo")]
#[tokio::test]
async fn test_issue_challenge_refuses_a_noncanonical_charge_intent() {
    let mpp = spec_mpp();
    let mut built = PaymentChallenge::new(
        "unsigned",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_value(&serde_json::json!({
            "amount": "100000",
            "currency": "0x20c0000000000000000000000000000000000000",
            "recipient": TEST_RECIPIENT,
        }))
        .unwrap(),
    );
    assert!(mpp.issue_challenge(built.clone()).is_ok());
    // As a template read from JSON keeps it.
    built.intent = serde_json::from_value(serde_json::json!("CHARGE")).unwrap();
    assert_eq!(built.intent.as_str(), "CHARGE");
    assert!(mpp.issue_challenge(built).is_err());
}

#[cfg(feature = "tempo")]
#[test]
fn test_issue_challenge_refuses_charges_the_builtin_issuance_refuses() {
    let built = |details: serde_json::Value| {
        let mut built = PaymentChallenge::new(
            "unsigned",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_value(&serde_json::json!({
                "amount": "100000",
                "currency": "0x20c0000000000000000000000000000000000000",
                "recipient": TEST_RECIPIENT,
                "methodDetails": details,
            }))
            .unwrap(),
        );
        built.expires = Some("2099-01-01T00:00:00Z".into());
        built
    };
    let modes = |challenge: &PaymentChallenge| {
        challenge.request.decode_value().unwrap()["methodDetails"]["supportedModes"].clone()
    };
    let mpp = spec_mpp();
    let memo = "0x0000000000000000000000000000000000000000000000000000000000000001";

    // A server memo with push only: neither a hash nor a transaction pays it.
    assert!(mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "memo": memo, "supportedModes": ["push"] })
        ))
        .is_err());
    // Push is dropped from a memo offer, and omitted modes become pull.
    let mixed = mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "memo": memo, "supportedModes": ["pull", "push"] }),
        ))
        .unwrap();
    assert_eq!(modes(&mixed), serde_json::json!(["pull"]));
    assert!(mixed.verify(TEST_SECRET));
    let omitted = mpp
        .issue_challenge(built(serde_json::json!({ "feePayer": true, "memo": memo })))
        .unwrap();
    assert_eq!(modes(&omitted), serde_json::json!(["pull"]));
    // Zone Credentials can't pay a memo offer, so push is dropped there too.
    let zoned = mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "memo": memo, "supportedModes": ["pull", "push"], "zones": [3] }),
        ))
        .unwrap();
    assert_eq!(modes(&zoned), serde_json::json!(["pull"]));
    let zoned_omitted = mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "memo": memo, "zones": [3] }),
        ))
        .unwrap();
    assert_eq!(modes(&zoned_omitted), serde_json::json!(["pull"]));
    // Clients pay a server memo in place of the attribution memo, which
    // verification (as in the mppx server) needs unless the server co-signs
    // a transaction for a Challenge without a body digest: any other
    // server-memo offer is refused, as is a memo that is not 32 bytes or
    // that is in the attribution format, which verification refuses unless
    // it is bound to the Challenge.
    let attribution = format!(
        "0x{}",
        crate::tempo::attribution::encode_hex("challenge-123", "api.example.com", None)
    );
    for details in [
        serde_json::json!({ "feePayer": true, "memo": attribution }),
        serde_json::json!({ "memo": memo }),
        serde_json::json!({ "feePayer": false, "memo": memo }),
        serde_json::json!({ "memo": memo, "zones": [3] }),
        serde_json::json!({ "feePayer": true, "memo": "" }),
        serde_json::json!({ "feePayer": true, "memo": "0x1234" }),
        serde_json::json!({ "feePayer": true, "memo": 7 }),
    ] {
        assert!(
            mpp.issue_challenge(built(details.clone())).is_err(),
            "{details}"
        );
    }
    assert!(mpp
        .issue_challenge_with_body(
            built(serde_json::json!({ "feePayer": true, "memo": memo })),
            b"{}"
        )
        .is_err());
    assert!(mpp
        .issue_challenge_with_body(built(serde_json::json!({ "feePayer": true })), b"{}")
        .is_ok());

    // An empty splits list.
    assert!(mpp
        .issue_challenge(built(serde_json::json!({ "splits": [] })))
        .is_err());

    // A Challenge that has already expired, sponsored or not.
    let mut elapsed = built(serde_json::json!({}));
    elapsed.expires = Some("2020-01-01T00:00:00Z".into());
    assert!(mpp.issue_challenge(elapsed).is_err());

    // A sponsored charge that expires before a sponsor would co-sign it.
    let mut short = built(serde_json::json!({ "feePayer": true }));
    short.expires = Some(crate::expires::seconds(5));
    assert!(mpp.issue_challenge(short).is_err());
    // A sponsored push-only charge: only a hash pays it, which a sponsored
    // charge refuses, so no Credential could.
    assert!(mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "supportedModes": ["push"] })
        ))
        .is_err());
    // A Zone withdrawal pays it in push mode, without the fee payer.
    let mut zoned_push =
        built(serde_json::json!({ "feePayer": true, "supportedModes": ["push"], "zones": [3] }));
    zoned_push.expires = Some(crate::expires::seconds(5));
    assert!(mpp.issue_challenge(zoned_push).is_ok());
    assert!(mpp
        .issue_challenge(built(
            serde_json::json!({ "feePayer": true, "supportedModes": ["pull"] })
        ))
        .is_ok());
    let mut free = built(serde_json::json!({ "feePayer": true, "supportedModes": ["push"] }));
    let mut value = free.request.decode_value().unwrap();
    value["amount"] = serde_json::json!("0");
    free.request = Base64UrlJson::from_value(&value).unwrap();
    assert!(mpp.issue_challenge(free).is_ok());

    // A sponsored charge on a handler that cannot sponsor.
    let mut unsponsored = spec_mpp();
    std::sync::Arc::make_mut(&mut unsponsored.config).can_sponsor = false;
    assert!(unsponsored
        .issue_challenge(built(serde_json::json!({ "feePayer": true })))
        .is_err());
    assert!(unsponsored
        .issue_challenge(built(serde_json::json!({ "feePayer": false })))
        .is_ok());

    // A digest that no body can match.
    let mut digest = built(serde_json::Value::Null);
    digest.digest = Some("sha-256=abc123".into());
    assert!(mpp.issue_challenge(digest).is_err());
    let mut digest = built(serde_json::Value::Null);
    digest.digest = Some(crate::body_digest::compute(b"hello"));
    assert!(mpp.issue_challenge(digest).is_ok());
}
