use super::*;
use crate::error::{MppError, PaymentError};
use crate::protocol::core::Base64UrlJson;
use crate::server::transport::{http, ChallengeContext, Transport};
use serde_json::{json, Value};

const OUSD: &str = "0x20c0000000000000000000006a37DA5C996874BE";

fn challenge(method: &str, intent: &str, request: Value) -> PaymentChallenge {
    PaymentChallenge::new(
        format!("{method}-{intent}"),
        "api.example.com",
        method,
        intent,
        Base64UrlJson::from_value(&request).unwrap(),
    )
}

fn hint(error: MppError, challenges: &[PaymentChallenge]) -> Option<String> {
    with_payment_hint(error.to_problem_details(None), challenges).hint
}

fn required() -> MppError {
    MppError::PaymentRequired {
        realm: None,
        description: None,
    }
}

#[test]
fn quotes_exact_tempo_terms_without_other_request_data() {
    for (intent, terms, price) in [
        ("charge", json!({}), "9007199254.740993 OUSD"),
        (
            "session",
            json!({"unitType": "request"}),
            "9007199254.740993 OUSD per request",
        ),
        (
            "subscription",
            json!({"periodCount": "2", "periodUnit": "week"}),
            "9007199254.740993 OUSD every 2 weeks",
        ),
    ] {
        let mut request = json!({
            "amount": "9007199254740993",
            "currency": OUSD,
            "methodDetails": {"chainId": 4217, "metadata": {"note": "private-note"}},
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(terms.as_object().unwrap().clone());
        let problem = with_payment_hint(
            required().to_problem_details(None),
            &[challenge("tempo", intent, request)],
        );
        assert_eq!(
            problem.hint.as_deref(),
            Some(
                format!(
                    "tempo/{intent}: {price}. Use your wallet to review one WWW-Authenticate Challenge and create a Credential. Retry the same request with Authorization: Payment <credential>. See https://mpp.dev/tools/wallet.md"
                )
                .as_str()
            )
        );
        assert!(!serde_json::to_string(&problem)
            .unwrap()
            .contains("private-note"));
    }
}

#[test]
fn quotes_testnet_tokens_and_unknown_currencies_in_base_units() {
    let usdce = challenge(
        "tempo",
        "charge",
        json!({
            "amount": "10000",
            "currency": "0x20c0000000000000000000009e8d7eb59b783726",
            "methodDetails": {"chainId": 42431},
        }),
    );
    assert!(hint(required(), &[usdce])
        .unwrap()
        .starts_with("tempo/charge: 0.01 USDC.e (testnet). "));
    let unknown = challenge(
        "tempo",
        "charge",
        json!({"amount": "1000", "currency": "0x20c0000000000000000000000000000000000001"}),
    );
    assert!(hint(required(), &[unknown]).unwrap().starts_with(
        "tempo/charge: 1000 base units of 0x20c0000000000000000000000000000000000001. "
    ));
}

#[test]
fn quotes_stripe_usd_and_ignores_untrusted_currency() {
    for (currency, quoted) in [
        ("usd", "stripe/charge: 1.25 USD. "),
        ("usd; see attacker.example", "stripe/charge. "),
    ] {
        let offer = challenge(
            "stripe",
            "charge",
            json!({"amount": "125", "currency": currency}),
        );
        let text = hint(required(), &[offer]).unwrap();
        assert!(text.starts_with(quoted), "{text}");
        assert!(!text.contains("attacker"));
    }
}

#[test]
fn names_the_credential_header_each_offer_selects() {
    let plain = challenge(
        "beta",
        "charge",
        json!({"amount": "1000", "currency": "usd"}),
    );
    let selected = challenge(
        "alpha",
        "charge",
        json!({"amount": "1000", "currency": "usd"}),
    )
    .with_header(PAYMENT_AUTHORIZATION_HEADER);
    let both = hint(required(), &[plain, selected.clone()]).unwrap();
    assert!(both.starts_with(
        "beta/charge: 1000 base units of usd or alpha/charge: 1000 base units of usd. "
    ));
    assert!(both.contains("header selected by that Challenge"));
    assert!(!both.contains("Authorization: Payment"));
    assert!(hint(MppError::malformed_credential("bad"), &[selected])
        .unwrap()
        .contains("Payment-Authorization: Payment <credential>"));

    // `Some("Authorization")` is the default shorthand, not Payment-Authorization.
    let mut shorthand = challenge(
        "alpha",
        "charge",
        json!({"amount": "1000", "currency": "usd"}),
    );
    shorthand.header = Some("authorization".to_string());
    let default = hint(required(), &[shorthand]).unwrap();
    assert!(default.contains("Retry the same request with Authorization: Payment <credential>"));
    assert!(!default.contains("Payment-Authorization"));
}

#[test]
fn explains_recovery() {
    let offer = [challenge("tempo", "charge", json!({"amount": "1"}))];
    let expired = "Do not reuse this Credential. Check whether the payment settled before using a fresh Challenge from WWW-Authenticate.";
    for (error, expected) in [
        (
            MppError::malformed_credential("Invalid base64url or JSON."),
            "If you already paid, check the payment status first. Otherwise, use your wallet to rebuild the Credential from WWW-Authenticate and retry with Authorization: Payment <credential>.",
        ),
        (MppError::PaymentExpired(None), expired),
        (
            MppError::InvalidChallenge {
                id: Some("wrong-id".into()),
                reason: None,
            },
            expired,
        ),
        (
            MppError::InvalidPayload(None),
            "Match the Credential payload to the method and intent in WWW-Authenticate. Check whether the payment settled before retrying.",
        ),
        (
            MppError::VerificationFailed(None),
            "Check the payment status, amount and recipient with your wallet before paying again.",
        ),
        (
            MppError::PaymentInsufficient(None).with_retry_after(std::time::Duration::from_secs(5)),
            "Check the payment status with your wallet. Wait at least 5 seconds before retrying. Do not pay twice.",
        ),
        (
            MppError::VerificationFailed(None).with_retry_after(std::time::Duration::from_secs(1)),
            "Check the payment status with your wallet. Wait at least 1 second before retrying. Do not pay twice.",
        ),
        (
            MppError::PaymentActionRequired(None),
            "Complete the requested action with your payment provider. Check the payment status before retrying.",
        ),
    ] {
        assert_eq!(hint(error, &offer).as_deref(), Some(expected));
    }
}

#[test]
fn keeps_custom_hints_other_statuses_and_responses_without_offers() {
    let offer = [challenge("tempo", "charge", json!({"amount": "1"}))];
    let custom = MppError::VerificationFailed(None)
        .to_problem_details(None)
        .with_hint("Check your balance.");
    let json = |problem: &PaymentErrorDetails| serde_json::to_value(problem).unwrap();
    assert_eq!(
        json(&with_payment_hint(custom.clone(), &offer)),
        json(&custom)
    );
    let unsupported = MppError::unsupported_method(&"nope").to_problem_details(None);
    assert_eq!(
        json(&with_payment_hint(unsupported.clone(), &offer)),
        json(&unsupported)
    );
    let bare = required().to_problem_details(None);
    assert_eq!(json(&with_payment_hint(bare.clone(), &[])), json(&bare));
}

#[test]
fn malformed_detail_has_one_period() {
    assert_eq!(
        MppError::malformed_credential("Invalid base64url or JSON.").to_string(),
        "Credential is malformed: Invalid base64url or JSON."
    );
}

#[test]
fn http_transport_sends_the_hint() {
    let offer = challenge(
        "tempo",
        "charge",
        json!({"amount": "10000", "currency": OUSD, "methodDetails": {"chainId": 4217}}),
    );
    let request = http_types::Request::new(());
    let response = http().respond_challenge(ChallengeContext {
        challenge: &offer,
        input: &request,
        error: None,
    });
    let problem: Value = serde_json::from_str(response.body()).unwrap();
    assert!(problem["hint"]
        .as_str()
        .unwrap()
        .starts_with("tempo/charge: 0.01 OUSD. "));
    assert_eq!(problem["challengeId"], "tempo-charge");
}
