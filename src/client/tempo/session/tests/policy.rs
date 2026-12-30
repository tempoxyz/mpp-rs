//! Spending policy, prepaid caps and configurable voucher signers.

use super::*;

#[tokio::test]
async fn pay_stops_waiting_for_an_unsettled_payment_when_its_challenge_expires() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    use crate::client::tempo::session::channel_ops::build_channel_descriptor;
    use crate::protocol::methods::tempo::precompile_voucher::compute_precompile_channel_id;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let salt = B256::repeat_byte(0x44);
    let nonce_hash = B256::repeat_byte(0x55);
    let provider = make_test_provider();
    let payer = provider.signer.address();
    let channel_id = compute_precompile_channel_id(
        payer,
        payee,
        Address::ZERO,
        currency,
        salt,
        payer,
        nonce_hash,
        42431,
    );
    let key =
        TempoSessionProvider::channel_key(&payee, &currency, &TIP20_CHANNEL_RESERVE_ADDRESS, 42431);
    provider.channels.lock().unwrap().insert(
        key.clone(),
        ChannelEntry {
            channel_id,
            salt,
            cumulative_amount: 1_000,
            deposit: 100_000,
            descriptor: Some(build_channel_descriptor(
                payer,
                payee,
                Address::ZERO,
                currency,
                salt,
                payer,
                nonce_hash,
            )),
            settlement_route: None,
            escrow_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
            chain_id: 42431,
            opened: true,
        },
    );
    provider
        .channel_id_to_key
        .lock()
        .unwrap()
        .insert(channel_id.to_string(), key);

    let expires = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(500))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let challenge =
        make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS).with_expires(expires);

    // Never committed, rolled back or abandoned, so its lease stays parked.
    provider.pay(&challenge).await.unwrap();

    let second = tokio::time::timeout(std::time::Duration::from_secs(3), provider.pay(&challenge))
        .await
        .expect("pay must not wait forever for an unsettled payment");
    assert!(matches!(second, Err(MppError::PaymentExpired(_))));
}

fn policy_challenge(
    id: &str,
    amount: &str,
    currency: Address,
    recipient: Option<Address>,
) -> PaymentChallenge {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let mut request = serde_json::json!({
        "amount": amount,
        "currency": format!("{:#x}", currency),
        "methodDetails": {
            "escrowContract": format!("{:#x}", TIP20_CHANNEL_RESERVE_ADDRESS),
            "chainId": 42431
        }
    });
    if let Some(recipient) = recipient {
        request["recipient"] = format!("{:#x}", recipient).into();
    }
    PaymentChallenge::new(
        id,
        "test-realm",
        "tempo",
        "session",
        crate::protocol::core::Base64UrlJson::from_value(&request).unwrap(),
    )
}

const POLICY_PAYEE: Address = Address::repeat_byte(0x11);
const POLICY_CURRENCY: Address = Address::repeat_byte(0x22);
const OTHER_ADDRESS: Address = Address::repeat_byte(0x99);

/// One provider per policy a 1000-unit offer from POLICY_PAYEE in
/// POLICY_CURRENCY violates: its currency, its amount, its recipient.
fn outside_policy_providers() -> Vec<(&'static str, TempoSessionProvider)> {
    vec![
        (
            "currency",
            make_test_provider().with_currencies([format!("{OTHER_ADDRESS:#x}")]),
        ),
        (
            "amount",
            make_test_provider()
                .with_currencies([format!("{POLICY_CURRENCY:#x}")])
                .with_max_atomic_amount(alloy::primitives::U256::from(999u64)),
        ),
        (
            "recipient",
            make_test_provider().with_expected_recipients([format!("{OTHER_ADDRESS:#x}")]),
        ),
    ]
}

/// The deprecated string form parses to the same typed cap, tolerating
/// trailing fractional zeros and never rounding.
#[test]
#[allow(deprecated)]
fn session_with_max_amount_shim_matches_typed_cap() {
    assert!(matches!(
        make_test_provider().with_max_amount("1.0000001", 6),
        Err(MppError::InvalidConfig(_))
    ));
    let provider = make_test_provider()
        .with_max_amount("1.500000000", 6)
        .unwrap();
    assert_eq!(
        provider.max_amount,
        Some(crate::Amount::parse_units("1.5", 6).unwrap())
    );
}

#[tokio::test]
async fn session_caps_without_currencies_are_config_errors() {
    let challenge = policy_challenge("a", "1", POLICY_CURRENCY, Some(POLICY_PAYEE));
    for provider in [
        make_test_provider().with_max_unit_amount(crate::Amount::parse_units("1", 6).unwrap()),
        make_test_provider().with_max_atomic_amount(alloy::primitives::U256::from(1u64)),
    ] {
        // Selection keeps the offer so pay surfaces the configuration error.
        assert_eq!(
            provider.select_challenge(&[&challenge]).map(|c| &c.id),
            Some(&challenge.id)
        );
        assert!(matches!(
            provider.pay(&challenge).await,
            Err(MppError::InvalidConfig(_))
        ));
    }
}

#[test]
fn select_challenge_skips_session_offers_outside_spending_policy() {
    let provider = make_test_provider()
        .with_currencies([format!("{POLICY_CURRENCY:#x}")
            .to_uppercase()
            .replace("0X", "0x")])
        .with_expected_recipients([format!("{POLICY_PAYEE:#x}")
            .to_uppercase()
            .replace("0X", "0x")])
        .with_max_unit_amount(crate::Amount::parse_units("0.001", 6).unwrap());
    let other_currency = policy_challenge("currency", "1", OTHER_ADDRESS, Some(POLICY_PAYEE));
    let other_recipient = policy_challenge("recipient", "1", POLICY_CURRENCY, Some(OTHER_ADDRESS));
    let no_recipient = policy_challenge("none", "1", POLICY_CURRENCY, None);
    let over = policy_challenge("over", "1001", POLICY_CURRENCY, Some(POLICY_PAYEE));
    let exact = policy_challenge("exact", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
    let offers = [&other_currency, &other_recipient, &no_recipient, &over];
    assert!(provider.select_challenge(&offers).is_none());
    let offers = [
        &other_currency,
        &other_recipient,
        &no_recipient,
        &over,
        &exact,
    ];
    assert_eq!(provider.select_challenge(&offers).unwrap().id, "exact");
    // Without a policy, the first offer is chosen as before.
    assert_eq!(
        make_test_provider().select_challenge(&offers).unwrap().id,
        "currency"
    );
}

#[tokio::test]
async fn pay_rejects_session_offers_outside_spending_policy_before_signing() {
    struct Unused;
    impl ManagementTransport for Unused {
        fn send<'a>(
            &'a self,
            _challenge: &'a PaymentChallenge,
            _credential: &'a PaymentCredential,
        ) -> crate::client::ManagementFuture<'a> {
            Box::pin(async { Err(MppError::Http("unused".into())) })
        }
    }

    let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
    let context = || PaymentContext {
        url: "https://api.example.com/data".parse().unwrap(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: Some(reqwest::Client::new()),
    };
    for (name, provider) in outside_policy_providers() {
        for result in [
            provider.pay(&challenge).await,
            provider.pay_with_context(&challenge, context()).await,
            provider
                .pay_with_management(&challenge, context(), &Unused)
                .await,
        ] {
            let error = result.unwrap_err();
            assert!(
                matches!(error, MppError::InvalidChallenge { .. }),
                "{name}: {error:?}"
            );
        }
        assert!(provider.last_challenge.lock().unwrap().is_none(), "{name}");
        assert!(provider.channels.lock().unwrap().is_empty(), "{name}");
        // A rejected offer must not pin the provider to its origin.
        assert!(provider.origin.lock().unwrap().is_none(), "{name}");
    }
}

/// Clones share the prepaid cache but not realm pins: a voucher a pinned
/// clone cached for a foreign realm is never signed for an unpinned one.
#[tokio::test]
async fn cached_prepaid_vouchers_honor_each_clones_realm_pins() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let store = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider()
        .with_prepaid_requests(2)
        .with_channel_store(store.clone());
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    let stored = StoredChannelEntry {
        origin: Some("https://example.test".into()),
        ..TempoSessionProvider::stored_entry(&entry).unwrap()
    };
    store
        .set_at(
            &store::origin_channel_key(&stored.key(), "https://example.test"),
            &stored,
        )
        .await
        .unwrap();
    let url = reqwest::Url::parse("https://example.test/paid").unwrap();
    let origin = reqwest::Url::parse("https://example.test").unwrap();
    provider.bind_origin(url.as_str()).unwrap();
    let mut unpinned = provider.clone();
    unpinned.replace_trusted_tempo_proof_realms(&[]);
    let pinned = provider.with_trusted_tempo_proof_realm(origin, "realm.example");

    // The pinned clone primes the shared cache with a foreign-realm Challenge.
    let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    challenge.realm = "realm.example".into();
    pinned.prepaid.lock().unwrap().insert(
        url.to_string(),
        PrepaidVoucher {
            challenge,
            channel_id: channel_id.to_string(),
            spent: 1_000,
            price: 1_000,
        },
    );
    let context = |headers: reqwest::header::HeaderMap| PaymentContext {
        url: url.clone(),
        headers,
        http_client: None,
    };

    assert!(unpinned
        .prepaid_credential(context(reqwest::header::HeaderMap::new()))
        .await
        .is_none());
    assert_eq!(unpinned.cumulative(), 1_000);

    let (_, credential) = pinned
        .prepaid_credential(context(reqwest::header::HeaderMap::new()))
        .await
        .expect("the pinned clone trusts the realm");
    assert_eq!(credential.challenge.realm, "realm.example");
    assert_eq!(unpinned.cumulative(), 3_000);
}

#[tokio::test]
async fn prepaid_vouchers_skip_challenges_with_unreadable_expires() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let store = Arc::new(MemoryChannelStore::default());
    let provider = make_test_provider()
        .with_prepaid_requests(2)
        .with_channel_store(store.clone());
    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let entry = provider.channels().into_values().next().unwrap();
    let stored = StoredChannelEntry {
        origin: Some("https://example.test".into()),
        ..TempoSessionProvider::stored_entry(&entry).unwrap()
    };
    store
        .set_at(
            &store::origin_channel_key(&stored.key(), "https://example.test"),
            &stored,
        )
        .await
        .unwrap();
    let url = reqwest::Url::parse("https://example.test/paid").unwrap();
    provider.bind_origin(url.as_str()).unwrap();
    let cache = |expires: &str| {
        let mut challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
        challenge.expires = Some(expires.into());
        challenge.realm = "example.test".into();
        provider.prepaid.lock().unwrap().insert(
            url.to_string(),
            PrepaidVoucher {
                challenge,
                channel_id: channel_id.to_string(),
                spent: 1_000,
                price: 1_000,
            },
        );
    };
    let context = || PaymentContext {
        url: url.clone(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };

    // Matches mppx's shape, so it parses, but is not a calendar date.
    cache("2099-02-30T12:00:00Z");
    assert!(provider.prepaid_credential(context()).await.is_none());
    assert!(provider.prepaid.lock().unwrap().get(url.as_str()).is_none());
    assert_eq!(provider.cumulative(), 1_000);

    cache("2099-02-28T12:00:00Z");
    assert!(provider.prepaid_credential(context()).await.is_some());
    assert_eq!(provider.cumulative(), 3_000);
}

#[tokio::test]
async fn prepaid_vouchers_respect_caps_on_the_charged_price() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    // The cached Challenge quotes 1000, within the cap; the route now charges 2000.
    let provider = make_test_provider()
        .with_prepaid_requests(2)
        .with_currencies([format!("{currency:#x}")])
        .with_max_atomic_amount(alloy::primitives::U256::from(1_500u64));
    let channel_id = seed_precompile_channel(&provider, payee, currency, 1_000, 10_000);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let url = reqwest::Url::parse("https://example.test/paid").unwrap();
    provider.bind_origin(url.as_str()).unwrap();
    provider.prepaid.lock().unwrap().insert(
        url.to_string(),
        PrepaidVoucher {
            challenge: challenge.clone(),
            channel_id: channel_id.to_string(),
            spent: 1_000,
            price: 2_000,
        },
    );
    let context = || PaymentContext {
        url: url.clone(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };
    assert!(provider.prepaid_credential(context()).await.is_none());

    // A receipt at an over-cap price keeps the measured price, so no
    // prepaid voucher is signed for the URL.
    provider.prepay(
        &context(),
        &challenge,
        channel_id.to_string(),
        3_000,
        Some(1_000),
    );
    let price = || {
        provider
            .prepaid
            .lock()
            .unwrap()
            .get(url.as_str())
            .map(|v| v.price)
    };
    assert_eq!(price(), Some(2_000));
    assert!(provider.prepaid_credential(context()).await.is_none());
    // The next receipt is measured against it, not re-armed at the quote.
    provider.prepay(
        &context(),
        &challenge,
        channel_id.to_string(),
        5_000,
        Some(1_000),
    );
    assert_eq!(price(), Some(2_000));
    assert!(provider.prepaid_credential(context()).await.is_none());
    // A measured price back within the cap re-enables it.
    provider.prepay(
        &context(),
        &challenge,
        channel_id.to_string(),
        6_000,
        Some(1_000),
    );
    assert_eq!(price(), Some(1_000));
}

/// A clone without prepaid requests that shares the cache still moves the
/// URL's baseline, so a prepaid sibling's next receipt prices one request.
#[tokio::test]
async fn receipts_on_a_non_prepaid_clone_advance_the_shared_baseline() {
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

    let payee = Address::repeat_byte(0x11);
    let currency = Address::repeat_byte(0x22);
    let prepaid = make_test_provider().with_prepaid_requests(2);
    let channel_id = seed_precompile_channel(&prepaid, payee, currency, 1_000, 10_000);
    let mut plain = prepaid.clone();
    plain.set_prepaid_requests(0);
    let challenge = make_scoped_challenge(payee, currency, TIP20_CHANNEL_RESERVE_ADDRESS);
    let url = reqwest::Url::parse("https://example.test/paid").unwrap();
    let context = || PaymentContext {
        url: url.clone(),
        headers: reqwest::header::HeaderMap::new(),
        http_client: None,
    };
    let entry = || {
        prepaid
            .prepaid
            .lock()
            .unwrap()
            .get(url.as_str())
            .map(|v| (v.spent, v.price))
    };

    prepaid.prepay(
        &context(),
        &challenge,
        channel_id.to_string(),
        1_000,
        Some(1_000),
    );
    assert_eq!(entry(), Some((1_000, 1_000)));
    // Three requests through the clone without prepaid requests.
    for spent in [2_000, 3_000, 4_000] {
        plain.prepay(&context(), &challenge, channel_id.to_string(), spent, None);
    }
    assert_eq!(entry(), Some((4_000, 1_000)));
    prepaid.prepay(
        &context(),
        &challenge,
        channel_id.to_string(),
        5_000,
        Some(1_000),
    );
    assert_eq!(entry(), Some((5_000, 1_000)));
}

#[tokio::test]
async fn top_ups_and_vouchers_reject_session_offers_outside_spending_policy() {
    let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
    let client = reqwest::Client::new();
    let url = "https://api.example.com/data";
    for (name, provider) in outside_policy_providers() {
        let provider = provider.with_max_deposit(100_000);
        let channel_id =
            seed_precompile_channel(&provider, POLICY_PAYEE, POLICY_CURRENCY, 1_000, 10_000)
                .to_string();
        let headers = reqwest::header::HeaderMap::new;
        for result in [
            provider
                .top_up_with_headers_for_challenge(
                    &client,
                    url,
                    headers(),
                    &challenge,
                    &channel_id,
                    1_000,
                )
                .await
                .map(|_| ()),
            // The background and automatic top-ups sign through prepare_top_up.
            provider
                .prepare_top_up(headers(), &challenge, &channel_id, 1_000)
                .await
                .map(|_| ()),
            provider
                .voucher_credential_with_top_up_for_challenge(
                    &client,
                    url,
                    headers(),
                    &challenge,
                    &channel_id,
                    20_000,
                    10_000,
                )
                .await
                .map(|_| ()),
            provider
                .voucher_credential_for_challenge(&challenge, &channel_id, 2_000)
                .await
                .map(|_| ()),
        ] {
            let error = result.unwrap_err();
            assert!(
                matches!(error, MppError::InvalidChallenge { .. }),
                "{name}: {error:?}"
            );
        }
        let entry = provider.channels().into_values().next().unwrap();
        assert_eq!((entry.cumulative_amount, entry.deposit), (1_000, 10_000));
    }
}

#[tokio::test]
async fn explicit_closes_stay_allowed_outside_spending_policy() {
    let challenge = policy_challenge("offer", "1000", POLICY_CURRENCY, Some(POLICY_PAYEE));
    for (name, provider) in outside_policy_providers() {
        let channel_id =
            seed_precompile_channel(&provider, POLICY_PAYEE, POLICY_CURRENCY, 1_000, 10_000)
                .to_string();
        let close = provider
            .close_credential_at_for_challenge(&challenge, &channel_id, 1_000)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert!(
                matches!(
                    close
                        .payload_as::<crate::protocol::methods::tempo::session::SessionCredentialPayload>()
                        .unwrap(),
                    crate::protocol::methods::tempo::session::SessionCredentialPayload::Close { .. }
                ),
                "{name}"
            );
    }
}

#[test]
fn configurable_voucher_signer_requires_server_support_before_open() {
    use crate::protocol::methods::tempo::configurable_account::{
        ConfigurableAccountConfig, ConfigurableAccountOwner,
    };
    let owner = PrivateKeySigner::random();
    let config = ConfigurableAccountConfig {
        salt: B256::repeat_byte(1),
        version: 0,
        threshold: 1,
        owners: vec![ConfigurableAccountOwner {
            owner: owner.address(),
            weight: 1,
        }],
    };
    let account = config.account_address().unwrap();
    let signer = configurable::ConfigurableVoucherSigner::new(account, config, [owner]).unwrap();
    let request = |details: serde_json::Value| SessionRequest {
        amount: "1".into(),
        method_details: Some(details),
        ..Default::default()
    };

    let plain =
        TempoSessionProvider::new(PrivateKeySigner::random(), "https://rpc.test.invalid").unwrap();
    // Without a configurable signer nothing changes.
    plain
        .ensure_configurable_vouchers_supported(&request(serde_json::json!({})), true)
        .unwrap();

    let provider = plain.with_configurable_voucher_signer(signer);
    assert_eq!(provider.authorized_signer, Some(account));
    let err = provider
        .ensure_configurable_vouchers_supported(&request(serde_json::json!({})), true)
        .unwrap_err();
    assert!(err.to_string().contains("configurableVouchers"), "{err}");
    assert!(provider
        .ensure_configurable_vouchers_supported(
            &request(serde_json::json!({ "configurableVouchers": false })),
            true,
        )
        .is_err());
    assert!(provider
        .ensure_configurable_vouchers_supported(
            &request(serde_json::json!({ "configurableVouchers": true })),
            false,
        )
        .is_err());
    provider
        .ensure_configurable_vouchers_supported(
            &request(serde_json::json!({ "configurableVouchers": true })),
            true,
        )
        .unwrap();
}
