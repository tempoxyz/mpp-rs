use super::*;
use crate::error::PaymentError;

fn mock_zero_commitment_provider(
    count: usize,
) -> impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone {
    let asserter = alloy::providers::mock::Asserter::new();
    for _ in 0..count {
        asserter.push_success(&B256::ZERO);
    }
    alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
        .connect_mocked_client(asserter)
}

#[tokio::test]
async fn test_zero_amount_proof_accepted() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();

    let receipt = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(receipt.to_string().contains("Failed to fetch chain ID") || receipt.retryable);
}

#[tokio::test]
async fn test_verify_proof_rejects_wrong_signer() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let other = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &other,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let payload = crate::protocol::core::PaymentPayload::proof(signature);
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        payload.clone(),
    );

    let source = credential.source.as_deref().unwrap();
    let parsed = proof::parse_proof_source(source).unwrap();
    assert!(!proof::verify_proof(
        parsed.address,
        42431,
        &credential.challenge.id,
        &credential.challenge.realm,
        payload.proof_signature().unwrap(),
        parsed.address,
    ));
}

#[tokio::test]
async fn test_proof_credential_replay_rejected() {
    use crate::store::MemoryStore;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let store = Arc::new(MemoryStore::new());
    let method = ChargeMethod::new(mock_zero_commitment_provider(2)).with_store(store.clone());
    method.cached_chain_id.set(42431).unwrap();

    // First submission succeeds and records the challenge id.
    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, challenge.id);
    let key = format!("mpp:charge:proof:{}", challenge.id);
    assert!(store.get(&key).await.unwrap().is_some());

    // Replaying the identical credential is rejected as final (403).
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(err.to_string().contains("already been used"));
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
}

#[tokio::test]
async fn test_proof_challenge_is_single_use_across_accounts() {
    use crate::store::MemoryStore;

    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let mut credentials = Vec::new();
    for _ in 0..2 {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let signature = proof::sign_proof(
            &signer,
            signer.address(),
            42431,
            &challenge.id,
            &challenge.realm,
        )
        .await
        .unwrap();
        credentials.push(PaymentCredential::with_source(
            challenge.to_echo(),
            proof::proof_source(signer.address(), 42431),
            crate::protocol::core::PaymentPayload::proof(signature),
        ));
    }

    let method = ChargeMethod::new(mock_zero_commitment_provider(3))
        .with_store(Arc::new(MemoryStore::new()));
    method.cached_chain_id.set(42431).unwrap();

    method.broadcast(&credentials[0], &request).await.unwrap();

    // A valid proof from another account cannot reuse the challenge.
    let err = method
        .broadcast(&credentials[1], &request)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already been used"));
    let err = ChargeMethodTrait::validate(&method, &credentials[1], &request)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already been used"));
}

#[tokio::test]
async fn test_proof_validation_does_not_reserve_replay_state() {
    use crate::store::{MemoryStore, Store};

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let store = Arc::new(MemoryStore::new());
    let method = ChargeMethod::new(mock_zero_commitment_provider(2)).with_store(store.clone());
    method.cached_chain_id.set(42431).unwrap();

    let validation = ChargeMethodTrait::validate(&method, &credential, &request)
        .await
        .unwrap();
    assert_eq!(validation.details["mode"], "proof");
    assert_eq!(validation.payer, Some(format!("{:#x}", signer.address())));

    let key = format!("mpp:charge:proof:{}", challenge.id);
    assert!(store.get(&key).await.unwrap().is_none());

    let receipt = ChargeMethodTrait::broadcast(&method, &credential, &request)
        .await
        .unwrap();
    assert_eq!(receipt.reference, challenge.id);
    assert!(store.get(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn test_proof_credential_replay_rejected_across_spellings() {
    use crate::store::MemoryStore;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();

    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature.clone()),
    );

    // Re-encode the same proof: uppercase signature hex + lowercased source
    // address. Semantically identical, so it must hit the same replay key.
    let upper_sig = signature.to_uppercase().replace("0X", "0x");
    let lower_source = format!("did:pkh:eip155:42431:0x{:x}", signer.address());
    assert_ne!(
        signature, upper_sig,
        "test must actually mutate the spelling"
    );
    let credential_variant = PaymentCredential::with_source(
        challenge.to_echo(),
        lower_source,
        crate::protocol::core::PaymentPayload::proof(upper_sig),
    );

    let store = Arc::new(MemoryStore::new());
    let method = ChargeMethod::new(mock_zero_commitment_provider(2)).with_store(store);
    method.cached_chain_id.set(42431).unwrap();

    method.broadcast(&credential, &request).await.unwrap();

    // Re-encoded variant of the same proof is rejected as a replay.
    let err = method
        .broadcast(&credential_variant, &request)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("already been used"),
        "re-encoded proof must hit the same replay key, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_proof_submissions_only_one_succeeds() {
    use crate::store::{MemoryStore, Store, StoreError};
    use std::future::Future;
    use std::pin::Pin;
    use std::time::Duration;

    // Delays the claim so both verifiers reach `try_claim` together.
    struct SlowStore {
        inner: MemoryStore,
        delay: Duration,
    }
    impl Store for SlowStore {
        fn get(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
        {
            self.inner.get(key)
        }
        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: crate::store::PutOptions,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.put(key, value, options)
        }
        fn delete(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.delete(key)
        }
    }

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    impl crate::store::AtomicStore for SlowStore {
        fn update_raw<'a>(
            &'a self,
            key: &'a str,
            f: &'a mut crate::store::UpdateFn<'a>,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            self.inner.update_raw(key, f)
        }

        fn try_claim<'a>(
            &'a self,
            key: &'a str,
            expires: u64,
            owner: Option<&'a str>,
        ) -> crate::store::BoxFuture<'a, Result<bool, crate::store::StoreError>> {
            let delay = self.delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                crate::store::AtomicStore::try_claim(&self.inner, key, expires, owner).await
            })
        }

        fn release_claim<'a>(
            &'a self,
            key: &'a str,
            owner: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            crate::store::AtomicStore::release_claim(&self.inner, key, owner)
        }
    }

    let store = Arc::new(SlowStore {
        inner: MemoryStore::new(),
        delay: Duration::from_millis(50),
    });
    let method = ChargeMethod::new(mock_zero_commitment_provider(2)).with_store(store);
    method.cached_chain_id.set(42431).unwrap();

    let m1 = method.clone();
    let c1 = credential.clone();
    let r1 = request.clone();
    let t1 = tokio::spawn(async move { m1.broadcast(&c1, &r1).await });
    let m2 = method.clone();
    let c2 = credential.clone();
    let r2 = request.clone();
    let t2 = tokio::spawn(async move { m2.broadcast(&c2, &r2).await });

    let res1 = t1.await.unwrap();
    let res2 = t2.await.unwrap();

    let successes = [res1.is_ok(), res2.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent proof submission must succeed"
    );
    let err = res1.err().or(res2.err()).unwrap();
    assert!(err.to_string().contains("already been used"));
}

#[tokio::test]
async fn proof_expiring_during_reservation_is_rejected() {
    use crate::store::{MemoryStore, Store, StoreError};
    use std::future::Future;
    use std::pin::Pin;
    use std::time::Duration;

    // Hold the store response until the challenge has expired.
    struct SlowStore {
        inner: MemoryStore,
        expires: time::OffsetDateTime,
    }
    impl Store for SlowStore {
        fn get(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
        {
            self.inner.get(key)
        }
        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: crate::store::PutOptions,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.put(key, value, options)
        }
        fn delete(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.inner.delete(key)
        }
    }

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let mut challenge = test_proof_challenge(&request);
    let expires = time::OffsetDateTime::now_utc() + time::Duration::seconds(2);
    challenge.expires = Some(
        expires
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    impl crate::store::AtomicStore for SlowStore {
        fn update_raw<'a>(
            &'a self,
            key: &'a str,
            f: &'a mut crate::store::UpdateFn<'a>,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            self.inner.update_raw(key, f)
        }

        fn try_claim<'a>(
            &'a self,
            key: &'a str,
            expires: u64,
            owner: Option<&'a str>,
        ) -> crate::store::BoxFuture<'a, Result<bool, crate::store::StoreError>> {
            let challenge_expires = self.expires;
            Box::pin(async move {
                while time::OffsetDateTime::now_utc() <= challenge_expires {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                crate::store::AtomicStore::try_claim(&self.inner, key, expires, owner).await
            })
        }

        fn release_claim<'a>(
            &'a self,
            key: &'a str,
            owner: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            crate::store::AtomicStore::release_claim(&self.inner, key, owner)
        }
    }

    let store = Arc::new(SlowStore {
        inner: MemoryStore::new(),
        expires,
    });
    let method = ChargeMethod::new(mock_zero_commitment_provider(1)).with_store(store);
    method.cached_chain_id.set(42431).unwrap();

    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(err.to_string().contains("expired"), "got: {err}");
}

#[tokio::test]
async fn proof_reservation_lifetime_covers_challenge_expiry_and_skew() {
    use crate::store::{MemoryStore, Store, StoreError};
    use std::{future::Future, pin::Pin, sync::Mutex, time::Duration};

    struct RecordingStore(MemoryStore, Mutex<Option<u64>>);
    impl Store for RecordingStore {
        fn get(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<serde_json::Value>, StoreError>> + Send + '_>>
        {
            self.0.get(key)
        }
        fn put(
            &self,
            key: &str,
            value: serde_json::Value,
            options: crate::store::PutOptions,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.0.put(key, value, options)
        }
        fn delete(
            &self,
            key: &str,
        ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + '_>> {
            self.0.delete(key)
        }
    }

    impl crate::store::AtomicStore for RecordingStore {
        fn update_raw<'a>(
            &'a self,
            key: &'a str,
            f: &'a mut crate::store::UpdateFn<'a>,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            self.0.update_raw(key, f)
        }

        fn try_claim<'a>(
            &'a self,
            key: &'a str,
            expires: u64,
            owner: Option<&'a str>,
        ) -> crate::store::BoxFuture<'a, Result<bool, crate::store::StoreError>> {
            if key.starts_with("mpp:charge:proof:") {
                *self.1.lock().unwrap() = Some(expires);
            }
            crate::store::AtomicStore::try_claim(&self.0, key, expires, owner)
        }

        fn release_claim<'a>(
            &'a self,
            key: &'a str,
            owner: &'a str,
        ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
            crate::store::AtomicStore::release_claim(&self.0, key, owner)
        }
    }

    let request = test_charge_request_with_amount("0");
    let mut challenge = test_proof_challenge(&request);
    challenge.expires = Some(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        "did:pkh:eip155:42431:0x0000000000000000000000000000000000000001",
        crate::protocol::core::PaymentPayload::proof("unused"),
    );
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let store = Arc::new(RecordingStore(MemoryStore::new(), Mutex::new(None)));
    let mut method = ChargeMethod::new(provider).with_store(store.clone());
    method.reserve_proof_credential(&credential).await.unwrap();
    assert_eq!(
        store.1.lock().unwrap().take(),
        Some(crate::store::NEVER_EXPIRES),
        "direct verification retains permanent markers"
    );
    store
        .0
        .delete(&format!("mpp:charge:proof:{}", credential.challenge.id))
        .await
        .unwrap();
    method.authenticated_expiry = true;
    method.reserve_proof_credential(&credential).await.unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ttl = Duration::from_millis(store.1.lock().unwrap().unwrap() - now_ms);
    assert!(ttl > Duration::from_secs(328) && ttl <= Duration::from_secs(330));
    assert!(method.reserve_proof_credential(&credential).await.is_err());
    // Simulate ordinary TTL reclamation, then strip the unsigned expiry before direct reuse.
    store
        .0
        .delete(&format!("mpp:charge:proof:{}", credential.challenge.id))
        .await
        .unwrap();
    let mut direct = method.clone();
    direct.authenticated_expiry = false;
    let mut without_expiry = credential.clone();
    without_expiry.challenge.expires = None;
    let error = direct
        .reserve_proof_credential(&without_expiry)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("HMAC-authenticated"));
    for expires in ["invalid", "2000-01-01T00:00:00Z"] {
        let mut invalid = credential.clone();
        invalid.challenge.expires = Some(expires.into());
        assert!(method.reserve_proof_credential(&invalid).await.is_err());
    }
}

// mppx parity fixture: see `proof.rs` tests. Root key 0x11..11, access key
// 0x22..22, Keychain V2 envelope signed by viem/tempo.
const VIEM_KEYCHAIN_SIGNATURE: &str = "0x0419e7e376e7c213b7e7e7e46cc70a5dd086daff2aa64ad10a15b8ed2c208c147daf58f5ec3989b4de18173565f10d3acad84fc1cf3ccc20181099d57723b7b9f9ed3821442c44f641e0eb4e8a4f2965d15be9e8621c";

fn fixture_key(byte: u8) -> alloy::signers::local::PrivateKeySigner {
    alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(byte)).unwrap()
}

/// The AccountKeychain `getKey` answer for the fixture's access key.
fn get_key_result(expiry: u64, revoked: bool) -> serde_json::Value {
    let word = |value: &[u8]| {
        let mut word = [0u8; 32];
        word[32 - value.len()..].copy_from_slice(value);
        alloy::hex::encode(word)
    };
    serde_json::Value::String(format!(
        "0x{}{}{}{}{}",
        word(&[0]),
        word(fixture_key(0x22).address().as_slice()),
        word(&expiry.to_be_bytes()),
        word(&[0]),
        word(&[u8::from(revoked)]),
    ))
}

fn keychain_proof_credential() -> (PaymentCredential, ChargeRequest) {
    let request = test_charge_request_with_amount("0");
    let challenge = PaymentChallenge::new(
        "kM9xPqWvT2nJrHsY4aDfEb",
        "api.example.com",
        "tempo",
        "charge",
        Base64UrlJson::from_typed(&request).unwrap(),
    );
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(fixture_key(0x11).address(), 42431),
        crate::protocol::core::PaymentPayload::proof(VIEM_KEYCHAIN_SIGNATURE),
    );
    (credential, request)
}

fn keychain_method(
    expiry: u64,
    revoked: bool,
) -> ChargeMethod<impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone> {
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&get_key_result(expiry, revoked));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    method
}

/// A Keychain V2 proof from viem's access-key account is accepted when the
/// AccountKeychain lists the access key as active for the account (mppx
/// `recoverAuthorizedProofSigner` and `isActiveAccessKey`).
#[tokio::test]
async fn test_viem_keychain_v2_proof_accepted_for_active_access_key() {
    let (credential, request) = keychain_proof_credential();
    let receipt = keychain_method(u64::MAX, false)
        .broadcast(&credential, &request)
        .await
        .unwrap();
    assert_eq!(receipt.reference, "kM9xPqWvT2nJrHsY4aDfEb");
}

#[tokio::test]
async fn test_viem_keychain_v2_proof_rejected_for_inactive_access_key() {
    let (credential, request) = keychain_proof_credential();
    for (expiry, revoked) in [(u64::MAX, true), (1, false), (0, false)] {
        let err = keychain_method(expiry, revoked)
            .broadcast(&credential, &request)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Proof signature does not match source"),
            "expiry {expiry}, revoked {revoked}: {err}"
        );
    }
}

/// A Keychain envelope that names another account is rejected before any
/// AccountKeychain lookup.
#[tokio::test]
async fn test_keychain_proof_for_another_account_is_rejected() {
    let (mut credential, request) = keychain_proof_credential();
    credential.source = Some(proof::proof_source(fixture_key(0x33).address(), 42431));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(alloy::providers::mock::Asserter::new());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(err
        .to_string()
        .contains("Proof signature does not match source"));
}

/// A TIP-1165 pre-authorized proof for `keychain_proof_credential`'s
/// challenge: access key 0x22..22 signs for root account 0x11..11 and bundles
/// `authorization`, which root key `root` signs.
fn pre_authorized_credential(
    root: u8,
    authorization: tempo_alloy::primitives::transaction::KeyAuthorization,
) -> (PaymentCredential, ChargeRequest) {
    use alloy::signers::SignerSync;
    use tempo_alloy::primitives::transaction::{
        KeychainSignature, PrimitiveSignature, SignedKeyAuthorization,
    };

    let (credential, request) = keychain_proof_credential();
    let account = fixture_key(0x11).address();
    let hash = proof::signing_hash(
        account,
        42431,
        &credential.challenge.id,
        &credential.challenge.realm,
    );
    let root_signature = fixture_key(root)
        .sign_hash_sync(&authorization.signature_hash())
        .unwrap();
    let key_authorization =
        SignedKeyAuthorization::new(authorization, PrimitiveSignature::Secp256k1(root_signature));
    let keychain = KeychainSignature::new(
        account,
        PrimitiveSignature::Secp256k1(
            fixture_key(0x22)
                .sign_hash_sync(&KeychainSignature::signing_hash(hash, account))
                .unwrap(),
        ),
    );
    let signature = super::super::super::pre_authorized::encode(&keychain, &key_authorization);
    let credential = PaymentCredential::with_source(
        credential.challenge,
        proof::proof_source(account, 42431),
        crate::protocol::core::PaymentPayload::proof(alloy::hex::encode_prefixed(signature)),
    );
    (credential, request)
}

fn access_key_authorization() -> tempo_alloy::primitives::transaction::KeyAuthorization {
    tempo_alloy::primitives::transaction::KeyAuthorization::unrestricted(
        42431,
        tempo_alloy::primitives::transaction::SignatureType::Secp256k1,
        fixture_key(0x22).address(),
    )
}

/// The AccountKeychain `getKey` answer for a key the chain never registered.
fn unregistered_key_result(revoked: bool) -> serde_json::Value {
    serde_json::Value::String(format!(
        "0x{}{:064x}",
        "0".repeat(64 * 4),
        u8::from(revoked)
    ))
}

fn bool_result(value: bool) -> serde_json::Value {
    serde_json::Value::String(format!("0x{:064x}", u8::from(value)))
}

/// A mocked RPC answer: `Ok` with a result, `Err` with a JSON-RPC error.
type MockResponse = Result<serde_json::Value, &'static str>;

/// A method whose provider answers each call in order: `Ok` with a result,
/// `Err` with a JSON-RPC error (a reverted call).
fn mocked_method(
    responses: Vec<MockResponse>,
) -> ChargeMethod<impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone> {
    let asserter = alloy::providers::mock::Asserter::new();
    for response in responses {
        match response {
            Ok(value) => asserter.push_success(&value),
            Err(message) => asserter.push_failure_msg(message),
        }
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    method
}

/// A proof from an access key the chain has not registered yet verifies
/// through its bundled key authorization (mppx#1465): the root key signed it,
/// the root key is active, and the access key was never registered.
#[tokio::test]
async fn test_pre_authorized_proof_accepted_for_unregistered_access_key() {
    let (credential, request) = pre_authorized_credential(0x11, access_key_authorization());
    let method = mocked_method(vec![
        Ok(unregistered_key_result(false)),
        Ok(bool_result(true)),
        Ok(bool_result(true)),
        Ok(bool_result(true)),
    ]);
    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, "kM9xPqWvT2nJrHsY4aDfEb");
}

/// An access key the AccountKeychain lists as active verifies without its
/// key authorization; a revoked one is rejected even though the signature
/// still carries a valid key authorization.
#[tokio::test]
async fn test_pre_authorized_proof_for_registered_access_key() {
    let (credential, request) = pre_authorized_credential(0x11, access_key_authorization());
    let method = mocked_method(vec![Ok(get_key_result(u64::MAX, false))]);
    method.broadcast(&credential, &request).await.unwrap();

    for result in [
        get_key_result(u64::MAX, true),
        unregistered_key_result(true),
    ] {
        let err = mocked_method(vec![Ok(result)])
            .broadcast(&credential, &request)
            .await
            .unwrap_err();
        assert!(err
            .to_string()
            .contains("Proof signature does not match source"));
    }
}

/// A pre-authorized proof whose key authorization makes it longer than any
/// configurable-account signature still reaches verification.
#[tokio::test]
async fn test_large_pre_authorized_proof_verifies() {
    use tempo_alloy::primitives::transaction::{CallScope, SelectorRule};

    let scopes = (1..=13u8)
        .map(|target| CallScope {
            target: Address::from_slice(&[&[0x20, 0xc0][..], &[0; 17], &[target]].concat()),
            selector_rules: vec![SelectorRule {
                selector: [0xa9, 0x05, 0x9c, 0xbb],
                recipients: (1..=64u8).map(Address::repeat_byte).collect(),
            }],
        })
        .collect();
    let (credential, request) =
        pre_authorized_credential(0x11, access_key_authorization().with_allowed_calls(scopes));
    let signature = credential.payload["signature"].as_str().unwrap().to_owned();
    assert!(
        (signature.len() - 2) / 2
            > crate::protocol::methods::tempo::configurable_account::MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES
    );
    mocked_method(vec![Ok(get_key_result(u64::MAX, false))])
        .broadcast(&credential, &request)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_pre_authorized_proof_rejected() {
    let expired = access_key_authorization().with_expiry(1);
    let other_chain = tempo_alloy::primitives::transaction::KeyAuthorization::unrestricted(
        4217,
        tempo_alloy::primitives::transaction::SignatureType::Secp256k1,
        fixture_key(0x22).address(),
    );
    let witness = access_key_authorization().with_witness(B256::repeat_byte(0x77));
    let unregistered = || Ok(unregistered_key_result(false));
    let cases: Vec<(&str, u8, _, Vec<MockResponse>)> = vec![
        ("expired", 0x11, expired, vec![unregistered()]),
        ("other chain", 0x11, other_chain, vec![unregistered()]),
        (
            "another root key",
            0x33,
            access_key_authorization(),
            vec![unregistered(), Ok(bool_result(false))],
        ),
        (
            "reverted root check",
            0x11,
            access_key_authorization(),
            vec![unregistered(), Err("execution reverted")],
        ),
        (
            "retired root key",
            0x11,
            access_key_authorization(),
            vec![
                unregistered(),
                Ok(bool_result(true)),
                Ok(bool_result(false)),
            ],
        ),
        (
            "burned witness",
            0x11,
            witness.clone(),
            vec![
                unregistered(),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
            ],
        ),
        (
            "failed witness check",
            0x11,
            witness.clone(),
            vec![
                unregistered(),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Err("internal error"),
            ],
        ),
        (
            "undecodable witness check",
            0x11,
            witness,
            vec![
                unregistered(),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Ok(bool_result(true)),
                Ok(serde_json::Value::String("0x".into())),
            ],
        ),
    ];
    for (name, root, authorization, responses) in cases {
        let (credential, request) = pre_authorized_credential(root, authorization);
        let err = mocked_method(responses)
            .broadcast(&credential, &request)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("Proof signature does not match source"),
            "{name}: {err}"
        );
    }
}

/// A pre-authorized signature whose Keychain envelope names another account
/// is rejected before any chain read.
#[tokio::test]
async fn test_pre_authorized_proof_for_another_account_is_rejected() {
    let (mut credential, request) = pre_authorized_credential(0x11, access_key_authorization());
    credential.source = Some(proof::proof_source(fixture_key(0x33).address(), 42431));
    let err = mocked_method(vec![])
        .broadcast(&credential, &request)
        .await
        .unwrap_err();
    assert!(err
        .to_string()
        .contains("Proof signature does not match source"));
}

/// Every store, the default one Mpp::create installs included, makes a
/// zero-amount proof single-use per challenge.
#[tokio::test]
async fn test_store_claims_proofs() {
    use crate::store::MemoryStore;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );
    let method = ChargeMethod::new(mock_zero_commitment_provider(2))
        .with_store(Arc::new(MemoryStore::new()));
    method.cached_chain_id.set(42431).unwrap();

    method.broadcast(&credential, &request).await.unwrap();
    assert!(method.broadcast(&credential, &request).await.is_err());
}

/// A method without a store keeps no proof replay store: proofs become single-use
/// only through `with_store`, so direct verification stores nothing per
/// Challenge ID.
#[tokio::test]
async fn test_without_store_keeps_no_proof_store() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let method = ChargeMethod::new(mock_zero_commitment_provider(4)).without_store();
    method.cached_chain_id.set(42431).unwrap();
    assert!(method.proof_store.is_none());
    method.broadcast(&credential, &request).await.unwrap();
    method.broadcast(&credential, &request).await.unwrap();

    // with_store makes the proof single-use.
    let method = method.with_store(std::sync::Arc::new(crate::store::MemoryStore::new()));
    method.broadcast(&credential, &request).await.unwrap();
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
}

/// HMAC-authenticated proofs are single-use in the configured store with
/// reservations that expire, and once it holds them a clone that verifies
/// directly fails closed instead of reading them.
#[tokio::test]
async fn test_authenticated_proof_replay_is_rejected_in_the_configured_store() {
    let request = test_charge_request_with_amount("0");
    let mut challenge = test_proof_challenge(&request);
    challenge.expires = Some(
        (time::OffsetDateTime::now_utc() + time::Duration::minutes(5))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        "did:pkh:eip155:42431:0x0000000000000000000000000000000000000001",
        crate::protocol::core::PaymentPayload::proof("unused"),
    );
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let direct = ChargeMethod::new(provider).with_memory_store();
    let mut authenticated = direct.clone();
    authenticated.authenticated_expiry = true;

    authenticated
        .reserve_proof_credential(&credential)
        .await
        .unwrap();
    let err = authenticated
        .reserve_proof_credential(&credential)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
    // The expiring claims are only safe to read for the authenticated path.
    let err = direct
        .reserve_proof_credential(&credential)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::InvalidChallenge)
    );

    // `without_store` turns proof replay protection off.
    let mut bare = authenticated.without_store();
    bare.authenticated_expiry = true;
    bare.reserve_proof_credential(&credential).await.unwrap();
    bare.reserve_proof_credential(&credential).await.unwrap();
}

#[tokio::test]
async fn test_proof_root_key_accepted_on_empty_commitment_output() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&alloy::primitives::Bytes::new());
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();

    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, challenge.id);
}

/// A credential for a request with `splits: []` or more than 10 splits is
/// refused before the proof is checked, as mppx does (req-tempo-charge-010,
/// req-tempo-charge-042).
#[tokio::test]
async fn test_proof_rejected_for_request_with_out_of_bound_splits() {
    let split = serde_json::json!({
        "amount": "1",
        "recipient": "0x0000000000000000000000000000000000000001",
    });
    for (splits, expected) in [
        (Vec::new(), "1 to 10 splits, not 0."),
        (vec![split; 11], "1 to 10 splits, not 11."),
    ] {
        let mut request = test_charge_request_with_amount("0");
        request.method_details = Some(serde_json::json!({ "chainId": 42431, "splits": splits }));
        let challenge = test_proof_challenge(&request);
        let credential = PaymentCredential::with_source(
            challenge.to_echo(),
            "did:pkh:eip155:42431:0x0000000000000000000000000000000000000001",
            crate::protocol::core::PaymentPayload::proof("0x00"),
        );
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(alloy::providers::mock::Asserter::new());
        let method = ChargeMethod::new(provider).with_memory_store();
        method.cached_chain_id.set(42431).unwrap();

        let err = method.broadcast(&credential, &request).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
        let err = method
            .validate_local(&credential, &request)
            .await
            .unwrap_err();
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[tokio::test]
async fn test_proof_root_key_rejected_when_account_has_config_commitment() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&B256::repeat_byte(0x42));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();

    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_proof_root_key_fails_closed_on_commitment_rpc_error() {
    let signer = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let signature = proof::sign_proof(
        &signer,
        signer.address(),
        42431,
        &challenge.id,
        &challenge.realm,
    )
    .await
    .unwrap();
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(signer.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(signature),
    );

    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();

    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(err.retryable, "expected retryable RPC error, got: {err}");
    assert_eq!(err.to_problem_details(None).status, 500, "{err}");
}

#[tokio::test]
async fn test_proof_keychain_envelope_wrapping_root_key_rejected() {
    use alloy::signers::SignerSync;
    use tempo_alloy::primitives::transaction::{
        KeychainSignature, PrimitiveSignature, TempoSignature,
    };

    let root = alloy::signers::local::PrivateKeySigner::random();
    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let hash = proof::signing_hash(root.address(), 42431, &challenge.id, &challenge.realm);
    let inner = root
        .sign_hash_sync(&KeychainSignature::signing_hash(hash, root.address()))
        .unwrap();
    let envelope = TempoSignature::Keychain(KeychainSignature::new(
        root.address(),
        PrimitiveSignature::Secp256k1(inner),
    ));
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(root.address(), 42431),
        crate::protocol::core::PaymentPayload::proof(alloy::hex::encode_prefixed(
            envelope.to_bytes(),
        )),
    );

    // No RPC responses queued: must reject before any AccountKeychain lookup.
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(alloy::providers::mock::Asserter::new());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();

    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );
}

#[tokio::test]
async fn test_proof_configurable_account_signature_verified_against_commitment() {
    use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};

    let keys = owners(2);
    let mut cfg = config(&keys, 2);
    cfg.version = 1;
    let account = alloy::signers::local::PrivateKeySigner::random().address();
    let commitment = cfg.commitment().unwrap();

    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let hash = proof::signing_hash(account, 42431, &challenge.id, &challenge.realm);
    let sig = sign(&[&keys[0], &keys[1]], account, &cfg, hash);
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(account, 42431),
        crate::protocol::core::PaymentPayload::proof(alloy::hex::encode_prefixed(sig.to_bytes())),
    );

    // Accepted when on-chain commitment matches the presented configuration.
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&commitment);
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, challenge.id);

    // Rejected when on-chain commitment differs (stale or rotated config).
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&B256::repeat_byte(0x99));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );

    // Rejected when on-chain commitment is zero for a non-zero version.
    let method = ChargeMethod::new(mock_zero_commitment_provider(1)).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );

    // Fails closed with a retryable error when the commitment RPC fails.
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert!(err.retryable, "expected retryable RPC error, got: {err}");
    assert_eq!(err.to_problem_details(None).status, 500, "{err}");
}

#[tokio::test]
async fn test_proof_configurable_account_v0_counterfactual_and_local_rejections() {
    use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};

    let keys = owners(2);
    let cfg = config(&keys, 2);
    let account = cfg.account_address().unwrap();
    let other_account = alloy::signers::local::PrivateKeySigner::random().address();

    let request = test_charge_request_with_amount("0");
    let challenge = test_proof_challenge(&request);
    let hash = proof::signing_hash(account, 42431, &challenge.id, &challenge.realm);
    let sig = sign(&[&keys[0], &keys[1]], account, &cfg, hash);
    let credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(account, 42431),
        crate::protocol::core::PaymentPayload::proof(alloy::hex::encode_prefixed(sig.to_bytes())),
    );

    // Accepted for version-0 counterfactual account when stored commitment is zero.
    let method = ChargeMethod::new(mock_zero_commitment_provider(1)).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, challenge.id);

    // Rejected locally before RPC if credential source names another account.
    let mut wrong_source = credential.clone();
    wrong_source.source = Some(proof::proof_source(other_account, 42431));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(alloy::providers::mock::Asserter::new());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method.broadcast(&wrong_source, &request).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );

    // Rejected locally before RPC if approvals sign the wrong digest.
    let bad_sig = sign(
        &[&keys[0], &keys[1]],
        account,
        &cfg,
        B256::repeat_byte(0xaa),
    );
    let bad_credential = PaymentCredential::with_source(
        challenge.to_echo(),
        proof::proof_source(account, 42431),
        crate::protocol::core::PaymentPayload::proof(alloy::hex::encode_prefixed(
            bad_sig.to_bytes(),
        )),
    );
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(alloy::providers::mock::Asserter::new());
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(42431).unwrap();
    let err = method
        .broadcast(&bad_credential, &request)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Proof signature does not match source"),
        "got: {err}"
    );
}
