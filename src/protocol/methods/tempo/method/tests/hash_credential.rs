use super::*;

/// Claims a replay key for good, as the ledger does for a transaction hash.
async fn claim_replay_key<S: crate::store::AtomicStore + ?Sized>(
    store: &S,
    key: &str,
    owner: Option<&str>,
) -> Result<bool, crate::store::StoreError> {
    crate::store::try_claim(store, key, crate::store::ReplayLedger::NEVER, owner).await
}

#[tokio::test]
async fn test_verify_hash_rejects_single_transfer_with_memo_for_two_transfers() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let payer = Address::repeat_byte(0x11);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(1000u64);
    let request = ChargeRequest {
        amount: "2000".to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({
            "chainId": MODERATO_CHAIN_ID,
            "splits": [{ "amount": "1000", "recipient": format!("{recipient:#x}") }],
        })),
        ..Default::default()
    };
    let challenge = test_proof_challenge(&request);
    let memo = attribution::encode(&challenge.id, &challenge.realm, None);
    let tx_hash = B256::repeat_byte(0x11);
    let block_hash = B256::repeat_byte(0x22);
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash(format!("{tx_hash:#x}")),
    );

    // Receipt of a transaction with `calls` transferWithMemo calls.
    let verify = |calls: usize| {
        let logs: Vec<_> = (0..calls)
            .flat_map(|_| {
                [
                    make_transfer_log(currency, payer, recipient, amount),
                    make_transfer_with_memo_log(currency, payer, recipient, amount, memo),
                ]
            })
            .enumerate()
            .map(|(index, mut log)| {
                log.as_object_mut().unwrap().extend(
                    serde_json::json!({
                        "blockHash": format!("{block_hash:#x}"),
                        "blockNumber": "0x1",
                        "transactionHash": format!("{tx_hash:#x}"),
                        "transactionIndex": "0x0",
                        "logIndex": format!("{index:#x}"),
                        "removed": false,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                );
                log
            })
            .collect();
        let asserter = Asserter::new();
        asserter.push_success(&serde_json::json!({
            "type": "0x76",
            "status": "0x1",
            "cumulativeGasUsed": "0x5208",
            "logs": logs,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": "0x1",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "from": format!("{payer:#x}"),
            "to": format!("{currency:#x}"),
            "contractAddress": null,
            "feePayer": format!("{payer:#x}"),
            "feeToken": format!("{currency:#x}"),
        }));
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let method = ChargeMethod::new(provider).with_memory_store();
        method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();
        let (credential, request) = (credential.clone(), request.clone());
        async move { method.broadcast(&credential, &request).await }
    };

    let error = verify(1).await.unwrap_err();
    assert!(
        error.to_string().contains("No matching transfer event"),
        "unexpected error: {error}"
    );
    assert!(verify(2).await.is_ok());
}

/// The receipt reference is the canonical transaction hash, however the
/// credential spelled it.
#[tokio::test]
async fn test_verify_hash_returns_canonical_reference() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let payer = Address::repeat_byte(0x11);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(1000u64);
    let request = ChargeRequest {
        amount: "1000".to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": MODERATO_CHAIN_ID })),
        ..Default::default()
    };
    let challenge = test_proof_challenge(&request);
    let memo = attribution::encode(&challenge.id, &challenge.realm, None);
    let tx_hash = B256::repeat_byte(0xab);
    let block_hash = B256::repeat_byte(0x22);

    let mut log = make_transfer_with_memo_log(currency, payer, recipient, amount, memo);
    log.as_object_mut().unwrap().extend(
        serde_json::json!({
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": "0x1",
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let asserter = Asserter::new();
    asserter.push_success(&serde_json::json!({
        "type": "0x76",
        "status": "0x1",
        "cumulativeGasUsed": "0x5208",
        "logs": [log],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{block_hash:#x}"),
        "blockNumber": "0x1",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x1",
        "from": format!("{payer:#x}"),
        "to": format!("{currency:#x}"),
        "contractAddress": null,
        "feePayer": format!("{payer:#x}"),
        "feeToken": format!("{currency:#x}"),
    }));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();

    // Upper case and without the `0x` prefix.
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash(format!("{tx_hash:X}")),
    );
    let receipt = method.broadcast(&credential, &request).await.unwrap();
    assert_eq!(receipt.reference, format!("{tx_hash:#x}"));
}

/// Validation reports the account the matched transfers debited as the payer,
/// not the submitter, and no payer when the matched senders differ.
#[tokio::test]
async fn test_validate_hash_reports_debited_payer() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let split_recipient = Address::repeat_byte(0x44);
    let (alice, bob) = (Address::repeat_byte(0x11), Address::repeat_byte(0x22));
    let request = ChargeRequest {
        amount: "1000".to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({
            "chainId": MODERATO_CHAIN_ID,
            "splits": [{ "amount": "200", "recipient": format!("{split_recipient:#x}") }],
        })),
        ..Default::default()
    };
    let challenge = test_proof_challenge(&request);
    let memo = attribution::encode(&challenge.id, &challenge.realm, None);
    let tx_hash = B256::repeat_byte(0xab);
    let block_hash = B256::repeat_byte(0xef);
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash(format!("{tx_hash:#x}")),
    );

    let cases = [
        ("direct", alice, [alice, alice], Some(alice)),
        ("relayed", bob, [alice, alice], Some(alice)),
        ("mixed-sender", alice, [alice, bob], None),
    ];
    for (name, submitter, senders, expected) in cases {
        let transfers = [
            (senders[0], recipient, 800u64),
            (senders[1], split_recipient, 200),
        ];
        let logs: Vec<_> = transfers
            .into_iter()
            .enumerate()
            .map(|(index, (from, to, amount))| {
                let mut log =
                    make_transfer_with_memo_log(currency, from, to, U256::from(amount), memo);
                log.as_object_mut().unwrap().extend(
                    serde_json::json!({
                        "blockHash": format!("{block_hash:#x}"),
                        "blockNumber": "0x1",
                        "transactionHash": format!("{tx_hash:#x}"),
                        "transactionIndex": "0x0",
                        "logIndex": format!("{index:#x}"),
                        "removed": false,
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                );
                log
            })
            .collect();
        let asserter = Asserter::new();
        asserter.push_success(&serde_json::json!({
            "type": "0x76",
            "status": "0x1",
            "cumulativeGasUsed": "0x5208",
            "logs": logs,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": "0x1",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "from": format!("{submitter:#x}"),
            "to": format!("{currency:#x}"),
            "contractAddress": null,
            "feePayer": format!("{submitter:#x}"),
            "feeToken": format!("{currency:#x}"),
        }));
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let method = ChargeMethod::new(provider)
            .with_memory_store()
            .with_validate_sender(|_| true);
        method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();

        let validation = ChargeMethodTrait::validate(&method, &credential, &request)
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));

        assert_eq!(
            validation.payer,
            expected.map(|payer| format!("{payer:#x}")),
            "{name}"
        );
    }
}

// ==================== Hash credential source validation ====================

const HASH_SOURCE_INVALID: &str = "Hash credential source is invalid.";

#[test]
fn test_parse_hash_credential_source_absent_is_none() {
    assert_eq!(
        parse_hash_credential_source(None, MODERATO_CHAIN_ID).unwrap(),
        None
    );
}

#[test]
fn test_parse_hash_credential_source_valid_returns_address() {
    let address = Address::repeat_byte(0x11);
    let source = did_pkh(MODERATO_CHAIN_ID, address);
    let parsed = parse_hash_credential_source(Some(&source), MODERATO_CHAIN_ID).unwrap();
    assert_eq!(parsed, Some(address));
}

#[test]
fn test_parse_hash_credential_source_chain_id_mismatch_is_rejected() {
    let source = did_pkh(1, Address::repeat_byte(0x11));
    let err = parse_hash_credential_source(Some(&source), MODERATO_CHAIN_ID).unwrap_err();
    assert_eq!(err.to_string(), HASH_SOURCE_INVALID);
}

#[test]
fn test_parse_hash_credential_source_rejects_malformed_variants() {
    let address = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2";
    let cases = [
        "not-a-valid-did",
        "did:pkh:solana:42431:0xa5cc3c03994db5b0d9ba5e4f6d2efbd9f213b141",
        &format!("did:pkh:eip155:042431:{address}"),
        &format!("did:pkh:eip155:not-a-number:{address}"),
        &format!("did:pkh:eip155:42431:extra:{address}"),
        "did:pkh:eip155:42431:not-an-address",
    ];
    for case in cases {
        let err = parse_hash_credential_source(Some(case), MODERATO_CHAIN_ID).unwrap_err();
        assert_eq!(err.to_string(), HASH_SOURCE_INVALID, "case: {case}");
    }
}

#[tokio::test]
async fn test_store_rejects_replayed_hash() {
    use crate::store::{MemoryStore, Store};

    let store = Arc::new(MemoryStore::new());
    let hash = "0xabc123def456";

    // Simulate first successful verification: record the hash
    let key = format!("mpp:charge:{hash}");
    store
        .put(
            &key,
            serde_json::Value::Bool(true),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();

    // Verify the hash is now in the store
    let seen = store.get(&key).await.unwrap();
    assert!(seen.is_some(), "hash should be recorded after first use");

    // A second lookup should find it (replay detected)
    let seen_again = store.get(&key).await.unwrap();
    assert!(
        seen_again.is_some(),
        "replayed hash should be detected via store"
    );
}

#[tokio::test]
async fn test_store_allows_unseen_hash() {
    use crate::store::{MemoryStore, Store};

    let store = Arc::new(MemoryStore::new());

    // A hash that was never recorded should not be found
    let key = "mpp:charge:0xnever_seen";
    let seen = store.get(key).await.unwrap();
    assert!(seen.is_none(), "unseen hash should not be in store");
}

#[tokio::test]
async fn test_store_dedup_case_insensitive() {
    use crate::store::{MemoryStore, Store};

    let store = Arc::new(MemoryStore::new());

    // Simulate the canonical key construction used by verify_hash:
    // parse to B256, then format with {:#x} for canonical lowercase 0x-prefixed output.
    let mixed_case = "0xABCdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let hash = mixed_case.parse::<B256>().unwrap();
    let key1 = format!("mpp:charge:{:#x}", hash);
    store
        .put(
            &key1,
            serde_json::Value::Bool(true),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();

    // Same hash submitted with different casing produces same canonical key
    let lower_case = "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let hash2 = lower_case.parse::<B256>().unwrap();
    let key2 = format!("mpp:charge:{:#x}", hash2);
    let seen = store.get(&key2).await.unwrap();
    assert!(
        seen.is_some(),
        "same hash with different case should be detected as replay"
    );

    // Without 0x prefix should also parse to the same canonical key
    let no_prefix = "ABCdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let hash3 = no_prefix.parse::<B256>().unwrap();
    let key3 = format!("mpp:charge:{:#x}", hash3);
    assert_eq!(
        key1, key3,
        "0x-prefixed and unprefixed should produce same key"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_concurrent_replay_rejected_via_try_claim() {
    use crate::store::{AtomicStore, MemoryStore};
    use std::sync::Arc;

    let store: Arc<dyn AtomicStore> = Arc::new(MemoryStore::new());
    let hash = "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let key = format!("mpp:charge:{}", hash.parse::<B256>().unwrap());

    let start = Arc::new(tokio::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        let key = key.clone();
        let start = start.clone();
        handles.push(tokio::spawn(async move {
            start.wait().await;
            claim_replay_key(store.as_ref(), &key, None).await.unwrap()
        }));
    }
    let mut claims = 0;
    for h in handles {
        if h.await.unwrap() {
            claims += 1;
        }
    }
    assert_eq!(
        claims, 1,
        "exactly one concurrent verifier may claim the tx hash"
    );
}

#[tokio::test]
async fn test_store_dedup_different_hashes_independent() {
    use crate::store::{MemoryStore, Store};

    let store = Arc::new(MemoryStore::new());

    // Record one hash
    store
        .put(
            "mpp:charge:0xhash_a",
            serde_json::Value::Bool(true),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();

    // Different hash should not be affected
    let seen = store.get("mpp:charge:0xhash_b").await.unwrap();
    assert!(seen.is_none(), "different hash should not be blocked");

    // Original hash should still be blocked
    let seen = store.get("mpp:charge:0xhash_a").await.unwrap();
    assert!(seen.is_some(), "original hash should still be recorded");
}

/// A hash Credential for a 1000-unit transfer, and the receipt its lookups
/// return.
fn hash_replay_fixture() -> (ChargeRequest, PaymentCredential, serde_json::Value) {
    let currency = Address::repeat_byte(0x20);
    let payer = Address::repeat_byte(0x11);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(1000u64);
    let request = ChargeRequest {
        amount: "1000".to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": MODERATO_CHAIN_ID })),
        ..Default::default()
    };
    let challenge = test_proof_challenge(&request);
    let memo = attribution::encode(&challenge.id, &challenge.realm, None);
    let tx_hash = B256::repeat_byte(0xab);
    let block_hash = B256::repeat_byte(0x22);

    let mut log = make_transfer_with_memo_log(currency, payer, recipient, amount, memo);
    log.as_object_mut().unwrap().extend(
        serde_json::json!({
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": "0x1",
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "logIndex": "0x0",
            "removed": false,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let receipt = serde_json::json!({
        "type": "0x76",
        "status": "0x1",
        "cumulativeGasUsed": "0x5208",
        "logs": [log],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{block_hash:#x}"),
        "blockNumber": "0x1",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x1",
        "from": format!("{payer:#x}"),
        "to": format!("{currency:#x}"),
        "contractAddress": null,
        "feePayer": format!("{payer:#x}"),
        "feeToken": format!("{currency:#x}"),
    });
    let credential = PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash(format!("{tx_hash:#x}")),
    );
    (request, credential, receipt)
}

/// A `ChargeMethod::new` whose provider answers `lookups` receipt lookups.
fn mocked_hash_method(
    receipt: &serde_json::Value,
    lookups: usize,
) -> ChargeMethod<impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone + 'static> {
    let asserter = alloy::providers::mock::Asserter::new();
    for _ in 0..lookups {
        asserter.push_success(receipt);
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();
    method
}

/// A method whose replay store was never chosen refuses to verify, before any
/// RPC call, instead of silently keeping claims in memory.
#[tokio::test]
async fn test_new_refuses_to_verify_until_a_store_is_chosen() {
    let (request, credential, receipt) = hash_replay_fixture();
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&receipt);
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone());
    let method = ChargeMethod::new(provider);
    method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();

    let err = method.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(err.code, Some(crate::protocol::traits::ErrorCode::Internal));
    assert!(err.message.contains("No replay store"), "{}", err.message);
    let err = method.validate(&credential, &request).await.unwrap_err();
    assert_eq!(err.code, Some(crate::protocol::traits::ErrorCode::Internal));
    // Nothing was looked up, and choosing a store (or none) lifts the refusal.
    assert!(asserter.read_q().len() == 1);
    method
        .clone()
        .without_store()
        .broadcast(&credential, &request)
        .await
        .unwrap();
}

/// The memory store is an explicit choice: the same transaction hash is
/// accepted once.
#[tokio::test]
async fn test_new_rejects_replayed_hash_by_default() {
    let (request, credential, receipt) = hash_replay_fixture();
    // Answer every RPC lookup of both verifications, so only the replay check
    // can reject the second.
    let method = mocked_hash_method(&receipt, 4);

    method.broadcast(&credential, &request).await.unwrap();
    // A clone shares the default store.
    let err = method
        .clone()
        .broadcast(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "got: {err}"
    );
}

/// Instances sharing a store reject a hash replayed on another instance, as in
/// mppx. Instance-local stores cannot see each other's claims, which is why
/// `Mpp::create` refuses the default in-memory store in production.
#[tokio::test]
async fn test_instances_sharing_a_store_reject_a_replayed_hash() {
    use crate::store::MemoryStore;

    let (request, credential, receipt) = hash_replay_fixture();

    let shared: Arc<dyn crate::store::AtomicStore> = Arc::new(MemoryStore::new());
    let first = mocked_hash_method(&receipt, 2).with_store(Arc::clone(&shared));
    let second = mocked_hash_method(&receipt, 2).with_store(shared);
    first.broadcast(&credential, &request).await.unwrap();
    let err = second.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "got: {err}"
    );

    let first = mocked_hash_method(&receipt, 2);
    let second = mocked_hash_method(&receipt, 2);
    first.broadcast(&credential, &request).await.unwrap();
    second.broadcast(&credential, &request).await.unwrap();
}

/// A transaction hash recorded by a released version's `put_if_absent` (a plain
/// `true`) stays claimed on every built-in store, so upgrading never reopens it.
#[tokio::test]
async fn test_hash_recorded_by_put_if_absent_stays_claimed() {
    use crate::store::{AtomicStore, FileStore, MemoryStore, PutOptions};

    let (request, credential, receipt) = hash_replay_fixture();
    let hash: B256 = receipt["transactionHash"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let key = format!("mpp:charge:{hash:#x}");

    let dir = std::env::temp_dir().join(format!("mpp-legacy-hash-{}", uuid::Uuid::new_v4()));
    #[allow(unused_mut)]
    let mut stores: Vec<Arc<dyn AtomicStore>> = vec![
        Arc::new(MemoryStore::new()),
        Arc::new(FileStore::new(&dir).unwrap()),
    ];
    #[cfg(feature = "sqlite-store")]
    stores.push(Arc::new(crate::store::SqlStore::new(Arc::new(
        std::sync::Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
    ))));
    for store in stores {
        store
            .put(&key, serde_json::Value::Bool(true), PutOptions::default())
            .await
            .unwrap();
        let err = mocked_hash_method(&receipt, 2)
            .with_store(store)
            .broadcast(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
            "got: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ==================== Credential grace ====================

/// [`hash_replay_fixture`] for a challenge that expired `ago` before now,
/// marked with the expiry grace `marker` (`None` for none), and the expiry
/// in whole seconds.
fn expired_hash_fixture(
    ago: time::Duration,
    marker: Option<&str>,
) -> (ChargeRequest, PaymentCredential, serde_json::Value, u64) {
    let (request, mut credential, receipt) = hash_replay_fixture();
    let expires_at = (time::OffsetDateTime::now_utc() - ago)
        .replace_nanosecond(0)
        .unwrap();
    credential.challenge.expires = Some(
        expires_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    );
    credential.challenge.opaque = marker.map(|marker| {
        Base64UrlJson::from_value(&serde_json::json!({ "_mppx_expiry_grace": marker })).unwrap()
    });
    let expires = u64::try_from(expires_at.unix_timestamp()).unwrap();
    (request, credential, receipt, expires)
}

/// A method with a 60-second credential grace whose provider answers
/// `answers` in order.
fn grace_hash_method(
    answers: &[serde_json::Value],
    grace: std::time::Duration,
) -> ChargeMethod<impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone + 'static> {
    let asserter = alloy::providers::mock::Asserter::new();
    for answer in answers {
        asserter.push_success(answer);
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider)
        .with_memory_store()
        .with_credential_grace(grace)
        .unwrap();
    method.cached_chain_id.set(MODERATO_CHAIN_ID).unwrap();
    method
}

/// A hash Credential presented after its challenge expired is accepted
/// within the grace for a transaction mined before the expiry, once: a
/// replay is refused before reading the chain, as in mppx.
#[tokio::test]
async fn test_credential_grace_accepts_hash_mined_before_expiry_once() {
    use super::zone_credential::block_at;
    let (request, credential, receipt, expires) =
        expired_hash_fixture(time::Duration::seconds(1), Some("2"));
    let grace = std::time::Duration::from_secs(60);
    let method = grace_hash_method(&[receipt, block_at(expires - 30)], grace);
    method.broadcast(&credential, &request).await.unwrap();

    // No RPC answers are left: reading the chain would fail differently.
    let error = method.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "{error}"
    );
}

/// A hash Credential for a transaction mined at or after the expiry did not
/// pay for the expired challenge.
#[tokio::test]
async fn test_credential_grace_rejects_hash_mined_after_expiry() {
    use super::zone_credential::block_at;
    let (request, credential, receipt, expires) =
        expired_hash_fixture(time::Duration::seconds(1), Some("2"));
    let method = grace_hash_method(
        &[receipt, block_at(expires)],
        std::time::Duration::from_secs(60),
    );
    let error = method.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Expired),
        "{error}"
    );
}

/// A hash Credential gets no grace by default, past the grace, without the
/// issuance marker, or for the marker an earlier release issued (whose
/// replay claims ended at the expiry), and is refused without reading the
/// chain.
#[tokio::test]
async fn test_credential_grace_needs_a_grace_and_this_release_marker() {
    for (ago, marker, grace) in [
        (1, Some("2"), 0),
        (61, Some("2"), 60),
        (1, None, 60),
        (1, Some("1"), 60),
    ] {
        let (request, credential, _, _) =
            expired_hash_fixture(time::Duration::seconds(ago), marker);
        // No RPC answers are queued: reading the chain would fail differently.
        let method = grace_hash_method(&[], std::time::Duration::from_secs(grace));
        let error = method.broadcast(&credential, &request).await.unwrap_err();
        assert_eq!(
            error.code,
            Some(crate::protocol::traits::ErrorCode::Expired),
            "{ago} {marker:?} {grace}: {error}"
        );
    }
}

/// After `Mpp` checked the expiry, a hash Credential whose challenge expires
/// during verification's RPC calls is still accepted, even with no grace,
/// when its transaction was mined before the expiry.
#[tokio::test]
async fn test_hash_expiring_after_the_server_check_is_accepted() {
    use super::zone_credential::block_at;
    let (request, credential, receipt, expires) =
        expired_hash_fixture(time::Duration::seconds(1), None);
    let mut method = grace_hash_method(
        &[receipt.clone(), block_at(expires - 30)],
        std::time::Duration::ZERO,
    );
    method.authenticated_expiry = true;
    method.broadcast(&credential, &request).await.unwrap();

    // It still has to be mined before the expiry.
    let (request, credential, receipt, expires) =
        expired_hash_fixture(time::Duration::seconds(1), None);
    let mut method = grace_hash_method(&[receipt, block_at(expires)], std::time::Duration::ZERO);
    method.authenticated_expiry = true;
    let error = method.broadcast(&credential, &request).await.unwrap_err();
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Expired),
        "{error}"
    );
}

// ==================== Push payments and attribution ====================

const PUSH_REALM: &str = "api.example.com";

fn push_currency() -> Address {
    Address::repeat_byte(0x20)
}

fn push_payer() -> Address {
    Address::repeat_byte(0x11)
}

fn push_merchant() -> Address {
    Address::repeat_byte(0x33)
}

fn push_split_recipient() -> Address {
    Address::repeat_byte(0x44)
}

/// A 1000-unit charge to the merchant with `details` added to its
/// `methodDetails`.
fn push_request(details: serde_json::Value) -> ChargeRequest {
    let mut method_details = serde_json::json!({ "chainId": MODERATO_CHAIN_ID });
    method_details
        .as_object_mut()
        .unwrap()
        .extend(details.as_object().unwrap().clone());
    ChargeRequest {
        amount: "1000".to_string(),
        currency: format!("{:#x}", push_currency()),
        recipient: Some(format!("{:#x}", push_merchant())),
        method_details: Some(method_details),
        ..Default::default()
    }
}

/// A 1000-unit charge paying 200 of it to the split recipient.
fn push_split_request() -> ChargeRequest {
    push_request(serde_json::json!({
        "splits": [{ "amount": "200", "recipient": format!("{:#x}", push_split_recipient()) }],
    }))
}

fn push_challenge(id: &str, request: &ChargeRequest) -> PaymentChallenge {
    PaymentChallenge::new(
        id,
        PUSH_REALM,
        "tempo",
        "charge",
        Base64UrlJson::from_typed(request).unwrap(),
    )
}

fn memo_for(challenge_id: &str) -> [u8; 32] {
    attribution::encode(challenge_id, PUSH_REALM, None)
}

/// The receipt of a transaction making `transfers` (recipient, amount,
/// memo) from the payer. A transfer with a memo emits `Transfer` and then
/// `TransferWithMemo`, as TIP-20 does.
fn push_receipt(transfers: &[(Address, u64, Option<[u8; 32]>)]) -> serde_json::Value {
    let tx_hash = B256::repeat_byte(0xab);
    let block_hash = B256::repeat_byte(0x22);
    let (currency, payer) = (push_currency(), push_payer());
    let logs: Vec<_> = transfers
        .iter()
        .flat_map(|&(to, amount, memo)| {
            let amount = U256::from(amount);
            let mut logs = vec![make_transfer_log(currency, payer, to, amount)];
            if let Some(memo) = memo {
                logs.push(make_transfer_with_memo_log(
                    currency, payer, to, amount, memo,
                ));
            }
            logs
        })
        .enumerate()
        .map(|(index, mut log)| {
            log.as_object_mut().unwrap().extend(
                serde_json::json!({
                    "blockHash": format!("{block_hash:#x}"),
                    "blockNumber": "0x1",
                    "transactionHash": format!("{tx_hash:#x}"),
                    "transactionIndex": "0x0",
                    "logIndex": format!("{index:#x}"),
                    "removed": false,
                })
                .as_object()
                .unwrap()
                .clone(),
            );
            log
        })
        .collect();
    serde_json::json!({
        "type": "0x76",
        "status": "0x1",
        "cumulativeGasUsed": "0x5208",
        "logs": logs,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionHash": format!("{tx_hash:#x}"),
        "transactionIndex": "0x0",
        "blockHash": format!("{block_hash:#x}"),
        "blockNumber": "0x1",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x1",
        "from": format!("{payer:#x}"),
        "to": format!("{currency:#x}"),
        "contractAddress": null,
        "feePayer": format!("{payer:#x}"),
        "feeToken": format!("{currency:#x}"),
    })
}

fn push_credential(challenge: &PaymentChallenge) -> PaymentCredential {
    PaymentCredential::new(
        challenge.to_echo(),
        crate::protocol::core::PaymentPayload::hash(format!("{:#x}", B256::repeat_byte(0xab))),
    )
}

/// Verify a hash credential for `challenge` against `receipt` with a fresh
/// method and store.
async fn verify_push(
    challenge: &PaymentChallenge,
    request: &ChargeRequest,
    receipt: &serde_json::Value,
) -> Result<Receipt, VerificationError> {
    mocked_hash_method(receipt, 1)
        .broadcast(&push_credential(challenge), request)
        .await
}

fn assert_not_bound(result: Result<Receipt, VerificationError>, name: &str) {
    let error = result.expect_err(name);
    assert!(
        error
            .message
            .contains("memo is not bound to this challenge"),
        "{name}: {error}"
    );
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "{name}"
    );
}

/// A hash credential can't pay a challenge whose request sets
/// `methodDetails.memo`, whatever its `supportedModes`, even when the
/// primary transfer carries this challenge's attribution memo.
#[tokio::test]
async fn test_verify_hash_rejects_challenge_with_server_memo() {
    let server_memo = format!("0x{}", "ab".repeat(32));
    let memo_request = push_request(serde_json::json!({
        "memo": server_memo,
        "supportedModes": ["pull", "push"],
    }));
    let plain_request = push_request(serde_json::json!({}));
    let challenge = push_challenge("challenge-memo", &memo_request);
    let bound = push_receipt(&[(push_merchant(), 1000, Some(memo_for(&challenge.id)))]);

    // Read from the request being verified and from the signed Challenge.
    for (name, request) in [("request", &memo_request), ("signed", &plain_request)] {
        let error = verify_push(&challenge, request, &bound)
            .await
            .expect_err(name);
        assert!(
            error
                .message
                .contains("Hash credentials are not supported for a challenge with a memo."),
            "{name}: {error}"
        );
    }
}

/// An empty `methodDetails.memo` is a server memo too, as the client's mode
/// selection reads it (and mppx's `memo !== undefined`): a hash credential
/// can't pay it, and the client never pushes for it.
#[tokio::test]
async fn test_verify_hash_rejects_challenge_with_empty_server_memo() {
    let request = push_request(serde_json::json!({ "memo": "" }));
    let challenge = push_challenge("challenge-empty-memo", &request);
    let bound = push_receipt(&[(push_merchant(), 1000, Some(memo_for(&challenge.id)))]);
    let error = verify_push(&challenge, &request, &bound)
        .await
        .expect_err("empty memo");
    assert!(
        error
            .message
            .contains("Hash credentials are not supported for a challenge with a memo."),
        "{error}"
    );
}

/// A hash credential can't pay a fee-sponsored challenge, whether the
/// request being verified or the signed Challenge sets `feePayer: true`.
#[tokio::test]
async fn test_verify_hash_rejects_fee_sponsored_challenge() {
    let sponsored_request = push_request(serde_json::json!({
        "feePayer": true,
        "supportedModes": ["pull", "push"],
    }));
    let plain_request = push_request(serde_json::json!({}));
    let sponsored = push_challenge("challenge-sponsored", &sponsored_request);
    let plain = push_challenge("challenge-plain", &plain_request);

    // Read from the request being verified and from the signed Challenge.
    for (name, challenge, request) in [
        ("request", &plain, &sponsored_request),
        ("signed", &sponsored, &plain_request),
    ] {
        let bound = push_receipt(&[(push_merchant(), 1000, Some(memo_for(&challenge.id)))]);
        let error = verify_push(challenge, request, &bound)
            .await
            .expect_err(name);
        assert!(
            error
                .message
                .contains("Hash credentials are not supported for a fee-sponsored challenge."),
            "{name}: {error}"
        );
    }
}

/// The primary transfer must carry this challenge's attribution memo: one on
/// a split alone doesn't count.
#[tokio::test]
async fn test_verify_hash_requires_attribution_memo_on_primary() {
    let request = push_split_request();
    let challenge = push_challenge("challenge-split", &request);
    let memo = memo_for(&challenge.id);

    let on_split = push_receipt(&[
        (push_merchant(), 800, None),
        (push_split_recipient(), 200, Some(memo)),
    ]);
    assert_not_bound(
        verify_push(&challenge, &request, &on_split).await,
        "memo only on split",
    );

    let on_primary = push_receipt(&[
        (push_merchant(), 800, Some(memo)),
        (push_split_recipient(), 200, None),
    ]);
    verify_push(&challenge, &request, &on_primary)
        .await
        .expect("memo on primary");
}

/// In a batched transaction, a transfer paying another challenge is skipped,
/// in any order and from any realm.
#[tokio::test]
async fn test_verify_hash_ignores_transfers_for_other_challenges() {
    let request = push_request(serde_json::json!({}));
    let challenge = push_challenge("challenge-batched", &request);
    let bound = (push_merchant(), 1000, Some(memo_for(&challenge.id)));
    let other = (push_merchant(), 1000, Some(memo_for("other-challenge")));
    let other_realm = (
        push_merchant(),
        1000,
        Some(attribution::encode(
            "other-challenge",
            "other.example.com",
            None,
        )),
    );

    for (name, transfers) in [
        ("other first", [other, bound]),
        ("other last", [bound, other]),
        ("other realm first", [other_realm, bound]),
    ] {
        verify_push(&challenge, &request, &push_receipt(&transfers))
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }

    // Without this challenge's transfer, another challenge's doesn't count.
    assert_not_bound(
        verify_push(&challenge, &request, &push_receipt(&[other])).await,
        "only other",
    );
}

/// A plain split isn't tied to a challenge, so it counts only when the
/// transaction pays no other challenge. A transfer of zero pays none,
/// whatever its memo.
#[tokio::test]
async fn test_verify_hash_rejects_plain_split_in_batch_for_other_challenge() {
    let request = push_split_request();
    let challenge = push_challenge("challenge-shared", &request);
    let primary = (push_merchant(), 800, Some(memo_for(&challenge.id)));
    let split = (push_split_recipient(), 200, None);

    for (name, other) in [
        ("same realm", memo_for("other-challenge")),
        (
            "other realm",
            attribution::encode("other-challenge", "other.example.com", None),
        ),
    ] {
        let shared = push_receipt(&[primary, (push_merchant(), 800, Some(other)), split]);
        assert_not_bound(verify_push(&challenge, &request, &shared).await, name);
    }

    verify_push(&challenge, &request, &push_receipt(&[primary, split]))
        .await
        .expect("plain split without another challenge");

    let zero = (push_merchant(), 0, Some(memo_for("other-challenge")));
    verify_push(&challenge, &request, &push_receipt(&[primary, zero, split]))
        .await
        .expect("plain split beside a transfer of zero for another challenge");
}

/// Each challenge of a batch whose splits carry their own challenge's memo
/// matches its own split, not an earlier one with the same amount.
#[tokio::test]
async fn test_verify_hash_matches_splits_to_their_own_challenge() {
    let request = push_split_request();
    let challenges = [
        push_challenge("challenge-first", &request),
        push_challenge("challenge-second", &request),
    ];
    let transfers: Vec<_> = challenges
        .iter()
        .flat_map(|challenge| {
            let memo = Some(memo_for(&challenge.id));
            [
                (push_merchant(), 800, memo),
                (push_split_recipient(), 200, memo),
            ]
        })
        .collect();
    let receipt = push_receipt(&transfers);

    for challenge in &challenges {
        verify_push(challenge, &request, &receipt)
            .await
            .unwrap_or_else(|error| panic!("{}: {error}", challenge.id));
    }
}

/// A split without this challenge's memo checks the sender of the first
/// usable transfer only, not of every transfer that fits.
#[tokio::test]
async fn test_verify_hash_checks_sender_of_only_the_split_it_uses() {
    let request = push_split_request();
    let challenge = push_challenge("challenge-sender", &request);
    let split = (push_split_recipient(), 200, None);
    let receipt = push_receipt(&[
        (push_merchant(), 800, Some(memo_for(&challenge.id))),
        split,
        split,
        split,
    ]);
    let checked = Arc::new(AtomicUsize::new(0));
    let method = mocked_hash_method(&receipt, 1).with_validate_sender({
        let checked = checked.clone();
        move |_| {
            checked.fetch_add(1, Ordering::Relaxed);
            true
        }
    });
    // A source other than the debited account, so every sender is checked.
    let mut credential = push_credential(&challenge);
    credential.source = Some(format!(
        "did:pkh:eip155:{MODERATO_CHAIN_ID}:{:#x}",
        Address::repeat_byte(0x55)
    ));

    method.broadcast(&credential, &request).await.unwrap();
    // The primary and the one split used.
    assert_eq!(checked.load(Ordering::Relaxed), 2);
}

/// A split with a memo takes the transfer carrying it even when that memo is
/// bound to this challenge and the primary could take the same transfer, in
/// either log order.
#[tokio::test]
async fn test_verify_hash_assigns_split_memo_before_primary() {
    let challenge_id = "challenge-exact-split";
    let split_memo = attribution::encode(challenge_id, PUSH_REALM, Some("split"));
    let request = push_request(serde_json::json!({
        "splits": [{
            "amount": "500",
            "memo": format!("0x{}", hex::encode(split_memo)),
            "recipient": format!("{:#x}", push_merchant()),
        }],
    }));
    let challenge = push_challenge(challenge_id, &request);
    let split = (push_merchant(), 500, Some(split_memo));
    let primary = (push_merchant(), 500, Some(memo_for(&challenge.id)));

    for (name, transfers) in [
        ("split first", [split, primary]),
        ("primary first", [primary, split]),
    ] {
        verify_push(&challenge, &request, &push_receipt(&transfers))
            .await
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

/// A split with a configured memo that is not an attribution memo counts
/// when a transfer carries exactly that memo.
#[tokio::test]
async fn test_verify_hash_counts_split_with_configured_memo() {
    let split_memo = [0xcd; 32];
    let request = push_request(serde_json::json!({
        "splits": [{
            "amount": "200",
            "memo": format!("0x{}", hex::encode(split_memo)),
            "recipient": format!("{:#x}", push_split_recipient()),
        }],
    }));
    let challenge = push_challenge("challenge-partner-memo", &request);
    let receipt = push_receipt(&[
        (push_merchant(), 800, Some(memo_for(&challenge.id))),
        (push_split_recipient(), 200, Some(split_memo)),
    ]);
    verify_push(&challenge, &request, &receipt)
        .await
        .expect("split with its configured memo");

    // A transfer without the configured memo doesn't pay the split.
    let receipt = push_receipt(&[
        (push_merchant(), 800, Some(memo_for(&challenge.id))),
        (push_split_recipient(), 200, None),
    ]);
    verify_push(&challenge, &request, &receipt)
        .await
        .expect_err("split without its configured memo");
}

/// A challenge's binding matches exactly the memos
/// `is_challenge_bound_memo` accepts.
#[test]
fn test_challenge_binding_matches_bound_memos() {
    let binding = super::super::memo::ChallengeBinding::new("challenge-123", PUSH_REALM);
    let memos = [
        attribution::encode("challenge-123", PUSH_REALM, None),
        attribution::encode("challenge-123", PUSH_REALM, Some("client")),
        attribution::encode("challenge-456", PUSH_REALM, None),
        attribution::encode("challenge-123", "other.example.com", None),
        [0xab; 32],
    ];
    for memo in memos {
        assert_eq!(
            binding.is_bound(&memo),
            super::super::memo::is_challenge_bound_memo(&memo, "challenge-123", PUSH_REALM),
            "{}",
            hex::encode(memo)
        );
    }
    assert!(binding.is_bound(&memos[1]));
    assert!(!binding.is_bound(&memos[2]));
}
