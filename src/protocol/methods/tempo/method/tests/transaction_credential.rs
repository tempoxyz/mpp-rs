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
async fn test_broadcast_rejects_unbound_memo_before_rpc() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let wrong_memo = attribution::encode("challenge-456", "api.example.com", None);
    let tx_bytes = encode_signed_tx(
        vec![tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(currency),
            value: U256::ZERO,
            input: make_transfer_with_memo_input(recipient, amount, wrong_memo),
        }],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = ChargeRequest {
        amount: amount.to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": CHAIN_ID })),
        ..Default::default()
    };

    // No mock responses are queued: reaching the provider would produce a
    // different error and fail the assertion below.
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(Asserter::new());
    let method = ChargeMethod::new(provider).with_memory_store();

    let error = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            &request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
            None,
        )
        .await
        .expect_err("unbound memo must be rejected before broadcast");

    assert!(
        error
            .to_string()
            .contains("memo is not bound to this challenge"),
        "unexpected error: {error}"
    );
    // Nothing settled yet, so this stays a retryable 402 failure.
    assert_ne!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
}

#[tokio::test]
async fn test_fee_payer_rejects_unbound_memo_before_cosign_or_rpc() {
    use alloy::providers::mock::Asserter;

    let currency = KnownTempoNetwork::Mainnet
        .default_currency()
        .parse::<Address>()
        .unwrap();
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let wrong_memo = attribution::encode("challenge-456", "api.example.com", None);
    let mut tx = make_fee_payer_tx(60);
    tx.calls = vec![tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(currency),
        value: U256::ZERO,
        input: make_transfer_with_memo_input(recipient, amount, wrong_memo),
    }];
    let client_signer = alloy::signers::local::PrivateKeySigner::random();
    let tx_bytes = sign_and_encode_0x78(tx, &client_signer);
    let request = ChargeRequest {
        amount: amount.to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({
            "chainId": CHAIN_ID,
            "feePayer": true,
        })),
        ..Default::default()
    };

    let signer_calls = Arc::new(AtomicUsize::new(0));
    let fee_payer_signer = AsyncOnlySigner {
        inner: alloy::signers::local::PrivateKeySigner::random(),
        calls: Arc::clone(&signer_calls),
    };
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(Asserter::new());
    let method = ChargeMethod::new(provider)
        .with_memory_store()
        .with_fee_payer(fee_payer_signer);

    let error = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            &request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
            None,
        )
        .await
        .expect_err("unbound memo must be rejected before sponsorship");

    assert!(
        error
            .to_string()
            .contains("memo is not bound to this challenge"),
        "unexpected error: {error}"
    );
    assert_eq!(signer_calls.load(Ordering::Relaxed), 0);
}

// ==================== Transaction credential source validation ====================

const TRANSACTION_SOURCE_INVALID: &str = "Transaction credential source is invalid.";
const TRANSACTION_SOURCE_MISMATCH: &str =
    "Transaction credential source does not match the transaction sender.";

fn challenge_bound_transfer_call(
    currency: Address,
    recipient: Address,
    amount: U256,
) -> tempo_alloy::primitives::transaction::Call {
    tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(currency),
        value: U256::ZERO,
        input: make_transfer_with_memo_input(
            recipient,
            amount,
            attribution::encode("challenge-123", "api.example.com", None),
        ),
    }
}

fn transaction_credential(
    request: &ChargeRequest,
    tx_bytes: &[u8],
    source: Option<String>,
) -> PaymentCredential {
    let mut credential = PaymentCredential::new(
        PaymentChallenge::new(
            "challenge-123",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_typed(request).unwrap(),
        )
        .to_echo(),
        crate::protocol::core::PaymentPayload::transaction(alloy::hex::encode_prefixed(tx_bytes)),
    );
    credential.source = source;
    credential
}

/// An unsponsored credential whose simulation fails for any reason but a
/// replay gets mppx's `InternalPaymentError` problem; the node's own text
/// stays in the server-side message only.
#[tokio::test]
async fn test_unsponsored_simulation_classifies_node_errors() {
    use crate::error::PaymentError;
    use crate::protocol::traits::ErrorCode;
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = challenge_bound_request(currency, recipient, amount);
    let credential = transaction_credential(&request, &tx_bytes, None);

    for answer in [
        super::simulate::insufficient_fee_balance(),
        alloy_json_rpc::ErrorPayload {
            code: 3,
            message: "execution reverted: upstream rpc-7.internal".into(),
            data: Some(serde_json::value::to_raw_value("0xdeadbeef").unwrap()),
        },
        alloy_json_rpc::ErrorPayload::internal_error_message("rate limited".into()),
    ] {
        let node_text = [answer.message.to_string(), "deadbeef".to_owned()];
        let asserter = Asserter::new();
        asserter.push_failure(answer);
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let method = ChargeMethod::new(provider).with_memory_store();
        method.cached_chain_id.set(CHAIN_ID).unwrap();

        let error = ChargeMethodTrait::validate(&method, &credential, &request)
            .await
            .expect_err("a failed simulation is not a pass");
        assert_eq!(error.code, Some(ErrorCode::Internal), "{error}");
        assert!(error.message.contains(node_text[0].as_str()), "{error}");
        let problem = error.to_problem_details(None);
        assert_eq!(problem.status, 500, "{error}");
        assert!(problem.problem_type.ends_with("/internal-payment-error"));
        assert_eq!(problem.detail, "An internal payment error occurred.");
    }
}

/// A resent unsponsored credential whose transaction is already used, claimed
/// in the store or mined on chain, fails its simulation as the replay it is,
/// as mppx does, in validation and before broadcast.
#[tokio::test]
async fn test_unsponsored_simulation_answers_a_used_transaction_as_replayed() {
    use crate::protocol::traits::ErrorCode;
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = challenge_bound_request(currency, recipient, amount);
    let credential = transaction_credential(&request, &tx_bytes, None);
    let hash = keccak256(&tx_bytes);

    for (claimed, mined, broadcast) in [
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let asserter = Asserter::new();
        if broadcast {
            // Not yet included when the broadcast first looks it up.
            asserter.push_success(&serde_json::Value::Null);
        }
        asserter.push_failure(super::simulate::revert("transfer amount exceeds balance"));
        if !claimed {
            asserter.push_success(&if mined {
                serde_json::json!({ "transactionHash": format!("{hash:#x}") })
            } else {
                serde_json::Value::Null
            });
        }
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let store = Arc::new(crate::store::MemoryStore::new());
        if claimed {
            store
                .put(
                    &format!("mpp:charge:{hash:#x}"),
                    serde_json::Value::Bool(true),
                    crate::store::PutOptions::default(),
                )
                .await
                .unwrap();
        }
        let method = ChargeMethod::new(provider).with_store(store);
        method.cached_chain_id.set(CHAIN_ID).unwrap();

        let error = if broadcast {
            method
                .broadcast_transaction(
                    &alloy::hex::encode_prefixed(&tx_bytes),
                    &request,
                    None,
                    CHAIN_ID,
                    &credential.challenge.id,
                    &credential.challenge.realm,
                    None,
                    None,
                )
                .await
        } else {
            ChargeMethodTrait::validate(&method, &credential, &request)
                .await
                .map(|_| B256::ZERO)
        }
        .expect_err("a used transaction is not a pass");
        assert_eq!(
            error.code,
            Some(ErrorCode::CredentialReplayed),
            "claimed: {claimed}, mined: {mined}, broadcast: {broadcast}: {error}"
        );
        assert!(error.to_string().contains("already been used"), "{error}");
    }
}

/// As mppx's own-broadcast retry: a transaction this server sent for this
/// Challenge, whose outcome was unknown, fails simulation once it lands.
/// Validation then passes it on to be settled from its receipt, and answers
/// one that reverted as such. Another Challenge's record is a replay, and a
/// receipt for another transaction, or without a status, proves nothing.
#[tokio::test]
async fn test_validation_of_landed_own_broadcast() {
    use crate::protocol::traits::ErrorCode;
    use alloy::providers::mock::Asserter;

    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    let request = challenge_bound_request(
        Address::repeat_byte(0x20),
        Address::repeat_byte(0x33),
        U256::from(100u64),
    );
    let credential = transaction_credential(&request, &tx_bytes, None);
    let key = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    for (label, challenge_id, receipt_hash, status, expected) in [
        ("landed", "challenge-123", tx_hash, "0x1", None),
        (
            "reverted",
            "challenge-123",
            tx_hash,
            "0x0",
            Some(Some(ErrorCode::TransactionFailed)),
        ),
        (
            "another Challenge",
            "challenge-456",
            tx_hash,
            "0x1",
            Some(Some(ErrorCode::CredentialReplayed)),
        ),
        (
            "another receipt",
            "challenge-123",
            B256::repeat_byte(0xaa),
            "0x0",
            Some(None),
        ),
        (
            "no status",
            "challenge-123",
            tx_hash,
            "",
            Some(Some(ErrorCode::NetworkError)),
        ),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        store
            .put(
                &key,
                serde_json::json!({
                    "challengeId": challenge_id,
                    // 2100-01-01, in milliseconds.
                    "expires": 4_102_444_800_000u64,
                }),
                crate::store::PutOptions::default(),
            )
            .await
            .unwrap();
        let asserter = Asserter::new();
        asserter.push_failure_msg("nonce too low");
        asserter.push_success(&serde_json::json!({
            "transactionHash": receipt_hash,
            "status": status,
        }));
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let method = ChargeMethod::new(provider).with_store(store.clone());
        method.cached_chain_id.set(CHAIN_ID).unwrap();

        let result = ChargeMethodTrait::validate(&method, &credential, &request).await;
        match expected {
            None => assert!(result.is_ok(), "{label}: {:?}", result.err()),
            Some(code) => {
                let error = result.expect_err(label);
                assert_eq!(error.code, code, "{label}: {error}");
            }
        }
        assert!(
            store.get(&key).await.unwrap().is_some(),
            "{label}: validation keeps the record"
        );
    }
}

/// A landed transaction whose claim can't be read may already have been
/// counted, so validation fails instead of passing it on.
#[tokio::test]
async fn test_validation_of_landed_own_broadcast_needs_its_claim() {
    use alloy::providers::mock::Asserter;

    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    let request = challenge_bound_request(
        Address::repeat_byte(0x20),
        Address::repeat_byte(0x33),
        U256::from(100u64),
    );
    let store = Arc::new(FailReadStore {
        inner: crate::store::MemoryStore::new(),
        prefix: format!("mpp:charge:{tx_hash:#x}"),
    });
    store
        .put(
            &format!("mpp:charge:own-broadcast:{tx_hash:#x}"),
            serde_json::json!({
                "challengeId": "challenge-123",
                // 2100-01-01, in milliseconds.
                "expires": 4_102_444_800_000u64,
            }),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();
    let asserter = Asserter::new();
    asserter.push_failure_msg("nonce too low");
    asserter.push_success(&serde_json::json!({
        "transactionHash": tx_hash,
        "status": "0x1",
    }));
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_store(store);
    method.cached_chain_id.set(CHAIN_ID).unwrap();

    let credential = transaction_credential(&request, &tx_bytes, None);
    let error = ChargeMethodTrait::validate(&method, &credential, &request)
        .await
        .expect_err("the claim could not be read");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Internal),
        "{error}"
    );
}

#[tokio::test]
async fn test_validate_binds_transaction_credential_source_to_sender() {
    use alloy::eips::Decodable2718;
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let sender = tempo_alloy::primitives::AASigned::decode_2718(&mut &tx_bytes[..])
        .unwrap()
        .recover_signer()
        .unwrap();
    let request = ChargeRequest {
        amount: amount.to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": CHAIN_ID })),
        ..Default::default()
    };

    // The two accepted credentials are simulated; rejected sources fail first.
    let asserter = Asserter::new();
    for _ in 0..2 {
        asserter.push_success(&Bytes::new());
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter);
    let method = ChargeMethod::new(provider).with_memory_store();
    method.cached_chain_id.set(CHAIN_ID).unwrap();

    let lowercase_source = format!("did:pkh:eip155:{CHAIN_ID}:{sender:#x}");
    let accepted = [
        (None, did_pkh(CHAIN_ID, sender)),
        (Some(lowercase_source.clone()), lowercase_source),
    ];
    for (source, expected) in accepted {
        let credential = transaction_credential(&request, &tx_bytes, source);
        let validation = ChargeMethodTrait::validate(&method, &credential, &request)
            .await
            .unwrap();
        assert_eq!(validation.source, Some(expected));
        assert_eq!(validation.payer, Some(format!("{sender:#x}")));
    }

    let rejected = [
        (
            did_pkh(CHAIN_ID, Address::repeat_byte(0x99)),
            TRANSACTION_SOURCE_MISMATCH,
        ),
        (
            did_pkh(MODERATO_CHAIN_ID, sender),
            TRANSACTION_SOURCE_INVALID,
        ),
        (format!("{sender:#x}"), TRANSACTION_SOURCE_INVALID),
    ];
    for (source, expected) in rejected {
        let credential = transaction_credential(&request, &tx_bytes, Some(source.clone()));
        let error = ChargeMethodTrait::validate(&method, &credential, &request)
            .await
            .expect_err(&source);
        assert_eq!(error.message, expected, "{source}");
    }
}

#[tokio::test]
async fn test_verify_rejects_transaction_source_mismatch_before_cosign_or_rpc() {
    use alloy::eips::Encodable2718;
    use alloy::providers::mock::Asserter;
    use alloy::signers::SignerSync;

    let currency = KnownTempoNetwork::Mainnet
        .default_currency()
        .parse::<Address>()
        .unwrap();
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let client_signer = alloy::signers::local::PrivateKeySigner::random();
    let claimed_source = did_pkh(CHAIN_ID, Address::repeat_byte(0x99));

    let mut tx = make_fee_payer_tx(60);
    tx.calls = vec![challenge_bound_transfer_call(currency, recipient, amount)];
    let sponsored_tx_bytes = sign_and_encode_0x78(tx.clone(), &client_signer);
    tx.fee_payer_signature = None;
    tx.fee_token = Some(currency);
    let signature: tempo_alloy::primitives::transaction::TempoSignature = client_signer
        .sign_hash_sync(&tx.signature_hash())
        .unwrap()
        .into();
    let tx_bytes = tx.into_signed(signature).encoded_2718();

    // No mock responses are queued: reaching the provider would produce a
    // different error and fail the assertions below.
    for (fee_payer, tx_bytes) in [(false, tx_bytes), (true, sponsored_tx_bytes)] {
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: format!("{currency:#x}"),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(serde_json::json!({
                "chainId": CHAIN_ID,
                "feePayer": fee_payer,
            })),
            ..Default::default()
        };
        let signer_calls = Arc::new(AtomicUsize::new(0));
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(Asserter::new());
        let method = ChargeMethod::new(provider)
            .with_memory_store()
            .with_fee_payer(AsyncOnlySigner {
                inner: alloy::signers::local::PrivateKeySigner::random(),
                calls: Arc::clone(&signer_calls),
            });
        method.cached_chain_id.set(CHAIN_ID).unwrap();

        let credential = transaction_credential(&request, &tx_bytes, Some(claimed_source.clone()));
        let error = ChargeMethodTrait::broadcast(&method, &credential, &request)
            .await
            .expect_err("mismatched source must be rejected before broadcast");

        assert_eq!(
            error.message, TRANSACTION_SOURCE_MISMATCH,
            "fee_payer={fee_payer}"
        );
        assert_eq!(signer_calls.load(Ordering::Relaxed), 0);
    }
}

// ==================== Expiry before broadcast ====================

fn rfc3339_from_now(offset: time::Duration) -> String {
    (time::OffsetDateTime::now_utc() + offset)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn challenge_bound_request(currency: Address, recipient: Address, amount: U256) -> ChargeRequest {
    ChargeRequest {
        amount: amount.to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": CHAIN_ID })),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_broadcast_rejects_challenge_expired_before_send() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = challenge_bound_request(currency, recipient, amount);

    // Only the receipt lookup and the simulation are answered: a broadcast
    // would fail with a different error than the expiry asserted below.
    let asserter = Asserter::new();
    asserter.push_success(&serde_json::Value::Null);
    asserter.push_success(&Bytes::new());
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone());
    let method = ChargeMethod::new(provider).with_memory_store();
    let expires = rfc3339_from_now(-time::Duration::seconds(1));

    let error = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            &request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            Some(&expires),
            None,
        )
        .await
        .expect_err("an expired challenge must not be broadcast");

    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Expired),
        "unexpected error: {error}"
    );
}

/// Mock transport that answers `eth_sendRawTransactionSync` only after a
/// delay, so the challenge expires while settlement is in flight.
#[derive(Clone)]
struct SlowSendTransport {
    inner: alloy::transports::mock::MockTransport,
    delay: std::time::Duration,
}

impl tower::Service<alloy_json_rpc::RequestPacket> for SlowSendTransport {
    type Response = alloy_json_rpc::ResponsePacket;
    type Error = alloy::transports::TransportError;
    type Future = alloy::transports::TransportFut<'static>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: alloy_json_rpc::RequestPacket) -> Self::Future {
        let delay = match &request {
            alloy_json_rpc::RequestPacket::Single(request) => {
                request.method() == "eth_sendRawTransactionSync"
            }
            alloy_json_rpc::RequestPacket::Batch(_) => false,
        }
        .then_some(self.delay);
        let response = self.inner.call(request);
        Box::pin(async move {
            let response = response.await;
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            response
        })
    }
}

#[tokio::test]
async fn test_broadcast_returns_receipt_when_expiry_crosses_send() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let sender = Address::repeat_byte(0x44);
    let amount = U256::from(100u64);
    let memo = attribution::encode("challenge-123", "api.example.com", None);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = challenge_bound_request(currency, recipient, amount);

    let tx_hash = B256::repeat_byte(0x11);
    let block_hash = B256::repeat_byte(0x22);
    let mut log = make_transfer_with_memo_log(currency, sender, recipient, amount, memo);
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
    // Not yet included before the broadcast.
    asserter.push_success(&serde_json::Value::Null);
    asserter.push_success(&Bytes::new());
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
        "from": format!("{sender:#x}"),
        "to": format!("{currency:#x}"),
        "contractAddress": null,
        "feePayer": format!("{sender:#x}"),
        "feeToken": format!("{currency:#x}"),
    }));

    let expires_in = time::Duration::milliseconds(500);
    let transport = SlowSendTransport {
        inner: alloy::transports::mock::MockTransport::new(asserter.clone()),
        delay: std::time::Duration::from_millis(1_000),
    };
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_client(alloy::rpc::client::RpcClient::new(transport, true));
    let method = ChargeMethod::new(provider).with_memory_store();
    let expires = rfc3339_from_now(expires_in);

    let hash = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            &request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            Some(&expires),
            None,
        )
        .await
        .expect("expiry crossing after the send must not reject a settled payment");

    assert_eq!(hash, tx_hash);
    assert!(
        time::OffsetDateTime::now_utc()
            > time::OffsetDateTime::parse(&expires, &time::format_description::well_known::Rfc3339)
                .unwrap(),
        "the challenge must have expired during settlement"
    );
}

#[tokio::test]
async fn test_failed_broadcast_releases_submission_claim() {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let amount = U256::from(100u64);
    let tx_bytes = encode_signed_tx(
        vec![challenge_bound_transfer_call(currency, recipient, amount)],
        MAX_FEE_PAYER_GAS_LIMIT,
    );
    let request = challenge_bound_request(currency, recipient, amount);

    // Both broadcasts fail before the transaction lands: the receipt lookups
    // before and after each failed broadcast find nothing.
    let asserter = Asserter::new();
    for _ in 0..2 {
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&Bytes::new());
        asserter.push_failure_msg("node unavailable");
        asserter.push_success(&serde_json::Value::Null);
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone());
    let store = Arc::new(crate::store::MemoryStore::new());
    let method = ChargeMethod::new(provider).with_store(store.clone());
    let submission_key = format!("mpp:charge:submission:{:#x}", keccak256(&tx_bytes));

    for attempt in 0..2 {
        let error = method
            .broadcast_transaction(
                &alloy::hex::encode_prefixed(&tx_bytes),
                &request,
                None,
                CHAIN_ID,
                "challenge-123",
                "api.example.com",
                None,
                None,
            )
            .await
            .expect_err("broadcast fails");
        // Resending after a failed broadcast retries it, never a final replay.
        assert_eq!(
            error.code,
            Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown),
            "attempt {attempt}: {error}"
        );
        assert!(store.get(&submission_key).await.unwrap().is_none());
    }
    assert!(asserter.read_q().is_empty(), "both attempts broadcast");
}

// ==================== Broadcast receipt recovery ====================

#[derive(Clone, Copy, PartialEq)]
enum RecoveryLookup {
    Included,
    Reverted,
    Missing,
    WrongHash,
    LookupError,
}

/// Broadcast a challenge-bound transfer whose eth_sendRawTransactionSync call
/// fails, with the receipt lookup that follows answering per `lookup`.
async fn broadcast_with_failed_sync_reply(
    lookup: RecoveryLookup,
) -> (B256, Result<B256, VerificationError>) {
    let store = Arc::new(crate::store::MemoryStore::new());
    broadcast_with_failed_sync_reply_and_store(lookup, Some(store)).await
}

async fn broadcast_with_failed_sync_reply_and_store(
    lookup: RecoveryLookup,
    store: Option<Arc<crate::store::MemoryStore>>,
) -> (B256, Result<B256, VerificationError>) {
    broadcast_after_send_error(
        &recovery_tx(),
        lookup,
        store,
        alloy_json_rpc::ErrorPayload::internal_error_message("Broadcast reply unavailable".into()),
    )
    .await
}

/// A newly signed challenge-bound transfer of the kind
/// [`broadcast_after_send_error`] broadcasts.
fn recovery_tx() -> Vec<u8> {
    encode_signed_tx(
        vec![challenge_bound_transfer_call(
            Address::repeat_byte(0x20),
            Address::repeat_byte(0x33),
            U256::from(100u64),
        )],
        MAX_FEE_PAYER_GAS_LIMIT,
    )
}

/// As [`broadcast_with_failed_sync_reply_and_store`], broadcasting
/// `tx_bytes` (see [`recovery_tx`]) with the sync send failing with
/// `send_error`.
async fn broadcast_after_send_error(
    tx_bytes: &[u8],
    lookup: RecoveryLookup,
    store: Option<Arc<crate::store::MemoryStore>>,
    send_error: alloy_json_rpc::ErrorPayload,
) -> (B256, Result<B256, VerificationError>) {
    let (tx_hash, result, _) =
        broadcast_after_lookups(tx_bytes, RecoveryLookup::Missing, lookup, store, send_error).await;
    (tx_hash, result)
}

/// As [`broadcast_after_send_error`], with the receipt lookup before the
/// broadcast answering per `before` (`Missing`: not yet included). Also
/// returns how many mocked RPC answers were left unread: 3 when nothing was
/// simulated or sent (4 when `before` is `Included`), 2 when the transaction
/// was simulated but not sent.
///
/// When `before` is `Included`, the simulation fails, as a node fails it for
/// a transaction it already mined, and the receipt lookup that follows a
/// failed simulation finds it.
async fn broadcast_after_lookups<S: crate::store::AtomicStore + 'static>(
    tx_bytes: &[u8],
    before: RecoveryLookup,
    lookup: RecoveryLookup,
    store: Option<Arc<S>>,
    send_error: alloy_json_rpc::ErrorPayload,
) -> (B256, Result<B256, VerificationError>, usize) {
    use alloy::providers::mock::Asserter;

    let currency = Address::repeat_byte(0x20);
    let recipient = Address::repeat_byte(0x33);
    let sender = Address::repeat_byte(0x44);
    let amount = U256::from(100u64);
    let memo = attribution::encode("challenge-123", "api.example.com", None);
    let tx_hash = keccak256(tx_bytes);
    let request = ChargeRequest {
        amount: amount.to_string(),
        currency: format!("{currency:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({ "chainId": CHAIN_ID })),
        ..Default::default()
    };

    let asserter = Asserter::new();
    let push_lookup = |lookup: RecoveryLookup| {
        let receipt_hash = if lookup == RecoveryLookup::WrongHash {
            B256::repeat_byte(0x12)
        } else {
            tx_hash
        };
        let mut log = make_transfer_with_memo_log(currency, sender, recipient, amount, memo);
        log["blockHash"] = serde_json::json!(B256::repeat_byte(0xdd));
        log["blockNumber"] = serde_json::json!("0x1");
        log["transactionHash"] = serde_json::json!(receipt_hash);
        log["transactionIndex"] = serde_json::json!("0x0");
        log["logIndex"] = serde_json::json!("0x0");
        log["removed"] = serde_json::json!(false);
        match lookup {
            RecoveryLookup::Missing => asserter.push_success(&serde_json::Value::Null),
            RecoveryLookup::LookupError => asserter.push_failure_msg("Lookup unavailable"),
            _ => asserter.push_success(&serde_json::json!({
                "transactionHash": receipt_hash,
                "transactionIndex": "0x0",
                "blockHash": B256::repeat_byte(0xdd),
                "blockNumber": "0x1",
                "from": sender,
                "to": currency,
                "cumulativeGasUsed": "0x5208",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x1",
                "contractAddress": null,
                "logs": [log],
                "logsBloom": alloy::primitives::Bloom::ZERO,
                "status": if lookup == RecoveryLookup::Reverted { "0x0" } else { "0x1" },
                "type": "0x76",
                "feePayer": sender,
            })),
        }
    };
    // The receipt lookup before the broadcast, the simulation, the failed
    // send, then the receipt lookup after it.
    push_lookup(before);
    if before == RecoveryLookup::Included {
        asserter.push_failure_msg("nonce too low");
        push_lookup(RecoveryLookup::Included);
    } else {
        asserter.push_success(&Bytes::new());
    }
    asserter.push_failure(send_error);
    push_lookup(lookup);
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone());
    let mut method = ChargeMethod::new(provider).without_store();
    if let Some(store) = store {
        method = method.with_store(store);
    }

    let result = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            &request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
            None,
        )
        .await;
    let left = asserter.read_q().len();
    (tx_hash, result, left)
}

/// A node can include a transaction and still fail the synchronous reply; the
/// receipt for the broadcast hash then proves the payment.
#[tokio::test]
async fn test_broadcast_recovers_included_transaction_after_rpc_error() {
    let (tx_hash, result) = broadcast_with_failed_sync_reply(RecoveryLookup::Included).await;
    assert_eq!(result.expect("included charge must be recovered"), tx_hash);
}

#[tokio::test]
async fn test_broadcast_recovery_rejects_reverted_receipt() {
    let (_, result) = broadcast_with_failed_sync_reply(RecoveryLookup::Reverted).await;
    let error = result.expect_err("reverted charge must fail");
    assert!(error.to_string().contains("reverted"), "got: {error}");
}

#[tokio::test]
async fn test_broadcast_recovery_reports_broadcast_error_without_matching_receipt() {
    for lookup in [
        RecoveryLookup::Missing,
        RecoveryLookup::WrongHash,
        RecoveryLookup::LookupError,
    ] {
        let (_, result) = broadcast_with_failed_sync_reply(lookup).await;
        let error = result.expect_err("unconfirmed charge must fail");
        assert!(
            error.to_string().contains("Broadcast reply unavailable"),
            "got: {error}"
        );
    }
}

/// Without a store nothing reserved the submission, so a receipt for the same
/// bytes may come from an earlier accepted credential: it must not be reused.
#[tokio::test]
async fn test_broadcast_without_store_does_not_recover_receipt() {
    let (_, result) =
        broadcast_with_failed_sync_reply_and_store(RecoveryLookup::Included, None).await;
    let error = result.expect_err("replayed charge must not be recovered without a store");
    assert!(
        error.to_string().contains("Broadcast reply unavailable"),
        "got: {error}"
    );
}

/// An unrecovered broadcast releases its submission reservation, so a retry of
/// the same bytes can reach recovery once the transaction lands.
#[tokio::test]
async fn test_broadcast_releases_submission_reservation_when_unrecovered() {
    use crate::store::Store;

    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) =
        broadcast_with_failed_sync_reply_and_store(RecoveryLookup::Missing, Some(store.clone()))
            .await;
    assert!(result.is_err());
    let reservation = store
        .get(&format!("mpp:charge:submission:{tx_hash:#x}"))
        .await
        .unwrap();
    assert!(
        reservation.is_none(),
        "reservation was kept: {reservation:?}"
    );
}

// ==================== Unknown broadcast outcomes ====================

/// As mppx's `an unknown broadcast outcome answers payment-outcome-unknown
/// without a Challenge`: a send the node may hold, with no receipt, may
/// still land, so it answers 402 with no challenge rather than a 500. A
/// refused send stays a server-side failure.
#[tokio::test]
async fn test_unknown_broadcast_outcome_is_payment_outcome_unknown() {
    use crate::error::PaymentError;
    use crate::protocol::traits::ErrorCode;

    for (label, send_error, unknown) in [
        ("lost reply", gateway_error(), true),
        ("sync send timeout", sync_send_timeout(), true),
        ("already known", already_known(), true),
        ("refused", refused_send(), false),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        let (tx_hash, result) = broadcast_after_send_error(
            &recovery_tx(),
            RecoveryLookup::Missing,
            Some(store),
            send_error,
        )
        .await;
        let error = result.expect_err("nothing landed");
        let problem = error.to_problem_details(None);
        if !unknown {
            assert_eq!(
                error.code,
                Some(ErrorCode::NetworkError),
                "{label}: {error}"
            );
            assert_eq!(problem.status, 500, "{label}");
            continue;
        }
        assert_eq!(
            error.code,
            Some(ErrorCode::PaymentOutcomeUnknown),
            "{label}: {error}"
        );
        assert_eq!(problem.status, 402, "{label}");
        assert_eq!(
            problem.problem_type, "https://paymentauth.org/problems/payment-outcome-unknown",
            "{label}"
        );
        match crate::error::MppError::from(error) {
            crate::error::MppError::PaymentOutcomeUnknown { transaction_hash } => {
                assert_eq!(transaction_hash, format!("{tx_hash:#x}"), "{label}")
            }
            other => panic!("{label}: {other:?}"),
        }
    }
}

/// The same Credential sent again after an unknown outcome settles the same
/// payment once it lands: the first attempt released its submission claim,
/// and the resend recovers the receipt when the node already holds the
/// transaction.
#[tokio::test]
async fn test_resend_after_unknown_outcome_recovers_receipt() {
    let store = Arc::new(crate::store::MemoryStore::new());
    let tx_bytes = recovery_tx();
    let (tx_hash, result) = broadcast_after_send_error(
        &tx_bytes,
        RecoveryLookup::Missing,
        Some(store.clone()),
        gateway_error(),
    )
    .await;
    assert_eq!(
        result.expect_err("nothing landed yet").code,
        Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown)
    );

    // The first attempt left its own-broadcast record, so the resend that
    // finds the transaction already mined settles it from that receipt,
    // although simulating the mined transaction fails.
    let (_, result, left) = broadcast_after_lookups(
        &tx_bytes,
        RecoveryLookup::Included,
        RecoveryLookup::Included,
        Some(store),
        already_known(),
    )
    .await;
    assert_eq!(result.expect("the resend settles"), tx_hash);
    assert_eq!(left, 4, "nothing was simulated or sent");
}

// ==================== Transactions included before the broadcast ====================

/// The own-broadcast record `broadcast_after_lookups` reads for its hash.
async fn own_broadcast_record(
    store: &crate::store::MemoryStore,
    tx_hash: B256,
) -> Option<serde_json::Value> {
    store
        .get(&format!("mpp:charge:own-broadcast:{tx_hash:#x}"))
        .await
        .unwrap()
}

/// As mppx's `a transaction already mined before its broadcast is refused as
/// a replay`: another server or an earlier settlement may have counted it,
/// so an empty store is no evidence it is unpaid. Nothing is simulated or
/// sent.
#[tokio::test]
async fn test_transaction_mined_before_broadcast_is_replayed() {
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result, left) = broadcast_after_lookups(
        &recovery_tx(),
        RecoveryLookup::Included,
        RecoveryLookup::Included,
        Some(store.clone()),
        already_known(),
    )
    .await;
    let error = result.expect_err("a transaction mined before its broadcast must not settle");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "{error}"
    );
    assert_eq!(left, 4, "nothing was simulated or sent");
    assert!(store
        .get(&format!("mpp:charge:{tx_hash:#x}"))
        .await
        .unwrap()
        .is_none());

    // Without a store, nothing records this server's broadcasts either.
    let (_, result, left) = broadcast_after_lookups(
        &recovery_tx(),
        RecoveryLookup::Included,
        RecoveryLookup::Included,
        None::<Arc<crate::store::MemoryStore>>,
        already_known(),
    )
    .await;
    assert_eq!(
        result.expect_err("no own broadcast without a store").code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
    assert_eq!(left, 4, "nothing was simulated or sent");
}

#[tokio::test]
async fn test_sponsored_transaction_mined_before_broadcast_is_replayed() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (_, result, sent) = charge
        .broadcast_after_lookups(&store, "challenge-123", already_known(), true, true)
        .await;
    let error = result.expect_err("a transaction mined before its broadcast must not settle");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "{error}"
    );
    assert!(!sent, "nothing was simulated or sent");
}

/// A sponsored transaction this server sent for the same Challenge, mined
/// before the retry, settles from the receipt found before the broadcast:
/// its sponsored simulation, which a node fails for a mined transaction, and
/// the send are skipped.
#[tokio::test]
async fn test_sponsored_own_transaction_mined_before_retry_settles() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    assert_eq!(
        result.expect_err("nothing landed yet").code,
        Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown)
    );

    let (_, result, sent) = charge
        .broadcast_after_lookups(&store, "challenge-123", already_known(), true, true)
        .await;
    assert_eq!(result.expect("own mined transaction settles"), tx_hash);
    assert!(!sent, "nothing was simulated or sent");
    assert!(own_broadcast_record(&store, tx_hash).await.is_none());
}

/// A transaction that reverted before its broadcast can never settle: it
/// reports the reverted hash, as a reverted broadcast does, without sending.
#[tokio::test]
async fn test_transaction_reverted_before_broadcast_reports_reverted_hash() {
    let (tx_hash, result, left) = broadcast_after_lookups(
        &recovery_tx(),
        RecoveryLookup::Reverted,
        RecoveryLookup::Reverted,
        Some(Arc::new(crate::store::MemoryStore::new())),
        already_known(),
    )
    .await;
    let error = result.expect_err("a reverted transaction must not settle");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::TransactionFailed),
        "{error}"
    );
    let reverted = std::error::Error::source(&error)
        .and_then(|source| source.downcast_ref::<RevertedTransactionError>())
        .expect("reports the reverted transaction");
    assert_eq!(reverted.reverted_transaction, tx_hash);
    assert_eq!(left, 3, "nothing was simulated or sent");
}

/// A receipt lookup that fails, or finds a receipt for another hash, sends
/// nothing and is not refused as a replay.
#[tokio::test]
async fn test_failed_receipt_lookup_before_broadcast_sends_nothing() {
    for before in [RecoveryLookup::LookupError, RecoveryLookup::WrongHash] {
        let (_, result, left) = broadcast_after_lookups(
            &recovery_tx(),
            before,
            RecoveryLookup::Included,
            Some(Arc::new(crate::store::MemoryStore::new())),
            already_known(),
        )
        .await;
        let error = result.expect_err("the transaction's state is unknown");
        assert_ne!(
            error.code,
            Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
            "{error}"
        );
        assert_eq!(left, 3, "nothing was simulated or sent");
    }
}

/// A failed read of the own-broadcast record for a mined transaction is a
/// retryable error, not a replay, and sends nothing.
#[tokio::test]
async fn test_broadcast_record_read_failure_for_mined_transaction_is_not_replayed() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(FailReadStore {
        inner: crate::store::MemoryStore::new(),
        prefix: "mpp:charge:own-broadcast:".into(),
    });
    let (_, result, sent) = charge
        .broadcast_after_lookups(&store, "challenge-123", already_known(), true, true)
        .await;
    let error = result.expect_err("the broadcast record could not be read");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Internal),
        "{error}"
    );
    assert!(!sent, "nothing was simulated or sent");
}

/// A transaction already mined after this server's own broadcast for the same
/// Challenge settles on retry from the receipt found before the broadcast,
/// with nothing simulated or sent: a node fails the simulation of a
/// transaction it already mined. Another Challenge's record does not count.
#[tokio::test]
async fn test_transaction_mined_after_own_broadcast_settles() {
    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    for (challenge_id, settles) in [("challenge-456", false), ("challenge-123", true)] {
        let store = Arc::new(crate::store::MemoryStore::new());
        store
            .put(
                &format!("mpp:charge:own-broadcast:{tx_hash:#x}"),
                serde_json::json!({
                    "challengeId": challenge_id,
                    // 2100-01-01, in milliseconds.
                    "expires": 4_102_444_800_000u64,
                }),
                crate::store::PutOptions::default(),
            )
            .await
            .unwrap();
        let (_, result, left) = broadcast_after_lookups(
            &tx_bytes,
            RecoveryLookup::Included,
            RecoveryLookup::Included,
            Some(store.clone()),
            already_known(),
        )
        .await;
        assert_eq!(left, 4, "{challenge_id}: nothing was simulated or sent");
        if settles {
            assert_eq!(result.expect("own broadcast settles"), tx_hash);
            assert!(own_broadcast_record(&store, tx_hash).await.is_none());
            assert!(store
                .get(&format!("mpp:charge:{tx_hash:#x}"))
                .await
                .unwrap()
                .is_some());
        } else {
            assert_eq!(
                result.expect_err("another Challenge's broadcast").code,
                Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
            );
        }
    }
}

/// As mppx's `a claimed transfer during recovery`: a hash payment already
/// counted the transfer this server sent for this Challenge, so the retry
/// fails verification. Without this Challenge's live record it is a replay.
#[tokio::test]
async fn test_own_broadcast_counted_by_hash_payment_fails_verification() {
    use crate::error::PaymentError;

    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    let replayed = Some(crate::protocol::traits::ErrorCode::CredentialReplayed);
    // 2100-01-01 and 2001-09-09, in milliseconds.
    let (later, earlier) = (4_102_444_800_000u64, 1_000_000_000_000u64);
    for (label, challenge_id, expires, code) in [
        ("hash payment", "challenge-123", later, None),
        ("other challenge", "challenge-456", later, replayed),
        ("expired", "challenge-123", earlier, replayed),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        store
            .put(
                &format!("mpp:charge:own-broadcast:{tx_hash:#x}"),
                serde_json::json!({ "challengeId": challenge_id, "expires": expires }),
                crate::store::PutOptions::default(),
            )
            .await
            .unwrap();
        let hash_key = format!("mpp:charge:{tx_hash:#x}");
        assert!(claim_replay_key(store.as_ref(), &hash_key, None)
            .await
            .unwrap());
        let (_, result, left) = broadcast_after_lookups(
            &tx_bytes,
            RecoveryLookup::Included,
            RecoveryLookup::Included,
            Some(store.clone()),
            already_known(),
        )
        .await;
        let error = result.expect_err(label);
        assert_eq!(error.code, code, "{label}: {error}");
        let problem = crate::error::MppError::from(error)
            .to_problem_details(None)
            .problem_type;
        let expected = if code.is_none() {
            "https://paymentauth.org/problems/verification-failed"
        } else {
            "https://paymentauth.org/problems/invalid-challenge"
        };
        assert_eq!(problem, expected, "{label}");
        assert_eq!(left, 4, "{label}: nothing was simulated or sent");
        assert!(
            store.get(&hash_key).await.unwrap().is_some(),
            "{label}: the hash stays claimed"
        );
    }
}

/// A hash payment can count the transfer while this server sends it. A send
/// that may be this server's own then fails verification; a first send the
/// node already held from someone else is a replay, though this attempt
/// recorded it before sending.
#[tokio::test]
async fn test_send_counted_by_hash_payment_meanwhile() {
    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    for (label, send_error, code) in [
        ("own send", gateway_error(), None),
        (
            "duplicate",
            already_known(),
            Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        ),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        let hash_key = format!("mpp:charge:{tx_hash:#x}");
        assert!(claim_replay_key(store.as_ref(), &hash_key, None)
            .await
            .unwrap());
        let (_, result, left) = broadcast_after_lookups(
            &tx_bytes,
            RecoveryLookup::Missing,
            RecoveryLookup::Included,
            Some(store),
            send_error,
        )
        .await;
        let error = result.expect_err(label);
        assert_eq!(error.code, code, "{label}: {error}");
        assert!(error.to_string().contains("already been used"), "{error}");
        assert_eq!(left, 0, "{label}: the transaction was sent");
    }
}

/// Validation, which simulates before it settles, answers the same way when
/// the mined transaction fails simulation. A transaction attempt that is in
/// flight or settled holds the submission claim, so a stale broadcast record
/// never turns its replay into a verification failure.
#[tokio::test]
async fn test_simulation_of_transfer_counted_by_hash_payment() {
    use alloy::providers::mock::Asserter;

    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    for (label, submitted, status, replayed) in [
        ("hash payment", false, "0x1", false),
        ("transaction attempt", true, "0x1", true),
        ("reverted", false, "0x0", true),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        store
            .put(
                &format!("mpp:charge:own-broadcast:{tx_hash:#x}"),
                serde_json::json!({
                    "challengeId": "challenge-123",
                    // 2100-01-01, in milliseconds.
                    "expires": 4_102_444_800_000u64,
                }),
                crate::store::PutOptions::default(),
            )
            .await
            .unwrap();
        let mut keys = vec![format!("mpp:charge:{tx_hash:#x}")];
        if submitted {
            keys.push(format!("mpp:charge:submission:{tx_hash:#x}"));
        }
        for key in keys {
            assert!(claim_replay_key(store.as_ref(), &key, None).await.unwrap());
        }
        let asserter = Asserter::new();
        asserter.push_failure_msg("nonce too low");
        asserter.push_success(&serde_json::json!({
            "transactionHash": tx_hash,
            "transactionIndex": "0x0",
            "blockHash": B256::repeat_byte(0xdd),
            "blockNumber": "0x1",
            "from": Address::repeat_byte(0x44),
            "to": Address::repeat_byte(0x20),
            "cumulativeGasUsed": "0x5208",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "contractAddress": null,
            "logs": [],
            "logsBloom": alloy::primitives::Bloom::ZERO,
            "status": status,
            "type": "0x76",
            "feePayer": Address::repeat_byte(0x44),
        }));
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter);
        let error = ChargeMethod::new(provider)
            .with_store(store)
            .simulate_unsponsored_transaction(&tx_bytes, "challenge-123")
            .await
            .expect_err(label);
        assert_eq!(
            error.code,
            replayed.then_some(crate::protocol::traits::ErrorCode::CredentialReplayed),
            "{label}: {error}"
        );
        assert!(error.to_string().contains("already been used"), "{error}");
    }
}

/// A store whose first read of an own-broadcast record returns it and then
/// deletes it, as a concurrent attempt that found the send was someone
/// else's would before this attempt takes the submission claim.
struct VanishingBroadcastStore {
    inner: crate::store::MemoryStore,
    reads: AtomicUsize,
}

impl crate::store::Store for VanishingBroadcastStore {
    fn get(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<serde_json::Value>, crate::store::StoreError>,
                > + Send
                + '_,
        >,
    > {
        let key = key.to_owned();
        Box::pin(async move {
            let value = self.inner.get(&key).await;
            if key.starts_with("mpp:charge:own-broadcast:")
                && self.reads.fetch_add(1, Ordering::SeqCst) == 0
            {
                self.inner.delete(&key).await?;
            }
            value
        })
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: crate::store::PutOptions,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.put(key, value, options)
    }

    fn delete(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.delete(key)
    }
}

impl crate::store::AtomicStore for VanishingBroadcastStore {
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut crate::store::UpdateFn<'a>,
    ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
        self.inner.update_raw(key, f)
    }
}

/// The own-broadcast record of a transaction found already mined is read
/// again once the submission claim is held: a record deleted in between, by
/// an attempt that found the send was someone else's, no longer lets the
/// receipt settle, and the attempt is refused as a replay.
#[tokio::test]
async fn test_mined_own_broadcast_record_deleted_before_claim_is_replayed() {
    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    let store = Arc::new(VanishingBroadcastStore {
        inner: crate::store::MemoryStore::new(),
        reads: AtomicUsize::new(0),
    });
    store
        .put(
            &format!("mpp:charge:own-broadcast:{tx_hash:#x}"),
            serde_json::json!({
                "challengeId": "challenge-123",
                // 2100-01-01, in milliseconds.
                "expires": 4_102_444_800_000u64,
            }),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();
    let (_, result, left) = broadcast_after_lookups(
        &tx_bytes,
        RecoveryLookup::Included,
        RecoveryLookup::Included,
        Some(store.clone()),
        already_known(),
    )
    .await;
    let error = result.expect_err("a record deleted before the claim must not settle");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "{error}"
    );
    assert_eq!(left, 4, "nothing was simulated or sent");
    assert_eq!(
        store.reads.load(Ordering::SeqCst),
        2,
        "read again after the claim"
    );
    assert!(store
        .get(&format!("mpp:charge:{tx_hash:#x}"))
        .await
        .unwrap()
        .is_none());
    assert!(
        store
            .get(&format!("mpp:charge:submission:{tx_hash:#x}"))
            .await
            .unwrap()
            .is_none(),
        "the submission claim is released"
    );
}

/// A store that records the TTL of each own-broadcast record written.
struct RecordingTtlStore {
    inner: crate::store::MemoryStore,
    writes: std::sync::Mutex<Vec<(serde_json::Value, Option<std::time::Duration>)>>,
}

impl crate::store::Store for RecordingTtlStore {
    fn get(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<serde_json::Value>, crate::store::StoreError>,
                > + Send
                + '_,
        >,
    > {
        self.inner.get(key)
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: crate::store::PutOptions,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        if key.starts_with("mpp:charge:own-broadcast:") {
            self.writes
                .lock()
                .unwrap()
                .push((value.clone(), options.ttl));
        }
        self.inner.put(key, value, options)
    }

    fn delete(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.delete(key)
    }
}

impl crate::store::AtomicStore for RecordingTtlStore {
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut crate::store::UpdateFn<'a>,
    ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
        self.inner.update_raw(key, f)
    }
}

/// The own-broadcast record a send with no answer leaves is written without a
/// store TTL; its `expires` is checked when it is read.
#[tokio::test]
async fn test_own_broadcast_record_is_written_without_a_store_ttl() {
    let store = Arc::new(RecordingTtlStore {
        inner: crate::store::MemoryStore::new(),
        writes: std::sync::Mutex::new(Vec::new()),
    });
    let (tx_hash, result, _) = broadcast_after_lookups(
        &recovery_tx(),
        RecoveryLookup::Missing,
        RecoveryLookup::Missing,
        Some(store.clone()),
        gateway_error(),
    )
    .await;
    assert_eq!(
        result.expect_err("nothing landed yet").code,
        Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown)
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let writes = store.writes.lock().unwrap().clone();
    assert_eq!(writes.len(), 1, "{writes:?}");
    let (record, ttl) = &writes[0];
    let expires = record["expires"].as_u64().expect("logical expiry");
    assert!(expires > now, "expires {expires}, now {now}");
    assert_eq!(*ttl, None, "written without a store TTL");
    assert!(store
        .get(&format!("mpp:charge:own-broadcast:{tx_hash:#x}"))
        .await
        .unwrap()
        .is_some());
}

/// A lapsed own-broadcast record a store kept past its expiry is deleted
/// when it is read.
#[tokio::test]
async fn test_lapsed_own_broadcast_record_is_deleted_when_read() {
    let tx_bytes = recovery_tx();
    let tx_hash = keccak256(&tx_bytes);
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    let store = Arc::new(crate::store::MemoryStore::new());
    store
        .put(
            &own_broadcast,
            serde_json::json!({ "challengeId": "challenge-123", "expires": 1 }),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();
    let (_, result, left) = broadcast_after_lookups(
        &tx_bytes,
        RecoveryLookup::Included,
        RecoveryLookup::Included,
        Some(store.clone()),
        already_known(),
    )
    .await;
    assert_eq!(
        result.expect_err("a lapsed record is not own").code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );
    assert_eq!(left, 4, "nothing was simulated or sent");
    assert!(store.get(&own_broadcast).await.unwrap().is_none());
}

/// A broadcast of this server's own that does not settle leaves its record
/// for the retry, whatever kind of charge it pays. A send the node refused,
/// or a duplicate of someone else's submission, leaves none.
#[tokio::test]
async fn test_failed_settlement_records_only_own_sends() {
    for (label, send_error, recorded) in [
        ("lost reply", gateway_error(), true),
        ("sync send timeout", sync_send_timeout(), true),
        ("refused", refused_send(), false),
        ("already known", already_known(), false),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        let (tx_hash, result) = broadcast_after_send_error(
            &recovery_tx(),
            RecoveryLookup::Missing,
            Some(store.clone()),
            send_error,
        )
        .await;
        result.expect_err("nothing landed");
        let record = own_broadcast_record(&store, tx_hash).await;
        assert_eq!(record.is_some(), recorded, "{label}: {record:?}");
        if let Some(record) = record {
            assert_eq!(record["challengeId"], "challenge-123", "{label}");
        }
    }

    // A reverted transaction never settles: it leaves no record either.
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = broadcast_after_send_error(
        &recovery_tx(),
        RecoveryLookup::Reverted,
        Some(store.clone()),
        gateway_error(),
    )
    .await;
    result.expect_err("the transaction reverted");
    assert!(own_broadcast_record(&store, tx_hash).await.is_none());
}

/// A send the node refuses, reports as a duplicate, or whose receipt
/// reverted, after an earlier attempt for the same Challenge got no answer
/// keeps that attempt's record: the earlier send may still land. A later
/// retry that finds it included then settles from its receipt without
/// simulating or sending it again.
#[tokio::test]
async fn test_refused_resend_keeps_earlier_own_broadcast_record() {
    for (label, send_error, lookup) in [
        ("refused", refused_send(), RecoveryLookup::Missing),
        ("already known", already_known(), RecoveryLookup::Missing),
        ("reverted", gateway_error(), RecoveryLookup::Reverted),
    ] {
        let store = Arc::new(crate::store::MemoryStore::new());
        let tx_bytes = recovery_tx();
        let (tx_hash, result) = broadcast_after_send_error(
            &tx_bytes,
            RecoveryLookup::Missing,
            Some(store.clone()),
            gateway_error(),
        )
        .await;
        assert_eq!(
            result.expect_err("nothing landed yet").code,
            Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown),
            "{label}"
        );
        assert!(own_broadcast_record(&store, tx_hash).await.is_some());

        let (_, result) =
            broadcast_after_send_error(&tx_bytes, lookup, Some(store.clone()), send_error).await;
        result.expect_err("the retry's send was rejected");
        let record = own_broadcast_record(&store, tx_hash).await;
        assert_eq!(
            record.map(|record| record["challengeId"].clone()),
            Some(serde_json::json!("challenge-123")),
            "{label}"
        );

        let (_, result, left) = broadcast_after_lookups(
            &tx_bytes,
            RecoveryLookup::Included,
            RecoveryLookup::Included,
            Some(store.clone()),
            already_known(),
        )
        .await;
        assert_eq!(result.expect("{label}: own included send settles"), tx_hash);
        assert_eq!(left, 4, "{label}: nothing was simulated or sent");
        assert!(
            own_broadcast_record(&store, tx_hash).await.is_none(),
            "{label}"
        );
    }
}

/// A store whose writes of own-broadcast records fail, as a transient
/// storage outage would.
struct FailBroadcastWriteStore {
    inner: crate::store::MemoryStore,
}

impl crate::store::Store for FailBroadcastWriteStore {
    fn get(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<serde_json::Value>, crate::store::StoreError>,
                > + Send
                + '_,
        >,
    > {
        self.inner.get(key)
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: crate::store::PutOptions,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        if key.starts_with("mpp:charge:own-broadcast:") {
            return Box::pin(async {
                Err(crate::store::StoreError::Internal("unavailable".into()))
            });
        }
        self.inner.put(key, value, options)
    }

    fn delete(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.delete(key)
    }
}

impl crate::store::AtomicStore for FailBroadcastWriteStore {
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut crate::store::UpdateFn<'a>,
    ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
        if key.starts_with("mpp:charge:own-broadcast:") {
            return Box::pin(async {
                Err(crate::store::StoreError::Internal("unavailable".into()))
            });
        }
        self.inner.update_raw(key, f)
    }
}

/// The own-broadcast record is written before the send: when it cannot be
/// written, nothing is sent, so a later resend can never find this server's
/// own landed transaction unrecorded and refuse it as replayed. The
/// submission claim is released for the retry.
#[tokio::test]
async fn test_unwritable_broadcast_record_sends_nothing() {
    use crate::store::Store;

    let store = Arc::new(FailBroadcastWriteStore {
        inner: crate::store::MemoryStore::new(),
    });
    let tx_bytes = recovery_tx();
    let (tx_hash, result, left) = broadcast_after_lookups(
        &tx_bytes,
        RecoveryLookup::Missing,
        RecoveryLookup::Included,
        Some(store.clone()),
        gateway_error(),
    )
    .await;
    let error = result.expect_err("the broadcast record could not be written");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Internal),
        "{error}"
    );
    assert_eq!(left, 2, "simulated but not sent");
    assert!(store
        .get(&format!("mpp:charge:submission:{tx_hash:#x}"))
        .await
        .unwrap()
        .is_none());
}

// ==================== Sponsored transfers without attribution ====================

/// The memo a server-memo charge sets: the primary transfer carries it in
/// place of the Challenge's attribution memo.
const SERVER_MEMO: [u8; 32] = [0x5a; 32];

/// A sponsored charge whose request sets a server memo, paid with a transfer
/// that carries only that memo: the kind of pull transaction that may pay
/// without the Challenge's attribution memo.
struct SponsoredServerMemoCharge {
    envelope: Vec<u8>,
    request: ChargeRequest,
    client: alloy::signers::local::PrivateKeySigner,
    fee_payer: alloy::signers::local::PrivateKeySigner,
    recipient: Address,
    amount: U256,
}

impl SponsoredServerMemoCharge {
    fn new() -> Self {
        let ousd: Address = OUSD.parse().unwrap();
        let recipient = Address::repeat_byte(0x33);
        let amount = U256::from(1_000_000u64);
        let client = alloy::signers::local::PrivateKeySigner::random();
        let mut tx = make_fee_payer_tx(60);
        tx.calls = vec![tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(ousd),
            value: U256::ZERO,
            input: make_transfer_with_memo_input(recipient, amount, SERVER_MEMO),
        }];
        let envelope = sign_and_encode_0x78(tx, &client);
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: OUSD.to_string(),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(serde_json::json!({
                "chainId": CHAIN_ID,
                "feePayer": true,
                "memo": alloy::hex::encode_prefixed(SERVER_MEMO),
            })),
            ..Default::default()
        };
        Self {
            envelope,
            request,
            client,
            fee_payer: alloy::signers::local::PrivateKeySigner::random(),
            recipient,
            amount,
        }
    }

    /// Broadcast the charge for `challenge_id` with a sync send that fails
    /// with `send_error`, then a receipt lookup that finds the co-signed
    /// transaction mined when `landed`. Returns the co-signed hash too.
    async fn broadcast_after_failed_send<S: crate::store::AtomicStore + 'static>(
        &self,
        store: &Arc<S>,
        challenge_id: &str,
        send_error: alloy_json_rpc::ErrorPayload,
        landed: bool,
    ) -> (B256, Result<B256, VerificationError>) {
        let (tx_hash, result, sent) = self
            .broadcast_after_lookups(store, challenge_id, send_error, false, landed)
            .await;
        assert!(sent, "all mocked RPC calls consumed");
        (tx_hash, result)
    }

    /// As [`Self::broadcast_after_failed_send`], with the receipt lookup
    /// before the broadcast finding the co-signed transaction already mined
    /// when `mined_before`. Also returns whether it was simulated and sent:
    /// otherwise either nothing after that lookup was, or nothing after the
    /// simulation.
    async fn broadcast_after_lookups<S: crate::store::AtomicStore + 'static>(
        &self,
        store: &Arc<S>,
        challenge_id: &str,
        send_error: alloy_json_rpc::ErrorPayload,
        mined_before: bool,
        landed: bool,
    ) -> (B256, Result<B256, VerificationError>, bool) {
        use alloy::providers::mock::Asserter;

        let fee_token: Address = PATH_USD.parse().unwrap();
        let asserter = Asserter::new();
        let provider =
            alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(asserter.clone());
        let method = ChargeMethod::new(provider)
            .with_memory_store()
            .with_fee_payer(self.fee_payer.clone())
            .with_fee_payer_fee_token(fee_token)
            .with_store(store.clone());
        // ECDSA signing is deterministic: these are the bytes broadcast.
        let cosigned = method
            .cosign_fee_payer_transaction(&self.envelope, &self.fee_payer, fee_token)
            .await
            .unwrap();
        let tx_hash = keccak256(&cosigned);

        // Sender simulation, the receipt lookup before the broadcast,
        // sponsored simulation, the failed send, then the receipt lookup.
        let receipt = || {
            let ousd: Address = OUSD.parse().unwrap();
            let block_hash = B256::repeat_byte(0x22);
            let mut log = make_transfer_with_memo_log(
                ousd,
                self.client.address(),
                self.recipient,
                self.amount,
                SERVER_MEMO,
            );
            log["blockHash"] = serde_json::json!(block_hash);
            log["blockNumber"] = serde_json::json!("0x1");
            log["transactionHash"] = serde_json::json!(tx_hash);
            log["transactionIndex"] = serde_json::json!("0x0");
            log["logIndex"] = serde_json::json!("0x0");
            log["removed"] = serde_json::json!(false);
            serde_json::json!({
                "type": "0x76",
                "status": "0x1",
                "cumulativeGasUsed": "0x5208",
                "logs": [log],
                "logsBloom": alloy::primitives::Bloom::ZERO,
                "transactionHash": tx_hash,
                "transactionIndex": "0x0",
                "blockHash": block_hash,
                "blockNumber": "0x1",
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x1",
                "from": self.client.address(),
                "to": ousd,
                "contractAddress": null,
                "feePayer": self.fee_payer.address(),
                "feeToken": fee_token,
            })
        };
        // A node fails the simulation of a transaction it already mined.
        asserter.push_success(&serde_json::json!("0x"));
        if mined_before {
            asserter.push_success(&receipt());
            asserter.push_failure_msg("nonce too low");
        } else {
            asserter.push_success(&serde_json::Value::Null);
            asserter.push_success(&serde_json::json!("0x"));
        }
        asserter.push_failure(send_error);
        if landed {
            asserter.push_success(&receipt());
        } else {
            asserter.push_success(&serde_json::Value::Null);
        }

        let result = method
            .broadcast_transaction(
                &alloy::hex::encode_prefixed(&self.envelope),
                &self.request,
                None,
                CHAIN_ID,
                challenge_id,
                "api.example.com",
                None,
                None,
            )
            .await;
        // Either every mocked RPC call was consumed, or nothing after the
        // receipt lookup before the broadcast (no simulation and no send), or
        // everything but the send and the receipt lookup after it.
        let left = asserter.read_q().len();
        assert!(
            left == 0 || left == 2 || left == 3,
            "{left} mocked RPC calls left"
        );
        (tx_hash, result, left == 0)
    }
}

/// The node already holds the transaction from another submission.
fn already_known() -> alloy_json_rpc::ErrorPayload {
    alloy_json_rpc::ErrorPayload {
        code: -32000,
        message: "already known".into(),
        data: None,
    }
}

/// EIP-7966: the node pooled this send but no receipt arrived in time.
fn sync_send_timeout() -> alloy_json_rpc::ErrorPayload {
    alloy_json_rpc::ErrorPayload {
        code: 4,
        message: "timed out waiting for transaction receipt".into(),
        data: None,
    }
}

/// Two servers with their own stores, such as two realms with the same
/// payment terms and fee payer, co-sign the same bytes for a transfer without
/// attribution. When the node refuses this server's send because it already
/// holds the transaction, the receipt is another server's settlement and
/// must not be accepted again here.
#[tokio::test]
async fn test_sponsored_unbound_receipt_submitted_elsewhere_is_rejected() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    let error = result.expect_err("a settlement submitted elsewhere must not be accepted");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "got: {error}"
    );
    assert!(store
        .get(&format!("mpp:charge:{tx_hash:#x}"))
        .await
        .unwrap()
        .is_none());
}

/// A send the node may have admitted (EIP-7966 timeout) is this server's own:
/// its receipt still settles a transfer without attribution.
#[tokio::test]
async fn test_sponsored_unbound_receipt_recovers_own_pooled_send() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), true)
        .await;
    assert_eq!(result.expect("own send must be recovered"), tx_hash);
}

/// A retry whose send the node refuses as already known recovers the receipt
/// only when this server sent the transaction for the same Challenge on an
/// earlier attempt.
#[tokio::test]
async fn test_sponsored_unbound_retry_recovers_only_own_earlier_send() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());

    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    assert_eq!(
        result.expect_err("nothing landed yet").code,
        Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown)
    );
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    assert!(store.get(&own_broadcast).await.unwrap().is_some());

    // Another Challenge cannot claim this server's earlier send.
    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-456", already_known(), true)
        .await;
    assert_eq!(
        result.expect_err("another Challenge's send").code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    assert_eq!(result.expect("own earlier send must be recovered"), tx_hash);
    assert!(store.get(&own_broadcast).await.unwrap().is_none());
}

/// A store whose first replay claim for a transaction hash fails, as a
/// transient storage outage would.
struct FailFirstClaimStore {
    inner: crate::store::MemoryStore,
    failed: std::sync::atomic::AtomicBool,
}

impl crate::store::Store for FailFirstClaimStore {
    fn get(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<serde_json::Value>, crate::store::StoreError>,
                > + Send
                + '_,
        >,
    > {
        self.inner.get(key)
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: crate::store::PutOptions,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.put(key, value, options)
    }

    fn delete(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.delete(key)
    }
}

impl crate::store::AtomicStore for FailFirstClaimStore {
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
        if key.starts_with("mpp:charge:0x")
            && !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return Box::pin(async {
                Err(crate::store::StoreError::Internal("unavailable".into()))
            });
        }
        crate::store::AtomicStore::try_claim(&self.inner, key, expires, owner)
    }

    fn release_claim<'a>(
        &'a self,
        key: &'a str,
        owner: &'a str,
    ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
        crate::store::AtomicStore::release_claim(&self.inner, key, owner)
    }
}

/// A send this server made that landed, whose settlement claim then failed
/// in storage, is still this server's own when a retry finds the node
/// already holding it.
#[tokio::test]
async fn test_sponsored_unbound_retry_recovers_own_send_after_failed_claim() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(FailFirstClaimStore {
        inner: crate::store::MemoryStore::new(),
        failed: std::sync::atomic::AtomicBool::new(false),
    });

    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), true)
        .await;
    result.expect_err("the settlement claim failed");
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    assert!(store.get(&own_broadcast).await.unwrap().is_some());

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    assert_eq!(result.expect("own send must be recovered"), tx_hash);
    assert!(store.get(&own_broadcast).await.unwrap().is_none());
}

/// A gateway in front of the node fails the sync send with an internal
/// error, as a 5xx answer with a JSON-RPC error body reads through alloy.
fn gateway_error() -> alloy_json_rpc::ErrorPayload {
    alloy_json_rpc::ErrorPayload {
        code: -32603,
        message: "upstream request failed".into(),
        data: None,
    }
}

/// The node refuses the send as invalid.
fn refused_send() -> alloy_json_rpc::ErrorPayload {
    alloy_json_rpc::ErrorPayload {
        code: -32602,
        message: "invalid transaction".into(),
        data: None,
    }
}

/// A gateway's internal error proves no refusal of this send (mppx reads a
/// 5xx as ambiguous): the send stays this server's own, and its receipt
/// settles a transfer without attribution.
#[tokio::test]
async fn test_sponsored_unbound_gateway_error_send_is_own() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", gateway_error(), true)
        .await;
    assert_eq!(result.expect("own send must be recovered"), tx_hash);
}

/// An own-broadcast record of one Challenge is not replaced by another
/// Challenge's ambiguous send of the same bytes, so the first Challenge's
/// retry still recovers its send. The record carries its expiry.
#[tokio::test]
async fn test_sponsored_unbound_broadcast_record_is_not_overwritten() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());

    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    result.expect_err("nothing landed yet");
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    let record = store.get(&own_broadcast).await.unwrap().unwrap();
    assert_eq!(record["challengeId"], "challenge-123");
    assert!(record["expires"].as_u64().is_some(), "got: {record}");

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-456", sync_send_timeout(), false)
        .await;
    result.expect_err("nothing landed yet");
    assert_eq!(
        store.get(&own_broadcast).await.unwrap().unwrap()["challengeId"],
        "challenge-123"
    );

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    assert_eq!(result.expect("own earlier send must be recovered"), tx_hash);
}

/// While one Challenge's record of a send with no answer is live, another
/// Challenge whose send of the same bytes also gets no answer cannot claim
/// the receipt it then finds: the first Challenge sent the transaction. The
/// first Challenge's retry still recovers it.
#[tokio::test]
async fn test_sponsored_unbound_unanswered_send_of_other_challenge_is_not_own() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());

    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    result.expect_err("nothing landed yet");

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-456", sync_send_timeout(), true)
        .await;
    assert_eq!(
        result.expect_err("another Challenge sent it first").code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    assert_eq!(result.expect("own earlier send must be recovered"), tx_hash);
}

/// The own-broadcast record takes none of a capped store's expiring slots, so
/// a store whose slots are full of other claims still records the send.
#[tokio::test]
async fn test_sponsored_unbound_broadcast_record_takes_no_expiring_slot() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::with_expiring_capacity(1));
    let ttl = crate::store::PutOptions::with_ttl(std::time::Duration::from_secs(60));
    store
        .put("other-claim", serde_json::json!(true), ttl)
        .await
        .unwrap();

    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    assert_eq!(
        result.expect_err("nothing landed yet").code,
        Some(crate::protocol::traits::ErrorCode::PaymentOutcomeUnknown)
    );
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    let record = store.get(&own_broadcast).await.unwrap().unwrap();
    assert_eq!(record["challengeId"], "challenge-123");
}

/// A node may refuse a duplicate send under a generic message and name the
/// reason only in the error's `data`: that is still another submission's send.
#[tokio::test]
async fn test_sponsored_unbound_duplicate_in_error_data_is_not_own() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let error = alloy_json_rpc::ErrorPayload {
        code: -32000,
        message: "transaction rejected".into(),
        data: Some(serde_json::value::RawValue::from_string("\"nonce too low\"".into()).unwrap()),
    };

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", error, true)
        .await;
    let err = result.expect_err("another submission's send must not be accepted");
    assert_eq!(
        err.code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
        "got: {err:?}"
    );
}

/// A lapsed own-broadcast record proves nothing: it never lets its Challenge
/// claim a send, and a store that keeps it past its expiry has it replaced.
#[tokio::test]
async fn test_sponsored_unbound_expired_broadcast_record_is_not_own() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, _) = charge
        .broadcast_after_failed_send(&store, "challenge-123", sync_send_timeout(), false)
        .await;
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    store
        .put(
            &own_broadcast,
            serde_json::json!({ "challengeId": "challenge-123", "expires": 1 }),
            crate::store::PutOptions::default(),
        )
        .await
        .unwrap();

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", already_known(), true)
        .await;
    assert_eq!(
        result.expect_err("a lapsed record is not own").code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-456", sync_send_timeout(), false)
        .await;
    result.expect_err("nothing landed yet");
    assert_eq!(
        store.get(&own_broadcast).await.unwrap().unwrap()["challengeId"],
        "challenge-456"
    );
}

/// An error answer other than EIP-7966's code 4 or an internal error refused
/// this send, as mppx reads it: a receipt for the same bytes is another submission's, and the
/// refusal leaves no own-broadcast record a later retry could lean on.
#[tokio::test]
async fn test_sponsored_unbound_refused_send_is_not_own() {
    use crate::store::Store;

    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(crate::store::MemoryStore::new());
    let (tx_hash, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", refused_send(), true)
        .await;
    assert_eq!(
        result
            .expect_err("a refused send's receipt is not this server's")
            .code,
        Some(crate::protocol::traits::ErrorCode::CredentialReplayed)
    );

    let (_, result) = charge
        .broadcast_after_failed_send(&store, "challenge-123", refused_send(), false)
        .await;
    result.expect_err("nothing landed");
    let own_broadcast = format!("mpp:charge:own-broadcast:{tx_hash:#x}");
    assert!(store.get(&own_broadcast).await.unwrap().is_none());
}

/// A store whose reads of keys that start with `prefix` fail, as a transient
/// storage outage would.
struct FailReadStore {
    inner: crate::store::MemoryStore,
    prefix: String,
}

impl crate::store::Store for FailReadStore {
    fn get(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<serde_json::Value>, crate::store::StoreError>,
                > + Send
                + '_,
        >,
    > {
        if key.starts_with(&self.prefix) {
            return Box::pin(async {
                Err(crate::store::StoreError::Internal("unavailable".into()))
            });
        }
        self.inner.get(key)
    }

    fn put(
        &self,
        key: &str,
        value: serde_json::Value,
        options: crate::store::PutOptions,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.put(key, value, options)
    }

    fn delete(
        &self,
        key: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), crate::store::StoreError>> + Send + '_>,
    > {
        self.inner.delete(key)
    }
}

impl crate::store::AtomicStore for FailReadStore {
    fn update_raw<'a>(
        &'a self,
        key: &'a str,
        f: &'a mut crate::store::UpdateFn<'a>,
    ) -> crate::store::BoxFuture<'a, Result<(), crate::store::StoreError>> {
        self.inner.update_raw(key, f)
    }
}

/// A store fault while checking whether this server sent the transaction is
/// a retryable error, not a replay that would ask the payer to pay again. It
/// is read before the send, so nothing is sent.
#[tokio::test]
async fn test_sponsored_unbound_broadcast_read_fault_is_retryable() {
    let charge = SponsoredServerMemoCharge::new();
    let store = Arc::new(FailReadStore {
        inner: crate::store::MemoryStore::new(),
        prefix: "mpp:charge:own-broadcast:".into(),
    });
    let (_, result, sent) = charge
        .broadcast_after_lookups(&store, "challenge-123", already_known(), false, true)
        .await;
    let error = result.expect_err("the broadcast record could not be read");
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::Internal),
        "got: {error}"
    );
    assert!(!sent, "nothing was sent");
}

// ==================== Unsponsored transactions paying several challenges ====================

/// What the node answers an unsponsored transaction's broadcast with.
struct Settlement<'a> {
    sender: Address,
    logs: &'a [serde_json::Value],
    /// Whether the node refuses the send as already known, so that the
    /// receipt lookup that follows finds the receipt.
    duplicate: bool,
}

/// Broadcast the unsponsored `tx_bytes` for `challenge_id` in `realm`, as an
/// independent server with its own store would. With `settlement`, the node
/// simulates and settles it; without, the server must not reach the node.
async fn broadcast_unsponsored(
    tx_bytes: &[u8],
    request: &ChargeRequest,
    (challenge_id, realm): (&str, &str),
    settlement: Option<Settlement<'_>>,
) -> Result<B256, VerificationError> {
    use alloy::providers::mock::Asserter;

    let asserter = Asserter::new();
    if let Some(Settlement {
        sender,
        logs,
        duplicate,
    }) = settlement
    {
        let tx_hash = keccak256(tx_bytes);
        let block_hash = B256::repeat_byte(0x22);
        let logs: Vec<_> = logs
            .iter()
            .enumerate()
            .map(|(index, log)| {
                let mut log = log.clone();
                log["blockHash"] = serde_json::json!(block_hash);
                log["blockNumber"] = serde_json::json!("0x1");
                log["transactionHash"] = serde_json::json!(tx_hash);
                log["transactionIndex"] = serde_json::json!("0x0");
                log["logIndex"] = serde_json::json!(format!("{index:#x}"));
                log["removed"] = serde_json::json!(false);
                log
            })
            .collect();
        let currency: Address = request.currency.parse().unwrap();
        let receipt = serde_json::json!({
            "type": "0x76",
            "status": "0x1",
            "cumulativeGasUsed": "0x5208",
            "logs": logs,
            "logsBloom": alloy::primitives::Bloom::ZERO,
            "transactionHash": tx_hash,
            "transactionIndex": "0x0",
            "blockHash": block_hash,
            "blockNumber": "0x1",
            "gasUsed": "0x5208",
            "effectiveGasPrice": "0x1",
            "from": sender,
            "to": currency,
            "contractAddress": null,
            "feePayer": sender,
            "feeToken": currency,
        });

        // The receipt lookup before the broadcast, the simulation, then the
        // send and, after a duplicate send, the receipt lookup.
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&Bytes::new());
        if duplicate {
            asserter.push_failure(already_known());
        }
        asserter.push_success(&receipt);
    }
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(asserter.clone());
    let method = ChargeMethod::new(provider).with_store(Arc::new(crate::store::MemoryStore::new()));

    let result = method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            request,
            None,
            CHAIN_ID,
            challenge_id,
            realm,
            None,
            None,
        )
        .await;
    assert!(
        asserter.read_q().is_empty(),
        "all mocked RPC calls consumed"
    );
    result
}

const CURRENCY: Address = Address::repeat_byte(0x20);
const PAYER: Address = Address::repeat_byte(0x44);
const SPLIT_RECIPIENT: Address = Address::repeat_byte(0x55);
const PRIMARY_AMOUNT: u64 = 100;
const SPLIT_AMOUNT: u64 = 900;
/// Challenge ID, realm and primary recipient of two independent servers
/// whose charges share a split.
const SERVERS: [(&str, &str, Address); 2] = [
    (
        "challenge-first",
        "api.example.com",
        Address::repeat_byte(0x33),
    ),
    (
        "challenge-second",
        "other.example.com",
        Address::repeat_byte(0x34),
    ),
];

/// A charge of the primary amount to `recipient` and the shared split.
fn shared_split_request(recipient: Address) -> ChargeRequest {
    ChargeRequest {
        amount: (PRIMARY_AMOUNT + SPLIT_AMOUNT).to_string(),
        currency: format!("{CURRENCY:#x}"),
        recipient: Some(format!("{recipient:#x}")),
        method_details: Some(serde_json::json!({
            "chainId": CHAIN_ID,
            "splits": [{
                "amount": SPLIT_AMOUNT.to_string(),
                "recipient": format!("{SPLIT_RECIPIENT:#x}"),
            }],
        })),
        ..Default::default()
    }
}

/// The call and the receipt log of a transfer of `amount` to `recipient`,
/// with `memo` if any.
fn transfer(
    recipient: Address,
    amount: u64,
    memo: Option<[u8; 32]>,
) -> (
    tempo_alloy::primitives::transaction::Call,
    serde_json::Value,
) {
    let amount = U256::from(amount);
    let (input, log) = match memo {
        Some(memo) => (
            make_transfer_with_memo_input(recipient, amount, memo),
            make_transfer_with_memo_log(CURRENCY, PAYER, recipient, amount, memo),
        ),
        None => (
            make_transfer_input(recipient, amount),
            make_transfer_log(CURRENCY, PAYER, recipient, amount),
        ),
    };
    let call = tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(CURRENCY),
        value: U256::ZERO,
        input,
    };
    (call, log)
}

/// A server's primary transfer, carrying its Challenge's attribution memo.
fn primary_transfer(
    (id, realm, recipient): (&str, &str, Address),
) -> (
    tempo_alloy::primitives::transaction::Call,
    serde_json::Value,
) {
    transfer(
        recipient,
        PRIMARY_AMOUNT,
        Some(attribution::encode(id, realm, None)),
    )
}

/// The signed transaction making `transfers`, and their receipt logs.
fn transaction(
    transfers: impl IntoIterator<
        Item = (
            tempo_alloy::primitives::transaction::Call,
            serde_json::Value,
        ),
    >,
) -> (Vec<u8>, Vec<serde_json::Value>) {
    let (calls, logs): (Vec<_>, Vec<_>) = transfers.into_iter().unzip();
    (encode_signed_tx(calls, MAX_FEE_PAYER_GAS_LIMIT), logs)
}

/// One unsponsored transaction pays two challenges of independent servers
/// with the same split: each its own primary transfer, but the split once.
/// A plain split is tied to neither challenge, so neither server counts it,
/// as a push payment's receipt is checked: each refuses the transaction
/// before broadcasting it, and a receipt showing the other challenge's
/// transfer after. Without the other challenge's transfer, or beside a
/// transfer of zero carrying its memo, which pays nothing, the split counts.
#[tokio::test]
async fn test_unsponsored_transaction_rejects_plain_split_shared_with_other_challenge() {
    let plain_split = || transfer(SPLIT_RECIPIENT, SPLIT_AMOUNT, None);
    let (shared_tx, shared_logs) = transaction([
        primary_transfer(SERVERS[0]),
        primary_transfer(SERVERS[1]),
        plain_split(),
    ]);
    for (id, realm, recipient) in SERVERS {
        let error = broadcast_unsponsored(
            &shared_tx,
            &shared_split_request(recipient),
            (id, realm),
            None,
        )
        .await
        .expect_err("a plain split shared with another challenge must not count");
        assert_eq!(
            error.message, "Payment verification failed: memo is not bound to this challenge.",
            "{id}"
        );
        assert_eq!(error.code, None, "{id}");
    }

    // The receipt is checked again once settled, whichever server sent the
    // transaction: here it shows the other challenge's transfer.
    let (id, realm, recipient) = SERVERS[0];
    let (own_tx, own_logs) = transaction([primary_transfer(SERVERS[0]), plain_split()]);
    for duplicate in [false, true] {
        let error = broadcast_unsponsored(
            &own_tx,
            &shared_split_request(recipient),
            (id, realm),
            Some(Settlement {
                sender: PAYER,
                logs: &shared_logs,
                duplicate,
            }),
        )
        .await
        .expect_err("a plain split shared with another challenge must not count");
        assert_eq!(
            error.message, "Payment verification failed: memo is not bound to this challenge.",
            "duplicate: {duplicate}"
        );
        assert_eq!(
            error.code,
            Some(crate::protocol::traits::ErrorCode::CredentialReplayed),
            "duplicate: {duplicate}"
        );
    }

    let own_hash = broadcast_unsponsored(
        &own_tx,
        &shared_split_request(recipient),
        (id, realm),
        Some(Settlement {
            sender: PAYER,
            logs: &own_logs,
            duplicate: false,
        }),
    )
    .await
    .expect("a plain split counts when no other challenge is paid");
    assert_eq!(own_hash, keccak256(&own_tx));

    let (other_id, other_realm, other_recipient) = SERVERS[1];
    let (zero_tx, zero_logs) = transaction([
        primary_transfer(SERVERS[0]),
        transfer(
            other_recipient,
            0,
            Some(attribution::encode(other_id, other_realm, None)),
        ),
        plain_split(),
    ]);
    let zero_hash = broadcast_unsponsored(
        &zero_tx,
        &shared_split_request(recipient),
        (id, realm),
        Some(Settlement {
            sender: PAYER,
            logs: &zero_logs,
            duplicate: false,
        }),
    )
    .await
    .expect("a transfer of zero pays no other challenge");
    assert_eq!(zero_hash, keccak256(&zero_tx));
}

/// One unsponsored transaction pays two challenges whose splits carry the
/// same recipient and amount, each split attributed to its own challenge,
/// the second challenge's first. Each server matches the split bound to its
/// challenge, whatever the order, and accepts the transaction; so does the
/// first one when a transfer of the split's amount with a memo outside MPP
/// comes before its split.
#[tokio::test]
async fn test_unsponsored_transaction_matches_split_bound_to_its_challenge() {
    let bound_split = |(id, realm, _): (&str, &str, Address)| {
        transfer(
            SPLIT_RECIPIENT,
            SPLIT_AMOUNT,
            Some(attribution::encode(id, realm, None)),
        )
    };
    let (attributed_tx, attributed_logs) = transaction([
        primary_transfer(SERVERS[0]),
        primary_transfer(SERVERS[1]),
        bound_split(SERVERS[1]),
        bound_split(SERVERS[0]),
    ]);
    // The first server's send lands; the second finds the node already
    // holding the transaction and recovers its receipt.
    for (server, duplicate) in [(SERVERS[0], false), (SERVERS[1], true)] {
        let (id, realm, recipient) = server;
        let hash = broadcast_unsponsored(
            &attributed_tx,
            &shared_split_request(recipient),
            (id, realm),
            Some(Settlement {
                sender: PAYER,
                logs: &attributed_logs,
                duplicate,
            }),
        )
        .await
        .unwrap_or_else(|error| panic!("{id}: {}", error.message));
        assert_eq!(hash, keccak256(&attributed_tx), "{id}");
    }

    let (id, realm, recipient) = SERVERS[0];
    let (memo_tx, memo_logs) = transaction([
        primary_transfer(SERVERS[0]),
        primary_transfer(SERVERS[1]),
        transfer(SPLIT_RECIPIENT, SPLIT_AMOUNT, Some([0x11; 32])),
        bound_split(SERVERS[0]),
    ]);
    let hash = broadcast_unsponsored(
        &memo_tx,
        &shared_split_request(recipient),
        (id, realm),
        Some(Settlement {
            sender: PAYER,
            logs: &memo_logs,
            duplicate: false,
        }),
    )
    .await
    .unwrap_or_else(|error| panic!("{}", error.message));
    assert_eq!(hash, keccak256(&memo_tx));
}
