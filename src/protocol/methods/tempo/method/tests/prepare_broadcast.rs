//! `with_prepare_broadcast` and `with_simulate_before_broadcast`, as mppx's
//! `prepareBroadcast` and `simulateBeforeBroadcast`.

use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use super::simulate::{revert, sponsored_charge_envelope};
use super::*;

type Calls = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

/// Mock node that records every request and answers by method: `eth_call`
/// succeeds unless `revert_simulations`, and `eth_sendRawTransactionSync`
/// returns a receipt for the hash of the bytes it was sent; no other
/// transaction has landed.
#[derive(Clone)]
struct Node {
    asserter: alloy::providers::mock::Asserter,
    inner: alloy::transports::mock::MockTransport,
    calls: Calls,
    revert_simulations: bool,
    receipt: serde_json::Value,
}

impl Node {
    fn requests(&self, method: &str) -> Vec<serde_json::Value> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name == method)
            .map(|(_, params)| params.clone())
            .collect()
    }
}

impl tower::Service<alloy_json_rpc::RequestPacket> for Node {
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
        if let alloy_json_rpc::RequestPacket::Single(request) = &request {
            let params: serde_json::Value = request
                .params()
                .map(|params| serde_json::from_str(params.get()).unwrap())
                .unwrap_or_default();
            match request.method() {
                "eth_call" if self.revert_simulations => {
                    self.asserter.push_failure(revert("execution reverted"))
                }
                "eth_call" => self.asserter.push_success(&serde_json::json!("0x")),
                "eth_sendRawTransactionSync" => {
                    let bytes = params[0].as_str().unwrap().parse::<Bytes>().unwrap();
                    let hash = keccak256(&bytes);
                    let mut receipt = self.receipt.clone();
                    receipt["transactionHash"] = serde_json::json!(hash);
                    receipt["logs"][0]["transactionHash"] = serde_json::json!(hash);
                    self.asserter.push_success(&receipt);
                }
                // A failed simulation checks whether the transaction landed.
                "eth_getTransactionReceipt" => self.asserter.push_success(&serde_json::Value::Null),
                method => panic!("unexpected request {method}"),
            }
            self.calls
                .lock()
                .unwrap()
                .push((request.method().to_owned(), params));
        }
        self.inner.call(request)
    }
}

/// A charge's credential bytes and request, with a method that broadcasts it
/// to a recording [`Node`] whose receipt has `status`.
fn charge(
    sponsored: bool,
    revert_simulations: bool,
    status: &str,
) -> (
    Vec<u8>,
    ChargeRequest,
    ChargeMethod<impl alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone + 'static>,
    Node,
) {
    let recipient = Address::repeat_byte(0x33);
    let memo = attribution::encode("challenge-123", "api.example.com", None);
    let (tx_bytes, request, sender, currency, amount) = if sponsored {
        let client_signer = alloy::signers::local::PrivateKeySigner::random();
        let (envelope, request) = sponsored_charge_envelope(&client_signer);
        let currency = PATH_USD.parse::<Address>().unwrap();
        (
            envelope,
            request,
            client_signer.address(),
            currency,
            U256::from(1_000_000u64),
        )
    } else {
        let currency = Address::repeat_byte(0x20);
        let amount = U256::from(100u64);
        let call = tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(currency),
            value: U256::ZERO,
            input: make_transfer_with_memo_input(recipient, amount, memo),
        };
        let request = ChargeRequest {
            amount: amount.to_string(),
            currency: format!("{currency:#x}"),
            recipient: Some(format!("{recipient:#x}")),
            method_details: Some(serde_json::json!({ "chainId": CHAIN_ID })),
            ..Default::default()
        };
        (
            encode_signed_tx(vec![call], MAX_FEE_PAYER_GAS_LIMIT),
            request,
            Address::repeat_byte(0x44),
            currency,
            amount,
        )
    };
    let mut log = make_transfer_with_memo_log(currency, sender, recipient, amount, memo);
    log["blockHash"] = serde_json::json!(B256::repeat_byte(0xdd));
    log["blockNumber"] = serde_json::json!("0x1");
    log["transactionIndex"] = serde_json::json!("0x0");
    log["logIndex"] = serde_json::json!("0x0");
    log["removed"] = serde_json::json!(false);
    let receipt = serde_json::json!({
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
        "status": status,
        "type": "0x76",
        "feePayer": sender,
    });
    let asserter = alloy::providers::mock::Asserter::new();
    let node = Node {
        inner: alloy::transports::mock::MockTransport::new(asserter.clone()),
        asserter,
        calls: Calls::default(),
        revert_simulations,
        receipt,
    };
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_client(alloy::rpc::client::RpcClient::new(node.clone(), true));
    let method = ChargeMethod::new(provider)
        .with_memory_store()
        .with_fee_payer(alloy::signers::local::PrivateKeySigner::random())
        .with_fee_payer_fee_token(PATH_USD.parse().unwrap());
    method.cached_chain_id.set(CHAIN_ID).unwrap();
    (tx_bytes, request, method, node)
}

async fn broadcast<P>(
    method: &ChargeMethod<P>,
    tx_bytes: &[u8],
    request: &ChargeRequest,
) -> Result<B256, VerificationError>
where
    P: alloy::providers::Provider<tempo_alloy::TempoNetwork> + Clone + Send + Sync + 'static,
{
    method
        .broadcast_transaction(
            &alloy::hex::encode_prefixed(tx_bytes),
            request,
            None,
            CHAIN_ID,
            "challenge-123",
            "api.example.com",
            None,
            None,
        )
        .await
}

/// `prepare_broadcast` receives exactly the bytes that are then broadcast,
/// the co-signed transaction when sponsored. `simulate_before_broadcast(false)`
/// skips the simulation of a payer-funded transaction only: the fee payer
/// pays gas for a sponsored revert, so that one always simulates.
#[tokio::test]
async fn test_prepare_broadcast_receives_the_exact_broadcast_bytes() {
    for (sponsored, simulate) in [(true, true), (true, false), (false, true), (false, false)] {
        let label = format!("sponsored: {sponsored}, simulate: {simulate}");
        let (tx_bytes, request, method, node) = charge(sponsored, false, "0x1");
        let prepared = Arc::new(Mutex::new(Vec::<Bytes>::new()));
        let recorded = Arc::clone(&prepared);
        let method = method
            .with_simulate_before_broadcast(simulate)
            .unwrap()
            .with_prepare_broadcast(move |bytes| {
                recorded.lock().unwrap().push(bytes);
                async { Ok(()) }
            })
            .unwrap();

        broadcast(&method, &tx_bytes, &request)
            .await
            .unwrap_or_else(|error| panic!("{label}: {error}"));

        let prepared = prepared.lock().unwrap().clone();
        assert_eq!(prepared.len(), 1, "{label}");
        if !sponsored {
            assert_eq!(prepared[0].as_ref(), tx_bytes.as_slice(), "{label}");
        }
        let broadcasts = node.requests("eth_sendRawTransactionSync");
        assert_eq!(broadcasts.len(), 1, "{label}");
        assert_eq!(
            broadcasts[0][0],
            serde_json::json!(alloy::hex::encode_prefixed(&prepared[0])),
            "{label}"
        );
        let simulations = node.requests("eth_call").len();
        assert_eq!(simulations > 0, simulate || sponsored, "{label}");
    }
}

/// A failed preparation stops the payment before anything is broadcast.
#[tokio::test]
async fn test_prepare_broadcast_failure_prevents_broadcast() {
    for sponsored in [true, false] {
        let (tx_bytes, request, method, node) = charge(sponsored, false, "0x1");
        let method = method
            .with_prepare_broadcast(|_| async {
                Err(VerificationError::internal("fence write failed"))
            })
            .unwrap();

        let error = broadcast(&method, &tx_bytes, &request)
            .await
            .expect_err("a failed preparation fails the payment");

        assert_eq!(
            error.message, "fence write failed",
            "sponsored: {sponsored}"
        );
        assert!(
            node.requests("eth_sendRawTransactionSync").is_empty(),
            "sponsored: {sponsored}"
        );
    }
}

/// A failed final simulation is reported only once preparation settled, so a
/// caller cleaning up on failure never races it.
#[tokio::test]
async fn test_failed_simulation_waits_for_prepare_broadcast() {
    let (tx_bytes, request, method, node) = charge(false, true, "0x1");
    let settled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&settled);
    let method = method
        .with_prepare_broadcast(move |_| {
            let flag = Arc::clone(&flag);
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                flag.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .unwrap();

    let error = broadcast(&method, &tx_bytes, &request)
        .await
        .expect_err("the simulation reverts");

    assert!(
        error.message.contains("Pre-broadcast simulation failed"),
        "{error}"
    );
    assert!(settled.load(Ordering::SeqCst), "preparation settled first");
    assert!(node.requests("eth_sendRawTransactionSync").is_empty());
}

/// Standalone validation always simulates a payer-funded transaction; only
/// validation for a broadcast skips it with `simulate_before_broadcast(false)`.
#[tokio::test]
async fn test_standalone_validation_simulates_without_simulate_before_broadcast() {
    let (tx_bytes, request, method, node) = charge(false, false, "0x1");
    let method = method.with_simulate_before_broadcast(false).unwrap();
    let credential = PaymentCredential::new(
        PaymentChallenge::new(
            "challenge-123",
            "api.example.com",
            "tempo",
            "charge",
            Base64UrlJson::from_typed(&request).unwrap(),
        )
        .to_echo(),
        crate::protocol::core::PaymentPayload::transaction(alloy::hex::encode_prefixed(&tx_bytes)),
    );

    ChargeMethodTrait::validate_for_broadcast(&method, &credential, &request)
        .await
        .unwrap();
    assert!(node.requests("eth_call").is_empty());

    ChargeMethodTrait::validate(&method, &credential, &request)
        .await
        .unwrap();
    assert_eq!(node.requests("eth_call").len(), 1);
}

/// A reverted receipt for the broadcast hash fails verification with the
/// reverted transaction as its source, as mppx's `details.revertedTransaction`.
#[tokio::test]
async fn test_reverted_receipt_reports_the_reverted_transaction() {
    let (tx_bytes, request, method, node) = charge(false, false, "0x0");
    let method = method.with_simulate_before_broadcast(false).unwrap();

    let error = broadcast(&method, &tx_bytes, &request)
        .await
        .expect_err("a reverted receipt never settles");

    assert!(node.requests("eth_call").is_empty());
    assert_eq!(
        error.code,
        Some(crate::protocol::traits::ErrorCode::TransactionFailed)
    );
    assert_eq!(error.message, "transaction reverted");
    let reverted = std::error::Error::source(&error)
        .and_then(|source| source.downcast_ref::<RevertedTransactionError>())
        .expect("the reverted transaction is the source");
    assert_eq!(reverted.reverted_transaction, keccak256(&tx_bytes));
}

/// A relay broadcasts Credentials itself, so it refuses the local broadcast
/// options, as mppx does.
#[test]
fn test_broadcast_options_are_refused_with_a_relay() {
    let provider =
        alloy::providers::ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
            .connect_mocked_client(alloy::providers::mock::Asserter::new());
    let relay = || crate::protocol::methods::tempo::RelayConfig::new("test-api-key");
    let refused =
        "prepare_broadcast and simulate_before_broadcast(false) are not supported with relay(...)";

    let errors = [
        ChargeMethod::new(provider.clone())
            .with_memory_store()
            .with_prepare_broadcast(|_| async { Ok(()) })
            .unwrap()
            .with_relay(relay())
            .err(),
        ChargeMethod::new(provider.clone())
            .with_memory_store()
            .with_simulate_before_broadcast(false)
            .unwrap()
            .with_relay(relay())
            .err(),
        ChargeMethod::new(provider.clone())
            .with_memory_store()
            .with_relay(relay())
            .unwrap()
            .with_prepare_broadcast(|_| async { Ok(()) })
            .err(),
        ChargeMethod::new(provider.clone())
            .with_memory_store()
            .with_relay(relay())
            .unwrap()
            .with_simulate_before_broadcast(false)
            .err(),
    ];
    for error in errors {
        let error = error.expect("refused with a relay");
        assert!(error.to_string().contains(refused), "{error}");
    }
    assert!(ChargeMethod::new(provider)
        .with_memory_store()
        .with_relay(relay())
        .unwrap()
        .with_simulate_before_broadcast(true)
        .is_ok());
}
