use super::*;
use crate::protocol::methods::tempo::session_method::close::{
    machine_session_close_calls, validate_close_amount,
};
use crate::protocol::methods::tempo::voucher;

struct AsyncOnlyCloseSigner(alloy::signers::local::PrivateKeySigner);

#[async_trait::async_trait]
impl alloy::signers::Signer for AsyncOnlyCloseSigner {
    async fn sign_hash(&self, hash: &B256) -> alloy::signers::Result<alloy::primitives::Signature> {
        use alloy::signers::SignerSync;

        tokio::task::yield_now().await;
        self.0.sign_hash_sync(hash)
    }

    fn address(&self) -> Address {
        alloy::signers::Signer::address(&self.0)
    }

    fn chain_id(&self) -> Option<u64> {
        alloy::signers::Signer::chain_id(&self.0)
    }

    fn set_chain_id(&mut self, chain_id: Option<u64>) {
        alloy::signers::Signer::set_chain_id(&mut self.0, chain_id);
    }
}

#[test]
fn test_close_signer_accepts_async_only_alloy_signer() {
    let signer = AsyncOnlyCloseSigner(alloy::signers::local::PrivateKeySigner::random());
    let address = alloy::signers::Signer::address(&signer);
    let method =
        test_session_method(Arc::new(InMemoryChannelStore::new())).with_close_signer(signer);

    assert_eq!(method.close_signer.as_deref().unwrap().address(), address);
}

/// A close referencing a channel with a mismatched payee must be
/// rejected to prevent cross-session channel reuse.
#[tokio::test]
async fn test_close_rejects_channel_with_wrong_payee() {
    let store = Arc::new(InMemoryChannelStore::new());
    let channel_id = format!("0x{}", "ab".repeat(32));

    let mut state = test_channel_state(&channel_id);
    state.highest_voucher_amount = 500;
    state.deposit = 100_000;
    store.insert(&channel_id, state);

    let method = test_session_method(store);

    let (request, credential) = build_session_credential(
        Some("0x9999999999999999999999999999999999999999"), // wrong payee
        "0x3333333333333333333333333333333333333333",
        SessionCredentialPayload::Close {
            channel_id,
            descriptor: None,
            settlement_route: None,
            cumulative_amount: "1000".to_string(),
            signature: format!("0x{}", "aa".repeat(65)),
            close_signature: None,
        },
    );

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::CredentialMismatch));
    assert!(
        err.message.contains("payee"),
        "expected payee mismatch error, got: {}",
        err.message
    );
}

/// Stores an open channel, queues its on-chain `getChannel` state on the
/// mocked provider and returns a valid close credential for it.
async fn close_setup(
    store: &InMemoryChannelStore,
    asserter: &alloy::providers::mock::Asserter,
) -> (
    String,
    crate::protocol::intents::SessionRequest,
    crate::protocol::core::PaymentCredential,
) {
    close_setup_with(store, asserter, 500, 0, 1_000).await
}

/// Like [`close_setup`], for a channel that spent `spent`, has `settled`
/// settled on-chain and is closed with a voucher for `close_amount`.
async fn close_setup_with(
    store: &InMemoryChannelStore,
    asserter: &alloy::providers::mock::Asserter,
    spent: u128,
    settled: u128,
    close_amount: u128,
) -> (
    String,
    crate::protocol::intents::SessionRequest,
    crate::protocol::core::PaymentCredential,
) {
    close_setup_token(
        store,
        asserter,
        spent,
        settled,
        close_amount,
        "0x3333333333333333333333333333333333333333",
    )
    .await
}

async fn close_setup_token(
    store: &InMemoryChannelStore,
    asserter: &alloy::providers::mock::Asserter,
    spent: u128,
    settled: u128,
    close_amount: u128,
    token: &str,
) -> (
    String,
    crate::protocol::intents::SessionRequest,
    crate::protocol::core::PaymentCredential,
) {
    use alloy::sol_types::SolValue;

    let signer = alloy::signers::local::PrivateKeySigner::random();
    let channel_id = format!("0x{}", "ab".repeat(32));
    let mut state = test_channel_state(&channel_id);
    state.token = token.parse().unwrap();
    state.authorized_signer = signer.address();
    state.highest_voucher_amount = 1_000;
    state.spent = spent;
    state.settled_on_chain = settled;
    store.insert(&channel_id, state.clone());

    asserter.push_success(&Bytes::from(
        (
            false,
            0u64,
            state.payer,
            state.payee,
            state.token,
            state.authorized_signer,
            state.deposit,
            settled,
        )
            .abi_encode_params(),
    ));

    let signature = voucher::sign_voucher(
        &signer,
        channel_id.parse().unwrap(),
        close_amount,
        state.escrow_contract,
        state.chain_id,
    )
    .await
    .unwrap();
    let (request, credential) = build_session_credential(
        Some("0x2222222222222222222222222222222222222222"),
        token,
        SessionCredentialPayload::Close {
            channel_id: channel_id.clone(),
            descriptor: None,
            settlement_route: None,
            cumulative_amount: close_amount.to_string(),
            signature: alloy::hex::encode_prefixed(signature),
            close_signature: None,
        },
    );
    (channel_id, request, credential)
}

/// Without a close signer nothing can be settled on-chain, so a close must
/// not report success or finalize the channel in the store.
#[tokio::test]
async fn test_close_without_close_signer_is_rejected() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store, &asserter).await;
    let method = mocked_session_method(store.clone(), asserter);

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("close signer"),
        "expected missing close signer error, got: {}",
        err.message
    );

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

/// Queues the RPC responses for a close transaction that is mined with the
/// given receipt status, and returns its hash.
fn push_close_transaction(asserter: &alloy::providers::mock::Asserter, success: bool) -> B256 {
    use alloy::primitives::U128;

    let tx_hash = B256::repeat_byte(0xcc);
    let receipt = serde_json::json!({
        "transactionHash": tx_hash,
        "transactionIndex": "0x0",
        "blockHash": B256::repeat_byte(0xdd),
        "blockNumber": "0x1",
        "from": Address::repeat_byte(0x22),
        "to": Address::repeat_byte(0x55),
        "cumulativeGasUsed": "0x5208",
        "gasUsed": "0x5208",
        "effectiveGasPrice": "0x1",
        "contractAddress": null,
        "logs": [],
        "logsBloom": alloy::primitives::Bloom::ZERO,
        "status": if success { "0x1" } else { "0x0" },
        "type": "0x76",
        "feePayer": Address::repeat_byte(0x22),
    });
    asserter.push_success(&U128::from(1)); // eth_gasPrice
    asserter.push_success(&tx_hash); // eth_sendRawTransaction
    asserter.push_success(&receipt); // receipt lookup when registering the watcher
    asserter.push_success(&receipt); // receipt fetch
    tx_hash
}

#[tokio::test]
async fn test_close_finalizes_after_successful_transaction() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store, &asserter).await;
    let tx_hash = push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let receipt = method.verify_session(&credential, &request).await.unwrap();
    assert_eq!(
        receipt_json(&receipt),
        serde_json::json!({
            "method": "tempo",
            "intent": "session",
            "status": "success",
            "timestamp": receipt.timestamp,
            "reference": channel_id,
            "challengeId": "test-id",
            "channelId": channel_id,
            "acceptedCumulative": "1000",
            "spent": "500",
            "units": 0,
            "txHash": tx_hash.to_string(),
        })
    );

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(stored.finalized);
    assert!(!stored.closing);
}

/// A channel nothing was spent or settled on can be closed at zero, which
/// refunds the whole deposit to the payer.
#[tokio::test]
async fn test_close_at_zero_closes_untouched_channel() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup_with(&store, &asserter, 0, 0, 0).await;
    let tx_hash = push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let receipt = method.verify_session(&credential, &request).await.unwrap();
    let receipt = receipt_json(&receipt);
    assert_eq!(receipt["spent"], "0");
    assert_eq!(receipt["txHash"], tx_hash.to_string());
    assert!(asserter.read_q().is_empty(), "close was not submitted");

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(stored.finalized);
    assert!(!stored.closing);
}

/// GHSA-mv9j-8jvg-j8mr: a voucher that was already settled is public
/// on-chain, so presenting it again must not close the channel.
#[tokio::test]
async fn test_close_at_settled_amount_is_rejected() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) =
        close_setup_with(&store, &asserter, 1_000, 1_000, 1_000).await;
    push_close_transaction(&asserter, true);
    let queued = asserter.read_q().len();
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.message,
        "close voucher amount must be > 1000 (on-chain settled)"
    );

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
    // Only the on-chain channel read reached the provider.
    assert_eq!(asserter.read_q().len(), queued - 1);
}

/// VER-913: a close voucher signed by anyone other than the channel's
/// signer must be rejected before its amount is checked, so the error does
/// not disclose how much the channel has spent.
#[tokio::test]
async fn test_close_with_invalid_signature_does_not_disclose_spent() {
    use alloy::sol_types::SolValue;

    let store = Arc::new(InMemoryChannelStore::new());
    let channel_id = format!("0x{}", "ab".repeat(32));
    let mut state = test_channel_state(&channel_id);
    state.authorized_signer = alloy::signers::local::PrivateKeySigner::random().address();
    state.highest_voucher_amount = 987_654;
    state.spent = 123_456;
    store.insert(&channel_id, state.clone());

    let attacker = alloy::signers::local::PrivateKeySigner::random();
    let close_amount = 1u128;
    let signature = voucher::sign_voucher(
        &attacker,
        channel_id.parse().unwrap(),
        close_amount,
        state.escrow_contract,
        state.chain_id,
    )
    .await
    .unwrap();
    for signature in [
        alloy::hex::encode_prefixed(signature),
        format!("0x{}", "aa".repeat(65)),
    ] {
        let (request, credential) = build_session_credential(
            Some("0x2222222222222222222222222222222222222222"),
            "0x3333333333333333333333333333333333333333",
            SessionCredentialPayload::Close {
                channel_id: channel_id.clone(),
                descriptor: None,
                settlement_route: None,
                cumulative_amount: close_amount.to_string(),
                signature,
                close_signature: None,
            },
        );
        // The on-chain channel is readable, so only the signature check
        // stands between the request and the spent check.
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&Bytes::from(
            (
                false,
                0u64,
                state.payer,
                state.payee,
                state.token,
                state.authorized_signer,
                state.deposit,
                0u128,
            )
                .abi_encode_params(),
        ));
        let method = mocked_session_method(store.clone(), asserter.clone())
            .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::InvalidSignature));
        assert_eq!(
            asserter.read_q().len(),
            1,
            "unauthenticated close read the chain"
        );
        let problem = crate::error::PaymentError::to_problem_details(&err, None);
        let problem = serde_json::to_string(&problem).unwrap();
        assert!(!problem.contains("123456"), "spent disclosed: {problem}");
        assert!(!problem.contains("987654"), "voucher disclosed: {problem}");
    }

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

/// A close voucher signed by the channel's signer is still rejected when it
/// does not cover what the channel spent.
#[tokio::test]
async fn test_close_with_valid_signature_below_spent_is_rejected() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) =
        close_setup_with(&store, &asserter, 1_500, 0, 1_000).await;
    push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.message, "close voucher amount is below spent");

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

/// Replaying a voucher that was already settled on-chain, and so is public,
/// does not reveal what the channel spent since.
#[tokio::test]
async fn test_close_with_settled_voucher_does_not_disclose_spent() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) =
        close_setup_with(&store, &asserter, 123_456, 1_000, 1_000).await;
    push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(
        err.message,
        "close voucher amount must be > 1000 (on-chain settled)"
    );
    let problem = crate::error::PaymentError::to_problem_details(&err, None);
    let problem = serde_json::to_string(&problem).unwrap();
    assert!(!problem.contains("123456"), "spent disclosed: {problem}");

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

/// A mined-but-reverted close leaves the channel open on-chain, so it must
/// stay open in the store too.
#[tokio::test]
async fn test_close_with_reverted_transaction_is_not_finalized() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store, &asserter).await;
    push_close_transaction(&asserter, false);
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::TransactionFailed));

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

#[tokio::test]
async fn concurrent_close_stops_before_rpc_and_cancellation_releases_the_slot() {
    // Pause an unauthenticated request on its initial read and a valid one
    // on its post-authorization read, while it holds the preparation slot.
    struct PauseReads {
        inner: InMemoryChannelStore,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl ChannelStore for PauseReads {
        fn get_channel(
            &self,
            id: &str,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<ChannelState>, VerificationError>> + Send + '_>,
        > {
            let snapshot = self.inner.get_channel_sync(id);
            Box::pin(async move {
                if matches!(
                    self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                    0 | 2
                ) {
                    std::future::pending::<()>().await;
                }
                Ok(snapshot)
            })
        }

        fn update_channel(
            &self,
            channel_id: &str,
            updater: Box<
                dyn FnOnce(Option<ChannelState>) -> Result<Option<ChannelState>, VerificationError>
                    + Send,
            >,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<ChannelState>, VerificationError>> + Send + '_>,
        > {
            self.inner.update_channel(channel_id, updater)
        }
    }

    // A settled voucher must fail before the second store read, which
    // would otherwise stall a valid close behind the replay.
    let replay_store = Arc::new(PauseReads {
        inner: InMemoryChannelStore::new(),
        reads: 1.into(),
    });
    let rpc = alloy::providers::mock::Asserter::new();
    let (_, req, settled) = close_setup_with(&replay_store.inner, &rpc, 1000, 1000, 1000).await;
    let replay_method = mocked_session_method(replay_store, rpc)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
    let mut replay = Box::pin(replay_method.verify_session(&settled, &req));
    let result = futures_util::poll!(&mut replay);
    assert!(replay_method.preparing_closes.lock().unwrap().is_empty());
    assert!(
        matches!(result, std::task::Poll::Ready(Err(e)) if e.message.contains("on-chain settled"))
    );

    let store = Arc::new(PauseReads {
        inner: InMemoryChannelStore::new(),
        reads: 0.into(),
    });
    let asserter = alloy::providers::mock::Asserter::new();
    let (_, request, credential) = close_setup(&store.inner, &asserter).await;
    let escrow_reply = asserter.read_q().front().unwrap().clone();
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
    let other = method.clone();
    let mut invalid = credential.clone();
    invalid.payload["signature"] = serde_json::json!(format!("0x{}", "aa".repeat(65)));
    let mut unauthenticated = Box::pin(other.verify_session(&invalid, &request));
    assert!(futures_util::poll!(&mut unauthenticated).is_pending());
    assert!(method.preparing_closes.lock().unwrap().is_empty());
    let mut first = Box::pin(method.verify_session(&credential, &request));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert_eq!(store.reads.load(std::sync::atomic::Ordering::SeqCst), 3);
    let err = other
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::ChannelClosed));
    assert!(asserter.read_q().is_empty());
    asserter.push(escrow_reply);
    drop(first);
    // The next attempt reaches the gas quote (no response queued).
    let err = other
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::NetworkError));
    assert_eq!(asserter.read_q().len(), 0);
}

#[tokio::test]
async fn pending_close_rejects_retries_without_rpc() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (id, request, credential) = close_setup(&store, &asserter).await;
    let state = store.get_channel_sync(&id).unwrap();
    store.insert(&id, state.mark_pending_close(1_000).unwrap());
    let queued = asserter.read_q().len();
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let error = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(error.code, Some(ErrorCode::ChannelClosed));
    assert_eq!(asserter.read_q().len(), queued);
    assert!(store.get_channel_sync(&id).unwrap().closing);
}

#[test]
fn fee_lookup_without_timers_leaves_channel_open() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (id, request, credential) = runtime.block_on(close_setup_token(
        &store,
        &asserter,
        500,
        0,
        1_000,
        crate::protocol::methods::tempo::PATH_USD,
    ));
    asserter.push_success(&alloy::primitives::U128::from(1));
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(method.verify_session(&credential, &request))
    }));
    assert!(result.is_err());
    assert!(!store.get_channel_sync(&id).unwrap().closing);
}

/// A close that fails before the transaction is mined must not leave the
/// channel stuck in `closing`.
#[tokio::test]
async fn test_close_resets_closing_when_submission_fails() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store, &asserter).await;
    // No further responses queued: the gas price lookup fails.
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.code, Some(ErrorCode::NetworkError));

    let stored = store.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
}

/// Units deducted between the close's snapshot and its `closing` update
/// must be covered by the close amount, otherwise the channel would be
/// closed on-chain for less than was spent.
#[tokio::test]
async fn test_close_rechecks_spent_under_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Store that deducts from a channel right after its first read, like
    /// a request metered while the close awaits the on-chain channel.
    struct DeductAfterRead {
        inner: InMemoryChannelStore,
        deducted: AtomicBool,
    }

    impl ChannelStore for DeductAfterRead {
        fn get_channel(
            &self,
            channel_id: &str,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<ChannelState>, VerificationError>> + Send + '_>,
        > {
            let channel_id = channel_id.to_string();
            Box::pin(async move {
                let snapshot = self.inner.get_channel(&channel_id).await?;
                if !self.deducted.swap(true, Ordering::SeqCst) {
                    deduct_from_channel(&self.inner, &channel_id, 1_000).await?;
                }
                Ok(snapshot)
            })
        }

        fn update_channel(
            &self,
            channel_id: &str,
            updater: Box<
                dyn FnOnce(Option<ChannelState>) -> Result<Option<ChannelState>, VerificationError>
                    + Send,
            >,
        ) -> std::pin::Pin<
            Box<dyn Future<Output = Result<Option<ChannelState>, VerificationError>> + Send + '_>,
        > {
            self.inner.update_channel(channel_id, updater)
        }
    }

    let store = Arc::new(DeductAfterRead {
        inner: InMemoryChannelStore::new(),
        deducted: AtomicBool::new(false),
    });
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store.inner, &asserter).await;
    // The close voucher (1_000) covers the 500 spent so far, but the channel
    // holds a higher voucher that requests can still be metered against.
    let mut state = store.inner.get_channel_sync(&channel_id).unwrap();
    state.highest_voucher_amount = 2_000;
    store.inner.insert(&channel_id, state);
    push_close_transaction(&asserter, true);
    let queued = asserter.read_q().len();
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert_eq!(err.message, "close voucher amount is below spent");

    let stored = store.inner.get_channel_sync(&channel_id).unwrap();
    assert!(!stored.finalized);
    assert!(!stored.closing);
    // The channel read and gas quote ran, but no transaction was submitted.
    assert_eq!(asserter.read_q().len(), queued - 2);
}

// ==================== validate_close_amount tests ====================
// Mirror the mppx Session.test.ts close tests:
// https://github.com/wevm/mppx/blob/c526ea6/src/tempo/server/Session.test.ts#L1105-L1315

#[test]
fn test_close_accepts_voucher_at_spent_amount() {
    // spent=500, settled=0, deposit=10_000_000
    // close at 500 (== spent) should succeed
    assert!(validate_close_amount(500, 500, 0, 10_000_000).is_ok());
}

#[test]
fn test_close_accepts_voucher_above_spent() {
    // spent=500, settled=0, deposit=10_000_000
    // close at 5_000_000 (well above spent) should succeed
    assert!(validate_close_amount(5_000_000, 500, 0, 10_000_000).is_ok());
}

#[test]
fn test_close_accepts_voucher_above_settled() {
    // spent=0, settled=1_000, deposit=10_000_000
    // close at 1_001 (above settled) should succeed
    assert!(validate_close_amount(1_001, 0, 1_000, 10_000_000).is_ok());
}

#[test]
fn test_close_rejects_voucher_below_spent() {
    // spent=500_000, settled=0, deposit=10_000_000
    // close at 100_000 (below spent) should fail
    let err = validate_close_amount(100_000, 500_000, 0, 10_000_000).unwrap_err();
    assert_eq!(err.message, "close voucher amount is below spent");
}

#[test]
fn test_close_rejects_voucher_equal_to_settled() {
    // spent=0, settled=1_000_000, deposit=10_000_000
    // close at 1_000_000 (== settled) should fail (strict >)
    let err = validate_close_amount(1_000_000, 0, 1_000_000, 10_000_000).unwrap_err();
    assert!(
        err.message
            .contains("close voucher amount must be > 1000000 (on-chain settled)"),
        "got: {}",
        err.message,
    );
}

#[test]
fn test_close_rejects_voucher_below_settled() {
    // spent=0, settled=1_000_000, deposit=10_000_000
    // close at 500_000 (below settled) should fail
    let err = validate_close_amount(500_000, 0, 1_000_000, 10_000_000).unwrap_err();
    assert!(
        err.message
            .contains("close voucher amount must be > 1000000 (on-chain settled)"),
        "got: {}",
        err.message,
    );
}

#[test]
fn test_close_rejects_voucher_exceeding_deposit() {
    // spent=0, settled=0, deposit=10_000_000
    // close at 99_999_999 (above deposit) should fail
    let err = validate_close_amount(99_999_999, 0, 0, 10_000_000).unwrap_err();
    assert!(
        err.message
            .contains("close voucher amount exceeds on-chain deposit"),
        "got: {}",
        err.message,
    );
}

#[test]
fn test_close_settled_check_takes_priority_over_spent() {
    // When both settled and spent would reject, the settled error comes first,
    // so a replayed settled voucher learns nothing about spent.
    // spent=500_000, settled=1_000_000, deposit=10_000_000
    // close at 100 (below both) should fail with the settled error
    let err = validate_close_amount(100, 500_000, 1_000_000, 10_000_000).unwrap_err();
    assert_eq!(
        err.message,
        "close voucher amount must be > 1000000 (on-chain settled)"
    );
}

#[test]
fn test_close_at_zero_spent_zero_settled() {
    // Edge case: nothing spent, nothing settled, close at 1 should succeed
    assert!(validate_close_amount(1, 0, 0, 10_000_000).is_ok());
}

#[test]
fn test_close_at_zero_accepted_for_untouched_channel() {
    // Nothing spent, nothing settled: closing at 0 refunds the deposit.
    assert!(validate_close_amount(0, 0, 0, 10_000_000).is_ok());
}

#[test]
fn test_close_at_zero_rejects_unfunded_channel() {
    // No deposit on-chain: there is nothing to refund.
    let err = validate_close_amount(0, 0, 0, 0).unwrap_err();
    assert!(
        err.message.contains("on-chain settled"),
        "got: {}",
        err.message,
    );
}

#[test]
fn test_close_at_exact_deposit() {
    // close at deposit boundary should succeed
    assert!(validate_close_amount(10_000_000, 0, 0, 10_000_000).is_ok());
}

#[test]
fn machine_session_close_is_settle_swap_close_and_requires_full_consumption() {
    use alloy::{
        primitives::{Address, B256},
        sol_types::SolCall,
    };
    use tempo_alloy::contracts::precompiles::ITIP20ChannelReserve;
    let recipient = Address::repeat_byte(0x22);
    let target = Address::repeat_byte(0x33);
    let route_salt = B256::repeat_byte(0x44);
    let salt = crate::protocol::methods::tempo::machine_token::compute_session_salt(
        recipient, target, route_salt,
    );
    let (_, adapter) =
        crate::protocol::methods::tempo::machine_token::session_addresses(42431).unwrap();
    let (token, _) =
        crate::protocol::methods::tempo::machine_token::session_addresses(42431).unwrap();
    let descriptor = crate::protocol::methods::tempo::session::ChannelDescriptor {
        payer: Address::repeat_byte(0x11).to_string(),
        payee: adapter.to_string(),
        operator: Address::repeat_byte(0x55).to_string(),
        token: token.to_string(),
        salt: salt.to_string(),
        authorized_signer: Address::repeat_byte(0x66).to_string(),
        expiring_nonce_hash: B256::repeat_byte(0x77).to_string(),
    };
    let route = crate::protocol::methods::tempo::session::SettlementRoute {
        adapter: adapter.to_string(),
        recipient: recipient.to_string(),
        target_token: target.to_string(),
        route_salt: route_salt.to_string(),
    };
    let calls = machine_session_close_calls(
        42431,
        Address::repeat_byte(0x88),
        &descriptor,
        &route,
        100,
        100,
        0,
        &[1; 64],
    )
    .unwrap();
    assert_eq!(
        &calls[0].input[..4],
        &ITIP20ChannelReserve::settleCall::SELECTOR
    );
    assert_eq!(calls[1].to, alloy::primitives::TxKind::Call(adapter));
    assert_eq!(
        &calls[2].input[..4],
        &ITIP20ChannelReserve::closeCall::SELECTOR
    );
    assert!(machine_session_close_calls(
        42431,
        Address::repeat_byte(0x88),
        &descriptor,
        &route,
        99,
        100,
        0,
        &[1; 64],
    )
    .unwrap_err()
    .message
    .contains("nonzero refund"));
    let already_settled = machine_session_close_calls(
        42431,
        Address::repeat_byte(0x88),
        &descriptor,
        &route,
        100,
        100,
        100,
        &[1; 64],
    )
    .unwrap();
    assert_eq!(already_settled.len(), 1);
    assert_eq!(
        &already_settled[0].input[..4],
        &ITIP20ChannelReserve::closeCall::SELECTOR
    );
}

#[tokio::test]
async fn test_ambiguous_close_never_resumes_metering() {
    use alloy::primitives::U128;
    for broadcast_acknowledged in [false, true] {
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        let (channel_id, request, credential) = close_setup(&store, &asserter).await;
        let mut state = store.get_channel_sync(&channel_id).unwrap();
        state.highest_voucher_amount = 2_000;
        store.insert(&channel_id, state);
        asserter.push_success(&U128::from(1));
        if broadcast_acknowledged {
            asserter.push_success(&B256::repeat_byte(0xcc));
        }
        let method = mocked_session_method(store.clone(), asserter)
            .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::NetworkError));
        assert!(err.message.contains("outcome unknown (tx: 0x"));
        assert!(!err.retryable);
        let state = store.get_channel_sync(&channel_id).unwrap();
        assert!(state.closing && !state.finalized);
        let evidence = state.pending_close.as_ref().unwrap();
        assert!(err.message.contains(&evidence.transaction_hash.to_string()));
        assert_eq!(evidence.cumulative_amount, 1000);
        assert_eq!(evidence.nonce, 0);
        // The safety guard survives persistence/reload and blocks H-C service.
        let restored: ChannelState =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        store.insert(&channel_id, restored);
        assert_eq!(
            deduct_from_channel(&*store, &channel_id, 1)
                .await
                .unwrap_err()
                .code,
            Some(ErrorCode::ChannelClosed)
        );
    }
}

#[tokio::test]
async fn test_reconcile_pending_close_after_restart() {
    for outcome in [None, Some(false), Some(true)] {
        let store = Arc::new(InMemoryChannelStore::new());
        let channel_id = B256::repeat_byte(0xab).to_string();
        let hash = B256::repeat_byte(0xcc);
        let mut state = test_channel_state(&channel_id);
        state.closing = true;
        state.pending_close = Some(super::super::PendingClose {
            transaction_hash: hash,
            nonce: 7,
            cumulative_amount: 1000,
            signature: vec![1; 65],
            valid_before: None,
        });
        let state: ChannelState =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        store.insert(&channel_id, state);
        let asserter = alloy::providers::mock::Asserter::new();
        if let Some(success) = outcome {
            asserter.push_success(&serde_json::json!({
                "transactionHash": hash, "transactionIndex": "0x0", "blockHash": B256::repeat_byte(0xdd),
                "blockNumber": "0x1", "from": Address::repeat_byte(0x22), "to": TEST_ESCROW,
                "cumulativeGasUsed": "0x5208", "gasUsed": "0x5208", "effectiveGasPrice": "0x1",
                "contractAddress": null, "logs": [], "logsBloom": alloy::primitives::Bloom::ZERO,
                "status": if success { "0x1" } else { "0x0" }, "type": "0x76",
                "feePayer": Address::repeat_byte(0x22),
            }));
        } else {
            asserter.push_success(&serde_json::Value::Null);
        }
        let method = mocked_session_method(store.clone(), asserter);
        let state = method
            .reconcile_pending_close(&channel_id.to_uppercase())
            .await
            .unwrap();
        assert_eq!(state.finalized, outcome == Some(true));
        assert_eq!(state.closing, outcome.is_none());
        assert_eq!(state.pending_close.is_some(), outcome.is_none());
    }
}

#[tokio::test]
async fn test_submission_rejection_classification() {
    for (code, message, remains_closing) in [
        (-32602, "invalid params", false),
        (-32000, "nonce too low", true),
        (-32000, "already known", true),
        (-32000, "insufficient funds", true),
    ] {
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        let (channel_id, request, credential) = close_setup(&store, &asserter).await;
        asserter.push_success(&alloy::primitives::U128::from(1));
        asserter.push_failure(
            serde_json::from_value(serde_json::json!({ "code": code, "message": message }))
                .unwrap(),
        );
        let method = mocked_session_method(store.clone(), asserter)
            .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
        let error = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        let state = store.get_channel_sync(&channel_id).unwrap();
        assert_eq!(state.closing, remains_closing);
        assert_eq!(state.pending_close.is_some(), remains_closing);
        assert_eq!(error.retryable, !remains_closing);
    }
}

#[test]
fn test_close_transaction_uses_expiring_nonce() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (nonce, nonce_key, valid_before) = super::super::close::close_transaction_nonce_fields();
    assert_eq!(nonce, 0);
    assert_eq!(
        nonce_key,
        tempo_alloy::primitives::transaction::TEMPO_EXPIRING_NONCE_KEY
    );
    let valid_before = valid_before.unwrap().get();
    assert!(valid_before > now && valid_before <= now + 26);
}

/// A `latest` block response with the given number and timestamp.
fn mock_block(number: u64, timestamp: u64) -> serde_json::Value {
    let header = tempo_alloy::rpc::TempoHeaderResponse {
        inner: alloy::rpc::types::Header {
            hash: B256::repeat_byte(0xee),
            inner: tempo_alloy::primitives::TempoHeader {
                inner: alloy::consensus::Header {
                    number,
                    timestamp,
                    ..Default::default()
                },
                ..Default::default()
            },
            total_difficulty: None,
            size: None,
        },
        timestamp_millis: timestamp * 1000,
    };
    let block: alloy::rpc::types::Block<serde_json::Value, _> =
        alloy::rpc::types::Block::empty(header);
    serde_json::to_value(block).unwrap()
}

/// An `eth_call` response for the escrow's `getChannel`.
fn mock_on_chain_channel(state: &ChannelState, finalized: bool) -> Bytes {
    use alloy::sol_types::SolValue;

    Bytes::from(
        (
            finalized,
            0u64,
            state.payer,
            state.payee,
            state.token,
            state.authorized_signer,
            state.deposit,
            if finalized { 1000u128 } else { 0 },
        )
            .abi_encode_params(),
    )
}

/// What the RPC reports once the host clock is past an expiring close's
/// `valid_before` and its first receipt lookup returned null.
enum ExpiredCloseRpc {
    /// The chain's latest block is not yet past `valid_before`.
    ChainBehind,
    /// The chain moved past it and a second lookup finds a receipt.
    ReceiptOnRecheck,
    /// Still no receipt; the escrow reports the channel finalized or not.
    NoReceipt { finalized: bool },
}

/// An expiring close missing from the RPC is released only once the chain's
/// own time is past its `valid_before`, the receipt is still missing on a
/// second look, and the escrow at that block shows the channel open. A close
/// that landed after all finalizes the channel instead.
#[tokio::test]
async fn test_reconcile_expired_pending_close_checks_chain() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_before = now - 120;
    let hash = B256::repeat_byte(0xcc);
    for (rpc, closing, finalized) in [
        (ExpiredCloseRpc::ChainBehind, true, false),
        (ExpiredCloseRpc::ReceiptOnRecheck, false, true),
        (ExpiredCloseRpc::NoReceipt { finalized: true }, false, true),
        (
            ExpiredCloseRpc::NoReceipt { finalized: false },
            false,
            false,
        ),
    ] {
        let store = Arc::new(InMemoryChannelStore::new());
        let channel_id = B256::repeat_byte(0xab).to_string();
        let mut state = test_channel_state(&channel_id);
        state.closing = true;
        state.pending_close = Some(super::super::PendingClose {
            transaction_hash: hash,
            nonce: 0,
            cumulative_amount: 1000,
            signature: vec![1; 65],
            valid_before: Some(valid_before),
        });
        store.insert(&channel_id, state.clone());
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&serde_json::Value::Null);
        match rpc {
            ExpiredCloseRpc::ChainBehind => {
                asserter.push_success(&mock_block(9, valid_before));
            }
            ExpiredCloseRpc::ReceiptOnRecheck => {
                asserter.push_success(&mock_block(9, valid_before + 1));
                asserter.push_success(&serde_json::json!({
                    "transactionHash": hash, "transactionIndex": "0x0", "blockHash": B256::repeat_byte(0xdd),
                    "blockNumber": "0x8", "from": Address::repeat_byte(0x22), "to": TEST_ESCROW,
                    "cumulativeGasUsed": "0x5208", "gasUsed": "0x5208", "effectiveGasPrice": "0x1",
                    "contractAddress": null, "logs": [], "logsBloom": alloy::primitives::Bloom::ZERO,
                    "status": "0x1", "type": "0x76", "feePayer": Address::repeat_byte(0x22),
                }));
            }
            ExpiredCloseRpc::NoReceipt { finalized } => {
                asserter.push_success(&mock_block(9, valid_before + 1));
                asserter.push_success(&serde_json::Value::Null);
                asserter.push_success(&mock_on_chain_channel(&state, finalized));
            }
        }
        let method = mocked_session_method(store.clone(), asserter.clone());
        let state = method.reconcile_pending_close(&channel_id).await.unwrap();
        assert_eq!(state.closing, closing);
        assert_eq!(state.pending_close.is_some(), closing);
        assert_eq!(state.finalized, finalized);
        assert!(
            asserter.read_q().is_empty(),
            "every mocked RPC call was used"
        );
    }
}

/// An expiring close still inside its window, by the host clock, stays
/// pending without asking the chain for its time.
#[tokio::test]
async fn test_reconcile_keeps_unexpired_pending_close() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let store = Arc::new(InMemoryChannelStore::new());
    let channel_id = B256::repeat_byte(0xab).to_string();
    let mut state = test_channel_state(&channel_id);
    state.closing = true;
    state.pending_close = Some(super::super::PendingClose {
        transaction_hash: B256::repeat_byte(0xcc),
        nonce: 0,
        cumulative_amount: 1000,
        signature: vec![1; 65],
        valid_before: Some(now + 25),
    });
    store.insert(&channel_id, state);
    let asserter = alloy::providers::mock::Asserter::new();
    asserter.push_success(&serde_json::Value::Null);
    let method = mocked_session_method(store.clone(), asserter);
    let state = method.reconcile_pending_close(&channel_id).await.unwrap();
    assert!(state.closing && state.pending_close.is_some() && !state.finalized);
}

/// An expired close on a TIP-1034 channel is checked against the precompile's
/// descriptor-free `getChannelState` at a block past `valid_before`: it is released
/// only while the channel is still funded with no close request, as in mppx's
/// `reconcileExpiredPendingClose`. A deleted (unfunded) or close-requested channel
/// stays blocked.
#[tokio::test]
async fn test_reconcile_expired_precompile_close_checks_channel_state() {
    use alloy::sol_types::SolValue;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_before = now - 120;
    for (deposit, close_requested_at, released) in
        [(1000u128, 0u32, true), (0, 0, false), (1000, 7, false)]
    {
        let store = Arc::new(InMemoryChannelStore::new());
        let channel_id = B256::repeat_byte(0xab).to_string();
        let mut state = test_channel_state(&channel_id);
        state.escrow_contract = tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        state.closing = true;
        state.pending_close = Some(super::super::PendingClose {
            transaction_hash: B256::repeat_byte(0xcc),
            nonce: 0,
            cumulative_amount: 1000,
            signature: vec![1; 65],
            valid_before: Some(valid_before),
        });
        store.insert(&channel_id, state);
        let asserter = alloy::providers::mock::Asserter::new();
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&mock_block(9, valid_before + 1));
        asserter.push_success(&serde_json::Value::Null);
        asserter.push_success(&Bytes::from(
            (
                alloy::primitives::U256::ZERO,
                alloy::primitives::U256::from(deposit),
                close_requested_at,
            )
                .abi_encode(),
        ));
        let method = mocked_session_method(store.clone(), asserter.clone());
        let state = method.reconcile_pending_close(&channel_id).await.unwrap();
        assert_eq!(state.closing, !released);
        assert_eq!(state.pending_close.is_some(), !released);
        assert!(!state.finalized);
        assert!(
            asserter.read_q().is_empty(),
            "every mocked RPC call was used"
        );
    }
}

/// Injects an evidence-write failure or a replacement before late cleanup.
struct ReplacementCloseStore {
    inner: InMemoryChannelStore,
    updates: std::sync::atomic::AtomicUsize,
    fail_evidence: bool,
}

impl ChannelStore for ReplacementCloseStore {
    fn get_channel(
        &self,
        id: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<ChannelState>, VerificationError>>
                + Send
                + '_,
        >,
    > {
        self.inner.get_channel(id)
    }
    fn update_channel(
        &self,
        id: &str,
        updater: Box<
            dyn FnOnce(Option<ChannelState>) -> Result<Option<ChannelState>, VerificationError>
                + Send,
        >,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<ChannelState>, VerificationError>>
                + Send
                + '_,
        >,
    > {
        let update = self
            .updates
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_evidence && update == 1 {
            return Box::pin(async {
                Err(VerificationError::network_error("evidence write failed"))
            });
        }
        if !self.fail_evidence && update == 2 {
            let state = self.inner.get_channel_sync(id).unwrap();
            let mut replacement = state.pending_close.clone().unwrap();
            replacement.transaction_hash = B256::repeat_byte(0xbb);
            let mut state = state
                .clear_pending_close()
                .mark_pending_close(1_000)
                .unwrap();
            state.pending_close = Some(replacement);
            self.inner.insert(id, state);
        }
        self.inner.update_channel(id, updater)
    }
}

#[tokio::test]
async fn test_late_close_receipt_preserves_replacement_attempt() {
    for succeeded in [false, true] {
        let store = Arc::new(ReplacementCloseStore {
            inner: InMemoryChannelStore::new(),
            updates: std::sync::atomic::AtomicUsize::new(0),
            fail_evidence: false,
        });
        let asserter = alloy::providers::mock::Asserter::new();
        let (channel_id, request, credential) = close_setup(&store.inner, &asserter).await;
        push_close_transaction(&asserter, succeeded);
        let method = mocked_session_method(store.clone(), asserter)
            .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
        let result = method.verify_session(&credential, &request).await;
        assert_eq!(result.is_ok(), succeeded);
        let stored = store.inner.get_channel_sync(&channel_id).unwrap();
        assert!(stored.closing);
        assert!(!stored.finalized);
        assert_eq!(
            stored.pending_close.as_ref().unwrap().transaction_hash,
            B256::repeat_byte(0xbb)
        );
        assert_eq!(
            stored.deduct(1).unwrap_err().code,
            Some(ErrorCode::ChannelClosed)
        );
    }
}

#[tokio::test]
async fn test_failed_close_evidence_write_releases_unbroadcast_attempt() {
    let store = Arc::new(ReplacementCloseStore {
        inner: InMemoryChannelStore::new(),
        updates: std::sync::atomic::AtomicUsize::new(0),
        fail_evidence: true,
    });
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, credential) = close_setup(&store.inner, &asserter).await;
    let original = store.inner.get_channel_sync(&channel_id).unwrap();
    push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
    let err = method
        .verify_session(&credential, &request)
        .await
        .unwrap_err();
    assert!(err.message.contains("evidence write failed"));
    assert_eq!(asserter.read_q().len(), 3, "no transaction was broadcast");
    let stored = store.inner.get_channel_sync(&channel_id).unwrap();
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        serde_json::to_value(&original).unwrap()
    );
    assert!(stored.clone().deduct(1).is_ok());
    assert!(stored.mark_pending_close(1_000).is_ok());
}

/// A close's `source` must name the channel's payer, and the stored channel
/// must belong to the session's chain and escrow, before the close is
/// submitted.
#[tokio::test]
async fn test_close_rejects_mismatched_channel() {
    type Mutation = fn(&mut ChannelState, &mut crate::protocol::core::PaymentCredential);
    let cases: [(Mutation, &str); 3] = [
        (
            |state, credential| {
                credential.source = Some(crate::protocol::core::PaymentCredential::evm_did(
                    state.chain_id,
                    &Address::repeat_byte(0x99).to_string(),
                ))
            },
            "channel payer",
        ),
        (|state, _| state.chain_id = 1, "chain_id"),
        (
            |state, _| state.escrow_contract = Address::repeat_byte(0x66),
            "escrow",
        ),
    ];
    for (mutate, expected) in cases {
        let store = Arc::new(InMemoryChannelStore::new());
        let asserter = alloy::providers::mock::Asserter::new();
        let (channel_id, request, mut credential) = close_setup(&store, &asserter).await;
        let mut state = store.get_channel_sync(&channel_id).unwrap();
        mutate(&mut state, &mut credential);
        store.insert(&channel_id, state);
        push_close_transaction(&asserter, true);
        let method = mocked_session_method(store.clone(), asserter)
            .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

        let err = method
            .verify_session(&credential, &request)
            .await
            .unwrap_err();
        assert_eq!(err.code, Some(ErrorCode::CredentialMismatch));
        assert!(err.message.contains(expected), "{}", err.message);
        let stored = store.get_channel_sync(&channel_id).unwrap();
        assert!(!stored.finalized);
        assert!(!stored.closing);
    }
}

#[tokio::test]
async fn test_close_accepts_source_naming_channel_payer() {
    let store = Arc::new(InMemoryChannelStore::new());
    let asserter = alloy::providers::mock::Asserter::new();
    let (channel_id, request, mut credential) = close_setup(&store, &asserter).await;
    let payer = store.get_channel_sync(&channel_id).unwrap().payer;
    credential.source = Some(crate::protocol::core::PaymentCredential::evm_did(
        42431,
        &payer.to_string(),
    ));
    push_close_transaction(&asserter, true);
    let method = mocked_session_method(store.clone(), asserter)
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());

    method.verify_session(&credential, &request).await.unwrap();
    assert!(store.get_channel_sync(&channel_id).unwrap().finalized);
}

#[test]
fn close_authorizer_rejects_post_quantum_signatures_before_t15() {
    use crate::protocol::methods::tempo::precompile_voucher::{
        precompile_close_authorization_signing_hash_with_escrow, VoucherVerifyOptions,
    };
    use crate::protocol::methods::tempo::session_method::precompile::close_authorizer;
    use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
    use tempo_alloy::primitives::crypto::post_quantum_test_utils;
    use tempo_alloy::primitives::transaction::{SignatureType, TempoSignature};

    let channel_id = B256::repeat_byte(0xab);
    let hash = precompile_close_authorization_signing_hash_with_escrow(
        channel_id,
        10,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        4217,
    )
    .unwrap();
    // SLH-DSA fails the same check, but signing with it takes over a minute in a debug build.
    let signature_type = SignatureType::MlDsa65;
    let signer = post_quantum_test_utils::address(signature_type, 1);
    let signature = post_quantum_test_utils::sign(signature_type, 1, &hash);
    assert_eq!(
        TempoSignature::Primitive(signature.clone())
            .recover_signer(&hash)
            .unwrap(),
        signer
    );
    // Neither as the voucher signer nor as the payer.
    for (voucher_signer, payer) in [
        (signer, Address::repeat_byte(0x11)),
        (Address::repeat_byte(0x11), signer),
    ] {
        assert!(close_authorizer(
            &signature.to_bytes(),
            voucher_signer,
            payer,
            &VoucherVerifyOptions::default(),
            channel_id,
            10,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            4217,
        )
        .is_none());
    }
}

#[tokio::test]
async fn machine_refund_rejected_before_fee_quote() {
    use crate::protocol::methods::tempo::session::SettlementRoute;
    let store = Arc::new(InMemoryChannelStore::new());
    let rpc = alloy::providers::mock::Asserter::new();
    let (id, request, credential) = close_setup(&store, &rpc).await;
    let mut channel = store.get_channel_sync(&id).unwrap();
    let route = SettlementRoute {
        adapter: channel.payee.to_string(),
        recipient: Address::repeat_byte(0x44).to_string(),
        target_token: Address::repeat_byte(0x55).to_string(),
        route_salt: B256::repeat_byte(0x66).to_string(),
    };
    let mut details: TempoSessionMethodDetails =
        serde_json::from_value(request.method_details.unwrap()).unwrap();
    details.machine_token_enabled = Some(true);
    details.settlement_adapter = Some(route.adapter.clone());
    details.settlement_recipient = Some(route.recipient.clone());
    details.settlement_token = Some(route.target_token.clone());
    channel.settlement_route = Some(route.clone());
    store.insert(&id, channel.clone());
    let mut payload: SessionCredentialPayload =
        serde_json::from_value(credential.payload.clone()).unwrap();
    let SessionCredentialPayload::Close {
        settlement_route, ..
    } = &mut payload
    else {
        unreachable!()
    };
    *settlement_route = Some(route);
    let method = mocked_session_method(store.clone(), rpc.clone())
        .with_close_signer(alloy::signers::local::PrivateKeySigner::random());
    // Only the escrow read is queued. Reaching the gas quote would fail with a network error.
    let err = method
        .handle_close(
            &credential,
            &payload,
            &details,
            channel.payee,
            channel.token,
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("nonzero refund"), "{err:?}");
    assert!(rpc.read_q().is_empty());
    assert!(!store.get_channel_sync(&id).unwrap().closing);
}
