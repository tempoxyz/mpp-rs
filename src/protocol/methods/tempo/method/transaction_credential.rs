//! Transaction credentials (pull mode): the server validates and broadcasts
//! the client's signed transaction.

use alloy::consensus::transaction::SignerRecoverable;
use alloy::eips::Decodable2718;
use alloy::network::ReceiptResponse;
use alloy::primitives::{keccak256, Address, Bytes, TxKind, B256};
use alloy::providers::Provider;
use tempo_alloy::primitives::transaction::Call;
use tempo_alloy::TempoNetwork;

use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::VerificationError;

use super::super::transfers::Transfer;
use super::super::{proof, TempoChargeExt};
use super::calls::{validate_fee_payer_calls, PaymentCalls};
use super::fee_payer::FeePayerPolicy;
use super::matching::{match_transfers, TransferSource};
use super::memo::{
    assert_challenge_bound_memo, assert_challenge_bound_memos, challenge_bound_memo_error,
    is_challenge_bound_memo, reject_foreign_attribution,
};
use super::receipt_logs::{
    match_receipt_transfer_logs_with_settlement, MatchedTransferLog, ReceiptSenderPolicy,
};
use super::{ensure_challenge_not_expired, ChargeMethod};

/// Check a transaction credential `source` against the recovered transaction
/// sender: `Ok` if absent or a `did:pkh:eip155` DID for `expected_chain_id`
/// naming `sender`, else `Err`.
pub(super) fn ensure_transaction_credential_source(
    source: Option<&str>,
    sender: Address,
    expected_chain_id: u64,
) -> Result<(), VerificationError> {
    let Some(source) = source else {
        return Ok(());
    };

    let invalid = || VerificationError::new("Transaction credential source is invalid.");

    let parsed = proof::parse_proof_source(source).map_err(|_| invalid())?;
    if parsed.chain_id != expected_chain_id {
        return Err(invalid());
    }
    if parsed.address != sender {
        return Err(VerificationError::new(
            "Transaction credential source does not match the transaction sender.",
        ));
    }

    Ok(())
}

/// The token the payer spent on a recognized payment route: MACH for the
/// machine-token swapper route, the input token of a DEX swap that buys the
/// payment, else the payment currency for direct transfers.
///
/// `None` when the calls are not a recognized route bound to the expected
/// transfers. This only labels a payment; it never decides whether one is valid.
pub(super) fn funding_currency(
    calls: &[Call],
    chain_id: u64,
    currency: Address,
    expected: &[Transfer],
    machine_token_enabled: bool,
) -> Option<Address> {
    if machine_token_enabled {
        if let Some(route) =
            super::super::machine_token::match_route(calls, chain_id, currency, expected)
        {
            return match route.calls[0].to {
                TxKind::Call(token) => Some(token),
                TxKind::Create => None,
            };
        }
    }
    let parsed = PaymentCalls::parse(calls).ok()?;
    validate_fee_payer_calls(&parsed, currency, expected).ok()?;
    match_transfers(
        &parsed.transfer_effects(),
        TransferSource::Calls,
        currency,
        expected,
    )
    .ok()?;
    Some(parsed.swap_input_token().unwrap_or(currency))
}

/// [`funding_currency`] of a charge's signed Tempo transaction: a 0x76
/// transaction or a sponsored 0x78 fee-payer envelope.
pub(super) fn signed_transaction_funding_currency(
    signed_tx: &str,
    charge: &ChargeRequest,
    chain_id: u64,
) -> Option<Address> {
    use super::super::fee_payer_envelope::{FeePayerEnvelope78, TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID};

    let tx_bytes = signed_tx.parse::<Bytes>().ok()?;
    let signed = if tx_bytes.first() == Some(&TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID) {
        FeePayerEnvelope78::decode_envelope(&tx_bytes)
            .ok()?
            .to_recoverable_signed()
    } else {
        tempo_alloy::primitives::AASigned::decode_2718(&mut &tx_bytes[..]).ok()?
    };
    let currency = charge.currency_address().ok()?;
    memo_plans(charge, "", "", None)
        .ok()?
        .iter()
        .find_map(|plan| {
            funding_currency(
                &signed.tx().calls,
                chain_id,
                currency,
                &plan.expected,
                charge.machine_token_enabled(),
            )
        })
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct TransactionValidationOptions<'a> {
    pub(super) require_exact_calls: bool,
    pub(super) machine_token_enabled: bool,
    pub(super) challenge_binding: Option<(&'a str, &'a str)>,
    /// The Challenge whose attribution memo is the only one the matched
    /// transfers may carry, when they need none.
    pub(super) foreign_attribution: Option<(&'a str, &'a str)>,
    /// The latest `validBefore` (Unix seconds) the transaction may carry;
    /// with it, a transaction without a `validBefore` is rejected too.
    pub(super) max_valid_before: Option<u64>,
}

/// One way a transaction's transfers pay a charge, and what ties the
/// transaction to the echoed Challenge.
#[derive(Debug, Clone)]
pub(super) struct MemoPlan<'a> {
    /// The transfers the transaction must make.
    pub(super) expected: Vec<Transfer>,
    /// The Challenge whose attribution memo the transfers must carry.
    pub(super) challenge_binding: Option<(&'a str, &'a str)>,
    /// The Challenge whose attribution memo is the only one the transfers
    /// may carry, when they need none: a transfer attributed to another
    /// Challenge could otherwise pay both.
    pub(super) foreign_attribution: Option<(&'a str, &'a str)>,
    /// The latest `validBefore` the transaction may carry.
    pub(super) max_valid_before: Option<u64>,
}

/// The ways a pull transaction can pay `charge` for a Challenge, tried in
/// order:
///
/// 1. The transfers carry the Challenge's attribution memo, as before.
///    Clients from earlier releases pay this way even when the request sets
///    `methodDetails.memo`, so they keep working.
/// 2. When the request sets `methodDetails.memo`, the primary transfer
///    carries exactly that memo (the charge spec's expected memo), as mppx
///    clients and this release's client pay. The memo is the same for every
///    Challenge issued with it, so it ties the transaction to a Challenge only
///    when the server issues a memo per Challenge; the transaction must also
///    expire by the second after the Challenge's `expires` (which clients
///    cap `validBefore` at), so it cannot outlive the Challenge it was
///    signed for. The transaction itself pays at most once, through the
///    transaction replay store.
pub(super) fn memo_plans<'a>(
    charge: &ChargeRequest,
    challenge_id: &'a str,
    realm: &'a str,
    expires: Option<&str>,
) -> Result<Vec<MemoPlan<'a>>, VerificationError> {
    let expected = super::super::transfers::get_request_transfers(charge)
        .map_err(|e| VerificationError::new(format!("Invalid charge request: {e}")))?;
    let mut attribution = expected.clone();
    let server_memo = match attribution.first_mut() {
        Some(primary) => primary.memo.take(),
        None => None,
    };
    let mut plans = vec![MemoPlan {
        expected: attribution,
        challenge_binding: Some((challenge_id, realm)),
        foreign_attribution: None,
        max_valid_before: None,
    }];
    if server_memo.is_some() {
        plans.push(MemoPlan {
            expected,
            challenge_binding: None,
            foreign_attribution: Some((challenge_id, realm)),
            max_valid_before: expires.map(valid_before_bound).transpose()?,
        });
    }
    Ok(plans)
}

/// The memos the charge request itself sets on `expected` transfers (its
/// server memo and split memos), which are never another Challenge's
/// attribution even when they carry the MPP tag.
fn requested_memos(expected: &[Transfer]) -> Vec<[u8; 32]> {
    expected
        .iter()
        .filter_map(|transfer| transfer.memo)
        .collect()
}

/// The latest `validBefore` a transaction for a Challenge that expires at
/// `expires` may carry: the second after it, as clients cap it.
fn valid_before_bound(expires: &str) -> Result<u64, VerificationError> {
    let expires_at =
        time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
            .map_err(|_| {
                VerificationError::invalid_challenge("Invalid expires timestamp in challenge")
            })?;
    Ok(u64::try_from(expires_at.unix_timestamp())
        .unwrap_or(0)
        .saturating_add(1))
}

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    /// Validate that a transaction contains all expected payment calls (supports splits).
    ///
    /// Uses order-insensitive matching with memo-specificity sorting.
    #[cfg(test)]
    pub(super) fn validate_transaction_transfers(
        &self,
        tx_bytes: &[u8],
        currency: Address,
        expected: &[Transfer],
        expected_chain_id: u64,
        require_exact_calls: bool,
    ) -> Result<(), VerificationError> {
        self.validate_transaction_transfers_with_machine_token(
            tx_bytes,
            currency,
            expected,
            expected_chain_id,
            TransactionValidationOptions {
                require_exact_calls,
                ..Default::default()
            },
        )
        .map(|_| ())
    }

    pub(super) fn validate_transaction_transfers_with_machine_token(
        &self,
        tx_bytes: &[u8],
        currency: Address,
        expected: &[Transfer],
        expected_chain_id: u64,
        options: TransactionValidationOptions<'_>,
    ) -> Result<Option<Address>, VerificationError> {
        let TransactionValidationOptions {
            require_exact_calls,
            machine_token_enabled,
            challenge_binding,
            foreign_attribution,
            max_valid_before,
        } = options;

        if currency.is_zero() {
            return Err(VerificationError::new(
                "Invalid currency: currency cannot be the zero address".to_string(),
            ));
        }

        // Skip type byte (0x76) for Tempo transactions
        let tx_data = if !tx_bytes.is_empty()
            && tx_bytes[0] == tempo_alloy::primitives::transaction::TEMPO_TX_TYPE_ID
        {
            &tx_bytes[1..]
        } else {
            tx_bytes
        };

        let signed = tempo_alloy::primitives::AASigned::rlp_decode(&mut &tx_data[..])
            .map_err(|e| VerificationError::new(format!("Failed to decode transaction: {}", e)))?;
        let tx = signed.tx();

        if tx.chain_id != expected_chain_id {
            return Err(VerificationError::new(format!(
                "Transaction chain_id mismatch: expected {}, got {}",
                expected_chain_id, tx.chain_id
            )));
        }

        if let Some(max_valid_before) = max_valid_before {
            if !tx
                .valid_before
                .is_some_and(|valid_before| valid_before.get() <= max_valid_before)
            {
                return Err(VerificationError::new(
                    "Transaction validBefore must not be later than the challenge expires",
                ));
            }
        }

        let policy =
            FeePayerPolicy::resolve(expected_chain_id, self.fee_payer_policy_override.as_ref());

        if require_exact_calls && tx.gas_limit > policy.max_gas {
            return Err(VerificationError::new(format!(
                "Fee-sponsored transaction gas limit {} exceeds maximum {}",
                tx.gas_limit, policy.max_gas
            )));
        }

        let machine_token_route = machine_token_enabled
            .then(|| {
                super::super::machine_token::match_route(
                    &tx.calls,
                    expected_chain_id,
                    currency,
                    expected,
                )
            })
            .flatten();

        if let Some(route) = machine_token_route {
            if let Some((challenge_id, realm)) = challenge_binding {
                let memo = route.transfer.memo.ok_or_else(challenge_bound_memo_error)?;
                if !is_challenge_bound_memo(&memo, challenge_id, realm) {
                    return Err(challenge_bound_memo_error());
                }
            }
            if let Some((challenge_id, realm)) = foreign_attribution {
                reject_foreign_attribution(
                    route.transfer.memo.as_ref(),
                    &requested_memos(expected),
                    challenge_id,
                    realm,
                )?;
            }
            return Ok(Some(route.settlement_sender));
        }

        let calls = PaymentCalls::parse(&tx.calls)?;

        if require_exact_calls {
            validate_fee_payer_calls(&calls, currency, expected)?;
        }

        // With one call per expected transfer, matching every expected
        // transfer leaves no call unaccounted for.
        if require_exact_calls && calls.transfers.len() != expected.len() {
            return Err(VerificationError::new(format!(
                "Invalid transaction: no matching payment call found (expected {} transfer calls, got {})",
                expected.len(),
                calls.transfers.len()
            )));
        }

        let matched = match_transfers(
            &calls.transfer_effects(),
            TransferSource::Calls,
            currency,
            expected,
        )?;

        if let Some((challenge_id, realm)) = challenge_binding {
            assert_challenge_bound_memos(
                matched.iter().filter_map(|transfer| transfer.memo.as_ref()),
                challenge_id,
                realm,
            )?;
        }
        // Every transfer call, not only the matched ones: a transfer in the
        // same transaction attributed to another Challenge could let that
        // Challenge count this payment too, and receipt matching may pick a
        // different transfer of the same amount than call matching did.
        if let Some((challenge_id, realm)) = foreign_attribution {
            let effects = calls.transfer_effects();
            reject_foreign_attribution(
                effects.iter().filter_map(|transfer| transfer.memo.as_ref()),
                &requested_memos(expected),
                challenge_id,
                realm,
            )?;
        }

        Ok(None)
    }

    /// Validate a transaction against each of `plans` in turn, returning its
    /// settlement sender and the index of the first plan it satisfies, or the
    /// last plan's error.
    fn validate_transaction_plans(
        &self,
        tx_bytes: &[u8],
        currency: Address,
        plans: &[MemoPlan<'_>],
        expected_chain_id: u64,
        require_exact_calls: bool,
        machine_token_enabled: bool,
    ) -> Result<(Option<Address>, usize), VerificationError> {
        let mut error = None;
        for (index, plan) in plans.iter().enumerate() {
            match self.validate_transaction_transfers_with_machine_token(
                tx_bytes,
                currency,
                &plan.expected,
                expected_chain_id,
                TransactionValidationOptions {
                    require_exact_calls,
                    machine_token_enabled,
                    challenge_binding: plan.challenge_binding,
                    foreign_attribution: plan.foreign_attribution,
                    max_valid_before: plan.max_valid_before,
                },
            ) {
                Ok(sender) => return Ok((sender, index)),
                Err(e) => error = Some(e),
            }
        }
        Err(error.unwrap_or_else(|| VerificationError::new("Invalid charge request")))
    }

    pub(super) fn validate_transaction_credential(
        &self,
        signed_tx: &str,
        charge: &ChargeRequest,
        expected_chain_id: u64,
        challenge_id: &str,
        realm: &str,
        expires: Option<&str>,
    ) -> Result<Address, VerificationError> {
        use alloy::eips::Encodable2718;

        let tx_bytes = signed_tx
            .parse::<Bytes>()
            .map_err(|e| VerificationError::new(format!("Invalid transaction bytes: {e}")))?;
        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {e}"))
        })?;
        let plans = memo_plans(charge, challenge_id, realm, expires)?;

        if charge.fee_payer() {
            if self.fee_payer_signer.is_none() && self.remote_fee_payer.is_none() {
                return Err(VerificationError::new(
                    "feePayer requested but fee sponsorship is not configured on this server",
                ));
            }
            // The sponsor fee token is chosen at co-sign time and is independent
            // of the charge currency; only a configured fee token is known here.
            let (signed, sender) =
                self.validate_fee_payer_transaction(&tx_bytes, self.fee_payer_fee_token)?;
            self.validate_transaction_plans(
                &signed.encoded_2718(),
                currency,
                &plans,
                expected_chain_id,
                true,
                charge.machine_token_enabled(),
            )?;
            return Ok(sender);
        }

        self.validate_transaction_plans(
            &tx_bytes,
            currency,
            &plans,
            expected_chain_id,
            false,
            charge.machine_token_enabled(),
        )?;
        let signed = tempo_alloy::primitives::AASigned::decode_2718(&mut &tx_bytes[..])
            .map_err(|e| VerificationError::new(format!("Failed to decode transaction: {e}")))?;
        signed
            .recover_signer()
            .map_err(|e| VerificationError::new(format!("Failed to recover sender: {e}")))
    }

    /// Look up the receipt of a transaction whose synchronous broadcast
    /// returned an RPC error: the node may have included it before its reply
    /// failed. Returns `None` when there is no receipt for exactly this hash,
    /// so the caller reports the original broadcast error.
    async fn recover_broadcast_receipt(
        &self,
        tx_hash: B256,
    ) -> Option<<TempoNetwork as alloy::network::Network>::ReceiptResponse> {
        let receipt = self
            .provider
            .get_transaction_receipt(tx_hash)
            .await
            .ok()??;
        (receipt.transaction_hash() == tx_hash).then_some(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn broadcast_transaction(
        &self,
        signed_tx: &str,
        charge: &ChargeRequest,
        source: Option<&str>,
        expected_chain_id: u64,
        challenge_id: &str,
        realm: &str,
        expires: Option<&str>,
    ) -> Result<B256, VerificationError> {
        let tx_bytes = signed_tx
            .parse::<Bytes>()
            .map_err(|e| VerificationError::new(format!("Invalid transaction bytes: {}", e)))?;

        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {}", e))
        })?;
        let plans = memo_plans(charge, challenge_id, realm, expires)?;

        // Reject an invalid client envelope before adding the server's sponsor
        // signature, and a source that is not the sender before broadcasting.
        // The final signed transaction is validated again below.
        if charge.fee_payer() || source.is_some() {
            let sender = self.validate_transaction_credential(
                signed_tx,
                charge,
                expected_chain_id,
                challenge_id,
                realm,
                expires,
            )?;
            ensure_transaction_credential_source(source, sender, expected_chain_id)?;
        }

        // Sponsorship runs inside mppx's `preflightSponsorship`: the sender's
        // transaction is simulated first, at its broadcast gas limit and with
        // no fees, so a reverting or under-gassed transaction never reaches a
        // signer or hosted fee payer. Co-signing then replaces the
        // placeholder fee_payer_signature and sets the fee_token.
        let mut sponsor = None;
        let mut hosted_record = None;
        let mut hosted_fill = None;
        let mut reconciling = false;
        let final_tx_bytes = if charge.fee_payer() {
            let (signed, sender) = self.validate_fee_payer_transaction(&tx_bytes, None)?;
            if self.fee_payer_signer.is_none() && self.remote_fee_payer.is_none() {
                return Err(VerificationError::new(
                    "feePayer requested but fee sponsorship is not configured on this server",
                ));
            }

            // A hosted fee payer may answer a retry with another fee token or
            // signature, and so another transaction hash. Keep the exact
            // sponsored transaction under the client envelope's hash, and on a
            // retry reconcile that transaction instead of asking again.
            let prior_hosted = match (&self.store, &self.remote_fee_payer) {
                (Some(store), Some(_)) if self.fee_payer_signer.is_none() => {
                    let key = format!("mpp:charge-broadcast:{:#x}", keccak256(&tx_bytes));
                    let prior = store.get(&key).await.map_err(|e| {
                        VerificationError::internal(format!("Failed to read sponsorship: {e}"))
                    })?;
                    hosted_record = Some(key);
                    prior
                        .map(|record| parse_hosted_record(&record))
                        .transpose()?
                }
                _ => None,
            };
            if prior_hosted.is_none() {
                self.simulate_sender_calls(&signed, sender).await?;
            }

            let (cosigned, fee_payer) = if let Some((cosigned, fee_payer)) = prior_hosted {
                reconciling = true;
                (cosigned, fee_payer)
            } else if let Some(fee_payer_signer) = &self.fee_payer_signer {
                let fee_token = self
                    .resolve_fee_payer_fee_token(expected_chain_id, fee_payer_signer.address())
                    .await?;
                let cosigned = self
                    .cosign_fee_payer_transaction(&tx_bytes, fee_payer_signer.as_ref(), fee_token)
                    .await?;
                (cosigned, fee_payer_signer.address())
            } else if let Some(hosted) = &self.remote_fee_payer {
                let (cosigned, fee_payer) = self
                    .fill_hosted_fee_payer_transaction(hosted, &tx_bytes)
                    .await?;
                // Recorded only once it passed simulation and is about to be
                // broadcast, so a retry never skips simulation for a
                // transaction that was never sent.
                hosted_fill = Some(serde_json::json!({
                    "transaction": alloy::hex::encode_prefixed(&cosigned),
                    "feePayer": fee_payer,
                }));
                (cosigned, fee_payer)
            } else {
                unreachable!("checked above")
            };
            sponsor = Some(fee_payer);
            cosigned
        } else {
            tx_bytes.to_vec()
        };

        // The receipt is checked under the plan the signed transaction met.
        let (settlement_sender, plan) = self.validate_transaction_plans(
            &final_tx_bytes,
            currency,
            &plans,
            expected_chain_id,
            charge.fee_payer(),
            charge.machine_token_enabled(),
        )?;
        let plan = &plans[plan];

        // The sponsor pays the gas here, so simulate the exact co-signed
        // transaction with its concrete fee payer and fee token, and bail if
        // it would revert. Fails closed: no simulation, no broadcast.
        // A reconciled transaction may already be on chain, where simulating
        // it again would fail: broadcast it and recover its receipt instead.
        // The node bills the fee payer it recovers from `feePayerSignature`,
        // so the simulation carries it: a hosted fee payer's as signed, and a
        // local fee payer's over a simulation-only copy with gas headroom
        // within its policy, signed only now that the sender's transaction
        // passed simulation at the broadcast gas limit. The node's sponsored
        // call needs more gas than the mined transaction, so where that
        // headroom is short (hosted, or clamped by the policy) a gas-limit-only
        // failure passes here; the sender simulation is the gas bound.
        if let (Some(sponsor), false) = (sponsor, reconciling) {
            let simulation = match &self.fee_payer_signer {
                Some(fee_payer_signer) => Some(
                    self.sign_fee_payer_simulation(&final_tx_bytes, fee_payer_signer.as_ref())
                        .await?,
                ),
                None => None,
            };
            self.simulate_sponsored_transaction(&final_tx_bytes, sponsor, simulation.as_ref())
                .await?;
        }

        // Pre-broadcast dedup of the final tx bytes. Separate namespace from
        // the post-broadcast hash dedup in verify_hash.
        let submission_key = match &self.store {
            Some(store) => {
                let tx_hash_pre = keccak256(&final_tx_bytes);
                let dedup_key = format!("mpp:charge:submission:{:#x}", tx_hash_pre);
                // Atomically reserve before broadcasting.
                let claimed = store
                    .put_if_absent(&dedup_key, serde_json::Value::Bool(true))
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to record tx: {e}"))
                    })?;
                if !claimed {
                    return Err(VerificationError::credential_replayed(
                        "Transaction has already been submitted.",
                    ));
                }
                Some(dedup_key)
            }
            None => None,
        };

        let result: Result<B256, VerificationError> = async {
            // Simulation and the dedup claim took round trips since co-signing:
            // right before broadcasting, make sure the sponsored transaction
            // still has time to land before paying for it.
            if charge.fee_payer() {
                let signed =
                    tempo_alloy::primitives::AASigned::decode_2718(&mut &final_tx_bytes[..])
                        .map_err(|e| {
                            VerificationError::new(format!("Failed to decode transaction: {e}"))
                        })?;
                let valid_before = signed.tx().valid_before.map_or(0, |vb| vb.get());
                super::fee_payer::ensure_remaining_validity(
                    valid_before,
                    super::fee_payer::unix_now()?,
                )?;
            }

            // Authorize before the irreversible send. Expiry is not re-checked
            // afterwards: a paid request must not turn into a fresh challenge
            // while settlement completes.
            ensure_challenge_not_expired(expires)?;

            if let (Some(store), Some(key), Some(fill)) =
                (&self.store, &hosted_record, hosted_fill.take())
            {
                store.put(key, fill).await.map_err(|e| {
                    VerificationError::internal(format!("Failed to record sponsorship: {e}"))
                })?;
            }

            // Use eth_sendRawTransactionSync (EIP-7966) for single-call broadcast +
            // receipt. The Tempo node holds the connection open until the transaction
            // is mined/pre-confirmed and returns the full receipt, avoiding the
            // client-side polling loop of send_raw_transaction + get_receipt.
            let raw_hex = alloy::hex::encode_prefixed(&final_tx_bytes);
            let broadcast: Result<<TempoNetwork as alloy::network::Network>::ReceiptResponse, _> =
                self.provider
                    .raw_request("eth_sendRawTransactionSync".into(), [raw_hex])
                    .await;
            let receipt = match broadcast {
                Ok(receipt) => receipt,
                Err(broadcast_error) => {
                    // The node may have included the transaction before its
                    // reply failed. Recover only when the store reserved this
                    // submission above: without a store, a receipt for these
                    // bytes may belong to an earlier, already accepted
                    // submission of the same credential. An unrecovered
                    // broadcast releases the reservation below, so a retry of
                    // the same bytes can reach recovery once the transaction
                    // lands; the replay claim still prevents double acceptance.
                    let recovered = match &submission_key {
                        Some(_) => {
                            self.recover_broadcast_receipt(keccak256(&final_tx_bytes))
                                .await
                        }
                        None => None,
                    };
                    recovered.ok_or_else(|| {
                        VerificationError::network_error(format!(
                            "Failed to broadcast: {broadcast_error}"
                        ))
                    })?
                }
            };

            if !receipt.status() {
                return Err(VerificationError::transaction_failed(format!(
                    "Transaction {} reverted",
                    receipt.transaction_hash()
                )));
            }

            // Verify the receipt contains the expected TIP-20 transfer(s).
            let settlement_senders = settlement_sender.into_iter().collect::<Vec<_>>();
            let matched_logs = match_receipt_transfer_logs_with_settlement(
                receipt.logs(),
                currency,
                &plan.expected,
                ReceiptSenderPolicy {
                    expected_sender: receipt.from(),
                    source: None,
                    validate_sender: None,
                    transaction_sender: receipt.from(),
                    settlement_senders: &settlement_senders,
                },
            )?;
            if let Some((challenge_id, realm)) = plan.challenge_binding {
                assert_challenge_bound_memo(&matched_logs, challenge_id, realm)?;
            }
            if let Some((challenge_id, realm)) = plan.foreign_attribution {
                reject_foreign_attribution(
                    matched_logs.iter().filter_map(|log| match log {
                        MatchedTransferLog::Transfer => None,
                        MatchedTransferLog::Memo(memo) => Some(memo),
                    }),
                    &requested_memos(&plan.expected),
                    challenge_id,
                    realm,
                )
                .map_err(|error| VerificationError::credential_replayed(error.message))?;
            }

            // Record the on-chain tx hash for hash-based replay protection. Use the
            // atomic claim so a concurrent hash credential for the same tx cannot
            // also succeed.
            if let Some(store) = &self.store {
                let replay_key = format!("mpp:charge:{:#x}", receipt.transaction_hash());
                let claimed = store
                    .put_if_absent(&replay_key, serde_json::Value::Bool(true))
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to record tx hash: {e}"))
                    })?;
                if !claimed {
                    return Err(VerificationError::credential_replayed(
                        "Transaction hash has already been used.",
                    ));
                }
            }

            Ok(receipt.transaction_hash())
        }
        .await;

        // Only a settled payment consumes the credential, as in mppx: release
        // the submission claim when settlement failed, so resending the same
        // credential retries it instead of being rejected as a replay. The
        // transaction can be mined at most once, and a mined one is still
        // caught by its transaction hash claim.
        if result.is_err() {
            if let (Some(store), Some(key)) = (&self.store, &submission_key) {
                let _ = store.delete(key).await;
            }
        } else if let (Some(store), Some(key)) = (&self.store, &hosted_record) {
            // Settled: the transaction hash claim now guards it.
            let _ = store.delete(key).await;
        }
        result
    }
}

/// The hosted sponsorship a retry reconciles: the exact co-signed transaction
/// and the fee payer recovered from it when it was filled.
fn parse_hosted_record(
    record: &serde_json::Value,
) -> Result<(Vec<u8>, Address), VerificationError> {
    let invalid = || VerificationError::internal("Invalid hosted sponsorship record");
    let transaction = record
        .get("transaction")
        .and_then(serde_json::Value::as_str)
        .and_then(|hex| hex.parse::<Bytes>().ok())
        .ok_or_else(invalid)?;
    let fee_payer = record
        .get("feePayer")
        .and_then(serde_json::Value::as_str)
        .and_then(|address| address.parse::<Address>().ok())
        .ok_or_else(invalid)?;
    Ok((transaction.to_vec(), fee_payer))
}

/// Reject a pull Credential verified against a request whose server memo
/// (`methodDetails.memo`) is not the one in the signed Challenge's request:
/// the memo stands in for the Challenge's attribution memo, so it must be the
/// memo the Challenge was issued with.
pub(super) fn ensure_server_memo_matches_challenge(
    charge: &ChargeRequest,
    challenge: &crate::protocol::core::ChallengeEcho,
) -> Result<(), VerificationError> {
    let Some(memo) = super::super::transfers::server_memo(charge) else {
        return Ok(());
    };
    let signed = challenge.request.decode::<ChargeRequest>().ok();
    let signed_memo = signed
        .as_ref()
        .and_then(super::super::transfers::server_memo);
    if signed_memo.is_some_and(|signed| signed.eq_ignore_ascii_case(memo)) {
        return Ok(());
    }
    Err(VerificationError::credential_mismatch(
        "Memo mismatch: credential was issued with a different memo",
    ))
}
