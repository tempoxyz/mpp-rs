//! The `close` action.

use alloy::consensus::BlockHeader;
use alloy::network::ReceiptResponse;
use alloy::primitives::{Address, B256};
use alloy::providers::Provider;
use tempo_alloy::TempoNetwork;

use super::chain::get_on_chain_channel_at;
use super::payload::{validate_settlement_route, verify_channel_source};
use super::precompile;
use super::receipt::session_receipt;
use super::{normalize_channel_id, ChannelState, PendingClose, SessionMethod};
use crate::protocol::core::{PaymentCredential, Receipt};
use crate::protocol::methods::tempo::fee_token;
use crate::protocol::methods::tempo::session::{
    SessionCredentialPayload, TempoSessionMethodDetails,
};
use crate::protocol::traits::{ErrorCode, VerificationError};

/// Drop the local reservation even if the caller cancels the fee lookup.
struct PreparingClose<'a>(&'a std::sync::Mutex<std::collections::HashSet<B256>>, B256);

impl Drop for PreparingClose<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.1);
    }
}

/// Gas limit of a server close transaction.
const CLOSE_GAS_LIMIT: u64 = 2_000_000;

/// How long a server close transaction's expiring nonce stays valid.
const CLOSE_VALID_BEFORE_SECS: u64 = 25;

/// Margin past a close's `valid_before` for clock skew between this host and
/// the chain before reconciliation treats an unmined close as expired.
/// Matches mppx's `pendingCloseClockSkewSeconds`.
const CLOSE_CLOCK_SKEW_SECS: u64 = 30;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Nonce fields for a server-signed close: an expiring nonce (key
/// `U256::MAX`, nonce 0) valid for [`CLOSE_VALID_BEFORE_SECS`], matching
/// mppx's `nonceKey: 'expiring'` for session transactions.
pub(super) fn close_transaction_nonce_fields(
) -> (u64, alloy::primitives::U256, Option<std::num::NonZeroU64>) {
    let now = unix_now();
    (
        0,
        tempo_alloy::primitives::transaction::TEMPO_EXPIRING_NONCE_KEY,
        std::num::NonZeroU64::new(now.saturating_add(CLOSE_VALID_BEFORE_SECS)),
    )
}

/// Validate the close voucher amount against spent, on-chain settled, and deposit.
/// Matches mppx handleClose:
/// https://github.com/wevm/mppx/blob/c526ea6/src/tempo/server/Session.ts#L837-L846
///
/// The amount must exceed the on-chain settled amount: a settled voucher is
/// public on-chain and must not close the channel when presented again
/// (GHSA-mv9j-8jvg-j8mr). The one exception is a funded channel nothing was
/// ever settled on, which can be closed at zero to refund the payer.
///
/// The settled check runs before the spent check, so a replayed settled
/// voucher learns nothing about what the channel spent since.
pub(super) fn validate_close_amount(
    cumulative_amount: u128,
    spent: u128,
    on_chain_settled: u128,
    on_chain_deposit: u128,
) -> Result<(), VerificationError> {
    let refunds_untouched = cumulative_amount == 0 && on_chain_settled == 0 && on_chain_deposit > 0;
    if cumulative_amount <= on_chain_settled && !refunds_untouched {
        return Err(VerificationError::new(format!(
            "close voucher amount must be > {} (on-chain settled)",
            on_chain_settled,
        )));
    }
    if cumulative_amount < spent {
        return Err(VerificationError::new(super::CLOSE_BELOW_SPENT));
    }
    if cumulative_amount > on_chain_deposit {
        return Err(VerificationError::amount_exceeds_deposit(
            "close voucher amount exceeds on-chain deposit",
        ));
    }
    Ok(())
}

fn validate_machine_close_amount(
    cumulative_amount: u128,
    deposit: u128,
) -> Result<(), VerificationError> {
    if cumulative_amount != deposit {
        return Err(VerificationError::invalid_payload(
            "machine-token sessions cannot close with a nonzero refund",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn machine_session_close_calls(
    chain_id: u64,
    escrow: Address,
    descriptor: &crate::protocol::methods::tempo::session::ChannelDescriptor,
    route: &crate::protocol::methods::tempo::session::SettlementRoute,
    cumulative_amount: u128,
    deposit: u128,
    settled: u128,
    signature: &[u8],
) -> Result<Vec<tempo_alloy::primitives::transaction::Call>, VerificationError> {
    use alloy::{
        primitives::{Bytes, TxKind, U256},
        sol_types::SolCall,
    };
    validate_machine_close_amount(cumulative_amount, deposit)?;
    let cumulative_amount = alloy::primitives::Uint::<96, 2>::from(cumulative_amount);
    let parse_address = |value: &str| {
        value
            .parse::<Address>()
            .map_err(|_| VerificationError::invalid_payload("invalid channel descriptor address"))
    };
    let descriptor_wire =
        tempo_alloy::contracts::precompiles::ITIP20ChannelReserve::ChannelDescriptor {
            payer: parse_address(&descriptor.payer)?,
            payee: parse_address(&descriptor.payee)?,
            operator: parse_address(&descriptor.operator)?,
            token: parse_address(&descriptor.token)?,
            salt: descriptor
                .salt
                .parse()
                .map_err(|_| VerificationError::invalid_payload("invalid descriptor salt"))?,
            authorizedSigner: parse_address(&descriptor.authorized_signer)?,
            expiringNonceHash: descriptor.expiring_nonce_hash.parse().map_err(|_| {
                VerificationError::invalid_payload("invalid descriptor expiringNonceHash")
            })?,
        };
    let settle = tempo_alloy::contracts::precompiles::ITIP20ChannelReserve::settleCall::new((
        descriptor_wire.clone(),
        cumulative_amount,
        Bytes::copy_from_slice(signature),
    ));
    let close = tempo_alloy::contracts::precompiles::ITIP20ChannelReserve::closeCall::new((
        descriptor_wire,
        cumulative_amount,
        cumulative_amount,
        Bytes::copy_from_slice(signature),
    ));
    let swap = crate::protocol::methods::tempo::machine_token::settle_session_call(
        chain_id, descriptor, route,
    )
    .map_err(|error| VerificationError::invalid_payload(error.to_string()))?;
    let close_call = tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(escrow),
        value: U256::ZERO,
        input: Bytes::from(close.abi_encode()),
    };
    if settled == deposit {
        return Ok(vec![close_call]);
    }
    Ok(vec![
        tempo_alloy::primitives::transaction::Call {
            to: TxKind::Call(escrow),
            value: U256::ZERO,
            input: Bytes::from(settle.abi_encode()),
        },
        swap,
        close_call,
    ])
}

impl<P> SessionMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    /// Reconcile a stored close using its transaction receipt from the configured RPC.
    ///
    /// A successful receipt finalizes the channel; a reverted receipt releases
    /// the closing guard. A missing receipt keeps the channel blocked unless
    /// the close was signed with an expiring nonce and the chain itself has
    /// moved past its `valid_before`: then the receipt is read again and the
    /// escrow's channel state is read at that same block, finalizing the
    /// channel if it closed on-chain and releasing it otherwise. The host clock
    /// alone never releases a channel. RPC errors and old records without
    /// transaction evidence never reopen metering. Call this from a trusted
    /// operator/background worker; it does not authorize a new paid operation
    /// or submit a new transaction.
    ///
    /// Operator usage: `let state = method.reconcile_pending_close(&channel_id).await?;`
    /// If `state.closing` remains true, keep the channel blocked and investigate
    /// `state.pending_close`; never clear it just because the RPC has no receipt.
    pub async fn reconcile_pending_close(
        &self,
        channel_id: &str,
    ) -> Result<ChannelState, VerificationError> {
        let channel_id = normalize_channel_id(channel_id);
        let channel = self
            .store
            .get_channel(&channel_id)
            .await?
            .ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;
        let Some(pending) = channel
            .pending_close
            .clone()
            .filter(|_| channel.closing && !channel.finalized)
        else {
            return Ok(channel);
        };
        let settled = match self.close_receipt_status(&pending).await? {
            Some(status) => status,
            None => {
                // An expiring close can never land in a block past its
                // `valid_before`. Skip the RPC round trips while the host clock
                // says the window may still be open, then require the chain's
                // own time to have passed it.
                let Some(valid_before) = pending.valid_before else {
                    return Ok(channel);
                };
                if unix_now() <= valid_before.saturating_add(CLOSE_CLOCK_SKEW_SECS) {
                    return Ok(channel);
                }
                let Some(block) = self.expired_block(valid_before).await? else {
                    return Ok(channel);
                };
                // The close may have landed before that block while the first
                // lookup returned null: look again, then read the escrow at the
                // observed block so a lagging receipt index cannot reopen a
                // channel that closed on-chain.
                match self.close_receipt_status(&pending).await? {
                    Some(status) => status,
                    None => {
                        let channel_id_b256: alloy::primitives::B256 =
                            channel_id.parse().map_err(|_| {
                                VerificationError::invalid_payload("invalid channel id")
                            })?;
                        if precompile::is_precompile(channel.escrow_contract) {
                            // The precompile deletes a closed channel, so only a
                            // funded channel with no close request proves the
                            // expired close never ran (mppx's
                            // `reconcileExpiredPendingClose`). Anything else
                            // stays blocked.
                            let state = precompile::get_precompile_channel_state(
                                &*self.provider,
                                channel.escrow_contract,
                                channel_id_b256,
                                block.into(),
                            )
                            .await?;
                            if state.deposit.is_zero() || state.closeRequestedAt != 0 {
                                return Ok(channel);
                            }
                            false
                        } else {
                            get_on_chain_channel_at(
                                &*self.provider,
                                channel.escrow_contract,
                                channel_id_b256,
                                block.into(),
                            )
                            .await?
                            .finalized
                        }
                    }
                }
            }
        };
        self.store
            .update_channel(
                &channel_id,
                Box::new(move |current| {
                    let state = current
                        .ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;
                    if state.pending_close.as_ref() != Some(&pending)
                        || !state.closing
                        || state.finalized
                    {
                        return Ok(Some(state));
                    }
                    let deposit = state.deposit;
                    Ok(Some(if settled {
                        state.finalize_close(pending.cumulative_amount, pending.signature, deposit)
                    } else {
                        state.clear_pending_close()
                    }))
                }),
            )
            .await?
            .ok_or_else(|| VerificationError::channel_not_found("channel not found"))
    }

    /// The pending close transaction's receipt status, or `None` when the
    /// RPC has no receipt for it.
    async fn close_receipt_status(
        &self,
        pending: &PendingClose,
    ) -> Result<Option<bool>, VerificationError> {
        let receipt = self
            .provider
            .get_transaction_receipt(pending.transaction_hash)
            .await
            .map_err(|e| {
                VerificationError::network_error(format!("close reconciliation failed: {e}"))
            })?;
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        if receipt.transaction_hash() != pending.transaction_hash {
            return Err(VerificationError::network_error(
                "close receipt hash mismatch",
            ));
        }
        Ok(Some(receipt.status()))
    }

    /// The latest block number if that block's timestamp is past
    /// `valid_before`, so no later block can include the close.
    async fn expired_block(&self, valid_before: u64) -> Result<Option<u64>, VerificationError> {
        let block = self
            .provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
            .map_err(|e| {
                VerificationError::network_error(format!("close reconciliation failed: {e}"))
            })?;
        Ok(block
            .filter(|block| block.header.timestamp() > valid_before)
            .map(|block| block.header.number()))
    }

    /// Handle 'close' action.
    pub(super) async fn handle_close(
        &self,
        credential: &PaymentCredential,
        payload: &SessionCredentialPayload,
        details: &TempoSessionMethodDetails,
        expected_payee: Address,
        expected_token: Address,
    ) -> Result<Receipt, VerificationError> {
        let (
            channel_id_str,
            descriptor,
            settlement_route,
            cumulative_amount_str,
            signature_str,
            close_signature,
        ) = match payload {
            SessionCredentialPayload::Close {
                channel_id,
                descriptor,
                settlement_route,
                cumulative_amount,
                signature,
                close_signature,
            } => (
                channel_id,
                descriptor.as_ref(),
                settlement_route.as_ref(),
                cumulative_amount,
                signature,
                close_signature.as_deref(),
            ),
            _ => unreachable!(),
        };
        let channel_id_str = &normalize_channel_id(channel_id_str);
        let channel_id_b256 = Self::parse_channel_id(channel_id_str)?;
        let channel = self
            .store
            .get_channel(channel_id_str)
            .await?
            .ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;

        if channel.payee != expected_payee {
            return Err(VerificationError::credential_mismatch(
                "channel payee does not match session recipient",
            ));
        }
        if channel.token != expected_token {
            return Err(VerificationError::credential_mismatch(
                "channel token does not match session currency",
            ));
        }
        validate_settlement_route(&channel, details, settlement_route)?;
        if channel.chain_id != self.resolve_chain_id(details) {
            return Err(VerificationError::credential_mismatch(
                "channel chain_id does not match session chain_id",
            ));
        }
        if channel.escrow_contract != self.resolve_escrow(details)? {
            return Err(VerificationError::credential_mismatch(
                "channel escrow does not match session escrow",
            ));
        }
        verify_channel_source(credential.source.as_deref(), &channel)?;

        if channel.finalized {
            return Err(VerificationError::channel_closed(
                "channel is already finalized",
            ));
        }

        // Reject retries before RPCs. The atomic mark below still guards races.
        if channel.closing {
            return Err(VerificationError::channel_closed("channel is closing"));
        }

        let cumulative_amount = Self::parse_amount(cumulative_amount_str, "cumulativeAmount")?;

        let escrow = self.resolve_escrow(details)?;
        let chain_id = self.resolve_chain_id(details);

        // Authenticate the voucher before comparing it against the channel:
        // the amount checks reveal how the voucher compares with the channel's
        // spent amount, which only the payer may learn.
        let sig_bytes = precompile::parse_signature_for::<P>(escrow, signature_str)?;
        let opening_commitment = self.resolve_opening_commitment(&channel).await?;
        let is_valid = precompile::verify_voucher_for(
            escrow,
            chain_id,
            channel_id_b256,
            cumulative_amount,
            &sig_bytes,
            channel.authorized_signer,
            &self.voucher_options(opening_commitment),
        );

        if !is_valid {
            return Err(VerificationError::invalid_signature(
                "invalid voucher signature",
            ));
        }

        // TIP-1034 closes also need the payer's cooperative close authorization.
        let precompile_descriptor = if precompile::is_precompile(escrow) {
            let d = precompile::validate_descriptor(
                descriptor,
                channel_id_b256,
                escrow,
                chain_id,
                expected_payee,
                expected_token,
                Self::resolve_operator(details)?,
            )?;
            let close_sig = close_signature
                .ok_or_else(|| {
                    VerificationError::invalid_payload("TIP-1034 close requires closeSignature")
                })
                .and_then(|s| precompile::parse_signature_for::<P>(escrow, s))?;
            if !precompile::verify_close_authorization(
                self.provider.as_ref(),
                &close_sig,
                channel.authorized_signer,
                channel.payer,
                &self.voucher_options(opening_commitment),
                channel_id_b256,
                cumulative_amount,
                escrow,
                chain_id,
            )
            .await?
            {
                return Err(VerificationError::invalid_signature(
                    "invalid close authorization signature",
                ));
            }
            Some(d)
        } else {
            None
        };

        // Skip redundant escrow reads while a validated close is preparing.
        // This check does not reserve the channel.
        if self
            .preparing_closes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&channel_id_b256)
        {
            return Err(VerificationError::channel_closed("channel is closing"));
        }

        // For close, always re-read on-chain state.
        let on_chain = self
            .read_channel(escrow, channel_id_b256, precompile_descriptor.as_ref())
            .await?;

        if on_chain.finalized {
            return Err(VerificationError::channel_closed(
                "channel is finalized on-chain",
            ));
        }

        // The precompile settles what the payee captures (what was spent) and
        // refunds the rest; the legacy escrow settles the whole voucher.
        let capture = if precompile_descriptor.is_some() {
            precompile::validate_close(
                cumulative_amount,
                channel.spent,
                on_chain.settled,
                on_chain.deposit,
            )?
        } else {
            validate_close_amount(
                cumulative_amount,
                channel.spent,
                on_chain.settled,
                on_chain.deposit,
            )?;
            cumulative_amount
        };

        let signer = self.close_signer.as_ref().ok_or_else(|| {
            VerificationError::new(
                "cannot close channel: no close signer configured (see `with_close_signer`)",
            )
        })?;

        if details.machine_token_enabled == Some(true) {
            validate_machine_close_amount(cumulative_amount, on_chain.deposit)?;
        }

        // Reserve fee preparation only after checking on-chain settlement.
        if !self
            .preparing_closes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(channel_id_b256)
        {
            return Err(VerificationError::channel_closed("channel is closing"));
        }
        let preparing = PreparingClose(&self.preparing_closes, channel_id_b256);

        // A concurrent close may have completed preparation while we verified
        // the voucher. The durable mark below still arbitrates across processes.
        let current = self
            .store
            .get_channel(channel_id_str)
            .await?
            .ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;
        if current.finalized || current.closing {
            return Err(VerificationError::channel_closed(
                "channel is closing or finalized",
            ));
        }

        // Quote before reserving the channel: cancelling a fee lookup must not
        // leave metering blocked with no transaction to reconcile.
        let gas_price = self.provider.get_gas_price().await.map_err(|e| {
            VerificationError::network_error(format!("failed to get gas price: {}", e))
        })?;

        let fee_token = fee_token::payee_fee_token(
            self.provider.as_ref(),
            signer.address(),
            chain_id,
            channel.token,
            fee_token::max_fee(CLOSE_GAS_LIMIT, gas_price),
        )
        .await;

        let marked = self
            .store
            .update_channel(
                channel_id_str,
                Box::new(move |current| {
                    let state = current
                        .ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;
                    state.mark_pending_close(cumulative_amount).map(Some)
                }),
            )
            .await?;
        drop(preparing);
        // Requests served between the snapshot above and the closing mark raised spent;
        // capture what the marked state records so they are not refunded to the payer.
        let capture = match (&precompile_descriptor, &marked) {
            (Some(_), Some(state)) => state.spent.max(on_chain.settled).max(capture),
            _ => capture,
        };

        // Once submission starts, transport errors do not prove the transaction
        // failed. Keep metering blocked until the chain outcome is known.
        let mut may_have_broadcast = false;
        let mut attempted_close = None;
        let close_tx_result: Result<String, VerificationError> = async {
            use alloy::eips::Encodable2718;
            use alloy::primitives::Bytes;
            use alloy::sol_types::SolCall;
            use tempo_alloy::primitives::transaction::Call;
            use tempo_alloy::primitives::TempoTransaction;

            alloy::sol! {
                interface IEscrowClose {
                    function close(bytes32 channelId, uint128 cumulativeAmount, bytes calldata signature) external;
                }
            }

            let close_data = IEscrowClose::closeCall::new((
                channel_id_b256,
                cumulative_amount,
                Bytes::from(sig_bytes.clone()),
            ))
            .abi_encode();

            let mut calls = vec![Call {
                to: alloy::primitives::TxKind::Call(escrow),
                value: alloy::primitives::U256::ZERO,
                input: Bytes::from(close_data),
            }];
            if details.machine_token_enabled == Some(true) {
                let descriptor = descriptor.ok_or_else(|| {
                    VerificationError::invalid_payload(
                        "machine-token close credential is missing its channel descriptor",
                    )
                })?;
                let route = settlement_route.ok_or_else(|| {
                    VerificationError::invalid_payload(
                        "machine-token close credential is missing its settlement route",
                    )
                })?;
                calls = machine_session_close_calls(
                    chain_id,
                    escrow,
                    descriptor,
                    route,
                    cumulative_amount,
                    on_chain.deposit,
                    on_chain.settled,
                    &sig_bytes,
                )?;
            } else if let Some(d) = precompile_descriptor.clone() {
                calls = vec![precompile::close_call(
                    escrow,
                    d,
                    cumulative_amount,
                    capture,
                    &sig_bytes,
                )?];
            }

            // An expiring nonce keeps independent server processes sharing the
            // close signer from racing for the same sequential nonce. Built
            // right before signing so the RPC calls above do not use up its
            // validity window.
            let (nonce, nonce_key, valid_before) = close_transaction_nonce_fields();
            let tempo_tx = TempoTransaction {
                chain_id,
                nonce,
                gas_limit: CLOSE_GAS_LIMIT,
                max_fee_per_gas: gas_price,
                max_priority_fee_per_gas: gas_price,
                calls,
                fee_token,
                nonce_key,
                valid_before,
                ..Default::default()
            };

            let sig_hash = tempo_tx.signature_hash();
            let signature = signer.sign_hash(&sig_hash).await.map_err(|e| {
                VerificationError::network_error(format!("failed to sign close tx: {}", e))
            })?;
            let signed_tx = tempo_tx.into_signed(signature.into());
            let tx_bytes = Bytes::from(signed_tx.encoded_2718());

            let tx_hash = alloy::primitives::keccak256(&tx_bytes);
            let evidence = PendingClose {
                transaction_hash: tx_hash,
                nonce,
                cumulative_amount,
                signature: sig_bytes.clone(),
                valid_before: valid_before.map(std::num::NonZeroU64::get),
            };
            let installed_evidence = evidence.clone();
            self.store.update_channel(channel_id_str, Box::new(move |current| {
                let mut state = current.ok_or_else(|| VerificationError::channel_not_found("channel not found"))?;
                if !state.closing || state.finalized || state.pending_close.is_some() {
                    return Err(VerificationError::channel_closed("close attempt is no longer current"));
                }
                state.pending_close = Some(evidence);
                Ok(Some(state))
            })).await?;
            attempted_close = Some(installed_evidence);
            may_have_broadcast = true;
            let pending = self
                .provider
                .send_raw_transaction(&tx_bytes)
                .await
                .map_err(|e| {
                    // Invalid JSON-RPC parameters cannot admit these bytes. Do not
                    // classify nonce/funds/fee errors this way: a retrying transport
                    // may return them after an earlier attempt was accepted.
                    if e.as_error_resp().is_some_and(|error| error.code == -32602) {
                        may_have_broadcast = false;
                        return VerificationError::network_error(format!("close submission rejected: {e}"));
                    }
                    VerificationError::with_code(format!("close outcome unknown (tx: {}): {}", tx_hash, e), ErrorCode::NetworkError)
                })?;
            let receipt = pending
                .get_receipt()
                .await
                .map_err(|e| VerificationError::with_code(format!("close outcome unknown (tx: {}): {}", tx_hash, e), ErrorCode::NetworkError))?;
            if !receipt.status() {
                may_have_broadcast = false;
                return Err(VerificationError::transaction_failed(format!(
                    "close transaction reverted (tx: {})",
                    receipt.transaction_hash()
                )));
            }

            Ok(receipt.transaction_hash().to_string())
        }
        .await;

        let close_tx_hash = match close_tx_result {
            Ok(hash) => hash,
            Err(err) => {
                if !may_have_broadcast {
                    self.store
                        .update_channel(
                            channel_id_str,
                            Box::new(move |current| {
                                Ok(current.map(|state| {
                                    // Before evidence exists reconciliation cannot release this
                                    // attempt. Afterwards only its own evidence may be cleared.
                                    if state.pending_close == attempted_close {
                                        state.clear_pending_close()
                                    } else {
                                        state
                                    }
                                }))
                            }),
                        )
                        .await?;
                }
                return Err(err);
            }
        };

        // Finalize in store.
        let finalized = self
            .store
            .update_channel(
                channel_id_str,
                Box::new(move |current| {
                    Ok(current.map(|state| {
                        if state.pending_close == attempted_close && state.closing {
                            state.finalize_close(cumulative_amount, sig_bytes, on_chain.deposit)
                        } else {
                            state
                        }
                    }))
                }),
            )
            .await?;

        Ok(session_receipt(
            &credential.challenge.id,
            finalized.as_ref().unwrap_or(&channel),
            Some(close_tx_hash),
        ))
    }
}
