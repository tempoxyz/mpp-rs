//! Hash credentials (push mode): the client broadcast the transaction itself.

use alloy::network::ReceiptResponse;
use alloy::primitives::{Address, B256, U256};
use alloy::providers::Provider;
use alloy::sol_types::SolEvent;
use tempo_alloy::primitives::transaction::Call;
use tempo_alloy::TempoNetwork;

use crate::protocol::core::{ChallengeEcho, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ErrorCode, VerificationError};

use super::super::transfers::sets_server_memo;
use super::super::zone::IZonePortal;
use super::super::{proof, TempoChargeExt, METHOD_NAME};
use super::memo::ChallengeBinding;
use super::receipt_logs::{match_push_receipt_transfers, ReceiptSenderPolicy};
use super::transaction_credential::funding_currency;
use super::ChargeMethod;
use crate::store::{Namespace, ReplayLedger};

/// The ledger key that makes a Tempo transaction pay for one hash credential,
/// in [`Namespace::TEMPO_TRANSACTION`].
pub(super) fn tx_hash_id(hash: B256) -> String {
    format!("{hash:#x}")
}

/// Parse a hash credential `source`: `Ok(None)` if absent, `Ok(Some(address))`
/// for a `did:pkh:eip155` DID matching `expected_chain_id`, else `Err`.
pub(super) fn parse_hash_credential_source(
    source: Option<&str>,
    expected_chain_id: u64,
) -> Result<Option<Address>, VerificationError> {
    let Some(source) = source else {
        return Ok(None);
    };

    let invalid = || VerificationError::new("Hash credential source is invalid.");

    let parsed = proof::parse_proof_source(source).map_err(|_| invalid())?;
    if parsed.chain_id != expected_chain_id {
        return Err(invalid());
    }

    Ok(Some(parsed.address))
}

/// Reject a hash credential for a challenge whose request sets
/// `methodDetails.memo`, whatever its `supportedModes`.
///
/// A server memo is shared by every payer of a route, so it can't bind a
/// pushed transfer to the client that claims it. Reads the signed
/// Challenge's request as well as the one being verified, which can differ.
/// `kind` names the refused credential in the error.
pub(super) fn ensure_no_server_memo(
    charge: &ChargeRequest,
    challenge: &ChallengeEcho,
    kind: &str,
) -> Result<(), VerificationError> {
    let signed = challenge.request.decode_value().ok();
    let signed_details = signed
        .as_ref()
        .and_then(|request| request.get("methodDetails"));
    if sets_server_memo(charge.method_details.as_ref()) || sets_server_memo(signed_details) {
        return Err(VerificationError::new(format!(
            "{kind} credentials are not supported for a challenge with a memo."
        )));
    }
    Ok(())
}

/// Whether a charge request's `methodDetails` sets `feePayer: true`.
fn is_fee_sponsored(method_details: Option<&serde_json::Value>) -> bool {
    method_details
        .and_then(|details| details.get("feePayer"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// Reject a hash credential for a fee-sponsored challenge, whatever its
/// `supportedModes` (req-tempo-charge-031). Reads the signed Challenge's
/// request as well as the one being verified, which can differ.
fn ensure_not_fee_sponsored(
    charge: &ChargeRequest,
    challenge: &ChallengeEcho,
) -> Result<(), VerificationError> {
    let signed = challenge.request.decode_value().ok();
    let signed_details = signed
        .as_ref()
        .and_then(|request| request.get("methodDetails"));
    if is_fee_sponsored(charge.method_details.as_ref()) || is_fee_sponsored(signed_details) {
        return Err(VerificationError::new(
            "Hash credentials are not supported for a fee-sponsored challenge.",
        ));
    }
    Ok(())
}

fn request_settlement_senders(charge: &ChargeRequest, chain_id: u64) -> Vec<Address> {
    if charge.machine_token_enabled() {
        super::super::machine_token::settlement_sender(chain_id)
            .into_iter()
            .collect()
    } else {
        Vec::new()
    }
}

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    pub(super) async fn verify_hash(
        &self,
        tx_hash: &str,
        charge: &ChargeRequest,
        source: Option<&str>,
        expected_chain_id: u64,
        challenge: &ChallengeEcho,
        reserve: bool,
    ) -> Result<(Receipt, Option<Address>), VerificationError> {
        ensure_no_server_memo(charge, challenge, "Hash")?;
        ensure_not_fee_sponsored(charge, challenge)?;

        // Validate the source before reserving the hash.
        let source_address = parse_hash_credential_source(source, expected_chain_id)?;

        let hash = tx_hash
            .parse::<B256>()
            .map_err(|e| VerificationError::new(format!("Invalid transaction hash: {}", e)))?;

        let replay_id = tx_hash_id(hash);

        // A server's `credential_grace` lets a hash Credential arrive after
        // its challenge expired, but never past the grace, and only for a
        // challenge carrying the marker this release issues: an earlier
        // release's marker came with replay claims that ended at the expiry.
        let expired = super::zone_credential::expired_at(challenge.expires.as_deref())?;
        if let Some(expires_at) = expired {
            // As mppx checks the grace once before verifying, only a direct
            // `verify` checks it here, before any RPC call. `Mpp` already
            // checked it before `validate` and `broadcast_authenticated`, so a
            // Credential that expires during their RPC calls is still accepted
            // when its transaction was mined before the expiry.
            if reserve && !self.authenticated_expiry {
                let grace = if crate::protocol::core::expiry_grace::has_hash_expiry_grace(
                    challenge.opaque.as_ref(),
                ) {
                    self.credential_grace
                } else {
                    std::time::Duration::ZERO
                };
                if time::OffsetDateTime::now_utc() - expires_at >= grace {
                    return Err(VerificationError::expired(format!(
                        "Challenge expired at {}",
                        challenge.expires.as_deref().unwrap_or_default()
                    )));
                }
            }
            // Accepting a late Credential needs a block lookup: refuse one
            // whose transaction hash is already claimed before reading the
            // chain.
            if let Some(ledger) = self.ledger() {
                if ledger
                    .is_claimed(Namespace::TEMPO_TRANSACTION, &replay_id)
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to check tx hash: {e}"))
                    })?
                {
                    return Err(VerificationError::credential_replayed(
                        "Transaction hash has already been used.",
                    ));
                }
            }
        }

        let receipt = self
            .provider
            .get_transaction_receipt(hash)
            .await
            .map_err(|e| {
                VerificationError::network_error(format!("Failed to fetch receipt: {}", e))
            })?
            .ok_or_else(|| {
                VerificationError::pending(format!(
                    "Transaction {} not found or not yet mined",
                    tx_hash
                ))
            })?;

        if !receipt.status() {
            return Err(VerificationError::transaction_failed(format!(
                "Transaction {} reverted",
                tx_hash
            )));
        }

        // One processWithdrawals transaction settles many Zone withdrawals,
        // each paid for by its own zone credential. Redeeming it as a hash
        // credential would let one payer claim the whole batch, so any
        // receipt with a portal's WithdrawalProcessed event is refused,
        // whichever address emitted it.
        if receipt.logs().iter().any(|log| {
            log.inner.data.topics().first()
                == Some(&IZonePortal::WithdrawalProcessed::SIGNATURE_HASH)
        }) {
            return Err(VerificationError::with_code(
                "Zone settlement transactions can't be redeemed as hash credentials; use a zone credential.",
                ErrorCode::InvalidCredential,
            ));
        }

        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {}", e))
        })?;
        let expected = Self::expected_transfers(charge)?;

        // Use the source address if present, otherwise the receipt sender.
        let expected_sender = source_address.unwrap_or_else(|| receipt.from());

        // Tempo uses TIP-20 tokens exclusively (no native token transfers)
        let settlement_senders = request_settlement_senders(charge, expected_chain_id);
        // The primary transfer must carry this challenge's attribution memo,
        // and transfers paying other challenges in the same transaction are
        // skipped. The receipt is settled, so a memo that is not bound to
        // this challenge is final: it fails as a replay, not a retryable
        // failure.
        let binding = ChallengeBinding::new(&challenge.id, &challenge.realm);
        let matched = match_push_receipt_transfers(
            receipt.logs(),
            currency,
            &expected,
            ReceiptSenderPolicy {
                expected_sender,
                source,
                validate_sender: self.validate_sender.as_deref(),
                transaction_sender: receipt.from(),
                settlement_senders: &settlement_senders,
            },
            &binding,
        )?;

        // Only a transaction mined before the expiry paid for an expired
        // challenge.
        if let Some(expires_at) = expired {
            self.ensure_settled_before(&receipt, expires_at).await?;
        }

        // The payer is the account the matched transfers debited, not the
        // submitter. Settlement-contract transfers are funded by the
        // transaction sender. Unset when the matched senders differ.
        let mut payers = matched.iter().filter_map(|transfer| {
            transfer.from.map(|from| {
                if settlement_senders.contains(&from) {
                    receipt.from()
                } else {
                    from
                }
            })
        });
        let first = payers.next();
        let payer = first.filter(|first| payers.all(|payer| payer == *first));

        // Only a final receipt is labelled; validation stays receipt-only. The
        // lookup runs before the hash is claimed, so a slow or cancelled RPC can
        // never strand a reserved payment without its receipt.
        let funding_currency = if reserve {
            self.hash_funding_currency(hash, expected_sender, charge, expected_chain_id)
                .await
        } else {
            None
        };

        if let Some(ledger) = self.ledger() {
            let used = if reserve {
                !ledger
                    .claim(
                        Namespace::TEMPO_TRANSACTION,
                        &replay_id,
                        None,
                        ReplayLedger::NEVER,
                    )
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to record tx hash: {e}"))
                    })?
                    .is_claimed()
            } else {
                ledger
                    .is_claimed(Namespace::TEMPO_TRANSACTION, &replay_id)
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to check tx hash: {e}"))
                    })?
            };
            if used {
                return Err(VerificationError::credential_replayed(
                    "Transaction hash has already been used.",
                ));
            }
        }

        let receipt = Receipt::success(METHOD_NAME, format!("{hash:#x}"));
        let receipt = match funding_currency {
            Some(token) => receipt.with_funding_currency(token.to_checksum(None)),
            None => receipt,
        };
        Ok((receipt, payer))
    }

    /// The token `sender` spent on the payment route of transaction `hash`,
    /// if it is a recognized route. Lookup failures leave the already verified
    /// payment unlabelled.
    async fn hash_funding_currency(
        &self,
        hash: B256,
        sender: Address,
        charge: &ChargeRequest,
        chain_id: u64,
    ) -> Option<Address> {
        let transaction = self
            .provider
            .get_transaction_by_hash(hash)
            .await
            .ok()
            .flatten()?;
        if transaction.inner.signer() != sender {
            return None;
        }
        let calls: Vec<Call> = transaction
            .inner
            .inner()
            .calls()
            .map(|(to, input)| Call {
                to,
                value: U256::ZERO,
                input: input.clone(),
            })
            .collect();
        funding_currency(
            &calls,
            chain_id,
            charge.currency_address().ok()?,
            &Self::expected_transfers(charge).ok()?,
            charge.machine_token_enabled(),
        )
    }
}
