//! Zone credentials (push mode): a Zone withdrawal settled on Tempo paid the
//! recipient, as mppx's `validateZoneCredential`.

use alloy::network::ReceiptResponse;
use alloy::primitives::{B256, U256};
use alloy::providers::Provider;
use tempo_alloy::TempoNetwork;

use crate::protocol::core::{ChallengeEcho, PaymentPayload, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{ErrorCode, VerificationError};

use super::super::{zone, TempoChargeExt, METHOD_NAME};
use super::hash_credential::ensure_no_server_memo;
use super::memo::assert_challenge_bound_memos;
use super::ChargeMethod;
use crate::store::{Namespace, ReplayLedger};

/// The ledger key that makes a Zone withdrawal single-use, in
/// [`Namespace::TEMPO_ZONE`]: portal and sender tag like mppx's
/// `mppx:charge:zone:<portal>:<senderTag>`.
fn zone_replay_id(portal: alloy::primitives::Address, sender_tag: B256) -> String {
    format!("{portal:#x}:{sender_tag:#x}")
}

/// The challenge's expiry when it has passed, or `None` while it is valid or
/// carries none. Server-level verification already requires a well-formed
/// `expires`; a malformed one is refused here too.
pub(super) fn expired_at(
    expires: Option<&str>,
) -> Result<Option<time::OffsetDateTime>, VerificationError> {
    let Some(expires) = expires else {
        return Ok(None);
    };
    let expires_at =
        time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
            .map_err(|_| {
                VerificationError::invalid_challenge("Invalid expires timestamp in challenge")
            })?;
    Ok((expires_at <= time::OffsetDateTime::now_utc()).then_some(expires_at))
}

fn parse_b256(value: Option<&str>, field: &str) -> Result<B256, VerificationError> {
    let value = value.unwrap_or_default();
    let hex = value.strip_prefix("0x").ok_or_else(|| {
        VerificationError::with_code(
            format!("Invalid Zone credential {field}."),
            ErrorCode::InvalidCredential,
        )
    })?;
    if hex.len() != 64 {
        return Err(VerificationError::with_code(
            format!("Invalid Zone credential {field}."),
            ErrorCode::InvalidCredential,
        ));
    }
    value.parse::<B256>().map_err(|_| {
        VerificationError::with_code(
            format!("Invalid Zone credential {field}."),
            ErrorCode::InvalidCredential,
        )
    })
}

/// Reject a Zone credential that claims a source, as mpp-go does: nothing
/// ties a Zone withdrawal's payer to a source DID on Tempo, so an unchecked
/// one must not reach the receipt or [`ChargeValidation`](crate::protocol::traits::ChargeValidation).
pub(super) fn ensure_zone_credential_has_no_source(
    source: Option<&str>,
) -> Result<(), VerificationError> {
    if source.is_some() {
        return Err(VerificationError::with_code(
            "Zone credentials must not carry a source.",
            ErrorCode::InvalidCredential,
        ));
    }
    Ok(())
}

/// Whether a block produced at `settled_at_ms` (Unix milliseconds) precedes
/// `expires_at`. The comparison keeps the expiry's sub-millisecond part, so
/// a block in the expiry's own millisecond but before its fraction counts as
/// earlier.
fn settled_before(settled_at_ms: u64, expires_at: time::OffsetDateTime) -> bool {
    i128::from(settled_at_ms) * 1_000_000 < expires_at.unix_timestamp_nanos()
}

fn zone_withdrawal_not_found() -> VerificationError {
    VerificationError::new("Payment verification failed: Zone withdrawal not found.")
}

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    /// Verify a payment that a Zone withdrawal settled on Tempo: the portal's
    /// `WithdrawalProcessed` event pays the recipient, and the withdrawal's
    /// memo in the `processWithdrawals` calldata binds it to this challenge.
    ///
    /// Refuse a transaction whose block is not older than `expires_at`: a
    /// `hash` or `zone` Credential presented after its challenge expired
    /// paid for it only if its transaction was mined before then, as mppx's
    /// `assertSettledBeforeExpiry`.
    pub(super) async fn ensure_settled_before(
        &self,
        receipt: &<TempoNetwork as alloy::network::Network>::ReceiptResponse,
        expires_at: time::OffsetDateTime,
    ) -> Result<(), VerificationError> {
        let block_number = receipt
            .block_number()
            .ok_or_else(|| VerificationError::pending("Payment transaction is not mined yet."))?;
        let block = self
            .provider
            .get_block_by_number(block_number.into())
            .await
            .map_err(|e| VerificationError::network_error(format!("Failed to fetch block: {e}")))?
            .ok_or_else(|| {
                VerificationError::network_error(format!("Block {block_number} not found"))
            })?;
        // Tempo blocks have millisecond timestamps: `BlockHeader::timestamp`
        // is only the seconds, so a settlement later in the expiry's second
        // would pass as earlier.
        if !settled_before(block.header.inner.inner.timestamp_millis(), expires_at) {
            return Err(VerificationError::expired(
                "Payment expired: the payment settled after its challenge expired.",
            ));
        }
        Ok(())
    }

    pub(super) async fn verify_zone(
        &self,
        payload: &PaymentPayload,
        charge: &ChargeRequest,
        challenge: &ChallengeEcho,
        reserve: bool,
    ) -> Result<Receipt, VerificationError> {
        let hash = parse_b256(Some(payload.data()), "hash")?;
        let sender_tag = parse_b256(payload.zone_sender_tag(), "senderTag")?;
        // A server's `credential_grace` lets a zone Credential arrive
        // after its challenge expired, but never past the grace, and only for
        // a challenge issued with the grace on: one carrying the HMAC-bound
        // `_mppx_expiry_grace` marker in its `opaque`.
        let expired = expired_at(challenge.expires.as_deref())?;
        if let Some(expires_at) = expired {
            let grace =
                if crate::protocol::core::expiry_grace::has_expiry_grace(challenge.opaque.as_ref())
                {
                    self.credential_grace
                } else {
                    std::time::Duration::ZERO
                };
            if time::OffsetDateTime::now_utc() >= expires_at + grace {
                return Err(VerificationError::expired(format!(
                    "Challenge expired at {}",
                    challenge.expires.as_deref().unwrap_or_default()
                )));
            }
        }
        let zone_id = payload
            .zone_id()
            .filter(|id| zone::is_id(u64::from(*id)))
            .ok_or_else(|| {
                VerificationError::with_code("Invalid Zone ID.", ErrorCode::InvalidCredential)
            })?;

        let details = charge
            .tempo_method_details()
            .map_err(|e| VerificationError::new(format!("Invalid charge request: {e}")))?;
        if !zone::is_accepted(details.zones.as_ref(), zone_id) {
            return Err(VerificationError::new(format!(
                "Payment verification failed: Zone is not accepted for this challenge (zoneId {zone_id})."
            )));
        }
        if details.splits.is_some() {
            return Err(VerificationError::new(
                "Payment verification failed: Zone credentials do not support split payments.",
            ));
        }
        // A withdrawal's memo binds it to this challenge, so it can't carry
        // the server's memo: refuse, as the client never pays such a
        // challenge from a Zone.
        ensure_no_server_memo(charge, challenge, "Zone")?;

        let recipient = charge.recipient_address().map_err(|e| {
            VerificationError::new(format!("Invalid recipient address in request: {e}"))
        })?;
        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {e}"))
        })?;
        let amount = charge
            .amount_u256()
            .map_err(|e| VerificationError::new(format!("Invalid amount in request: {e}")))?;

        let portal = zone::portal_address(zone_id);
        let receipt = self
            .provider
            .get_transaction_receipt(hash)
            .await
            .map_err(|e| VerificationError::network_error(format!("Failed to fetch receipt: {e}")))?
            .ok_or_else(|| {
                VerificationError::pending(format!(
                    "Transaction {hash:#x} not found or not yet mined"
                ))
            })?;
        if !receipt.status() {
            return Err(VerificationError::transaction_failed(
                "Payment verification failed: settlement transaction reverted.",
            ));
        }

        let event = zone::find_processed_event(
            receipt.logs().iter().map(|log| &log.inner),
            portal,
            sender_tag,
        )
        .ok_or_else(|| {
            VerificationError::new("Payment verification failed: Zone withdrawal not settled.")
        })?;
        if !event.callbackSuccess {
            return Err(VerificationError::new(
                "Payment verification failed: Zone withdrawal bounced.",
            ));
        }

        // The event has no memo, so the calldata's withdrawal shows what was
        // paid and for which challenge.
        let transaction = self
            .provider
            .get_transaction_by_hash(hash)
            .await
            .map_err(|e| {
                VerificationError::network_error(format!("Failed to fetch transaction: {e}"))
            })?
            .ok_or_else(zone_withdrawal_not_found)?;
        let withdrawal =
            zone::find_withdrawal(transaction.inner.inner().calls(), portal, sender_tag)
                .ok_or_else(zone_withdrawal_not_found)?;
        if withdrawal.gasLimit != 0
            || withdrawal.to != recipient
            || withdrawal.token != currency
            || U256::from(withdrawal.amount) != amount
        {
            return Err(zone_withdrawal_not_found());
        }
        // The withdrawal already settled to the recipient, so another payment
        // would not help: an unbound memo is a replay, as for hash credentials.
        assert_challenge_bound_memos([&withdrawal.memo.0], &challenge.id, &challenge.realm)
            .map_err(|error| VerificationError::credential_replayed(error.message))?;

        // Only a withdrawal settled before the expiry paid for an expired
        // challenge.
        if let Some(expires_at) = expired {
            self.ensure_settled_before(&receipt, expires_at).await?;
        }

        if let Some(ledger) = self.ledger() {
            let replay_id = zone_replay_id(portal, sender_tag);
            let record_error =
                |e| VerificationError::internal(format!("Failed to record Zone withdrawal: {e}"));
            let check_error =
                |e| VerificationError::internal(format!("Failed to check Zone withdrawal: {e}"));
            let used = if reserve {
                !ledger
                    .claim(Namespace::TEMPO_ZONE, &replay_id, None, ReplayLedger::NEVER)
                    .await
                    .map_err(record_error)?
                    .is_claimed()
            } else {
                ledger
                    .is_claimed(Namespace::TEMPO_ZONE, &replay_id)
                    .await
                    .map_err(check_error)?
            };
            if used {
                return Err(VerificationError::credential_replayed(
                    "Zone withdrawal has already been used.",
                ));
            }
        }

        Ok(Receipt::success(
            METHOD_NAME,
            format!("{:#x}", receipt.transaction_hash()),
        ))
    }
}

#[cfg(test)]
mod settled_before_tests {
    use super::settled_before;

    #[test]
    fn keeps_the_expiry_sub_millisecond_part() {
        let expires =
            time::OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_000_500_000).unwrap();
        // The expiry's own millisecond, before its 500 µs fraction.
        assert!(settled_before(1_700_000_000_000, expires));
        assert!(!settled_before(1_700_000_000_001, expires));
        let exact =
            time::OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_000_000_000).unwrap();
        assert!(settled_before(1_699_999_999_999, exact));
        assert!(!settled_before(1_700_000_000_000, exact));
    }
}
