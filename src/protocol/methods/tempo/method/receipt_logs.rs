//! Matching the TIP-20 transfer logs of a receipt against the expected transfers.

use alloy::primitives::Address;
use alloy::rpc::types::Log;
use alloy::sol_types::SolEvent;
use tempo_alloy::contracts::precompiles::ITIP20;

use crate::protocol::traits::VerificationError;
use crate::tempo::attribution;

use super::super::transfers::Transfer;
use super::matching::{match_bound_transfers, match_transfers, TransferEffect, TransferSource};
use super::memo::{assert_memos_bound_to, challenge_bound_memo_error, ChallengeBinding};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MatchedTransferLog {
    Transfer,
    Memo([u8; 32]),
}

pub(super) struct ReceiptSenderPolicy<'a> {
    pub(super) expected_sender: Address,
    pub(super) source: Option<&'a str>,
    pub(super) validate_sender: Option<&'a ValidateSenderCallback>,
    pub(super) transaction_sender: Address,
    pub(super) settlement_senders: &'a [Address],
}

impl ReceiptSenderPolicy<'_> {
    /// Whether a transfer sent by `sender` counts towards the payment: the
    /// expected sender, a settlement sender acting for it, or a sender
    /// `validate_sender` authorizes.
    pub(super) fn allows(&self, sender: Address) -> bool {
        sender == self.expected_sender
            || (self.transaction_sender == self.expected_sender
                && self.settlement_senders.contains(&sender))
            || self.validate_sender.is_some_and(|cb| {
                cb(SenderValidation {
                    expected_sender: self.expected_sender,
                    sender,
                    source: self.source,
                })
            })
    }
}

/// Whether `a` and `b` are the `Transfer` and `TransferWithMemo` events of
/// the same transfer.
fn is_twin(a: &TransferEffect, b: &TransferEffect) -> bool {
    a.memo.is_some() != b.memo.is_some()
        && a.token == b.token
        && a.from == b.from
        && a.to == b.to
        && a.amount == b.amount
}

fn parse_receipt_transfer_log(log: &Log) -> Option<TransferEffect> {
    let token = log.address();
    if let Ok(transfer) = ITIP20::Transfer::decode_log_data(log.data()) {
        return Some(TransferEffect {
            token,
            from: Some(transfer.from),
            to: transfer.to,
            amount: transfer.amount,
            memo: None,
        });
    }

    let transfer = ITIP20::TransferWithMemo::decode_log_data(log.data()).ok()?;
    Some(TransferEffect {
        token,
        from: Some(transfer.from),
        to: transfer.to,
        amount: transfer.amount,
        memo: Some(transfer.memo.0),
    })
}

/// Parse receipt logs into transfer effects, one per token transfer.
///
/// TIP-20 `transferWithMemo` emits `Transfer` immediately followed by
/// `TransferWithMemo` for the same transfer. Such adjacent pairs are merged
/// into one memo effect so a single transfer cannot satisfy two expected
/// transfers.
fn receipt_transfer_effects(logs: &[Log]) -> Vec<TransferEffect> {
    let mut parsed = logs.iter().map(parse_receipt_transfer_log).peekable();
    let mut effects = Vec::new();

    while let Some(log) = parsed.next() {
        let Some(log) = log else {
            continue;
        };
        let twin = parsed
            .peek()
            .and_then(|next| next.filter(|next| is_twin(&log, next)));
        if let Some(twin) = twin {
            parsed.next();
            effects.push(if log.memo.is_some() { log } else { twin });
        } else {
            effects.push(log);
        }
    }

    effects
}

/// Verify that all expected transfers are present in the receipt logs and
/// return the matched transfers.
pub(super) fn match_receipt_transfers(
    logs: &[Log],
    currency: Address,
    expected: &[Transfer],
    sender_policy: ReceiptSenderPolicy<'_>,
) -> Result<Vec<TransferEffect>, VerificationError> {
    match_transfers(
        &receipt_transfer_effects(logs),
        TransferSource::ReceiptLogs(sender_policy),
        currency,
        expected,
    )
}

/// Match the receipt logs of a push payment (hash credential) for the
/// challenge `binding` names, and return the matched transfers.
///
/// Matching follows [`match_bound_transfers`]: transfers paying other
/// challenges in a batched transaction are skipped. The matched transfers
/// must carry this challenge's attribution memo and no other's. A matched
/// transfer without this challenge's attribution memo (a plain split) is not
/// tied to it, so another challenge paid in the same transaction could count
/// it again once this hash's replay record expires: such a transfer counts
/// only when the transaction pays no other challenge.
///
/// The receipt is settled, so a memo bound to another challenge fails as a
/// replayed credential.
pub(super) fn match_push_receipt_transfers(
    logs: &[Log],
    currency: Address,
    expected: &[Transfer],
    sender_policy: ReceiptSenderPolicy<'_>,
    binding: &ChallengeBinding,
) -> Result<Vec<TransferEffect>, VerificationError> {
    let effects = receipt_transfer_effects(logs);
    let matched = match_bound_transfers(&effects, &sender_policy, currency, expected, binding)?;
    let replayed = |error: VerificationError| VerificationError::credential_replayed(error.message);

    assert_memos_bound_to(
        matched.iter().filter_map(|transfer| transfer.memo.as_ref()),
        binding,
    )
    .map_err(replayed)?;

    reject_unbound_match_paying_other_challenge(
        &effects,
        matched.iter().map(|transfer| transfer.memo.as_ref()),
        currency,
        binding,
    )?;

    Ok(matched)
}

/// Apply [`match_push_receipt_transfers`]' rule for transfers without this
/// challenge's attribution memo to the transfers a pull payment's receipt
/// matched: such a transfer counts only when the transaction pays no other
/// challenge.
///
/// The receipt is settled, so a failure is a replayed credential.
pub(super) fn reject_unbound_logs_paying_other_challenge(
    logs: &[Log],
    currency: Address,
    matched_logs: &[MatchedTransferLog],
    binding: &ChallengeBinding,
) -> Result<(), VerificationError> {
    reject_unbound_match_paying_other_challenge(
        &receipt_transfer_effects(logs),
        matched_logs.iter().map(|log| match log {
            MatchedTransferLog::Transfer => None,
            MatchedTransferLog::Memo(memo) => Some(memo),
        }),
        currency,
        binding,
    )
}

/// Reject the matched transfers, given by their memos, when one carries no
/// attribution memo bound to the challenge `binding` names and `effects`, the
/// transaction's transfers, pay another challenge in `currency`.
///
/// A transfer without this challenge's attribution memo (a plain split) is
/// not tied to it, so another challenge paid in the same transaction could
/// count it too.
fn reject_unbound_match_paying_other_challenge<'a>(
    effects: &[TransferEffect],
    matched_memos: impl IntoIterator<Item = Option<&'a [u8; 32]>>,
    currency: Address,
    binding: &ChallengeBinding,
) -> Result<(), VerificationError> {
    let unbound_match = matched_memos
        .into_iter()
        .any(|memo| !memo.is_some_and(|memo| binding.is_bound(memo)));
    let pays_other_challenge = effects.iter().any(|effect| {
        effect.token == currency
            && effect
                .memo
                .is_some_and(|memo| attribution::is_mpp_memo(&memo) && !binding.is_bound(&memo))
    });
    if unbound_match && pays_other_challenge {
        return Err(VerificationError::credential_replayed(
            challenge_bound_memo_error().message,
        ));
    }
    Ok(())
}

/// Verify that all expected transfers are present in the receipt logs.
pub(super) fn match_receipt_transfer_logs_with_settlement(
    logs: &[Log],
    currency: Address,
    expected: &[Transfer],
    sender_policy: ReceiptSenderPolicy<'_>,
) -> Result<Vec<MatchedTransferLog>, VerificationError> {
    Ok(
        match_receipt_transfers(logs, currency, expected, sender_policy)?
            .into_iter()
            .map(|transfer| {
                transfer
                    .memo
                    .map_or(MatchedTransferLog::Transfer, MatchedTransferLog::Memo)
            })
            .collect(),
    )
}

/// Arguments passed to a [`ValidateSenderCallback`] on a sender mismatch.
#[derive(Debug, Clone, Copy)]
pub struct SenderValidation<'a> {
    /// The expected sender (source address, or receipt sender if no source).
    pub expected_sender: Address,
    /// The actual `from` address on the transfer log.
    pub sender: Address,
    /// The raw credential source DID, if provided.
    pub source: Option<&'a str>,
}

/// Authorizes a transfer whose sender differs from the expected sender;
/// return `true` to accept.
pub type ValidateSenderCallback =
    dyn for<'a> Fn(SenderValidation<'a>) -> bool + Send + Sync + 'static;
