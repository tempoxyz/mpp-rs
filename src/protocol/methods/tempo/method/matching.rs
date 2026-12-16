//! Matching the TIP-20 transfers of a transaction against the transfers a
//! charge expects.

use alloy::primitives::{Address, U256};

use crate::protocol::traits::VerificationError;

use crate::tempo::attribution;

use super::super::transfers::Transfer;
use super::super::zone;
use super::memo::{challenge_bound_memo_error, ChallengeBinding};
use super::receipt_logs::ReceiptSenderPolicy;

/// A TIP-20 transfer made by a transaction, read from one of its calls or
/// from its receipt logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TransferEffect {
    pub(super) token: Address,
    /// The sender. Only a receipt log names one: a call is made by whoever
    /// signed the transaction.
    pub(super) from: Option<Address>,
    pub(super) to: Address,
    pub(super) amount: U256,
    pub(super) memo: Option<[u8; 32]>,
}

/// Where the transfers given to [`match_transfers`] were read from.
pub(super) enum TransferSource<'a> {
    /// The calls of a transaction that is not broadcast yet. An expected
    /// transfer without a memo takes the first matching call.
    Calls,
    /// The receipt logs. An expected transfer without a memo takes a memo
    /// transfer before a plain one, and the sender of every matched transfer
    /// must satisfy the policy.
    ReceiptLogs(ReceiptSenderPolicy<'a>),
}

impl TransferSource<'_> {
    fn allows_sender(&self, transfer: &TransferEffect) -> bool {
        match self {
            Self::Calls => true,
            Self::ReceiptLogs(policy) => transfer.from.is_some_and(|from| policy.allows(from)),
        }
    }
}

/// Assign each expected transfer a distinct transfer of the transaction and
/// return the assigned transfers.
///
/// A transfer matches when token, recipient and amount are equal and, if the
/// expected transfer names a memo, the memo is equal too. Expected transfers
/// with a memo are assigned first, so that one without a memo cannot take the
/// transfer another one needs. With `binding`, one without a memo takes a
/// transfer carrying that challenge's attribution memo before any other, so
/// which transfer it takes doesn't depend on their order.
pub(super) fn match_transfers(
    transfers: &[TransferEffect],
    source: TransferSource<'_>,
    currency: Address,
    expected: &[Transfer],
    binding: Option<&ChallengeBinding>,
) -> Result<Vec<TransferEffect>, VerificationError> {
    let mut sorted_expected: Vec<&Transfer> = expected.iter().collect();
    sorted_expected.sort_by_key(|t| if t.memo.is_some() { 0 } else { 1 });

    let mut used = vec![false; transfers.len()];
    let mut matched = Vec::with_capacity(expected.len());

    for expected in sorted_expected {
        check_expected_transfer(expected)?;

        // `with_memo` narrows an expected transfer without a memo to
        // transfers that carry one (`Some(true)`) or do not (`Some(false)`),
        // and `bound` to transfers carrying `binding`'s attribution memo.
        let find = |with_memo: Option<bool>, bound: bool| {
            transfers.iter().enumerate().position(|(index, transfer)| {
                !used[index]
                    // A Zone portal's payout settles a Zone withdrawal, which pays
                    // only through its `zone` Credential, so the same settlement
                    // can't also be redeemed by transaction hash.
                    && !transfer.from.is_some_and(zone::is_portal_address)
                    && transfer.token == currency
                    && transfer.to == expected.recipient
                    && transfer.amount == expected.amount
                    && match expected.memo {
                        Some(memo) => transfer.memo == Some(memo),
                        None => {
                            with_memo.is_none_or(|with_memo| transfer.memo.is_some() == with_memo)
                                && (!bound
                                    || transfer.memo.is_some_and(|memo| {
                                        binding.is_some_and(|binding| binding.is_bound(&memo))
                                    }))
                        }
                    }
                    // Last, so that `validate_sender` only sees transfers that
                    // match otherwise.
                    && source.allows_sender(transfer)
            })
        };

        let index = match expected.memo {
            Some(_) => find(None, false),
            None => {
                let bound = if binding.is_some() {
                    find(None, true)
                } else {
                    None
                };
                bound.or_else(|| match source {
                    TransferSource::ReceiptLogs(_) => {
                        find(Some(true), false).or_else(|| find(Some(false), false))
                    }
                    TransferSource::Calls => find(None, false),
                })
            }
        };

        let Some(index) = index else {
            let memo = if expected.memo.is_some() {
                " with memo"
            } else {
                ""
            };
            return Err(VerificationError::new(match source {
                TransferSource::Calls => format!(
                    "Invalid transaction: no matching transfer call found for {} to {}{memo}",
                    expected.amount, expected.recipient
                ),
                TransferSource::ReceiptLogs(_) => format!(
                    "No matching transfer event found for {} to {}{memo}",
                    expected.amount, expected.recipient
                ),
            }));
        };

        used[index] = true;
        matched.push(transfers[index]);
    }

    Ok(matched)
}

/// [`match_transfers`] over the receipt logs of a push payment (hash
/// credential) for the challenge `binding` names.
///
/// The primary transfer (the first expected) must carry this challenge's
/// attribution memo. No expected transfer takes one carrying another
/// challenge's attribution memo, so transfers paying other challenges in the
/// same transaction are skipped rather than matched. An expected transfer
/// without a memo (a split) takes one carrying this challenge's attribution
/// memo first, else the first other transfer that fits, and checks the sender
/// of that one only.
///
/// A transfer that fits but carries no attribution memo bound to this
/// challenge, where one is needed, fails as a replayed credential: the
/// receipt is settled, so another payment would not help.
pub(super) fn match_bound_transfers(
    transfers: &[TransferEffect],
    policy: &ReceiptSenderPolicy<'_>,
    currency: Address,
    expected: &[Transfer],
    binding: &ChallengeBinding,
) -> Result<Vec<TransferEffect>, VerificationError> {
    // Splits with a memo are assigned first, then the primary, then splits
    // without a memo, so that none takes the transfer another needs. A split
    // with a memo takes only a transfer carrying exactly that memo, which the
    // primary could also take when the memo is bound to this challenge.
    let mut sorted_expected: Vec<(bool, &Transfer)> = expected
        .iter()
        .enumerate()
        .map(|(index, transfer)| (index == 0, transfer))
        .collect();
    sorted_expected.sort_by_key(|(primary, t)| match (*primary, t.memo.is_some()) {
        (false, true) => 0,
        (true, _) => 1,
        (false, false) => 2,
    });

    let mut used = vec![false; transfers.len()];
    let mut matched = Vec::with_capacity(expected.len());

    for (primary, expected) in sorted_expected {
        check_expected_transfer(expected)?;

        let mut found = None;
        // The first usable transfer without this challenge's attribution
        // memo, taken by a split when none carries it.
        let mut fallback = None;
        // Whether a transfer fit but for its memo.
        let mut unbound = false;
        for (index, transfer) in transfers.iter().enumerate() {
            if used[index]
                || transfer.token != currency
                || transfer.to != expected.recipient
                || transfer.amount != expected.amount
            {
                continue;
            }
            let bound = transfer.memo.is_some_and(|memo| binding.is_bound(&memo));
            let memo_matches = if primary {
                bound
            } else if let Some(memo) = expected.memo {
                transfer.memo == Some(memo)
            } else {
                // Another challenge's attribution memo never counts.
                bound
                    || !transfer
                        .memo
                        .is_some_and(|memo| attribution::is_mpp_memo(&memo))
            };
            if !memo_matches {
                unbound |= primary || expected.memo.is_none();
                continue;
            }
            // A Zone portal's payout settles a Zone withdrawal, which pays
            // only through its `zone` Credential.
            if transfer.from.is_some_and(zone::is_portal_address) {
                continue;
            }
            let is_fallback = !primary && expected.memo.is_none() && !bound;
            if is_fallback && fallback.is_some() {
                continue;
            }
            // Last, so that `validate_sender` only sees transfers that
            // could be used.
            if !transfer.from.is_some_and(|from| policy.allows(from)) {
                continue;
            }
            if is_fallback {
                fallback = Some(index);
                continue;
            }
            found = Some(index);
            break;
        }

        let Some(index) = found.or(fallback) else {
            if unbound {
                return Err(VerificationError::credential_replayed(
                    challenge_bound_memo_error().message,
                ));
            }
            let memo = if expected.memo.is_some() {
                " with memo"
            } else {
                ""
            };
            return Err(VerificationError::new(format!(
                "No matching transfer event found for {} to {}{memo}",
                expected.amount, expected.recipient
            )));
        };

        used[index] = true;
        matched.push(transfers[index]);
    }

    Ok(matched)
}

fn check_expected_transfer(expected: &Transfer) -> Result<(), VerificationError> {
    if expected.amount.is_zero() {
        return Err(VerificationError::new(
            "Invalid amount: expected_amount must be greater than zero".to_string(),
        ));
    }
    if expected.recipient.is_zero() {
        return Err(VerificationError::new(
            "Invalid recipient: expected_recipient cannot be the zero address".to_string(),
        ));
    }
    Ok(())
}
