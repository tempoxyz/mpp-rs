//! Challenge binding of the attribution memos on matched transfers.

use alloy::primitives::Address;

use crate::protocol::traits::VerificationError;
use crate::tempo::attribution;

use super::matching::TransferEffect;
use super::receipt_logs::MatchedTransferLog;

/// The attribution memos bound to one challenge: its realm and challenge ID,
/// whatever the client. The expected fingerprints are hashed once, so a
/// verification compares every memo against them without hashing again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChallengeBinding {
    server: [u8; 10],
    nonce: [u8; 7],
}

impl ChallengeBinding {
    pub(super) fn new(challenge_id: &str, realm: &str) -> Self {
        let expected = attribution::encode(challenge_id, realm, None);
        let mut server = [0u8; 10];
        server.copy_from_slice(&expected[5..15]);
        let mut nonce = [0u8; 7];
        nonce.copy_from_slice(&expected[25..32]);
        Self { server, nonce }
    }

    /// Whether `memo` is an attribution memo bound to this challenge.
    pub(super) fn is_bound(&self, memo: &[u8; 32]) -> bool {
        attribution::is_mpp_memo(memo) && memo[5..15] == self.server && memo[25..32] == self.nonce
    }
}

/// Require challenge-bound attribution on the matched transfers of a settled
/// receipt.
///
/// The transfer already settled to the recipient, so another payment would
/// not help: a failure is reported as a replayed credential (403, no
/// challenge) rather than a retryable verification failure.
pub(super) fn assert_challenge_bound_memo(
    matched_logs: &[MatchedTransferLog],
    challenge_id: &str,
    realm: &str,
) -> Result<(), VerificationError> {
    let memos = matched_logs.iter().filter_map(|log| match log {
        MatchedTransferLog::Transfer => None,
        MatchedTransferLog::Memo(memo) => Some(memo),
    });
    assert_challenge_bound_memos(memos, challenge_id, realm)
        .map_err(|error| VerificationError::credential_replayed(error.message))
}

/// Require a challenge-bound attribution memo among the memos of the matched
/// transfers, and reject MPP attribution for any other challenge or server.
///
/// Otherwise one transaction could carry attribution for several challenges
/// and be accepted for each of them. Non-MPP memos are ignored.
pub(super) fn assert_challenge_bound_memos<'a>(
    memos: impl IntoIterator<Item = &'a [u8; 32]>,
    challenge_id: &str,
    realm: &str,
) -> Result<(), VerificationError> {
    // Hashes the expected realm and challenge ID once, on the first
    // attribution memo.
    let mut binding = None;
    assert_bound_memos(memos, |memo| {
        binding
            .get_or_insert_with(|| ChallengeBinding::new(challenge_id, realm))
            .is_bound(memo)
    })
}

/// [`assert_challenge_bound_memos`] with the challenge's binding already
/// built.
pub(super) fn assert_memos_bound_to<'a>(
    memos: impl IntoIterator<Item = &'a [u8; 32]>,
    binding: &ChallengeBinding,
) -> Result<(), VerificationError> {
    assert_bound_memos(memos, |memo| binding.is_bound(memo))
}

fn assert_bound_memos<'a>(
    memos: impl IntoIterator<Item = &'a [u8; 32]>,
    mut is_bound: impl FnMut(&[u8; 32]) -> bool,
) -> Result<(), VerificationError> {
    let mut bound = false;
    for memo in memos {
        if !attribution::is_mpp_memo(memo) {
            continue;
        }
        if !is_bound(memo) {
            return Err(challenge_bound_memo_error());
        }
        bound = true;
    }

    if bound {
        Ok(())
    } else {
        Err(challenge_bound_memo_error())
    }
}

/// Reject any MPP attribution memo among `memos` that is not bound to this
/// Challenge, without requiring one: mppx's `isChallengeBound` when the
/// attribution memo is not required (a pull transaction the server co-signs).
pub(super) fn reject_unbound_attribution<'a>(
    memos: impl IntoIterator<Item = &'a [u8; 32]>,
    challenge_id: &str,
    realm: &str,
) -> Result<(), VerificationError> {
    let mut binding = None;
    for memo in memos {
        if attribution::is_mpp_memo(memo)
            && !binding
                .get_or_insert_with(|| ChallengeBinding::new(challenge_id, realm))
                .is_bound(memo)
        {
            return Err(challenge_bound_memo_error());
        }
    }
    Ok(())
}

/// Reject the matched transfers, given by their memos, when one carries no
/// attribution memo bound to the challenge `binding` names and `transfers`,
/// all the transaction's transfers, pay another challenge in `currency`.
///
/// A transfer without this challenge's attribution memo (a plain split) is
/// not tied to it, so another challenge paid in the same transaction could
/// count it too. A transfer of zero pays no challenge, since every expected
/// transfer has an amount, so another challenge's memo on one doesn't count.
pub(super) fn reject_unbound_match_paying_other_challenge<'a>(
    transfers: &[TransferEffect],
    matched_memos: impl IntoIterator<Item = Option<&'a [u8; 32]>>,
    currency: Address,
    binding: &ChallengeBinding,
) -> Result<(), VerificationError> {
    let unbound_match = matched_memos
        .into_iter()
        .any(|memo| !memo.is_some_and(|memo| binding.is_bound(memo)));
    let pays_other_challenge = transfers.iter().any(|transfer| {
        transfer.token == currency
            && !transfer.amount.is_zero()
            && transfer
                .memo
                .is_some_and(|memo| attribution::is_mpp_memo(&memo) && !binding.is_bound(&memo))
    });
    if unbound_match && pays_other_challenge {
        return Err(challenge_bound_memo_error());
    }
    Ok(())
}

pub(super) fn is_challenge_bound_memo(memo: &[u8; 32], challenge_id: &str, realm: &str) -> bool {
    attribution::verify_server(memo, realm)
        && attribution::verify_challenge_binding(memo, challenge_id)
}

pub(super) fn challenge_bound_memo_error() -> VerificationError {
    VerificationError::new("Payment verification failed: memo is not bound to this challenge.")
}
