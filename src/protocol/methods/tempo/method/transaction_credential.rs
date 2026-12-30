//! Transaction credentials (pull mode): the server validates and broadcasts
//! the client's signed transaction.

use alloy::consensus::transaction::SignerRecoverable;
use alloy::eips::Decodable2718;
use alloy::network::ReceiptResponse;
use alloy::primitives::{keccak256, Address, Bytes, TxKind, B256};
use alloy::providers::Provider;
use alloy::transports::{RpcError, TransportErrorKind};
use tempo_alloy::primitives::transaction::Call;
use tempo_alloy::TempoNetwork;

use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::VerificationError;
use crate::store::{AtomicStoreExt, Change, Namespace, ReplayLedger};

use super::super::transfers::Transfer;
use super::super::{proof, TempoChargeExt};
use super::calls::{validate_fee_payer_calls, PaymentCalls};
use super::fee_payer::FeePayerPolicy;
use super::matching::{match_transfers, TransferSource};
use super::memo::{
    assert_challenge_bound_memo, assert_memos_bound_to, challenge_bound_memo_error,
    is_challenge_bound_memo, reject_unbound_attribution,
    reject_unbound_match_paying_other_challenge, ChallengeBinding,
};
use super::receipt_logs::{
    match_receipt_transfer_logs_with_settlement, reject_unbound_logs_paying_other_challenge,
    MatchedTransferLog, ReceiptSenderPolicy,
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
        None,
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
    funding_currency(
        &signed.tx().calls,
        chain_id,
        charge.currency_address().ok()?,
        &super::super::transfers::get_request_transfers(charge).ok()?,
        charge.machine_token_enabled(),
    )
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct TransactionValidationOptions<'a> {
    pub(super) require_exact_calls: bool,
    pub(super) machine_token_enabled: bool,
    pub(super) challenge_binding: Option<(&'a str, &'a str)>,
    /// With `challenge_binding`, the matched transfers need not carry its
    /// attribution memo, but may carry no other Challenge's: see
    /// [`bound_memo_optional`].
    pub(super) bound_memo_optional: bool,
}

/// The confirmed receipt of a broadcast `transaction` Credential reverted,
/// so the payment never settles, as mppx's `VerificationFailedError` with
/// `details.revertedTransaction`.
///
/// It is the [`std::error::Error::source`] of the [`VerificationError`]
/// (`transaction reverted`) the charge method returns.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RevertedTransactionError {
    /// Hash of the reverted transaction: the exact bytes that were broadcast.
    pub reverted_transaction: B256,
}

impl std::fmt::Display for RevertedTransactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transaction {:#x} reverted", self.reverted_transaction)
    }
}

impl std::error::Error for RevertedTransactionError {}

/// The error code `eth_sendRawTransactionSync` answers with when the node
/// admitted the transaction but no receipt arrived in time (EIP-7966).
const SYNC_SEND_TIMEOUT_CODE: i64 = 4;

/// The JSON-RPC internal error code. A gateway that fails with a 5xx often
/// answers with it, and alloy reads a JSON-RPC error body of a 5xx as an
/// error answer, dropping the status mppx reads as ambiguous, so this code
/// proves no refusal of this send.
const INTERNAL_ERROR_CODE: i64 = -32603;

/// How a failed `eth_sendRawTransactionSync` left this server's send, as
/// mppx classifies it (`isAmbiguousBroadcastError` and
/// `isDuplicateBroadcastError` in `tempo/server/Charge.ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendFailure {
    /// The node may hold this send: the reply was lost or unreadable, a
    /// gateway failed with an internal error (-32603) or an HTTP error that is
    /// no JSON-RPC answer, or the node pooled the transaction but no receipt
    /// arrived in time (EIP-7966 code 4).
    Unknown,
    /// The node refused this send because it already holds or has mined the
    /// transaction or its nonce: whoever sent it, this send was not it.
    Duplicate,
    /// Any other JSON-RPC error answer: the send was refused and proves
    /// nothing about who sent the transaction.
    Refused,
}

/// Messages with which a node refuses a send because it already holds or has
/// mined a transaction with this hash or nonce, matched case-insensitively as
/// whole words, as mppx's `\b` pattern does: "unknown transaction" names no
/// duplicate.
const DUPLICATE_SEND_MESSAGES: [&str; 5] = [
    "already known",
    "known transaction",
    "expiringnoncereplay",
    "nonce too low",
    "nonce already used",
];

fn is_duplicate_send_message(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    DUPLICATE_SEND_MESSAGES.iter().any(|duplicate| {
        message.match_indices(duplicate).any(|(start, _)| {
            !message[..start].ends_with(is_word)
                && !message[start + duplicate.len()..].starts_with(is_word)
        })
    })
}

/// Largest raw JSON text whose strings are decoded for a duplicate match.
/// Longer text is matched only raw, as before decoding was added.
const MAX_DECODED_JSON_BYTES: usize = 64 * 1024;

/// Deepest array or object nesting the decoded match walks into.
const MAX_DECODED_JSON_DEPTH: usize = 16;

/// Most strings, keys included, the decoded match reads.
const MAX_DECODED_JSON_STRINGS: usize = 256;

/// Object keys under which an error carries its message. Decoded strings
/// count only when every key on their path is one of these, so a gateway's
/// own text, such as retry advice that quotes a node's message, names no
/// duplicate.
const DUPLICATE_SEND_MESSAGE_KEYS: [&str; 7] = [
    "data", "detail", "details", "error", "errors", "message", "reason",
];

/// Whether raw JSON text, such as an error answer's `data` or an HTTP error
/// body, names a duplicate: in its raw text, or in a string it decodes to
/// under a message key (see [`DUPLICATE_SEND_MESSAGE_KEYS`]). Escapes in the
/// raw text, such as `\nalready known`, would otherwise hide a message from
/// the whole-word match.
///
/// The decoded match streams the JSON without building a tree, reads keys
/// as plain text, and stays within [`MAX_DECODED_JSON_BYTES`],
/// [`MAX_DECODED_JSON_DEPTH`] and [`MAX_DECODED_JSON_STRINGS`]: past any
/// of them it names no duplicate, so the send's error code decides.
fn is_duplicate_send_json(raw: &str) -> bool {
    if is_duplicate_send_message(raw) {
        return true;
    }
    if raw.len() > MAX_DECODED_JSON_BYTES {
        return false;
    }
    let scan = JsonScan::default();
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    // A match ends the walk with an error, so read the flag whatever the
    // result.
    let _ = serde::de::DeserializeSeed::deserialize(
        JsonScanSeed {
            depth: 0,
            in_message: true,
            scan: &scan,
        },
        &mut deserializer,
    );
    scan.found.get()
}

/// State shared across one decoded match.
#[derive(Default)]
struct JsonScan {
    found: std::cell::Cell<bool>,
    strings: std::cell::Cell<usize>,
}

impl JsonScan {
    /// Counts one string read, failing past [`MAX_DECODED_JSON_STRINGS`].
    fn count_string<E: serde::de::Error>(&self) -> Result<(), E> {
        let strings = self.strings.get() + 1;
        self.strings.set(strings);
        if strings > MAX_DECODED_JSON_STRINGS {
            return Err(E::custom("too many strings"));
        }
        Ok(())
    }
}

/// Walks one JSON value at `depth`; `in_message` says whether every key on
/// its path is a message key.
#[derive(Clone, Copy)]
struct JsonScanSeed<'a> {
    depth: usize,
    in_message: bool,
    scan: &'a JsonScan,
}

impl JsonScanSeed<'_> {
    /// The seed for a value nested in this one, failing past
    /// [`MAX_DECODED_JSON_DEPTH`].
    fn nested<E: serde::de::Error>(self, in_message: bool) -> Result<Self, E> {
        if self.depth >= MAX_DECODED_JSON_DEPTH {
            return Err(E::custom("nested too deeply"));
        }
        Ok(Self {
            depth: self.depth + 1,
            in_message,
            scan: self.scan,
        })
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for JsonScanSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for JsonScanSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<(), E> {
        self.scan.count_string()?;
        if self.in_message && is_duplicate_send_message(text) {
            self.scan.found.set(true);
            return Err(E::custom("duplicate found"));
        }
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        let item = self.nested(self.in_message)?;
        while items.next_element_seed(item)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        let field = self.nested(self.in_message)?;
        while let Some(is_message_key) = fields.next_key_seed(JsonKeySeed(self.scan))? {
            fields.next_value_seed(JsonScanSeed {
                in_message: self.in_message && is_message_key,
                ..field
            })?;
        }
        Ok(())
    }
}

/// Reads an object key as plain text, whatever it says, and returns whether
/// it is a message key.
struct JsonKeySeed<'a>(&'a JsonScan);

impl<'de> serde::de::DeserializeSeed<'de> for JsonKeySeed<'_> {
    type Value = bool;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl serde::de::Visitor<'_> for JsonKeySeed<'_> {
    type Value = bool;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<bool, E> {
        self.0.count_string()?;
        Ok(DUPLICATE_SEND_MESSAGE_KEYS
            .iter()
            .any(|message_key| key.eq_ignore_ascii_case(message_key)))
    }
}

fn classify_send_failure(error: &RpcError<TransportErrorKind>) -> SendFailure {
    match error {
        // The node admitted this send and no receipt arrived in time: whatever
        // its text or `data` adds, such as a receipt lookup's diagnostics, the
        // send may land.
        RpcError::ErrorResp(payload) if payload.code == SYNC_SEND_TIMEOUT_CODE => {
            SendFailure::Unknown
        }
        // A gateway may carry the node's refusal in `data` under a generic
        // message, as mppx matches the message anywhere in the error.
        RpcError::ErrorResp(payload)
            if is_duplicate_send_message(&payload.message)
                || payload
                    .data
                    .as_ref()
                    .is_some_and(|data| is_duplicate_send_json(data.get())) =>
        {
            SendFailure::Duplicate
        }
        RpcError::ErrorResp(payload) => classify_error_code(payload.code),
        // A gateway may carry the node's refusal in an HTTP error body,
        // whatever its status. A `Retry-After` header doesn't change what the
        // error says.
        RpcError::Transport(kind)
            if kind
                .as_http_error()
                .is_some_and(|http| is_duplicate_send_json(&http.body)) =>
        {
            SendFailure::Duplicate
        }
        // alloy reads a JSON-RPC error body as an error answer whatever the
        // HTTP status, so any other HTTP error is no answer from the node,
        // such as a proxy's rate-limit page after it forwarded the send: like
        // a lost reply, it leaves the send's outcome unknown.
        RpcError::Transport(_) | RpcError::NullResp | RpcError::DeserError { .. } => {
            SendFailure::Unknown
        }
        _ => SendFailure::Refused,
    }
}

/// How a JSON-RPC error answer's `code` reads, once its text is known not to
/// name a duplicate: EIP-7966's timeout (4) or an internal error (-32603)
/// leave the send's outcome unknown; any other code refused it.
fn classify_error_code(code: i64) -> SendFailure {
    if code == SYNC_SEND_TIMEOUT_CODE || code == INTERNAL_ERROR_CODE {
        SendFailure::Unknown
    } else {
        SendFailure::Refused
    }
}

/// The store key of a transaction this server sent without learning the
/// outcome, recording the Challenge it was sent for (mppx's broadcast record).
fn own_broadcast_key(tx_hash: B256) -> String {
    format!("mpp:charge:own-broadcast:{tx_hash:#x}")
}

/// The ledger key (in [`Namespace::TEMPO_SUBMISSION`]) a transaction attempt
/// claims before it settles `tx_hash`, released only when it fails.
fn submission_id(tx_hash: B256) -> String {
    format!("{tx_hash:#x}")
}

/// Milliseconds since the Unix epoch.
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX))
}

/// Whether an own-broadcast record has not yet expired at `now` (ms).
fn broadcast_record_live(record: &serde_json::Value, now: u64) -> bool {
    record
        .get("expires")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|expires| expires > now)
}

/// Whether an own-broadcast record is live at `now` (ms) and records
/// `challenge_id`, as mppx's `isOwnBroadcast` checks.
fn broadcast_record_holds(record: &serde_json::Value, challenge_id: &str, now: u64) -> bool {
    broadcast_record_live(record, now)
        && record
            .get("challengeId")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|recorded| crate::protocol::core::constant_time_eq(recorded, challenge_id))
}

/// Whether a pull transaction for `charge` may pay without the Challenge's
/// attribution memo, as the mppx server decides it (`isChallengeBound` in
/// mppx's `tempo/server/Charge.ts`): only a transaction the server co-signs
/// as fee payer, for a Challenge without a body digest. Every other pull
/// transaction must carry it.
pub(super) fn bound_memo_optional(charge: &ChargeRequest, digest: Option<&str>) -> bool {
    charge.fee_payer() && digest.is_none()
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
            bound_memo_optional,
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

        let policy = FeePayerPolicy::resolve_for_transaction(
            expected_chain_id,
            self.fee_payer_policy_override.as_ref(),
            tx.key_authorization.as_ref(),
        );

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
                if bound_memo_optional {
                    reject_unbound_attribution(route.transfer.memo.as_ref(), challenge_id, realm)?;
                } else {
                    let memo = route.transfer.memo.ok_or_else(challenge_bound_memo_error)?;
                    if !is_challenge_bound_memo(&memo, challenge_id, realm) {
                        return Err(challenge_bound_memo_error());
                    }
                }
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

        // Where the attribution memo is required, a split takes a transfer
        // bound to this Challenge first.
        let binding = challenge_binding
            .filter(|_| !bound_memo_optional)
            .map(|(challenge_id, realm)| ChallengeBinding::new(challenge_id, realm));
        let transfers = calls.transfer_effects();
        let matched = match_transfers(
            &transfers,
            TransferSource::Calls,
            currency,
            expected,
            binding.as_ref(),
        )?;
        let memos = matched.iter().filter_map(|transfer| transfer.memo.as_ref());

        if let Some(binding) = &binding {
            assert_memos_bound_to(memos, binding)?;
            // A transaction the server doesn't co-sign may hold calls beyond
            // the expected transfers, so it may pay other Challenges too, and
            // a plain split matched here could count for them as well: refuse
            // it before it is broadcast, as its receipt would be refused.
            reject_unbound_match_paying_other_challenge(
                &transfers,
                matched.iter().map(|transfer| transfer.memo.as_ref()),
                currency,
                binding,
            )?;
        } else if let Some((challenge_id, realm)) = challenge_binding {
            reject_unbound_attribution(memos, challenge_id, realm)?;
        }

        Ok(None)
    }

    pub(super) fn validate_transaction_credential(
        &self,
        signed_tx: &str,
        charge: &ChargeRequest,
        expected_chain_id: u64,
        challenge_id: &str,
        realm: &str,
        digest: Option<&str>,
    ) -> Result<Address, VerificationError> {
        use alloy::eips::Encodable2718;

        let tx_bytes = signed_tx
            .parse::<Bytes>()
            .map_err(|e| VerificationError::new(format!("Invalid transaction bytes: {e}")))?;
        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {e}"))
        })?;
        let expected = Self::expected_transfers(charge)?;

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
            self.validate_transaction_transfers_with_machine_token(
                &signed.encoded_2718(),
                currency,
                &expected,
                expected_chain_id,
                TransactionValidationOptions {
                    require_exact_calls: true,
                    machine_token_enabled: charge.machine_token_enabled(),
                    challenge_binding: Some((challenge_id, realm)),
                    bound_memo_optional: bound_memo_optional(charge, digest),
                },
            )?;
            return Ok(sender);
        }

        self.validate_transaction_transfers_with_machine_token(
            &tx_bytes,
            currency,
            &expected,
            expected_chain_id,
            TransactionValidationOptions {
                machine_token_enabled: charge.machine_token_enabled(),
                challenge_binding: Some((challenge_id, realm)),
                ..Default::default()
            },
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

    /// Whether this server sent `tx_hash` for `challenge_id` on an earlier
    /// attempt (mppx's `isOwnBroadcast`). A store fault is a retryable error,
    /// never a sign that the send came from elsewhere.
    ///
    /// A record read after its `expires` proves nothing and is deleted, best
    /// effort: it is written without a store TTL. The delete is conditional
    /// on the record still being lapsed, so it never removes a fresh record
    /// written in between.
    pub(super) async fn is_own_broadcast(
        &self,
        tx_hash: B256,
        challenge_id: &str,
    ) -> Result<bool, VerificationError> {
        let Some(store) = &self.store else {
            return Ok(false);
        };
        let key = own_broadcast_key(tx_hash);
        let record = store
            .get(&key)
            .await
            .map_err(|e| VerificationError::internal(format!("Failed to read broadcast: {e}")))?;
        let Some(record) = record else {
            return Ok(false);
        };
        let now = unix_now_ms();
        if !broadcast_record_live(&record, now) {
            let _ = store
                .update(&key, |current| match current {
                    Some(current) if !broadcast_record_live(&current, unix_now_ms()) => {
                        Change::delete(())
                    }
                    _ => Change::noop(()),
                })
                .await;
            return Ok(false);
        }
        Ok(broadcast_record_holds(&record, challenge_id, now))
    }

    /// Whether `tx_hash`, which this server sent for `challenge_id` on an
    /// earlier attempt, was already counted by a hash payment. With a
    /// successful receipt, a retry of that transaction then fails
    /// verification instead of being answered as a replay (mppx's
    /// `transactionReplayError`).
    ///
    /// A transaction attempt holds the submission claim while it runs and
    /// keeps it once it settles, so a hash counted without one was counted by
    /// a hash payment. An attempt in flight or already settled stays a replay
    /// even when its broadcast record could not be deleted. A failed read
    /// counts as a replay.
    pub(super) async fn counted_by_hash_payment(&self, tx_hash: B256, challenge_id: &str) -> bool {
        let Some(ledger) = self.ledger() else {
            return false;
        };
        let claimed = ledger
            .state(
                Namespace::TEMPO_TRANSACTION,
                &super::hash_credential::tx_hash_id(tx_hash),
            )
            .await;
        let submitted = ledger
            .state(Namespace::TEMPO_SUBMISSION, &submission_id(tx_hash))
            .await;
        matches!(claimed, Ok(Some(_)))
            && matches!(submitted, Ok(None))
            && self
                .is_own_broadcast(tx_hash, challenge_id)
                .await
                .unwrap_or(false)
    }

    /// Record that this server sent `tx_hash` for `challenge_id` (mppx's
    /// broadcast record). It is deleted when the settlement is claimed and
    /// otherwise expires a minute after the later of the Challenge's expiry
    /// (an hour from now without one) and the transaction's `validBefore`,
    /// as mppx's does. A live record for another Challenge is kept: that
    /// Challenge sent the transaction first, so this one cannot claim it.
    /// Returns whether the record now names this Challenge.
    ///
    /// The record is written without a store TTL, so it never takes one of the
    /// store's capped expiring slots
    /// ([`MemoryStore::with_expiring_capacity`](crate::store::MemoryStore::with_expiring_capacity)).
    /// A lapsed record proves nothing and is deleted when it is next read.
    ///
    /// It is read and then written, not updated atomically: it is only
    /// written or deleted while the submission claim for `tx_hash` is held,
    /// so no other attempt writes it in between.
    async fn record_own_broadcast(
        &self,
        tx_hash: B256,
        challenge_id: &str,
        expires: Option<&str>,
        valid_before: Option<u64>,
    ) -> Result<bool, VerificationError> {
        let Some(store) = &self.store else {
            return Ok(false);
        };
        let failed = |e: crate::store::StoreError| {
            VerificationError::internal(format!("Failed to record broadcast: {e}"))
        };
        let now = unix_now_ms();
        let challenge_expiry = expires
            .and_then(|expires| {
                time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .map_or(now.saturating_add(3_600_000), |expires| {
                u64::try_from(expires.unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
            });
        let record_expiry = challenge_expiry
            .max(valid_before.unwrap_or(0).saturating_mul(1_000))
            .saturating_add(60_000);
        let key = own_broadcast_key(tx_hash);
        match store.get(&key).await.map_err(failed)? {
            Some(existing) if broadcast_record_holds(&existing, challenge_id, now) => {
                return Ok(true)
            }
            Some(existing) if broadcast_record_live(&existing, now) => return Ok(false),
            // Missing, or a lapsed record, which proves nothing: write it.
            _ => {}
        }
        let record = serde_json::json!({ "challengeId": challenge_id, "expires": record_expiry });
        store
            .put(&key, record, Default::default())
            .await
            .map_err(failed)?;
        Ok(true)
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
        digest: Option<&str>,
    ) -> Result<B256, VerificationError> {
        let tx_bytes = signed_tx
            .parse::<Bytes>()
            .map_err(|e| VerificationError::new(format!("Invalid transaction bytes: {}", e)))?;

        let currency = charge.currency_address().map_err(|e| {
            VerificationError::new(format!("Invalid currency address in request: {}", e))
        })?;
        let expected = Self::expected_transfers(charge)?;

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
                digest,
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
                    .resolve_fee_payer_fee_token(
                        expected_chain_id,
                        fee_payer_signer.address(),
                        signed.tx().gas_limit,
                        signed.tx().max_fee_per_gas,
                        signed.tx().key_authorization.as_ref(),
                    )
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

        let settlement_sender = self.validate_transaction_transfers_with_machine_token(
            &final_tx_bytes,
            currency,
            &expected,
            expected_chain_id,
            TransactionValidationOptions {
                require_exact_calls: charge.fee_payer(),
                machine_token_enabled: charge.machine_token_enabled(),
                challenge_binding: Some((challenge_id, realm)),
                bound_memo_optional: bound_memo_optional(charge, digest),
            },
        )?;

        // A transaction already included onchain may have been counted by
        // another server or an earlier settlement, which an empty store can't
        // rule out: it settles only as this server's own earlier broadcast for
        // this Challenge, as mppx checks it, and then straight from the receipt
        // found here, as pympp does: a node fails the simulation of a
        // transaction it already mined, and there is nothing left to send.
        // Only a receipt that is not found allows a fresh broadcast; any other
        // lookup or store failure aborts before anything is prepared, claimed
        // or sent.
        let final_hash = keccak256(&final_tx_bytes);
        let included = self
            .provider
            .get_transaction_receipt(final_hash)
            .await
            .map_err(|e| {
                VerificationError::network_error(format!(
                    "Failed to look up transaction receipt: {e}"
                ))
            })?;
        let mut own_included = None;
        if let Some(included) = included {
            if included.transaction_hash() != final_hash {
                return Err(VerificationError::new(
                    "Receipt transaction hash does not match the signed transaction",
                ));
            }
            // A reverted transaction can never settle, whoever broadcast it.
            if !included.status() {
                return Err(
                    VerificationError::transaction_failed("transaction reverted").with_source(
                        RevertedTransactionError {
                            reverted_transaction: final_hash,
                        },
                    ),
                );
            }
            if !self.is_own_broadcast(final_hash, challenge_id).await? {
                return Err(VerificationError::credential_replayed(
                    "Transaction was already included onchain before this server broadcast it",
                ));
            }
            own_included = Some(included);
        }

        // Unsponsored, the sender pays: simulate the transaction as sent, as
        // mppx does before broadcasting it.
        //
        // Sponsored, the sponsor pays the gas, so simulate the exact co-signed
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
        //
        // `simulate_before_broadcast(false)` skips only the unsponsored
        // simulation: the confirmed receipt below still gates settlement.
        let simulation = async {
            if sponsor.is_none() {
                if self.simulate_before_broadcast {
                    self.simulate_unsponsored_transaction(&final_tx_bytes, challenge_id)
                        .await?;
                }
            } else if let (Some(sponsor), false) = (sponsor, reconciling) {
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
            Ok::<(), VerificationError>(())
        };
        // The caller may prepare the broadcast of the exact final bytes, such
        // as by persisting a fence, beside the final simulation, as mppx does.
        // Nothing is broadcast before both succeed, and a failed simulation is
        // reported only once preparation settled, so a caller cleaning up on
        // failure never races it. A reconciled hosted sponsorship was
        // prepared by the attempt that first broadcast it, so it isn't
        // prepared again: a hook refusing it must not block its receipt.
        // This server's own broadcast that is already included is neither
        // simulated nor prepared again: it settles from its receipt below.
        match (&self.prepare_broadcast, reconciling, own_included.is_some()) {
            (_, _, true) => {}
            (Some(prepare), false, false) => {
                let (simulated, prepared) =
                    tokio::join!(simulation, prepare(Bytes::copy_from_slice(&final_tx_bytes)));
                simulated?;
                prepared?;
            }
            _ => simulation.await?,
        }

        // Pre-broadcast dedup of the final tx bytes. Separate namespace from
        // the post-broadcast hash dedup in verify_hash.
        // Owns the submission claim, so a failed settlement releases only its own.
        let submission_owner = uuid::Uuid::new_v4().to_string();
        let submission_key = match self.ledger() {
            Some(ledger) => {
                let tx_hash_pre = keccak256(&final_tx_bytes);
                let dedup_key = submission_id(tx_hash_pre);
                let failed = |e: crate::store::StoreError| {
                    VerificationError::internal(format!("Failed to record tx: {e}"))
                };
                // Atomically claim before broadcasting.
                let claimed = ledger
                    .claim(
                        Namespace::TEMPO_SUBMISSION,
                        &dedup_key,
                        Some(&submission_owner),
                        ReplayLedger::NEVER,
                    )
                    .await
                    .map_err(failed)?
                    .is_claimed();
                if !claimed {
                    return Err(VerificationError::credential_replayed(
                        "Transaction has already been submitted.",
                    ));
                }
                Some(dedup_key)
            }
            None => None,
        };

        // Whether this attempt wrote the own-broadcast record before its send,
        // and whether the send then proved it was not this server's own: the
        // node refused it outright or already held someone else's copy. Only
        // then is the record this attempt wrote removed again.
        let mut record_written = false;
        let mut send_rejected = false;
        let mut duplicate_elsewhere = false;
        let mut reverted = false;
        let mut valid_before = None;
        let result: Result<B256, VerificationError> = async {
            let track_own = bound_memo_optional(charge, digest);
            let (receipt, submitted_elsewhere) = if let Some(receipt) = own_included {
                // This server's own earlier broadcast for this Challenge is
                // already included: settle from its receipt, sending nothing.
                // The record was read before the submission claim was taken:
                // read it again now that the claim is held, as a concurrent
                // attempt that found the send was someone else's may have
                // deleted it and released the claim in between. A failed
                // read aborts.
                if !self.is_own_broadcast(final_hash, challenge_id).await? {
                    return Err(VerificationError::credential_replayed(
                        "Transaction was already included onchain before this server broadcast it",
                    ));
                }
                (receipt, false)
            } else {
                // Simulation and the dedup claim took round trips since co-signing:
                // right before broadcasting, make sure the sponsored transaction
                // still has time to land before paying for it.
                if charge.fee_payer() {
                    let signed =
                        tempo_alloy::primitives::AASigned::decode_2718(&mut &final_tx_bytes[..])
                            .map_err(|e| {
                                VerificationError::new(format!("Failed to decode transaction: {e}"))
                            })?;
                    let before = signed.tx().valid_before.map_or(0, |vb| vb.get());
                    super::fee_payer::ensure_remaining_validity(
                        before,
                        super::fee_payer::unix_now()?,
                    )?;
                    valid_before = Some(before);
                }

                // Authorize before the irreversible send. Expiry is not re-checked
                // afterwards: a paid request must not turn into a fresh challenge
                // while settlement completes.
                ensure_challenge_not_expired(expires)?;

                if let (Some(store), Some(key), Some(fill)) =
                    (&self.store, &hosted_record, hosted_fill.take())
                {
                    store
                        .put(key, fill, crate::store::PutOptions::default())
                        .await
                        .map_err(|e| {
                            VerificationError::internal(format!(
                                "Failed to record sponsorship: {e}"
                            ))
                        })?;
                }

                // Record this send, for this Challenge only, strictly before it
                // is made, so a retry that finds the transaction already included
                // or held by the node recovers it as this server's own, as mppx
                // does, even when settling or cleaning up after the send fails.
                // Whether an earlier attempt already recorded it is read first:
                // only that tells a duplicate of this server's own send from
                // someone else's. A record that cannot be read or written aborts
                // before anything is sent.
                let prior_own = self.is_own_broadcast(final_hash, challenge_id).await?;
                let holds_record = self
                    .record_own_broadcast(final_hash, challenge_id, expires, valid_before)
                    .await?;
                record_written = holds_record && !prior_own;

                // Use eth_sendRawTransactionSync (EIP-7966) for single-call broadcast +
                // receipt. The Tempo node holds the connection open until the transaction
                // is mined/pre-confirmed and returns the full receipt, avoiding the
                // client-side polling loop of send_raw_transaction + get_receipt.
                let raw_hex = alloy::hex::encode_prefixed(&final_tx_bytes);
                let broadcast: Result<
                    <TempoNetwork as alloy::network::Network>::ReceiptResponse,
                    _,
                > = self
                    .provider
                    .raw_request("eth_sendRawTransactionSync".into(), [raw_hex])
                    .await;
                match broadcast {
                    // This server's send landed. Its record stays until the
                    // settlement is claimed, so a retry after a failed claim still
                    // recovers it as this server's own.
                    Ok(receipt) => (receipt, false),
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
                            Some(_) => self.recover_broadcast_receipt(final_hash).await,
                            None => None,
                        };
                        let failure = classify_send_failure(&broadcast_error);
                        match failure {
                            SendFailure::Refused => send_rejected = true,
                            // A duplicate of this server's own earlier broadcast
                            // for this Challenge, recorded before this attempt,
                            // is not someone else's.
                            SendFailure::Duplicate => duplicate_elsewhere = !prior_own,
                            SendFailure::Unknown => {}
                        }
                        let Some(receipt) = recovered else {
                            let message = format!("Failed to broadcast: {broadcast_error}");
                            // The node may hold the transaction, which may still
                            // land: the client may only send the same Credential
                            // again (mppx's `BroadcastOutcomeUnknownError`). A
                            // refused send stays a server-side failure.
                            return Err(if failure == SendFailure::Refused {
                                VerificationError::network_error(message)
                            } else {
                                VerificationError::payment_outcome_unknown(
                                    message,
                                    format!("{final_hash:#x}"),
                                )
                            });
                        };
                        // A receipt this send cannot claim belongs to someone
                        // else's submission, unless this server sent it for this
                        // Challenge. A send with no answer can claim it only when
                        // the record names this Challenge: a live record for
                        // another Challenge means that one sent it first. A
                        // refused or duplicate send claims it only from an
                        // earlier attempt's record for this Challenge.
                        let elsewhere = track_own
                            && if failure == SendFailure::Unknown {
                                !holds_record
                            } else {
                                !prior_own
                            };
                        (receipt, elsewhere)
                    }
                }
            };

            if !receipt.status() {
                // A reverted transaction never settles: its record is
                // dropped below.
                reverted = true;
                // A reverted receipt for the signed hash is final: the
                // transaction can never settle, so the caller may release
                // what it held for this broadcast, as mppx reports it.
                let error = VerificationError::transaction_failed("transaction reverted");
                return Err(if receipt.transaction_hash() == final_hash {
                    error.with_source(RevertedTransactionError {
                        reverted_transaction: final_hash,
                    })
                } else {
                    error
                });
            }

            // Verify the receipt contains the expected TIP-20 transfer(s).
            let settlement_senders = settlement_sender.into_iter().collect::<Vec<_>>();
            let binding = (!bound_memo_optional(charge, digest))
                .then(|| ChallengeBinding::new(challenge_id, realm));
            let matched_logs = match_receipt_transfer_logs_with_settlement(
                receipt.logs(),
                currency,
                &expected,
                ReceiptSenderPolicy {
                    expected_sender: receipt.from(),
                    source: None,
                    validate_sender: None,
                    transaction_sender: receipt.from(),
                    settlement_senders: &settlement_senders,
                },
                binding.as_ref(),
            )?;
            if let Some(binding) = &binding {
                assert_challenge_bound_memo(&matched_logs, challenge_id, realm)?;
                // Checked before the broadcast too, but the transaction may
                // have been broadcast elsewhere: check the receipt as a push
                // receipt is checked.
                reject_unbound_logs_paying_other_challenge(
                    receipt.logs(),
                    currency,
                    &matched_logs,
                    binding,
                )?;
            } else if submitted_elsewhere {
                // Only this server's own broadcast ties a transfer without
                // attribution to this Challenge. Another server with its own
                // store, such as another realm with the same payment terms and
                // fee payer, may have sponsored and accepted the same
                // transaction: its receipt must carry this Challenge's memo.
                assert_challenge_bound_memo(&matched_logs, challenge_id, realm)
                    .map_err(|error| VerificationError::credential_replayed(error.message))?;
            } else {
                reject_unbound_attribution(
                    matched_logs.iter().filter_map(|log| match log {
                        MatchedTransferLog::Transfer => None,
                        MatchedTransferLog::Memo(memo) => Some(memo),
                    }),
                    challenge_id,
                    realm,
                )
                .map_err(|error| VerificationError::credential_replayed(error.message))?;
            }

            // Record the on-chain tx hash for hash-based replay protection. Use the
            // atomic claim so a concurrent hash credential for the same tx cannot
            // also succeed.
            if let Some(ledger) = self.ledger() {
                let claimed = ledger
                    .claim(
                        Namespace::TEMPO_TRANSACTION,
                        &super::hash_credential::tx_hash_id(receipt.transaction_hash()),
                        None,
                        ReplayLedger::NEVER,
                    )
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to record tx hash: {e}"))
                    })?
                    .is_claimed();
                if !claimed {
                    // This attempt holds the submission claim, so no transaction
                    // attempt settled this hash: a hash payment counted it. This
                    // server's own send then fails verification, as in mppx; any
                    // other is a replay, as is one the node refused or already
                    // held, whose record this attempt wrote only to send it.
                    let sent_elsewhere = record_written && (send_rejected || duplicate_elsewhere);
                    if !sent_elsewhere
                        && self
                            .is_own_broadcast(receipt.transaction_hash(), challenge_id)
                            .await
                            .unwrap_or(false)
                    {
                        return Err(VerificationError::new(
                            "Transaction hash has already been used.",
                        ));
                    }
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
            // The own-broadcast record written before the send stays for the
            // retry. A reverted transaction, a send the node refused or a
            // duplicate of someone else's submission drops the record only
            // when this attempt created it: a record an earlier attempt left
            // after an unknown outcome stays, as that send may still land,
            // and expires on its own. It is removed before the submission
            // claim is released, so a concurrent retry that takes the
            // released claim never leans on it.
            if let Some(store) = &self.store {
                if record_written && (reverted || send_rejected || duplicate_elsewhere) {
                    let _ = store.delete(&own_broadcast_key(final_hash)).await;
                }
            }
            if let (Some(ledger), Some(key)) = (self.ledger(), &submission_key) {
                let _ = ledger
                    .release(Namespace::TEMPO_SUBMISSION, key, &submission_owner)
                    .await;
            }
        } else if let Some(store) = &self.store {
            if let (Some(ledger), Some(key)) = (self.ledger(), &submission_key) {
                // Settled: the claim keeps the transaction from being sent
                // again, and no attempt can release it any more.
                let _ = ledger
                    .commit(Namespace::TEMPO_SUBMISSION, key, &submission_owner, None)
                    .await;
            }
            // Settled: the transaction hash claim now guards it.
            if let Some(key) = &hosted_record {
                let _ = store.delete(key).await;
            }
            let _ = store.delete(&own_broadcast_key(final_hash)).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::transports::HttpError;

    fn http_error(status: u16, body: &str) -> RpcError<TransportErrorKind> {
        RpcError::Transport(TransportErrorKind::HttpError(HttpError {
            status,
            body: body.to_string(),
        }))
    }

    #[test]
    fn test_classify_http_error_body_duplicate_whatever_status() {
        let body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Already Known"}}"#;
        assert_eq!(
            classify_send_failure(&http_error(502, body)),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&http_error(400, body)),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&http_error(503, "bad gateway")),
            SendFailure::Unknown
        );
        // No JSON-RPC answer: a proxy may have forwarded the send first.
        assert_eq!(
            classify_send_failure(&http_error(429, "rate limited")),
            SendFailure::Unknown
        );
    }

    fn error_answer(code: i64, message: &str, data: Option<&str>) -> RpcError<TransportErrorKind> {
        RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
            code,
            message: message.to_string().into(),
            data: data.map(|data| {
                serde_json::value::RawValue::from_string(serde_json::to_string(data).unwrap())
                    .unwrap()
            }),
        })
    }

    #[test]
    fn test_classify_error_answer_duplicate_in_message_or_data() {
        assert_eq!(
            classify_send_failure(&error_answer(-32000, "already known", None)),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&error_answer(
                -32603,
                "upstream request failed",
                Some("already known")
            )),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&error_answer(-32000, "rejected", Some("Nonce too low"))),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&error_answer(-32603, "upstream request failed", None)),
            SendFailure::Unknown
        );
        assert_eq!(
            classify_send_failure(&error_answer(-32000, "insufficient funds", Some("0x"))),
            SendFailure::Refused
        );
    }

    /// A duplicate after an escape in the raw JSON, such as a newline, still
    /// names a duplicate once the JSON is decoded.
    #[test]
    fn test_classify_duplicate_after_json_escape() {
        assert_eq!(
            classify_send_failure(&error_answer(
                -32603,
                "upstream request failed",
                Some("node error:\nalready known")
            )),
            SendFailure::Duplicate
        );
        let payload = RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
            code: -32603,
            message: "upstream request failed".to_string().into(),
            data: Some(
                serde_json::value::RawValue::from_string(
                    r#"{"errors":["node error:\tnonce too low"]}"#.to_string(),
                )
                .unwrap(),
            ),
        });
        assert_eq!(classify_send_failure(&payload), SendFailure::Duplicate);
        assert_eq!(
            classify_send_failure(&http_error(
                502,
                r#"{"error":{"message":"node error:\nalready known"}}"#
            )),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&error_answer(
                -32603,
                "upstream request failed",
                Some("node error:\nunknown transaction")
            )),
            SendFailure::Unknown
        );
    }

    /// A decoded string names a duplicate only under message keys: a
    /// gateway's own text that quotes a node's message names none.
    #[test]
    fn test_classify_decoded_duplicate_only_under_message_keys() {
        let payload = |data: &str| {
            RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
                code: -32603,
                message: "upstream request failed".to_string().into(),
                data: Some(serde_json::value::RawValue::from_string(data.to_string()).unwrap()),
            })
        };
        assert_eq!(
            classify_send_failure(&payload(
                r#"{"diagnostics":{"retryAdvice":"Do not retry if the node says:\nalready known"}}"#
            )),
            SendFailure::Unknown
        );
        assert_eq!(
            classify_send_failure(&payload(
                r#"{"error":{"data":{"reason":"node error:\nalready known"}}}"#
            )),
            SendFailure::Duplicate
        );
        // A key is plain text, never JSON to read again.
        assert_eq!(
            classify_send_failure(&http_error(
                502,
                r#"{"$serde_json::private::RawValue":"{\"message\":\"node error:\\nalready known\"}"}"#
            )),
            SendFailure::Unknown
        );
    }

    /// The decoded match stays within its size, depth and string budgets,
    /// and past them leaves the error code to decide.
    #[test]
    fn test_classify_decoded_duplicate_within_budget() {
        let escaped = r#"{"message":"node error:\nalready known"}"#;
        let padded = format!("[{}0, {escaped}]", "0,".repeat(MAX_DECODED_JSON_BYTES / 2));
        assert!(padded.len() > MAX_DECODED_JSON_BYTES);
        assert_eq!(
            classify_send_failure(&http_error(502, &padded)),
            SendFailure::Unknown
        );

        let nested = |depth: usize| {
            format!(
                "{}{escaped}{}",
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            )
        };
        assert_eq!(
            classify_send_failure(&http_error(502, &nested(MAX_DECODED_JSON_DEPTH))),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&http_error(502, &nested(MAX_DECODED_JSON_DEPTH + 1))),
            SendFailure::Unknown
        );

        let strings = |count: usize| {
            let mut items = vec![r#""""#; count - 1];
            items.push(r#""node error:\nalready known""#);
            format!("[{}]", items.join(","))
        };
        assert_eq!(
            classify_send_failure(&http_error(502, &strings(MAX_DECODED_JSON_STRINGS))),
            SendFailure::Duplicate
        );
        assert_eq!(
            classify_send_failure(&http_error(502, &strings(MAX_DECODED_JSON_STRINGS + 1))),
            SendFailure::Unknown
        );
    }

    /// EIP-7966's timeout says the node admitted this send, whatever text a
    /// gateway adds to it.
    #[test]
    fn test_classify_sync_send_timeout_ignores_duplicate_text() {
        assert_eq!(
            classify_send_failure(&error_answer(
                SYNC_SEND_TIMEOUT_CODE,
                "timed out waiting for transaction receipt",
                Some("receipt lookup: unknown transaction")
            )),
            SendFailure::Unknown
        );
        assert_eq!(
            classify_send_failure(&error_answer(
                SYNC_SEND_TIMEOUT_CODE,
                "already known",
                Some("already known")
            )),
            SendFailure::Unknown
        );
    }

    /// Duplicate phrases match as whole words, as mppx's `\b` pattern does.
    #[test]
    fn test_duplicate_send_messages_match_whole_words() {
        assert!(is_duplicate_send_message("Already Known"));
        assert!(is_duplicate_send_message("known transaction: 0xab"));
        assert!(is_duplicate_send_message("nonce too low: next nonce 5"));
        assert!(is_duplicate_send_message(
            "InvalidTransaction::ExpiringNonceReplay"
        ));
        assert!(!is_duplicate_send_message("unknown transaction"));
        assert!(!is_duplicate_send_message(
            "{\"lookup\":\"unknown transaction\"}"
        ));
        assert!(!is_duplicate_send_message("nonce too lower bound"));
        assert_eq!(
            classify_send_failure(&error_answer(-32000, "unknown transaction", None)),
            SendFailure::Refused
        );
    }

    #[test]
    fn retry_after_http_errors_classify_like_plain_http_errors() {
        let retry_after = Some(std::time::Duration::from_secs(1));
        for (status, body, expected) in [
            (429, "rate limited", SendFailure::Unknown),
            (400, "already known", SendFailure::Duplicate),
            (503, "bad gateway", SendFailure::Unknown),
        ] {
            let error = TransportErrorKind::http_error_with_retry_after(
                status,
                body.to_string(),
                retry_after,
            );
            assert!(matches!(
                error,
                RpcError::Transport(TransportErrorKind::HttpErrorWithRetryAfter { .. })
            ));
            assert_eq!(classify_send_failure(&error), expected);
            assert_eq!(classify_send_failure(&http_error(status, body)), expected);
        }
    }
}
