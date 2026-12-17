//! Tempo charge method for server-side payment verification.
//!
//! This module provides [`ChargeMethod`] which implements the [`ChargeMethod`]
//! trait for **Tempo blockchain** payments using alloy's typed Provider.
//!
//! # Tempo-Specific
//!
//! This verifier is designed specifically for the Tempo network (chain ID 42431).
//! It uses Tempo-specific constants and expects a `TempoNetwork` provider.
//! For other chains (Base, Ethereum mainnet, etc.), use separate method modules.
//!
//! # Example
//!
//! ```ignore
//! use std::sync::Arc;
//! use mpp::server::{tempo_provider, TempoChargeMethod};
//! use mpp::protocol::traits::ChargeMethod as ChargeMethodTrait;
//! use mpp::store::MemoryStore;
//!
//! let provider = tempo_provider("https://rpc.moderato.tempo.xyz");
//! // The default in-memory store makes credentials single-use within this
//! // instance and its clones; pass a shared store when several instances serve.
//! let method = TempoChargeMethod::new(provider).with_store(Arc::new(MemoryStore::new()));
//!
//! // In your server handler:
//! let receipt = method.verify(&credential, &request).await?;
//! assert!(receipt.is_success());
//! ```

use alloy::primitives::Address;
use alloy::providers::Provider;
use std::future::Future;
use std::sync::Arc;
use tempo_alloy::TempoNetwork;
use tokio::sync::OnceCell;

use crate::protocol::core::{PaymentCredential, PaymentPayload, Receipt};
use crate::protocol::intents::ChargeRequest;
use crate::protocol::traits::{
    ChargeMethod as ChargeMethodTrait, ChargeValidation, VerificationError,
};
use crate::store::AtomicStore;

use super::transfers::{get_request_transfers, Transfer, MAX_SPLITS};
use super::{
    proof, relay::Relay, RelayConfig, TempoChargeExt, CHAIN_ID, INTENT_CHARGE, METHOD_NAME,
};

mod calls;
mod fee_payer;
mod hash_credential;
mod hosted_fee_payer;
mod matching;
mod memo;
mod proof_credential;
mod receipt_logs;
mod simulate;
mod transaction_credential;
mod zone_credential;

pub use fee_payer::{FeePayerPolicy, FeePayerPolicyOverride};
pub use hosted_fee_payer::RemoteFeePayer;
pub use receipt_logs::{SenderValidation, ValidateSenderCallback};
pub use simulate::{PaymentSimulationError, PaymentSimulationPhase};
pub use transaction_credential::RevertedTransactionError;

use transaction_credential::ensure_transaction_credential_source;
use zone_credential::ensure_zone_credential_has_no_source;

/// A relay verifies Credentials itself, without the local check that a late
/// `hash` or `zone` Credential settled before its challenge expired, so it
/// can't honor `credential_grace` safely, as mppx refuses `credentialGraceMs`
/// with `relay`.
fn relay_grace_error() -> crate::error::MppError {
    crate::error::MppError::InvalidConfig(
        "credential_grace is not supported with relay(...)".into(),
    )
}

/// A relay broadcasts Credentials itself, so the local broadcast that runs
/// `prepare_broadcast` and skips simulations never does, as mppx refuses
/// `prepareBroadcast` and `simulateBeforeBroadcast: false` with `relay`.
fn relay_broadcast_options_error() -> crate::error::MppError {
    crate::error::MppError::InvalidConfig(
        "prepare_broadcast and simulate_before_broadcast(false) are not supported with relay(...)"
            .into(),
    )
}

/// The future a [`ChargeMethod::with_prepare_broadcast`] callback returns.
pub type PrepareBroadcastFuture =
    std::pin::Pin<Box<dyn Future<Output = Result<(), VerificationError>> + Send>>;

/// A [`ChargeMethod::with_prepare_broadcast`] callback: receives a
/// transaction's exact final bytes before they are broadcast.
pub type PrepareBroadcastCallback =
    dyn Fn(alloy::primitives::Bytes) -> PrepareBroadcastFuture + Send + Sync;

/// Reject a Zone credential in relay mode: the relay does not verify Zone
/// credentials, so it must not be handed one.
fn reject_relayed_zone_credential(credential: &PaymentCredential) -> Result<(), VerificationError> {
    if credential
        .charge_payload()
        .is_ok_and(|payload| payload.is_zone())
    {
        return Err(VerificationError::with_code(
            "Zone credentials are not supported with a relay.",
            crate::protocol::traits::ErrorCode::InvalidCredential,
        ));
    }
    Ok(())
}

/// Reject a credential for a request with `splits: []` or more than
/// [`MAX_SPLITS`] splits, whatever the credential type, as mppx does
/// (req-tempo-charge-010, req-tempo-charge-042). Requests are issued with 1 to
/// [`MAX_SPLITS`] splits; this refuses one built by hand before any transfer
/// is matched or proof is checked.
fn ensure_split_count(charge: &ChargeRequest) -> Result<(), VerificationError> {
    let count = charge
        .method_details
        .as_ref()
        .and_then(|details| details.get("splits"))
        .and_then(serde_json::Value::as_array)
        .map(Vec::len);
    match count {
        Some(count) if count == 0 || count > MAX_SPLITS => Err(VerificationError::new(format!(
            "Challenges with splits must have 1 to {MAX_SPLITS} splits, not {count}."
        ))),
        _ => Ok(()),
    }
}

/// Reject a credential whose submission mode the challenge does not allow.
///
/// `type="hash"` and `type="zone"` are `push` mode and `type="transaction"` is
/// `pull` mode.
/// `methodDetails.supportedModes`, when present, lists the allowed modes.
/// Proof credentials are exempt: zero-amount charges have no submission mode.
fn ensure_submission_mode_allowed(
    charge: &ChargeRequest,
    payload: &PaymentPayload,
) -> Result<(), VerificationError> {
    let (mode, kind) = if payload.is_hash() {
        ("push", "Hash")
    } else if payload.is_zone() {
        ("push", "Zone")
    } else if payload.is_transaction() {
        ("pull", "Transaction")
    } else {
        return Ok(());
    };

    let supported_modes = charge
        .method_details
        .as_ref()
        .and_then(|details| details.get("supportedModes"))
        .filter(|modes| !modes.is_null());
    // A fee-sponsored charge is paid only with a transaction credential the
    // server co-signs (req-tempo-charge-031).
    let sponsored = charge
        .method_details
        .as_ref()
        .and_then(|details| details.get("feePayer"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if sponsored && payload.is_hash() {
        return Err(VerificationError::new(
            "Hash credentials are not supported for a fee-sponsored challenge.",
        ));
    }

    if let Some(supported_modes) = supported_modes {
        let supported = supported_modes
            .as_array()
            .is_some_and(|modes| modes.iter().any(|m| m.as_str() == Some(mode)));
        if !supported {
            return Err(VerificationError::new(format!(
                "{kind} credentials are not supported for this challenge."
            )));
        }
    }

    Ok(())
}

/// Tempo charge method for one-time payment verification.
///
/// This is a **Tempo-specific** payment verifier. It expects:
/// - `method="tempo"` in the credential
/// - Chain ID 42431 (Tempo Moderato) by default
/// - A provider configured for `TempoNetwork`
///
/// For other chains (Base, Ethereum), use or create separate method modules.
///
/// # Verification Flow
///
/// 1. Parse the credential payload (hash or signed transaction)
/// 2. For transaction credentials: validate call data before broadcasting
/// 3. Fetch the transaction receipt from Tempo RPC
/// 4. Verify transfer amount, recipient, and currency match
///
/// # Credential Types
///
/// - `hash`: Client already broadcast the transaction, provides tx hash
/// - `transaction`: Client provides signed transaction for server to broadcast
/// - `zone`: A Zone withdrawal settled on Tempo paid the recipient; the client
///   provides the settlement transaction hash and the withdrawal's sender tag
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use mpp::server::{tempo_provider, TempoChargeMethod};
/// use mpp::protocol::traits::ChargeMethod as ChargeMethodTrait;
/// use mpp::store::MemoryStore;
///
/// let provider = tempo_provider("https://rpc.moderato.tempo.xyz");
/// // The default in-memory store makes credentials single-use within this
/// // instance and its clones; pass a shared store when several instances serve.
/// let method = TempoChargeMethod::new(provider).with_store(Arc::new(MemoryStore::new()));
///
/// // Verify a payment
/// let receipt = method.verify(&credential, &request).await?;
/// if receipt.is_success() {
///     println!("Payment verified: {}", receipt.reference);
/// }
/// ```
#[derive(Clone)]
pub struct ChargeMethod<P> {
    provider: Arc<P>,
    fee_payer_signer: Option<Arc<super::DynSigner>>,
    store: Option<Arc<dyn AtomicStore>>,
    authenticated_expiry: bool,
    proof_store: Option<Arc<dyn AtomicStore>>,
    /// Proof store for HMAC-authenticated verification when [`Self::proof_store`]
    /// is unset. Its reservations expire with their Challenge, so it stays bounded.
    authenticated_proof_store: Option<Arc<dyn AtomicStore>>,
    cached_chain_id: Arc<OnceCell<u64>>,
    fee_payer_policy_override: Option<FeePayerPolicyOverride>,
    validate_sender: Option<Arc<ValidateSenderCallback>>,
    fee_payer_allowed_fee_tokens: Option<Vec<Address>>,
    relay: Option<Relay>,
    fee_payer_fee_token: Option<Address>,
    remote_fee_payer: Option<hosted_fee_payer::HostedFeePayer>,
    credential_grace: std::time::Duration,
    prepare_broadcast: Option<Arc<PrepareBroadcastCallback>>,
    simulate_before_broadcast: bool,
}

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    /// Create a new Tempo charge method with the given alloy Provider.
    ///
    /// The provider must be configured for `TempoNetwork`. Use
    /// [`tempo_provider`](crate::server::tempo_provider) to create one.
    ///
    /// Hash replay protection is on by default: the method gets an in-memory
    /// [`MemoryStore`](crate::store::MemoryStore), as
    /// [`Mpp::create`](crate::server::Mpp::create) does, so a hash
    /// credential is accepted once. That store is shared only by clones of this
    /// method instance: a deployment with several instances or processes must
    /// pass a shared store with [`with_store`](Self::with_store).
    ///
    /// Zero-amount proof credentials verified through [`Mpp`](crate::server::Mpp)
    /// are single-use by default too, in a separate in-memory store whose
    /// reservations expire with their Challenge. Proofs verified directly with
    /// [`ChargeMethod::verify`](ChargeMethodTrait::verify) need
    /// [`with_store`](Self::with_store) to be single-use: their reservations
    /// never expire and are keyed by the client's Challenge ID, so a default store
    /// would grow with every proof.
    ///
    /// The provider must not retry `eth_sendRawTransactionSync` itself (for
    /// example through a retry layer or an RPC gateway that resends): a resend of
    /// a sponsored transfer this server sent is refused as already known, and is
    /// then treated as another submission's transaction, as mppx treats it.
    pub fn new(provider: P) -> Self {
        Self {
            provider: Arc::new(provider),
            fee_payer_signer: None,
            store: Some(Arc::new(crate::store::MemoryStore::new())),
            authenticated_expiry: false,
            proof_store: None,
            authenticated_proof_store: Some(Arc::new(crate::store::MemoryStore::new())),
            cached_chain_id: Arc::new(OnceCell::new()),
            fee_payer_policy_override: None,
            validate_sender: None,
            fee_payer_allowed_fee_tokens: None,
            relay: None,
            fee_payer_fee_token: None,
            remote_fee_payer: None,
            credential_grace: std::time::Duration::ZERO,
            prepare_broadcast: None,
            simulate_before_broadcast: true,
        }
    }

    /// Accept a `hash` or `zone` Credential this long after its challenge
    /// expires, as mppx's `credentialGraceMs`. Defaults to zero.
    ///
    /// A push transaction or Zone withdrawal can settle on Tempo shortly
    /// before its challenge expires and reach the server only after. Within
    /// the grace, such a Credential for an expired challenge is accepted when
    /// the block of its transaction is older than the expiry, so the payer
    /// redeems it on retry instead of paying again. Other Credential types get
    /// no grace.
    ///
    /// Only a challenge issued while the grace is on gets it: issuance marks
    /// it in its HMAC-bound `opaque` (`_mppx_expiry_grace`). A `hash`
    /// Credential gets none for a challenge marked by an earlier release,
    /// which records a redeemed transaction hash only until the expiry.
    ///
    /// # Errors
    ///
    /// Returns an error when `grace` exceeds
    /// [`MAX_ZONE_CREDENTIAL_GRACE`](super::zone::MAX_ZONE_CREDENTIAL_GRACE), the
    /// longest a client waits before it may pay for the same terms again, or
    /// when a relay is configured: a relay verifies Credentials without the
    /// check that a late Credential settled before its challenge expired.
    pub fn with_credential_grace(
        mut self,
        grace: std::time::Duration,
    ) -> crate::error::Result<Self> {
        if self.relay.is_some() && !grace.is_zero() {
            return Err(relay_grace_error());
        }
        if grace > super::zone::MAX_ZONE_CREDENTIAL_GRACE {
            return Err(crate::error::MppError::InvalidConfig(format!(
                "credential_grace must be at most {}ms, got {}ms",
                super::zone::MAX_ZONE_CREDENTIAL_GRACE.as_millis(),
                grace.as_millis()
            )));
        }
        self.credential_grace = grace;
        Ok(self)
    }

    /// Deprecated alias of [`with_credential_grace`](Self::with_credential_grace),
    /// which now covers `hash` Credentials too, as mppx's deprecated
    /// `zoneCredentialGraceMs`.
    ///
    /// # Errors
    ///
    /// As [`with_credential_grace`](Self::with_credential_grace).
    #[deprecated(note = "use `with_credential_grace`, which also covers `hash` Credentials")]
    pub fn with_zone_credential_grace(
        self,
        grace: std::time::Duration,
    ) -> crate::error::Result<Self> {
        self.with_credential_grace(grace)
    }

    /// Delegate credential validation and finalization to a Tempo API relay.
    ///
    /// The relay broadcasts pull credentials and finalizes already-broadcast
    /// push credentials without submitting them again.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid relay configuration, or when a
    /// `credential_grace`, a `prepare_broadcast` callback or
    /// `simulate_before_broadcast(false)` is set.
    pub fn with_relay(mut self, config: RelayConfig) -> crate::error::Result<Self> {
        if !self.credential_grace.is_zero() {
            return Err(relay_grace_error());
        }
        if self.prepare_broadcast.is_some() || !self.simulate_before_broadcast {
            return Err(relay_broadcast_options_error());
        }
        self.relay = Some(Relay::new(config)?);
        Ok(self)
    }

    /// Receive a `transaction` Credential's exact final bytes before they are
    /// broadcast, as mppx's `prepareBroadcast`, for example to persist a
    /// broadcast fence: the co-signed transaction when sponsored, else the
    /// client's signed transaction.
    ///
    /// The callback runs beside the final pre-broadcast simulation and must
    /// not broadcast. The broadcast waits for both; an error from the
    /// callback fails the payment before anything is broadcast. When the
    /// simulation fails, its error is returned once the callback settles.
    ///
    /// The callback can run for a submission that then fails, so a failure
    /// does not prove the bytes were never broadcast: a concurrent
    /// submission of the same bytes may be broadcasting them, and the later
    /// one is rejected as a replay after its callback ran. A retry that
    /// reconciles a hosted sponsorship an earlier attempt already broadcast
    /// doesn't call it again.
    ///
    /// # Errors
    ///
    /// Returns an error when a relay is configured: a relay broadcasts
    /// Credentials itself.
    pub fn with_prepare_broadcast<F, Fut>(mut self, prepare: F) -> crate::error::Result<Self>
    where
        F: Fn(alloy::primitives::Bytes) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), VerificationError>> + Send + 'static,
    {
        if self.relay.is_some() {
            return Err(relay_broadcast_options_error());
        }
        self.prepare_broadcast = Some(Arc::new(move |bytes| Box::pin(prepare(bytes))));
        Ok(self)
    }

    /// `false` skips the pre-broadcast simulations of transactions the payer
    /// funds itself, as mppx's `simulateBeforeBroadcast`, for payers whose
    /// sender state the caller has already proven. Defaults to `true`.
    ///
    /// Sponsored transactions are always simulated, since the fee payer pays
    /// gas for a revert, and so is a Credential validated without a broadcast
    /// ([`validate`](ChargeMethodTrait::validate)). Settlement always waits
    /// for the confirmed receipt: a reverted one fails with a
    /// [`RevertedTransactionError`] source.
    ///
    /// # Errors
    ///
    /// Returns an error for `false` when a relay is configured: a relay
    /// broadcasts Credentials itself.
    pub fn with_simulate_before_broadcast(mut self, simulate: bool) -> crate::error::Result<Self> {
        if self.relay.is_some() && !simulate {
            return Err(relay_broadcast_options_error());
        }
        self.simulate_before_broadcast = simulate;
        Ok(self)
    }

    /// Set a callback invoked when a hash-credential transfer's sender differs
    /// from the expected sender; returning `true` accepts the transfer.
    pub fn with_validate_sender<F>(mut self, validate_sender: F) -> Self
    where
        F: for<'a> Fn(SenderValidation<'a>) -> bool + Send + Sync + 'static,
    {
        self.validate_sender = Some(Arc::new(validate_sender));
        self
    }

    /// Override the fee-sponsor policy applied to fee-payer envelopes.
    ///
    /// Each unset field falls back to the per-chain default. Use to raise or
    /// lower `max_gas`, `max_fee_per_gas`, `max_priority_fee_per_gas`,
    /// `max_total_fee`, or `max_validity_window_seconds` per server.
    pub fn with_fee_payer_policy_override(mut self, overrides: FeePayerPolicyOverride) -> Self {
        self.fee_payer_policy_override = Some(overrides);
        self
    }

    /// Replace the default sponsor fee-token allowlist.
    ///
    /// By default, fee-payer co-signing accepts OUSD, the known default
    /// currency for the transaction chain ID and pathUSD (see
    /// [`FeePayerPolicy::default_allowed_fee_tokens`]). Use this to restrict
    /// or widen the accepted fee tokens for a server.
    pub fn with_fee_payer_allowed_fee_tokens(mut self, allowed_fee_tokens: Vec<Address>) -> Self {
        self.fee_payer_allowed_fee_tokens = Some(allowed_fee_tokens);
        self
    }

    #[cfg(test)]
    pub(crate) fn fee_payer_allowed_fee_tokens(&self) -> Option<&[Address]> {
        self.fee_payer_allowed_fee_tokens.as_deref()
    }

    /// Set the token the local fee payer uses to pay gas.
    ///
    /// When unset, the fee payer uses the first token in the fee-token
    /// allowlist whose balance covers the transaction's gas, else the first
    /// it holds, else pathUSD over a leading OUSD or the first allowed token,
    /// as mppx. An explicit token must also be in the allowlist.
    pub fn with_fee_payer_fee_token(mut self, fee_token: Address) -> Self {
        self.fee_payer_fee_token = Some(fee_token);
        self
    }

    /// Configure a store for replay deduplication, replacing the default
    /// in-memory store.
    ///
    /// Each verified transaction hash is recorded and subsequent attempts to
    /// replay the same hash are rejected. Zone withdrawals are likewise made
    /// single-use per portal and sender tag, and zero-amount proof challenges
    /// per challenge id. Pass a shared backend (Redis, SQL, etc.) when several
    /// instances verify credentials for the same realm.
    ///
    /// Replay keys are claimed with [`try_claim`](crate::store::try_claim), as
    /// mppx's charge server claims them, so the store must be an [`AtomicStore`].
    /// Keys recorded by earlier versions stay claimed.
    /// Once authenticated proof verification enables expiry in this store, all proof
    /// consumers sharing it must use the HMAC-authenticated server path. Direct
    /// verification then fails closed, even after individual replay markers expire.
    pub fn with_store(mut self, store: Arc<dyn AtomicStore>) -> Self {
        self.proof_store = Some(Arc::clone(&store));
        self.store = Some(store);
        self
    }

    /// Remove the replay store, the default in-memory one included.
    ///
    /// Without a store, a hash or proof credential is accepted again for as
    /// long as its challenge is valid. Use only when something else rejects
    /// replays.
    pub fn without_store(mut self) -> Self {
        self.proof_store = None;
        self.authenticated_proof_store = None;
        self.store = None;
        self
    }

    /// Configure a fee payer signer for sponsoring transaction fees.
    ///
    /// When set, requests with `feePayer: true` will be accepted and
    /// broadcast. Without a fee payer signer, such requests are rejected.
    pub fn with_fee_payer<S>(mut self, signer: S) -> Self
    where
        S: alloy::signers::Signer + Send + Sync + 'static,
    {
        self.fee_payer_signer = Some(Arc::new(signer));
        self
    }

    /// Sponsor fee-payer charges through a hosted fee payer, as mppx's
    /// `feePayer: url` option: the service co-signs with `eth_fillTransaction`
    /// and this method simulates and broadcasts the result. A local fee payer
    /// signer, when also configured, takes precedence.
    ///
    /// The service's fee token is accepted as returned unless
    /// [`with_fee_payer_allowed_fee_tokens`](Self::with_fee_payer_allowed_fee_tokens)
    /// restricts it.
    pub fn with_remote_fee_payer(
        mut self,
        remote_fee_payer: RemoteFeePayer,
    ) -> crate::error::Result<Self> {
        self.remote_fee_payer = Some(remote_fee_payer.resolve()?);
        Ok(self)
    }

    pub(crate) fn with_fee_payer_arc(mut self, signer: Arc<super::DynSigner>) -> Self {
        self.fee_payer_signer = Some(signer);
        self
    }

    /// Get a reference to the underlying provider.
    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// Compute the expected transfers from a charge request (primary + splits).
    fn expected_transfers(charge: &ChargeRequest) -> Result<Vec<Transfer>, VerificationError> {
        get_request_transfers(charge)
            .map_err(|e| VerificationError::new(format!("Invalid charge request: {e}")))
    }

    async fn validate_local(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> Result<ChargeValidation, VerificationError> {
        self.validate_local_with(credential, request, true).await
    }

    /// Validate a Credential without settling it. `simulate` is whether to
    /// simulate a transaction the payer funds itself: only validation right
    /// before a broadcast may skip it.
    async fn validate_local_with(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
        simulate: bool,
    ) -> Result<ChargeValidation, VerificationError> {
        if credential.challenge.method.as_str() != METHOD_NAME {
            return Err(VerificationError::credential_mismatch(format!(
                "Method mismatch: expected {METHOD_NAME}, got {}",
                credential.challenge.method
            )));
        }
        if credential.challenge.intent.as_str() != INTENT_CHARGE {
            return Err(VerificationError::credential_mismatch(format!(
                "Intent mismatch: expected {INTENT_CHARGE}, got {}",
                credential.challenge.intent
            )));
        }

        let expected_chain_id = request.chain_id().unwrap_or(CHAIN_ID);
        let actual_chain_id = *self
            .cached_chain_id
            .get_or_try_init(|| async {
                self.provider.get_chain_id().await.map_err(|e| {
                    VerificationError::network_error(format!("Failed to fetch chain ID: {e}"))
                })
            })
            .await?;
        if actual_chain_id != expected_chain_id {
            return Err(VerificationError::chain_id_mismatch(format!(
                "Chain ID mismatch: expected {expected_chain_id}, got {actual_chain_id}"
            )));
        }

        let payload = credential.charge_payload().map_err(|e| {
            VerificationError::with_code(
                format!("Expected charge payload: {e}"),
                crate::protocol::traits::ErrorCode::InvalidCredential,
            )
        })?;
        let is_zero_amount = request
            .amount_u256()
            .map_err(|e| VerificationError::new(format!("Invalid amount in request: {e}")))?
            .is_zero();
        if is_zero_amount && !payload.is_proof() {
            return Err(VerificationError::new(
                "Zero-amount challenges require a proof credential.",
            ));
        }
        ensure_split_count(request)?;
        ensure_submission_mode_allowed(request, &payload)?;

        let mut transaction_sender = None;
        let payer;
        let details = if payload.is_hash() {
            let (_, hash_payer) = self
                .verify_hash(
                    payload.tx_hash().unwrap(),
                    request,
                    credential.source.as_deref(),
                    expected_chain_id,
                    &credential.challenge,
                    false,
                )
                .await?;
            payer = hash_payer;
            serde_json::json!({ "mode": "push" })
        } else if payload.is_zone() {
            ensure_zone_credential_has_no_source(credential.source.as_deref())?;
            self.verify_zone(&payload, request, &credential.challenge, false)
                .await?;
            payer = None;
            serde_json::json!({ "mode": "push" })
        } else if payload.is_proof() {
            if !is_zero_amount {
                return Err(VerificationError::new(
                    "Proof credentials are only valid for zero-amount challenges.",
                ));
            }
            let sender = self
                .validate_proof_credential(
                    credential,
                    payload.proof_signature().unwrap(),
                    expected_chain_id,
                )
                .await?;
            if let Some(store) = self.active_proof_store() {
                let recorded = store
                    .get(&Self::proof_replay_key(credential))
                    .await
                    .map_err(|e| {
                        VerificationError::internal(format!("Failed to check proof: {e}"))
                    })?;
                if holds_replay_key(recorded.as_ref()) {
                    return Err(VerificationError::credential_replayed(
                        "Proof credential has already been used.",
                    ));
                }
            }
            payer = Some(sender);
            serde_json::json!({ "mode": "proof", "sender": format!("{sender:#x}") })
        } else {
            let serialized_transaction = payload.signed_tx().unwrap();
            let sender = self.validate_transaction_credential(
                serialized_transaction,
                request,
                expected_chain_id,
                &credential.challenge.id,
                &credential.challenge.realm,
                credential.challenge.digest.as_deref(),
            )?;
            ensure_transaction_credential_source(
                credential.source.as_deref(),
                sender,
                expected_chain_id,
            )?;
            // A sponsored transaction is simulated when it is co-signed.
            if !request.fee_payer() && simulate {
                let tx_bytes = serialized_transaction
                    .parse::<alloy::primitives::Bytes>()
                    .map_err(|e| {
                        VerificationError::new(format!("Invalid transaction bytes: {e}"))
                    })?;
                self.simulate_unsponsored_transaction(&tx_bytes).await?;
            }
            transaction_sender = Some(sender);
            payer = Some(sender);
            serde_json::json!({
                "mode": "pull",
                "sender": format!("{sender:#x}"),
                "serializedTransaction": serialized_transaction,
            })
        };

        let mut validation = ChargeValidation::new(credential, request, details);
        validation.payer = payer.map(|payer| format!("{payer:#x}"));
        // Without a claimed source, the transaction sender is the payer.
        if validation.source.is_none() {
            validation.source =
                transaction_sender.map(|sender| proof::proof_source(sender, expected_chain_id));
        }
        Ok(validation)
    }
}

#[allow(clippy::manual_async_fn)]
impl<P> crate::protocol::traits::SessionMethod for ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    fn method(&self) -> &str {
        METHOD_NAME
    }

    fn verify_session(
        &self,
        _credential: &PaymentCredential,
        _request: &crate::protocol::intents::SessionRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        async {
            Err(VerificationError::new(
                "Session verification not yet implemented — requires on-chain channel state lookup",
            ))
        }
    }
}

impl<P> ChargeMethodTrait for ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    fn method(&self) -> &str {
        METHOD_NAME
    }

    fn supports_validation(&self) -> bool {
        true
    }

    fn credential_grace(&self) -> std::time::Duration {
        self.credential_grace
    }

    /// The same grace as [`credential_grace`](Self::credential_grace), so
    /// wrappers that still forward the deprecated accessor keep it.
    #[allow(deprecated)]
    fn zone_credential_grace(&self) -> std::time::Duration {
        self.credential_grace
    }

    fn verifies_zone_credentials(&self) -> bool {
        self.relay.is_none()
    }

    fn validate(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<ChargeValidation, VerificationError>> + Send {
        let relay = self.relay.clone();
        let this = self.clone();
        let credential = credential.clone();
        let request = request.clone();
        async move {
            match relay {
                Some(relay) => {
                    reject_relayed_zone_credential(&credential)?;
                    relay.validate(&credential, &request).await
                }
                None => this.validate_local(&credential, &request).await,
            }
        }
    }

    /// As [`validate`](Self::validate), but a payer-funded transaction is
    /// simulated only with [`with_simulate_before_broadcast`](ChargeMethod::with_simulate_before_broadcast)
    /// on (the default), as mppx validates for a broadcast.
    fn validate_for_broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<ChargeValidation, VerificationError>> + Send {
        let relay = self.relay.clone();
        let this = self.clone();
        let credential = credential.clone();
        let request = request.clone();
        async move {
            match relay {
                Some(relay) => {
                    reject_relayed_zone_credential(&credential)?;
                    relay.validate(&credential, &request).await
                }
                None => {
                    let simulate = this.simulate_before_broadcast;
                    this.validate_local_with(&credential, &request, simulate)
                        .await
                }
            }
        }
    }

    fn broadcast(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        let this = self.clone();
        let credential = credential.clone();
        let request = request.clone();
        async move {
            if let Some(relay) = &this.relay {
                reject_relayed_zone_credential(&credential)?;
                relay.broadcast(&credential, METHOD_NAME).await
            } else {
                ChargeMethodTrait::verify(&this, &credential, &request).await
            }
        }
    }

    fn broadcast_authenticated(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        let mut this = self.clone();
        this.authenticated_expiry = true;
        let credential = credential.clone();
        let request = request.clone();
        async move { ChargeMethodTrait::broadcast(&this, &credential, &request).await }
    }

    fn verify(
        &self,
        credential: &PaymentCredential,
        request: &ChargeRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
        let credential = credential.clone();
        let request = request.clone();
        let mut this = self.clone();
        let relay = this.relay.take();

        async move {
            if let Some(relay) = relay {
                reject_relayed_zone_credential(&credential)?;
                relay.validate(&credential, &request).await?;
                return relay.broadcast(&credential, METHOD_NAME).await;
            }

            if credential.challenge.method.as_str() != METHOD_NAME {
                return Err(VerificationError::credential_mismatch(format!(
                    "Method mismatch: expected {}, got {}",
                    METHOD_NAME, credential.challenge.method
                )));
            }
            if credential.challenge.intent.as_str() != INTENT_CHARGE {
                return Err(VerificationError::credential_mismatch(format!(
                    "Intent mismatch: expected {}, got {}",
                    INTENT_CHARGE, credential.challenge.intent
                )));
            }

            let expected_chain_id = request.chain_id().unwrap_or(CHAIN_ID);
            let actual_chain_id = *this
                .cached_chain_id
                .get_or_try_init(|| async {
                    this.provider.get_chain_id().await.map_err(|e| {
                        VerificationError::network_error(format!("Failed to fetch chain ID: {}", e))
                    })
                })
                .await?;

            if actual_chain_id != expected_chain_id {
                return Err(VerificationError::chain_id_mismatch(format!(
                    "Chain ID mismatch: expected {}, got {}",
                    expected_chain_id, actual_chain_id
                )));
            }

            let charge_payload = credential.charge_payload().map_err(|e| {
                VerificationError::with_code(
                    format!("Expected charge payload: {}", e),
                    crate::protocol::traits::ErrorCode::InvalidCredential,
                )
            })?;

            let is_zero_amount = request
                .amount_u256()
                .map_err(|e| VerificationError::new(format!("Invalid amount in request: {}", e)))?
                .is_zero();

            if is_zero_amount && !charge_payload.is_proof() {
                return Err(VerificationError::new(
                    "Zero-amount challenges require a proof credential.",
                ));
            }
            ensure_split_count(&request)?;
            ensure_submission_mode_allowed(&request, &charge_payload)?;

            if charge_payload.is_hash() {
                // Client already broadcast the transaction, verify by hash
                this.verify_hash(
                    charge_payload.tx_hash().unwrap(),
                    &request,
                    credential.source.as_deref(),
                    expected_chain_id,
                    &credential.challenge,
                    true,
                )
                .await
                .map(|(receipt, _)| receipt)
            } else if charge_payload.is_zone() {
                ensure_zone_credential_has_no_source(credential.source.as_deref())?;
                this.verify_zone(&charge_payload, &request, &credential.challenge, true)
                    .await
            } else if charge_payload.is_proof() {
                if !is_zero_amount {
                    return Err(VerificationError::new(
                        "Proof credentials are only valid for zero-amount challenges.",
                    ));
                }

                let sig_hex = charge_payload.proof_signature().unwrap();
                this.validate_proof_credential(&credential, sig_hex, expected_chain_id)
                    .await?;
                ensure_challenge_not_expired(credential.challenge.expires.as_deref())?;
                this.reserve_proof_credential(&credential).await?;
                ensure_challenge_not_expired(credential.challenge.expires.as_deref())?;

                Ok(Receipt::success(METHOD_NAME, &credential.challenge.id))
            } else {
                // Client sent signed transaction, validate and broadcast it.
                // broadcast_transaction already does pre-broadcast dedup and
                // validates the receipt, so we do NOT call verify_hash here
                // (which would self-reject since the tx hash is already marked).
                let signed_tx = charge_payload.signed_tx().unwrap();
                let tx_hash = this
                    .broadcast_transaction(
                        signed_tx,
                        &request,
                        credential.source.as_deref(),
                        expected_chain_id,
                        &credential.challenge.id,
                        &credential.challenge.realm,
                        credential.challenge.expires.as_deref(),
                        credential.challenge.digest.as_deref(),
                    )
                    .await?;
                let receipt = Receipt::success(METHOD_NAME, format!("{:#x}", tx_hash));
                Ok(
                    match transaction_credential::signed_transaction_funding_currency(
                        signed_tx,
                        &request,
                        expected_chain_id,
                    ) {
                        Some(token) => receipt.with_funding_currency(token.to_checksum(None)),
                        None => receipt,
                    },
                )
            }
        }
    }
}

/// Reject a challenge whose `expires` is at or before now, right before an
/// irreversible step (a broadcast or accepting a proof). Server-level
/// verification already requires `expires`; an absent one is left to it.
fn ensure_challenge_not_expired(expires: Option<&str>) -> Result<(), VerificationError> {
    let Some(expires) = expires else {
        return Ok(());
    };
    let expires_at =
        time::OffsetDateTime::parse(expires, &time::format_description::well_known::Rfc3339)
            .map_err(|_| {
                VerificationError::invalid_challenge("Invalid expires timestamp in challenge")
            })?;
    if expires_at <= time::OffsetDateTime::now_utc() {
        return Err(VerificationError::expired(format!(
            "Challenge expired at {expires}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// Claims the replay key `key` with no expiry (mppx's `never`), as charge replay keys
/// have always been kept, optionally for `owner` to release with
/// [`release_claim`](crate::store::release_claim).
///
/// A key an earlier version recorded with `put_if_absent` holds a value that isn't a
/// replay marker, so it stays claimed.
pub(super) async fn claim_replay_key(
    store: &dyn AtomicStore,
    key: &str,
    owner: Option<&str>,
) -> Result<bool, crate::store::StoreError> {
    crate::store::try_claim(store, key, crate::store::NEVER_EXPIRES, owner).await
}

/// Whether a value read at a replay key holds it: any value but a replay marker whose
/// expiry has passed, as mppx reads a hash claim without claiming it.
pub(super) fn holds_replay_key(value: Option<&serde_json::Value>) -> bool {
    value.is_some_and(|value| {
        crate::store::ReplayMarker::from_value(value)
            .is_none_or(|marker| marker.expires as u128 > unix_now_millis())
    })
}

fn unix_now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
