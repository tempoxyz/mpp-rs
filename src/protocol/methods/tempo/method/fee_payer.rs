//! Fee sponsorship: policy, fee-payer envelope validation, co-signing and
//! fee-token selection.

use alloy::consensus::transaction::SignerRecoverable;
use alloy::primitives::Address;
use alloy::providers::Provider;
use tempo_alloy::primitives::transaction::SignedKeyAuthorization;
use tempo_alloy::TempoNetwork;

use crate::protocol::traits::VerificationError;

use super::super::{network::TempoNetwork as KnownTempoNetwork, CHAIN_ID};
use super::simulate::{FeePayerSimulation, SPONSORED_SIMULATION_GAS_BUFFER};
use super::ChargeMethod;

pub(super) const MAX_FEE_PAYER_GAS_LIMIT: u64 = crate::protocol::methods::tempo::FEE_PAYER_MAX_GAS;
const MAX_FEE_PER_GAS_DEFAULT: u128 = 100_000_000_000;
const MAX_PRIORITY_FEE_PER_GAS_DEFAULT: u128 = 10_000_000_000;
const MAX_VALIDITY_WINDOW_SECS_DEFAULT: u64 = 15 * 60;
const MAX_TOTAL_FEE_DEFAULT: u128 = 50_000_000_000_000_000; // lower than max_gas * max_fee_per_gas

/// Least time, in seconds, a sponsored transaction must remain valid when it
/// is co-signed and again when it is broadcast, matching mppx.
pub(super) const MIN_REMAINING_VALIDITY_SECS: u64 =
    crate::protocol::methods::tempo::FEE_PAYER_MIN_REMAINING_VALIDITY_SECS;

pub(super) fn unix_now() -> Result<std::time::Duration, VerificationError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| VerificationError::internal(format!("System clock error: {e}")))
}

/// Reject a sponsored transaction whose `valid_before` leaves less than
/// [`MIN_REMAINING_VALIDITY_SECS`] after `now` (rounded up to the next
/// second), so the sponsor never pays for one that may expire in flight.
pub(super) fn ensure_remaining_validity(
    valid_before: u64,
    now: std::time::Duration,
) -> Result<(), VerificationError> {
    let now_secs = now.as_secs() + u64::from(now.subsec_nanos() > 0);
    if valid_before < now_secs.saturating_add(MIN_REMAINING_VALIDITY_SECS) {
        return Err(VerificationError::new(format!(
            "fee-sponsored transaction needs at least {MIN_REMAINING_VALIDITY_SECS} seconds of remaining validity (valid_before={valid_before})"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct FeePayerPolicy {
    pub max_gas: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub max_total_fee: u128,
    pub max_validity_window_seconds: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FeePayerPolicyOverride {
    pub max_gas: Option<u64>,
    pub max_fee_per_gas: Option<u128>,
    pub max_priority_fee_per_gas: Option<u128>,
    pub max_total_fee: Option<u128>,
    pub max_validity_window_seconds: Option<u64>,
}

impl Default for FeePayerPolicy {
    fn default() -> FeePayerPolicy {
        Self::get_by_chain_id(CHAIN_ID)
    }
}

impl FeePayerPolicy {
    /// Merge overrides onto the per-chain default.
    pub fn resolve(chain_id: u64, overrides: Option<&FeePayerPolicyOverride>) -> Self {
        let mut policy = Self::get_by_chain_id(chain_id);
        if let Some(o) = overrides {
            policy.max_gas = o.max_gas.unwrap_or(policy.max_gas);
            policy.max_fee_per_gas = o.max_fee_per_gas.unwrap_or(policy.max_fee_per_gas);
            policy.max_priority_fee_per_gas = o
                .max_priority_fee_per_gas
                .unwrap_or(policy.max_priority_fee_per_gas);
            policy.max_total_fee = o.max_total_fee.unwrap_or(policy.max_total_fee);
            policy.max_validity_window_seconds = o
                .max_validity_window_seconds
                .unwrap_or(policy.max_validity_window_seconds);
        }
        policy
    }

    /// The policy for one sponsored transaction: [`resolve`](Self::resolve),
    /// with a default `max_gas` that also covers installing the access key
    /// when the transaction carries `key_authorization` and the overrides set
    /// no `max_gas`, as mppx does: the default plus the gas the node charges
    /// to store the key, its limits and its call scopes, up to 20,000,000.
    /// Unless the overrides set `max_total_fee`, that larger gas default
    /// keeps the default fee budget per unit of gas, as mppx does.
    pub(super) fn resolve_for_transaction(
        chain_id: u64,
        overrides: Option<&FeePayerPolicyOverride>,
        key_authorization: Option<&SignedKeyAuthorization>,
    ) -> Self {
        let mut policy = Self::resolve(chain_id, overrides);
        if let Some(key_authorization) = key_authorization {
            if overrides.and_then(|o| o.max_gas).is_none() {
                let base_max_gas = policy.max_gas;
                policy.max_gas =
                    crate::protocol::methods::tempo::fee_payer_key_authorization_max_gas(
                        key_authorization,
                    );
                if overrides.and_then(|o| o.max_total_fee).is_none() {
                    policy.max_total_fee = policy
                        .max_total_fee
                        .saturating_mul(u128::from(policy.max_gas))
                        / u128::from(base_max_gas.max(1));
                }
            }
        }
        policy
    }

    /// Return the default sponsor fee-token allowlist for a transaction chain.
    ///
    /// OUSD, then the chain's default currency when known, then pathUSD
    /// (mainnet: OUSD, USDC.e and pathUSD; Moderato and unknown chains: OUSD
    /// and pathUSD), as mppx's `defaultAllowedFeeTokens`. The allowlist is
    /// independent of the charge currency, and a local fee payer pays gas in
    /// the first of these whose balance covers the transaction's gas.
    pub fn default_allowed_fee_tokens(chain_id: u64) -> Vec<Address> {
        crate::protocol::methods::tempo::fee_token::default_fee_tokens(chain_id)
    }

    /// Check whether the default sponsor allowlist accepts `fee_token`.
    pub fn default_allows_fee_token(chain_id: u64, fee_token: Address) -> bool {
        fee_token_allowed(&Self::default_allowed_fee_tokens(chain_id), fee_token)
    }

    fn get_by_chain_id(chain_id: u64) -> Self {
        let network = KnownTempoNetwork::from_chain_id(chain_id);
        let mut policy = Self {
            max_gas: MAX_FEE_PAYER_GAS_LIMIT,
            max_fee_per_gas: MAX_FEE_PER_GAS_DEFAULT,
            max_priority_fee_per_gas: MAX_PRIORITY_FEE_PER_GAS_DEFAULT,
            max_total_fee: MAX_TOTAL_FEE_DEFAULT,
            max_validity_window_seconds: MAX_VALIDITY_WINDOW_SECS_DEFAULT,
        };
        if network == Some(KnownTempoNetwork::Moderato) {
            // Moderato regularly needs a higher priority fee than mainnet.
            policy.max_priority_fee_per_gas = 50_000_000_000;
        }
        policy
    }
}

/// Gas limit of a local fee payer's simulation-only copy: `gas_limit` plus
/// [`SPONSORED_SIMULATION_GAS_BUFFER`], clamped to the policy's `max_gas` and
/// to the most gas `max_total_fee` pays for at `max_fee_per_gas`, and never
/// below `gas_limit`.
pub(super) fn sponsored_simulation_gas_limit(
    policy: &FeePayerPolicy,
    gas_limit: u64,
    max_fee_per_gas: u128,
) -> u64 {
    let max_gas_by_total_fee = policy
        .max_total_fee
        .checked_div(max_fee_per_gas)
        .map_or(u64::MAX, |gas| u64::try_from(gas).unwrap_or(u64::MAX));
    let cap = policy.max_gas.min(max_gas_by_total_fee);
    gas_limit
        .saturating_add(SPONSORED_SIMULATION_GAS_BUFFER)
        .min(cap)
        .max(gas_limit)
}

/// Reject a gas limit above the policy's `max_gas`, or whose total fee
/// (`gas_limit * max_fee_per_gas`) exceeds its `max_total_fee`.
fn ensure_within_gas_policy(
    policy: &FeePayerPolicy,
    gas_limit: u64,
    max_fee_per_gas: u128,
) -> Result<(), VerificationError> {
    if gas_limit > policy.max_gas {
        return Err(VerificationError::new(format!(
            "Fee-sponsored transaction gas limit {gas_limit} exceeds maximum {}",
            policy.max_gas
        )));
    }
    let total_fee = (gas_limit as u128).saturating_mul(max_fee_per_gas);
    if total_fee > policy.max_total_fee {
        return Err(VerificationError::new(format!(
            "Total fee {total_fee} (gas_limit * max_fee_per_gas) exceeds policy maximum {}",
            policy.max_total_fee
        )));
    }
    Ok(())
}

fn fee_token_allowed(allowed_fee_tokens: &[Address], fee_token: Address) -> bool {
    allowed_fee_tokens.contains(&fee_token)
}

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    pub(super) fn validate_fee_payer_transaction(
        &self,
        tx_bytes: &[u8],
        fee_token: Option<Address>,
    ) -> Result<(tempo_alloy::primitives::AASigned, Address), VerificationError> {
        use super::super::fee_payer_envelope::{
            FeePayerEnvelope78, TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID,
        };
        use tempo_alloy::primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

        if tx_bytes.is_empty() {
            return Err(VerificationError::new("Empty transaction bytes"));
        }

        let type_byte = tx_bytes[0];
        if type_byte != TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID {
            return Err(VerificationError::new(format!(
                "Expected fee payer envelope (0x78), got 0x{type_byte:02x}"
            )));
        }

        let env = FeePayerEnvelope78::decode_envelope(tx_bytes)
            .map_err(|e| VerificationError::new(format!("Failed to decode 0x78 envelope: {e}")))?;

        let signed = env.to_recoverable_signed();
        let sender = signed
            .recover_signer()
            .map_err(|e| VerificationError::new(format!("Failed to recover sender: {e}")))?;
        if sender != env.sender {
            return Err(VerificationError::new(format!(
                "Sender mismatch in 0x78 envelope: envelope={:#x} recovered={:#x}",
                env.sender, sender
            )));
        }

        let tx = signed.tx();

        // Validate fee-payer invariants
        if tx.fee_payer_signature.is_none() {
            return Err(VerificationError::new(
                "Transaction must include fee_payer_signature placeholder",
            ));
        }

        if tx.fee_token.is_some() {
            return Err(VerificationError::new(
                "Fee payer transaction must not include fee_token (server sets it)",
            ));
        }

        // Stripped by `to_recoverable_signed`; guard against regression.
        debug_assert!(tx.access_list.is_empty());

        // Adds intrinsic gas the sponsor pays for without being part of the
        // charge. A key authorization is allowed: it lets an access key pay in
        // the transaction that installs it, and the fee policy bounds its gas.
        if !tx.tempo_authorization_list.is_empty() {
            return Err(VerificationError::new(
                "Fee payer transaction must not include an authorization list",
            ));
        }

        if tx.nonce_key != TEMPO_EXPIRING_NONCE_KEY {
            return Err(VerificationError::new(
                "Fee payer envelope must use expiring nonce key (U256::MAX)",
            ));
        }

        let now_since_epoch = unix_now()?;
        let now = now_since_epoch.as_secs();

        let valid_before = match tx.valid_before {
            None => {
                return Err(VerificationError::new(
                    "Fee payer envelope must include valid_before",
                ));
            }
            Some(vb) => {
                if vb.get() <= now {
                    return Err(VerificationError::new(format!(
                        "Fee payer envelope expired: valid_before ({vb}) is not in the future (now={now})"
                    )));
                }
                ensure_remaining_validity(vb.get(), now_since_epoch)?;
                vb.get()
            }
        };

        let policy = FeePayerPolicy::resolve_for_transaction(
            tx.chain_id,
            self.fee_payer_policy_override.as_ref(),
            tx.key_authorization.as_ref(),
        );

        if let Some(fee_token) = fee_token {
            if !fee_token_allowed(&self.allowed_fee_tokens(tx.chain_id), fee_token) {
                return Err(VerificationError::new(format!(
                    "Fee token {:#x} is not allowed by fee payer policy",
                    fee_token
                )));
            }
        }

        if tx.max_fee_per_gas > policy.max_fee_per_gas {
            return Err(VerificationError::new(format!(
                "max_fee_per_gas {} exceeds policy maximum {}",
                tx.max_fee_per_gas, policy.max_fee_per_gas
            )));
        }

        let total_fee = (tx.gas_limit as u128).saturating_mul(tx.max_fee_per_gas);
        if total_fee > policy.max_total_fee {
            return Err(VerificationError::new(format!(
                "Total fee {} (gas_limit * max_fee_per_gas) exceeds policy maximum {}",
                total_fee, policy.max_total_fee
            )));
        }

        // Priority fee above the per-gas ceiling is a client bug — EIP-1559 would
        // silently clip it to `max_fee_per_gas - base_fee`, so reject early for a
        // clearer error.
        if tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
            return Err(VerificationError::new(format!(
                "max_priority_fee_per_gas {} exceeds max_fee_per_gas {}",
                tx.max_priority_fee_per_gas, tx.max_fee_per_gas
            )));
        }

        if tx.max_priority_fee_per_gas > policy.max_priority_fee_per_gas {
            return Err(VerificationError::new(format!(
                "max_priority_fee_per_gas {} exceeds policy maximum {}",
                tx.max_priority_fee_per_gas, policy.max_priority_fee_per_gas
            )));
        }

        // As in mppx, a window shorter than the remaining-validity floor could
        // never accept a transaction, and the window counts from `now`
        // rounded up, like the floor.
        if policy.max_validity_window_seconds < MIN_REMAINING_VALIDITY_SECS {
            return Err(VerificationError::new(format!(
                "sponsor max_validity_window_seconds must be at least {MIN_REMAINING_VALIDITY_SECS} seconds (got {})",
                policy.max_validity_window_seconds
            )));
        }
        let now_ceil = now + u64::from(now_since_epoch.subsec_nanos() > 0);
        if valid_before.saturating_sub(now_ceil) > policy.max_validity_window_seconds {
            return Err(VerificationError::new(format!(
                "valid_before window {}s exceeds policy maximum {}s",
                valid_before.saturating_sub(now_ceil),
                policy.max_validity_window_seconds
            )));
        }

        Ok((signed, sender))
    }

    /// Co-sign a fee payer transaction.
    ///
    /// Accepts a `0x78` fee payer envelope, recovers the sender via
    /// ecrecover, validates fee-payer invariants, then co-signs and
    /// returns a complete `0x76` transaction ready for broadcast.
    pub(super) async fn cosign_fee_payer_transaction(
        &self,
        tx_bytes: &[u8],
        fee_payer_signer: &super::super::DynSigner,
        fee_token: Address,
    ) -> Result<Vec<u8>, VerificationError> {
        use alloy::eips::Encodable2718;

        let (signed, sender) = self.validate_fee_payer_transaction(tx_bytes, Some(fee_token))?;

        // Rebuild the transaction with fee_token set and real fee_payer_signature
        let (tx, client_signature, _hash) = signed.into_parts();
        let mut tx = tx;
        tx.fee_token = Some(fee_token);
        tx.fee_payer_signature = None; // Clear placeholder before computing hash

        // Compute the fee payer signature hash and co-sign
        let fp_hash = tx.fee_payer_signature_hash(sender);
        let fp_sig = fee_payer_signer.sign_hash(&fp_hash).await.map_err(|e| {
            VerificationError::internal(format!("Failed to co-sign transaction: {e}"))
        })?;
        // A custom signer may sign with another key or over other bytes, which
        // would name another fee payer (or none that exists), so its signature
        // must recover to its own address, as in mppx's `signSponsoredTransaction`.
        if fp_sig.recover_address_from_prehash(&fp_hash).ok() != Some(fee_payer_signer.address()) {
            return Err(VerificationError::internal(
                "Invalid transaction: fee payer signature does not match the sponsored transaction",
            ));
        }

        tx.fee_payer_signature = Some(fp_sig);

        let signed_tx = tx.into_signed(client_signature);
        Ok(signed_tx.encoded_2718())
    }

    /// Sign a simulation-only copy of a locally co-signed transaction for the
    /// final sponsored simulation, as mppx's `signFeePayerSimulation`.
    ///
    /// Tempo's `eth_call` bills the fee payer it recovers from
    /// `feePayerSignature`, and that signature binds the gas limit, while the
    /// node's sponsored simulation needs more gas than the mined transaction
    /// uses. So the fee payer signs the same payload as its broadcast
    /// co-signature (the transaction with its fee token, for the sender) with
    /// the gas limit raised by up to [`SPONSORED_SIMULATION_GAS_BUFFER`]; the
    /// broadcast transaction keeps its gas limit, and only the sender
    /// simulation, at that limit, bounds it. The copy is held to the same fee
    /// payer policy as the broadcast transaction: the padding is clamped so
    /// its gas limit stays within `max_gas` and its gas limit times
    /// `max_fee_per_gas` within `max_total_fee`, and the copy is checked
    /// against both before it is signed. The copy is only ever simulated,
    /// never broadcast. Call it only after the sender's calls passed
    /// simulation.
    pub(super) async fn sign_fee_payer_simulation(
        &self,
        final_tx_bytes: &[u8],
        fee_payer_signer: &super::super::DynSigner,
    ) -> Result<FeePayerSimulation, VerificationError> {
        use alloy::eips::Decodable2718;

        let signed = tempo_alloy::primitives::AASigned::decode_2718(&mut &final_tx_bytes[..])
            .map_err(|e| {
                VerificationError::new(format!("Failed to decode co-signed tx for simulation: {e}"))
            })?;
        let sender = signed.recover_signer().map_err(|e| {
            VerificationError::new(format!("Failed to recover sender for simulation: {e}"))
        })?;
        let mut tx = signed.tx().clone();
        let broadcast_gas_limit = tx.gas_limit;
        let policy = FeePayerPolicy::resolve_for_transaction(
            tx.chain_id,
            self.fee_payer_policy_override.as_ref(),
            tx.key_authorization.as_ref(),
        );
        tx.gas_limit = sponsored_simulation_gas_limit(&policy, tx.gas_limit, tx.max_fee_per_gas);
        ensure_within_gas_policy(&policy, tx.gas_limit, tx.max_fee_per_gas)?;
        tx.fee_payer_signature = None;
        let fee_payer_signature = fee_payer_signer
            .sign_hash(&tx.fee_payer_signature_hash(sender))
            .await
            .map_err(|e| {
                VerificationError::internal(format!("Failed to sign fee payer simulation: {e}"))
            })?;
        Ok(FeePayerSimulation {
            gas_limit: tx.gas_limit,
            gas_buffer: tx.gas_limit - broadcast_gas_limit,
            fee_payer_signature,
        })
    }

    /// Sponsor fee-token allowlist: the configured list, else the chain default.
    pub(super) fn allowed_fee_tokens(&self, chain_id: u64) -> Vec<Address> {
        self.fee_payer_allowed_fee_tokens
            .clone()
            .unwrap_or_else(|| FeePayerPolicy::default_allowed_fee_tokens(chain_id))
    }

    /// Choose the token a local fee payer uses to pay gas, as mppx's
    /// `resolveFeeToken`.
    ///
    /// Returns the configured fee token when set. Otherwise returns the first
    /// allowlisted token (in allowlist order) whose balance covers the
    /// transaction's gas budget: `max_fee_per_gas` times the gas of the
    /// sponsored simulation ([`sponsored_simulation_gas_limit`]), so a small
    /// balance of an earlier token, such as OUSD received as revenue, does not
    /// take over from a token funded for gas. When none covers it, returns the
    /// first token with a nonzero balance; when nothing is funded, or a funded
    /// token falls short while another balance could not be read, returns
    /// pathUSD over a leading OUSD, else the first allowlisted token. The
    /// result is still checked against the allowlist when co-signing. The
    /// simulation's gas is capped as for the transaction itself, so
    /// `key_authorization` applies the key authorization's default
    /// `max_gas`, as mppx does.
    pub(super) async fn resolve_fee_payer_fee_token(
        &self,
        chain_id: u64,
        fee_payer: Address,
        gas_limit: u64,
        max_fee_per_gas: u128,
        key_authorization: Option<&SignedKeyAuthorization>,
    ) -> Result<Address, VerificationError> {
        if let Some(fee_token) = self.fee_payer_fee_token {
            return Ok(fee_token);
        }
        let allowed_fee_tokens = self.allowed_fee_tokens(chain_id);
        if allowed_fee_tokens.is_empty() {
            return Err(VerificationError::new(
                "Fee payer policy does not allow any fee tokens",
            ));
        }
        let policy = FeePayerPolicy::resolve_for_transaction(
            chain_id,
            self.fee_payer_policy_override.as_ref(),
            key_authorization,
        );
        let min_balance = tempo_alloy::primitives::transaction::calc_gas_balance_spending(
            sponsored_simulation_gas_limit(&policy, gas_limit, max_fee_per_gas),
            max_fee_per_gas,
        );
        crate::protocol::methods::tempo::fee_token::resolve_fee_token(
            &*self.provider,
            fee_payer,
            &allowed_fee_tokens,
            min_balance,
            false,
        )
        .await
        .ok_or_else(|| VerificationError::new("Fee payer policy does not allow any fee tokens"))
    }
}
