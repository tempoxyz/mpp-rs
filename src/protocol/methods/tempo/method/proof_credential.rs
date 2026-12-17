//! Proof credentials: a signed proof of account control for zero-amount challenges.

use std::sync::Arc;

use alloy::primitives::{Address, Bytes};
use alloy::providers::Provider;
use tempo_alloy::contracts::precompiles::{IAccountKeychain, ACCOUNT_KEYCHAIN_ADDRESS};
use tempo_alloy::TempoNetwork;

use crate::protocol::core::PaymentCredential;
use crate::protocol::traits::VerificationError;
use crate::store::{AtomicStore, AtomicStoreExt, Change};

use super::super::configurable_account::{
    get_config_commitment, ConfigurableAccountSignature, MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES,
};
use super::super::proof;
use super::ChargeMethod;

const AUTHENTICATED_PROOF_DOMAIN: &str = "mpp:charge:proof-domain:authenticated-expiry";

impl<P> ChargeMethod<P>
where
    P: Provider<TempoNetwork> + Clone + Send + Sync + 'static,
{
    pub(super) async fn validate_proof_credential(
        &self,
        credential: &PaymentCredential,
        signature: &str,
        expected_chain_id: u64,
    ) -> Result<Address, VerificationError> {
        let source = credential
            .source
            .as_deref()
            .ok_or_else(|| VerificationError::new("Proof credential must include a source."))?;
        let parsed_source = proof::parse_proof_source(source)
            .map_err(|_| VerificationError::new("Proof credential source is invalid."))?;

        if parsed_source.chain_id != expected_chain_id {
            return Err(VerificationError::new(
                "Proof credential source is invalid.",
            ));
        }

        let hex_len = signature
            .strip_prefix("0x")
            .or_else(|| signature.strip_prefix("0X"))
            .unwrap_or(signature)
            .len();
        if hex_len > MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES * 2 {
            return Err(VerificationError::new(
                "Proof signature does not match source.",
            ));
        }
        let sig_bytes: Bytes = signature
            .parse()
            .map_err(|_| VerificationError::new("Proof signature does not match source."))?;

        if let Some(decoded) = ConfigurableAccountSignature::from_bytes(sig_bytes.as_ref()) {
            let configurable = decoded
                .map_err(|_| VerificationError::new("Proof signature does not match source."))?;
            let proof_hash = proof::signing_hash(
                parsed_source.address,
                expected_chain_id,
                &credential.challenge.id,
                &credential.challenge.realm,
            );
            if configurable.account() != parsed_source.address
                || !configurable.verify_approvals(proof_hash)
            {
                return Err(VerificationError::new(
                    "Proof signature does not match source.",
                ));
            }
            let commitment =
                get_config_commitment(self.provider.as_ref(), parsed_source.address).await?;
            if !configurable.validate_account_commitment(commitment) {
                return Err(VerificationError::new(
                    "Proof signature does not match source.",
                ));
            }
            return Ok(parsed_source.address);
        }

        if proof::verify_proof(
            parsed_source.address,
            expected_chain_id,
            &credential.challenge.id,
            &credential.challenge.realm,
            signature,
            parsed_source.address,
        ) {
            let commitment =
                get_config_commitment(self.provider.as_ref(), parsed_source.address).await?;
            if !commitment.is_zero() {
                return Err(VerificationError::new(
                    "Proof signature does not match source.",
                ));
            }
            return Ok(parsed_source.address);
        }

        let recovered = proof::recover_proof_signer(
            parsed_source.address,
            expected_chain_id,
            &credential.challenge.id,
            &credential.challenge.realm,
            signature,
        )
        .map_err(|_| VerificationError::new("Proof signature does not match source."))?;

        if recovered == parsed_source.address {
            return Err(VerificationError::new(
                "Proof signature does not match source.",
            ));
        }

        let keychain = IAccountKeychain::new(ACCOUNT_KEYCHAIN_ADDRESS, &*self.provider);
        let key_info = keychain
            .getKey(parsed_source.address, recovered)
            .call()
            .await
            .map_err(|_| VerificationError::new("Proof signature does not match source."))?;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if key_info.expiry == 0 || key_info.isRevoked || key_info.expiry <= now_secs {
            return Err(VerificationError::new(
                "Proof signature does not match source.",
            ));
        }

        Ok(parsed_source.address)
    }

    /// The configured proof store, else the default one, which only
    /// HMAC-authenticated verification uses.
    pub(super) fn active_proof_store(&self) -> Option<&Arc<dyn AtomicStore>> {
        self.proof_store.as_ref().or(self
            .authenticated_proof_store
            .as_ref()
            .filter(|_| self.authenticated_expiry))
    }

    pub(super) async fn reserve_proof_credential(
        &self,
        credential: &PaymentCredential,
    ) -> Result<(), VerificationError> {
        let Some(store) = self.active_proof_store() else {
            return Ok(());
        };
        self.ensure_proof_domain().await?;
        let key = Self::proof_replay_key(credential);
        let claim_expires = if let Some(expires) = credential
            .challenge
            .expires
            .as_deref()
            .filter(|_| self.authenticated_expiry)
        {
            let expires = time::OffsetDateTime::parse(
                expires,
                &time::format_description::well_known::Rfc3339,
            )
            .map_err(|_| VerificationError::invalid_challenge("Invalid proof challenge expiry."))?;
            // Retain beyond the challenge's acceptance window, including clock skew.
            // Counted in Unix milliseconds so an expiry near the calendar's end cannot overflow.
            let retain_until_ms =
                (expires.unix_timestamp_nanos() / 1_000_000).saturating_add(30_000);
            if retain_until_ms <= time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000
            {
                return Err(VerificationError::expired("Proof challenge has expired."));
            }
            let claim_expires = u64::try_from(retain_until_ms).unwrap_or(u64::MAX);
            // Record once that this store's proof claims expire.
            store
                .update(AUTHENTICATED_PROOF_DOMAIN, |current| match current {
                    Some(_) => Change::noop(()),
                    None => Change::set(serde_json::Value::Bool(true), ()),
                })
                .await
                .map_err(|e| {
                    VerificationError::internal(format!("Failed to record proof domain: {e}"))
                })?;
            claim_expires
        } else {
            // A challenge that never expires requires a permanent replay claim.
            crate::store::NEVER_EXPIRES
        };
        let reserved = crate::store::try_claim(store.as_ref(), &key, claim_expires, None)
            .await
            .map_err(|e| VerificationError::internal(format!("Failed to record proof: {e}")))?;
        // A concurrent authenticated verifier may have enabled expiry while we awaited insertion.
        self.ensure_proof_domain().await?;
        if !reserved {
            return Err(VerificationError::credential_replayed(
                "Proof credential has already been used.",
            ));
        }
        Ok(())
    }

    async fn ensure_proof_domain(&self) -> Result<(), VerificationError> {
        if !self.authenticated_expiry {
            if let Some(store) = self.active_proof_store() {
                let authenticated = store.get(AUTHENTICATED_PROOF_DOMAIN).await.map_err(|e| {
                    VerificationError::internal(format!("Failed to read proof domain: {e}"))
                })?;
                if authenticated.is_some() {
                    return Err(VerificationError::invalid_challenge(
                        "This replay store requires HMAC-authenticated proof verification.",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Replay key for a proof credential: a challenge id is single-use, no
    /// matter which account or signature proves it.
    pub(super) fn proof_replay_key(credential: &PaymentCredential) -> String {
        format!("mpp:charge:proof:{}", credential.challenge.id)
    }
}
