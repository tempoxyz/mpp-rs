//! Proof credentials: a signed proof of account control for zero-amount challenges.

use std::sync::Arc;

use alloy::primitives::{Address, Bytes, B256};
use alloy::providers::Provider;
use alloy::sol_types::SolCall;
use tempo_alloy::contracts::precompiles::{
    IAccountKeychain, ISignatureVerifier, ACCOUNT_KEYCHAIN_ADDRESS, SIGNATURE_VERIFIER_ADDRESS,
};
use tempo_alloy::primitives::transaction::{AccountSignature, KeychainVersion};
use tempo_alloy::TempoNetwork;

use crate::protocol::core::PaymentCredential;
use crate::protocol::traits::VerificationError;
use crate::store::{AtomicStore, AtomicStoreExt, Change};

use super::super::configurable_account::{
    get_config_commitment, ConfigurableAccountSignature, MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES,
};
use super::super::{pre_authorized, proof};
use super::ChargeMethod;

/// Longest proof signature, in hex digits, that a Payment credential can
/// carry: the 64 KiB `Authorization` value limit, as in mppx.
const MAX_PROOF_SIGNATURE_HEX_LEN: usize = 64 * 1024;
const AUTHENTICATED_PROOF_DOMAIN: &str = "mpp:charge:proof-domain:authenticated-expiry";

alloy::sol! {
    interface IKeyAuthorizationWitness {
        /// TIP-1053: whether `witness` was burned for `account`, which voids
        /// every key authorization that carries it.
        function isKeyAuthorizationWitnessBurned(address account, bytes32 witness) external view returns (bool);
    }
}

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
        if hex_len > MAX_PROOF_SIGNATURE_HEX_LEN {
            return Err(VerificationError::new(
                "Proof signature does not match source.",
            ));
        }
        let sig_bytes: Bytes = signature
            .parse()
            .map_err(|_| VerificationError::new("Proof signature does not match source."))?;

        if pre_authorized::is_pre_authorized(sig_bytes.as_ref()) {
            let proof_hash = proof::signing_hash(
                parsed_source.address,
                expected_chain_id,
                &credential.challenge.id,
                &credential.challenge.realm,
            );
            if !self
                .verify_pre_authorized_proof(
                    parsed_source.address,
                    expected_chain_id,
                    proof_hash,
                    sig_bytes.as_ref(),
                )
                .await?
            {
                return Err(VerificationError::new(
                    "Proof signature does not match source.",
                ));
            }
            return Ok(parsed_source.address);
        }

        // A pre-authorized signature carries a key authorization, which may
        // exceed the largest signature of any other kind.
        if sig_bytes.len() > MAX_CONFIGURABLE_ACCOUNT_SIGNATURE_BYTES {
            return Err(VerificationError::new(
                "Proof signature does not match source.",
            ));
        }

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

    /// Verifies a TIP-1165 pre-authorized proof signature, as viem's Tempo
    /// `verifyHash` does in `allowAccessKey` mode (mppx): an access key the
    /// AccountKeychain lists as active verifies as a Keychain proof; one the
    /// chain never registered verifies when the bundled key authorization would
    /// still register it. Only primitive root key signatures are supported.
    async fn verify_pre_authorized_proof(
        &self,
        account: Address,
        chain_id: u64,
        hash: B256,
        signature: &[u8],
    ) -> Result<bool, VerificationError> {
        let Some(decoded) = pre_authorized::decode(signature) else {
            return Ok(false);
        };
        let keychain = &decoded.keychain;
        if keychain.user_address != account
            || !proof::is_primitive_signature_type(keychain.signature.signature_type())
        {
            return Ok(false);
        }
        let Ok(access_key) = keychain.key_id(&hash) else {
            return Ok(false);
        };

        let key_info = IAccountKeychain::new(ACCOUNT_KEYCHAIN_ADDRESS, &*self.provider)
            .getKey(account, access_key)
            .call()
            .await
            .map_err(|_| VerificationError::new("Proof signature does not match source."))?;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Registered path: the key authorization plays no part.
        if key_info.keyId != Address::ZERO {
            return Ok(key_info.expiry != 0 && !key_info.isRevoked && key_info.expiry > now_secs);
        }
        if key_info.isRevoked {
            return Ok(false);
        }

        // Unregistered path: the access key signed the Keychain V2 digest, and
        // the bundled authorization would still register it on this chain.
        let authorization = &decoded.key_authorization;
        if keychain.version != KeychainVersion::V2
            || access_key != authorization.key_id
            || keychain.signature.signature_type() != authorization.key_type
            || authorization.chain_id != chain_id
            || authorization
                .expiry
                .is_some_and(|expiry| expiry.get() <= now_secs)
            || !pre_authorized::is_registrable(authorization, account)
        {
            return Ok(false);
        }

        let AccountSignature::Primitive(root_signature) = authorization.signature() else {
            return Ok(false);
        };
        // The account's root key signed the authorization and is still active,
        // and `authorizeKey` would not refuse the access key or its witness.
        let root_signed = self
            .read_bool(
                SIGNATURE_VERIFIER_ADDRESS,
                ISignatureVerifier::verifyCall {
                    signer: account,
                    hash: authorization.signature_hash(),
                    signature: root_signature.to_bytes(),
                },
                false,
            )
            .await?;
        if !root_signed {
            return Ok(false);
        }
        for key in [account, access_key] {
            let active = self
                .read_bool(
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    IAccountKeychain::isAdminKeyCall {
                        account: key,
                        keyId: key,
                    },
                    false,
                )
                .await?;
            if !active {
                return Ok(false);
            }
        }
        if let Some(witness) = authorization.witness {
            let burned = self
                .read_bool(
                    ACCOUNT_KEYCHAIN_ADDRESS,
                    IKeyAuthorizationWitness::isKeyAuthorizationWitnessBurnedCall {
                        account,
                        witness,
                    },
                    // A failed read must not count as "not burned".
                    true,
                )
                .await?;
            if burned {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Calls a view function that returns `bool`. A JSON-RPC error response
    /// (such as a revert) or an undecodable result reads as `on_failure`, so
    /// each check can fail closed.
    async fn read_bool<C: SolCall<Return = bool>>(
        &self,
        to: Address,
        call: C,
        on_failure: bool,
    ) -> Result<bool, VerificationError> {
        let mut request = tempo_alloy::rpc::TempoTransactionRequest::default();
        request.inner = request
            .inner
            .to(to)
            .input(alloy::rpc::types::TransactionInput::new(Bytes::from(
                call.abi_encode(),
            )));
        match self.provider.call(request).await {
            Ok(output) => Ok(C::abi_decode_returns(&output).unwrap_or(on_failure)),
            Err(error) if error.as_error_resp().is_some() => Ok(on_failure),
            Err(error) => Err(VerificationError::network_error(format!(
                "failed to read access key state: {error}"
            ))),
        }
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
