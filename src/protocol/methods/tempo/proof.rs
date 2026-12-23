//! EIP-712 proof signing for zero-amount Tempo charge flows.

use alloy::primitives::{Address, B256};
use alloy::sol_types::{eip712_domain, SolStruct};
#[cfg(feature = "evm")]
use tempo_alloy::primitives::transaction::{PrimitiveSignature, TempoSignature};

use crate::error::{MppError, ResultExt};

/// EIP-712 domain name for zero-amount proof credentials.
pub const DOMAIN_NAME: &str = "MPP";

/// EIP-712 domain version for zero-amount proof credentials.
pub const DOMAIN_VERSION: &str = "3";

alloy::sol! {
    #[derive(Debug)]
    struct Proof {
        address account;
        string challengeId;
        string realm;
    }
}

/// Build the canonical DID source for a proof credential.
pub fn proof_source(address: Address, chain_id: u64) -> String {
    format!("did:pkh:eip155:{chain_id}:{address}")
}

/// Parsed proof credential source DID.
pub struct ProofSource {
    pub address: Address,
    pub chain_id: u64,
}

/// Extract the signer address and chain ID from a proof credential source DID.
///
/// Enforces canonical DID format matching mppx: `did:pkh:eip155:{chainId}:{address}`
/// where chain ID has no leading zeros (except literal `0`) and the address is
/// a valid EIP-55 hex address with no extra colon segments.
pub fn parse_proof_source(source: &str) -> crate::error::Result<ProofSource> {
    let rest = source
        .strip_prefix("did:pkh:eip155:")
        .ok_or_else(|| MppError::invalid_payload("proof source must be a did:pkh:eip155 DID"))?;
    // Use split_once (not rsplit_once) so extra colons in the address segment are rejected.
    let (chain_id_str, address_str) = rest
        .split_once(':')
        .ok_or_else(|| MppError::invalid_payload("proof source is missing an address"))?;
    // Reject leading zeros (e.g. "01") — only "0" itself is valid for zero.
    if chain_id_str.len() > 1 && chain_id_str.starts_with('0') {
        return Err(MppError::invalid_payload(
            "proof source chain id has leading zeros",
        ));
    }
    let chain_id: u64 = chain_id_str
        .parse()
        .map_err(|e| MppError::invalid_payload(format!("invalid proof source chain id: {e}")))?;
    // Reject addresses containing extra colons.
    if address_str.contains(':') {
        return Err(MppError::invalid_payload(
            "proof source address contains invalid characters",
        ));
    }
    let address: Address = address_str
        .parse()
        .map_err(|e| MppError::invalid_payload(format!("invalid proof source address: {e}")))?;
    Ok(ProofSource { address, chain_id })
}

/// Compute the EIP-712 signing hash for a proof credential.
pub fn signing_hash(account: Address, chain_id: u64, challenge_id: &str, realm: &str) -> B256 {
    let domain = eip712_domain! {
        name: DOMAIN_NAME,
        version: DOMAIN_VERSION,
        chain_id: chain_id,
    };

    Proof {
        account,
        challengeId: challenge_id.to_string(),
        realm: realm.to_string(),
    }
    .eip712_signing_hash(&domain)
}

/// Sign a zero-amount charge proof for the given challenge ID and realm.
#[cfg(feature = "evm")]
pub async fn sign_proof(
    signer: &impl alloy::signers::Signer,
    account: Address,
    chain_id: u64,
    challenge_id: &str,
    realm: &str,
) -> crate::error::Result<String> {
    let signature = signer
        .sign_hash(&signing_hash(account, chain_id, challenge_id, realm))
        .await
        .mpp_http("failed to sign proof")?;

    Ok(alloy::hex::encode_prefixed(signature.as_bytes()))
}

/// Sign a wallet-bound proof with any native Tempo primitive signer.
///
/// This supports secp256k1, P-256, and WebAuthn-shaped primitive signatures.
/// When `account` is a root wallet and the signer is an access key, the server
/// verifies the recovered primitive signer against that wallet's on-chain
/// keychain authorization.
#[cfg(feature = "evm")]
pub async fn sign_proof_primitive(
    signer: &impl alloy::signers::Signer<PrimitiveSignature>,
    account: Address,
    chain_id: u64,
    challenge_id: &str,
    realm: &str,
) -> crate::error::Result<String> {
    let signature = signer
        .sign_hash(&signing_hash(account, chain_id, challenge_id, realm))
        .await
        .mpp_http("failed to sign proof")?;
    let envelope = TempoSignature::Primitive(signature);
    Ok(alloy::hex::encode_prefixed(envelope.to_bytes()))
}

/// Verify a zero-amount charge proof against the expected signer.
#[cfg(feature = "evm")]
pub fn verify_proof(
    account: Address,
    chain_id: u64,
    challenge_id: &str,
    realm: &str,
    signature_hex: &str,
    expected_signer: Address,
) -> bool {
    let signature = match parse_signature(signature_hex) {
        Ok(signature) => signature,
        Err(_) => return false,
    };

    if let TempoSignature::Primitive(signature) = &signature {
        is_primitive_signature_type(signature.signature_type())
            && signature
                .recover_signer(&signing_hash(account, chain_id, challenge_id, realm))
                .is_ok_and(|recovered| recovered == expected_signer)
    } else {
        // Non-primitive envelopes require a separate on-chain authorization check.
        false
    }
}

/// Recover the signer address from a zero-amount charge proof.
///
/// Returns `Ok(address)` on success, or `Err` if the signature is malformed.
#[cfg(feature = "evm")]
pub fn recover_proof_signer(
    account: Address,
    chain_id: u64,
    challenge_id: &str,
    realm: &str,
    signature_hex: &str,
) -> Result<Address, crate::error::MppError> {
    let signature = parse_signature(signature_hex)?;
    let hash = signing_hash(account, chain_id, challenge_id, realm);
    let recovered = if let TempoSignature::Primitive(signature) = &signature {
        if !is_primitive_signature_type(signature.signature_type()) {
            return Err(MppError::invalid_payload("unsupported proof signature"));
        }
        signature.recover_signer(&hash)
    } else if let TempoSignature::Keychain(signature) = &signature {
        // The envelope must act for the account the proof names; otherwise an
        // access key of that account could vouch for a proof built for another user.
        if signature.user_address != account {
            return Err(MppError::invalid_payload(
                "proof keychain envelope names a different account",
            ));
        }
        if !is_primitive_signature_type(signature.signature.signature_type()) {
            return Err(MppError::invalid_payload("unsupported proof signature"));
        }
        signature.key_id(&hash)
    } else {
        return Err(MppError::invalid_payload("unsupported proof signature"));
    };
    recovered.map_err(|_| MppError::invalid_payload("proof signature recovery failed"))
}

/// Whether a signature type is one mpp accepts as a primitive signature:
/// secp256k1, P256 or WebAuthn. A Keychain envelope's inner signature can also
/// be a configurable account approval from T14, whose `key_id` verifies the
/// owner quorum only against the config it carries, so it does not
/// authenticate the access key it names. SLH-DSA-128s and ML-DSA-65 are
/// excluded too: Tempo accepts them only from T15, which mainnet and Moderato
/// do not schedule.
#[cfg(feature = "evm")]
pub(crate) fn is_primitive_signature_type(
    signature_type: tempo_alloy::primitives::transaction::SignatureType,
) -> bool {
    use tempo_alloy::primitives::transaction::SignatureType;
    matches!(
        signature_type,
        SignatureType::Secp256k1 | SignatureType::P256 | SignatureType::WebAuthn
    )
}

#[cfg(feature = "evm")]
fn parse_signature(signature_hex: &str) -> crate::error::Result<TempoSignature> {
    let signature_bytes: alloy::primitives::Bytes = signature_hex
        .parse()
        .map_err(|_| MppError::invalid_payload("invalid proof signature hex"))?;
    TempoSignature::from_bytes(signature_bytes.as_ref())
        .map_err(|_| MppError::invalid_payload("invalid proof signature"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proof_source_roundtrip() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let source = proof_source(signer.address(), 42431);
        let parsed = parse_proof_source(&source).unwrap();
        assert_eq!(parsed.address, signer.address());
        assert_eq!(parsed.chain_id, 42431);
    }

    #[test]
    fn test_parse_proof_source_rejects_leading_zero_chain_id() {
        assert!(parse_proof_source(
            "did:pkh:eip155:042431:0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
        )
        .is_err());
    }

    #[test]
    fn test_parse_proof_source_rejects_extra_colons() {
        assert!(parse_proof_source(
            "did:pkh:eip155:42431:extra:0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
        )
        .is_err());
    }

    #[test]
    fn test_parse_proof_source_rejects_missing_prefix() {
        assert!(
            parse_proof_source("did:pkh:eip155:0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2")
                .is_err()
        );
    }

    #[test]
    fn test_parse_proof_source_accepts_chain_id_zero() {
        let parsed =
            parse_proof_source("did:pkh:eip155:0:0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2")
                .unwrap();
        assert_eq!(parsed.chain_id, 0);
    }

    #[tokio::test]
    async fn test_sign_and_verify_proof_roundtrip() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let signature = sign_proof(
            &signer,
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
        )
        .await
        .unwrap();

        assert!(verify_proof(
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
            &signature,
            signer.address(),
        ));
    }

    #[tokio::test]
    async fn test_recover_proof_signer_checks_keychain_account() {
        use alloy::signers::SignerSync;
        use tempo_alloy::primitives::transaction::KeychainSignature;

        let account = alloy::signers::local::PrivateKeySigner::random().address();
        let other = alloy::signers::local::PrivateKeySigner::random().address();
        let access_key = alloy::signers::local::PrivateKeySigner::random();
        let hash = signing_hash(account, 4217, "challenge-123", "api.example.com");
        let envelope = |user| {
            let keychain = KeychainSignature::new(
                user,
                PrimitiveSignature::Secp256k1(
                    access_key
                        .sign_hash_sync(&KeychainSignature::signing_hash(hash, user))
                        .unwrap(),
                ),
            );
            alloy::hex::encode_prefixed(TempoSignature::Keychain(keychain).to_bytes())
        };

        assert_eq!(
            recover_proof_signer(
                account,
                4217,
                "challenge-123",
                "api.example.com",
                &envelope(account)
            )
            .unwrap(),
            access_key.address()
        );
        assert!(recover_proof_signer(
            account,
            4217,
            "challenge-123",
            "api.example.com",
            &envelope(other)
        )
        .is_err());
    }

    /// A Keychain V2 envelope whose inner signature is a configurable account
    /// approval names any address its own config approves, such as one of the
    /// account's active access keys, so it never yields a key to look up.
    /// tempo-primitives 1.11 rejects it while decoding; 1.16 decodes it.
    #[cfg(feature = "tempo")]
    #[test]
    fn test_recover_proof_signer_rejects_nested_configurable_account() {
        use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};
        use tempo_alloy::primitives::transaction::KeychainSignature;

        let account = alloy::signers::local::PrivateKeySigner::random().address();
        let access_key = alloy::signers::local::PrivateKeySigner::random().address();
        let attacker = owners(1);
        let mut cfg = config(&attacker, 1);
        cfg.version = 1;
        let hash = signing_hash(account, 4217, "challenge-123", "api.example.com");
        let inner = sign(
            &[&attacker[0]],
            access_key,
            &cfg,
            KeychainSignature::signing_hash(hash, account),
        );
        let mut envelope = vec![0x04];
        envelope.extend_from_slice(account.as_slice());
        envelope.extend_from_slice(&inner.to_bytes());

        assert!(recover_proof_signer(
            account,
            4217,
            "challenge-123",
            "api.example.com",
            &alloy::hex::encode_prefixed(envelope),
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_verify_proof_rejects_wrong_challenge_id() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let signature = sign_proof(
            &signer,
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
        )
        .await
        .unwrap();

        assert!(!verify_proof(
            signer.address(),
            42431,
            "challenge-456",
            "api.example.com",
            &signature,
            signer.address(),
        ));
    }

    #[tokio::test]
    async fn test_verify_proof_rejects_wrong_realm() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let signature = sign_proof(
            &signer,
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
        )
        .await
        .unwrap();

        assert!(!verify_proof(
            signer.address(),
            42431,
            "challenge-123",
            "payments.example.com",
            &signature,
            signer.address(),
        ));
    }

    #[tokio::test]
    async fn test_verify_proof_rejects_wrong_signer() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let other = alloy::signers::local::PrivateKeySigner::random();
        let signature = sign_proof(
            &signer,
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
        )
        .await
        .unwrap();

        assert!(!verify_proof(
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
            &signature,
            other.address(),
        ));
    }

    #[tokio::test]
    async fn test_recover_proof_signer_returns_signer() {
        let signer = alloy::signers::local::PrivateKeySigner::random();
        let signature = sign_proof(
            &signer,
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
        )
        .await
        .unwrap();

        let recovered = recover_proof_signer(
            signer.address(),
            42431,
            "challenge-123",
            "api.example.com",
            &signature,
        )
        .unwrap();
        assert_eq!(recovered, signer.address());
    }

    #[test]
    fn test_signing_hash_depends_on_chain_id() {
        let account = Address::repeat_byte(0x11);
        assert_ne!(
            signing_hash(account, 1, "challenge-123", "api.example.com"),
            signing_hash(account, 42431, "challenge-123", "api.example.com")
        );
    }

    #[test]
    fn test_signing_hash_depends_on_realm() {
        let account = Address::repeat_byte(0x11);
        assert_ne!(
            signing_hash(account, 42431, "challenge-123", "api.example.com"),
            signing_hash(account, 42431, "challenge-123", "payments.example.com")
        );
    }

    #[test]
    fn test_signing_hash_matches_mppx_v3_vector() {
        let account = "0x1a642f0E3c3aF545E7AcBD38b07251B3990914F1"
            .parse()
            .unwrap();
        assert_eq!(
            signing_hash(account, 42431, "kM9xPqWvT2nJrHsY4aDfEb", "api.example.com"),
            "0x3860a700a55e02ad3c2dc047e92489feceecbdb0a801d948e1d9f0b61ea9bc3f"
                .parse::<B256>()
                .unwrap()
        );
    }

    // mppx parity fixture (pympp tests/test_tempo_proof.py): computed with viem
    // 2.57.1 from mppx's src/tempo/internal/proof.ts typedData for the root key
    // 0x11..11, then signTypedData by that key and by viem/tempo
    // Account.fromSecp256k1(0x22..22, { access: root }) (a Keychain V2 envelope).
    const FIXTURE_CHAIN_ID: u64 = 42431;
    const FIXTURE_CHALLENGE_ID: &str = "kM9xPqWvT2nJrHsY4aDfEb";
    const FIXTURE_REALM: &str = "api.example.com";
    const VIEM_PROOF_HASH: &str =
        "0x2db9f3ad46355ef4479f0b322396221c624618117d42cfa3ddcce707682ab155";
    const VIEM_SIGNATURE: &str = "0x3baf02ba159042829a9bcaa17774cecb25b0194cccff0dd076db7474befcaa2b26592fc409ed59c24888f9d3b276debe61696c86793e9a35632cbff79c3496d01c";
    const VIEM_KEYCHAIN_SIGNATURE: &str = "0x0419e7e376e7c213b7e7e7e46cc70a5dd086daff2aa64ad10a15b8ed2c208c147daf58f5ec3989b4de18173565f10d3acad84fc1cf3ccc20181099d57723b7b9f9ed3821442c44f641e0eb4e8a4f2965d15be9e8621c";

    fn fixture_key(byte: u8) -> alloy::signers::local::PrivateKeySigner {
        alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(byte)).unwrap()
    }

    #[test]
    fn test_signing_hash_matches_viem() {
        let root = fixture_key(0x11);
        assert_eq!(
            signing_hash(
                root.address(),
                FIXTURE_CHAIN_ID,
                FIXTURE_CHALLENGE_ID,
                FIXTURE_REALM
            )
            .to_string(),
            VIEM_PROOF_HASH
        );
    }

    #[tokio::test]
    async fn test_sign_proof_matches_viem() {
        let root = fixture_key(0x11);
        let signature = sign_proof(
            &root,
            root.address(),
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
        )
        .await
        .unwrap();
        assert_eq!(signature, VIEM_SIGNATURE);
    }

    #[test]
    fn test_recovers_viem_keychain_v2_proof() {
        let root = fixture_key(0x11);
        let access = fixture_key(0x22);
        let other = fixture_key(0x33);
        let recover = |account| {
            recover_proof_signer(
                account,
                FIXTURE_CHAIN_ID,
                FIXTURE_CHALLENGE_ID,
                FIXTURE_REALM,
                VIEM_KEYCHAIN_SIGNATURE,
            )
        };
        assert_eq!(recover(root.address()).unwrap(), access.address());
        // A Keychain envelope must name the proof's account as its user.
        assert!(recover(other.address()).is_err());
        assert_eq!(
            recover_proof_signer(
                root.address(),
                FIXTURE_CHAIN_ID,
                FIXTURE_CHALLENGE_ID,
                FIXTURE_REALM,
                VIEM_SIGNATURE,
            )
            .unwrap(),
            root.address()
        );
    }

    #[test]
    fn test_recovers_keychain_v1_proof() {
        use alloy::signers::SignerSync;
        use tempo_alloy::primitives::transaction::KeychainSignature;

        let root = fixture_key(0x11);
        let access = fixture_key(0x22);
        let hash = signing_hash(
            root.address(),
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
        );
        let inner = access.sign_hash_sync(&hash).unwrap();
        let v1 = TempoSignature::Keychain(KeychainSignature::new_v1(
            root.address(),
            PrimitiveSignature::Secp256k1(inner),
        ));
        let recovered = recover_proof_signer(
            root.address(),
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
            &alloy::hex::encode_prefixed(v1.to_bytes()),
        )
        .unwrap();
        assert_eq!(recovered, access.address());
    }

    #[test]
    fn test_rejects_post_quantum_proofs_before_t15() {
        use tempo_alloy::primitives::crypto::post_quantum_test_utils;
        use tempo_alloy::primitives::transaction::SignatureType;

        // SLH-DSA fails the same check, but signing with it takes over a minute in a debug build.
        let signature_type = SignatureType::MlDsa65;
        let account = post_quantum_test_utils::address(signature_type, 1);
        let hash = signing_hash(
            account,
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
        );
        let signature = post_quantum_test_utils::sign(signature_type, 1, &hash);
        // The signature is valid; only its type keeps the proof from being accepted.
        assert_eq!(signature.recover_signer(&hash).unwrap(), account);
        let proof = alloy::hex::encode_prefixed(TempoSignature::Primitive(signature).to_bytes());

        assert!(!verify_proof(
            account,
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
            &proof,
            account,
        ));
        assert!(recover_proof_signer(
            account,
            FIXTURE_CHAIN_ID,
            FIXTURE_CHALLENGE_ID,
            FIXTURE_REALM,
            &proof,
        )
        .is_err());
    }
}
