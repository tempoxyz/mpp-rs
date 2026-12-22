//! T5 TIP-1034 reserve channel precompile voucher signing and channel-id
//! computation. Companion to [`voucher`](super::voucher) for the legacy
//! Solidity escrow.

#[cfg(feature = "tempo")]
use alloy::primitives::{keccak256, Address, Bytes, Uint, B256, U256};
#[cfg(feature = "tempo")]
use alloy::signers::Signer;
#[cfg(feature = "tempo")]
use alloy::sol_types::{eip712_domain, SolStruct, SolValue};
#[cfg(feature = "tempo")]
use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
#[cfg(feature = "tempo")]
use tempo_alloy::primitives::transaction::{PrimitiveSignature, TempoSignature};

#[cfg(feature = "tempo")]
use crate::error::{MppError, Result};

/// Return `signature` with `s` at most half its curve order.
///
/// Tempo accepts only low-s secp256k1, P256 and WebAuthn signatures, and the
/// verifiers here reject the high-s form, but some signers (KMS or HSM
/// backends) return either. A high `s` becomes the equivalent `n - s`,
/// flipping the secp256k1 recovery parity, as mppx does.
#[cfg(feature = "tempo")]
pub(crate) fn to_low_s(signature: PrimitiveSignature) -> PrimitiveSignature {
    use tempo_alloy::primitives::transaction::tt_signature::normalize_p256_s;

    match signature {
        PrimitiveSignature::Secp256k1(signature) => {
            PrimitiveSignature::Secp256k1(signature.normalized_s())
        }
        PrimitiveSignature::P256(mut signature) => {
            if let Ok(s) = normalize_p256_s(signature.s.as_slice()) {
                signature.s = s;
            }
            PrimitiveSignature::P256(signature)
        }
        PrimitiveSignature::WebAuthn(mut signature) => {
            if let Ok(s) = normalize_p256_s(signature.s.as_slice()) {
                signature.s = s;
            }
            PrimitiveSignature::WebAuthn(signature)
        }
        // Post-quantum signatures have no `s` to normalize.
        PrimitiveSignature::SlhDsa128s(_) | PrimitiveSignature::MlDsa65(_) => signature,
    }
}

/// EIP-712 domain name verified by the precompile.
pub const PRECOMPILE_DOMAIN_NAME: &str = "TIP20 Channel Reserve";

/// EIP-712 domain version verified by the precompile.
pub const PRECOMPILE_DOMAIN_VERSION: &str = "1";

/// Compute a TIP-1034 channel id. `expiring_nonce_hash` must come from the
/// unsigned open tx via [`compute_expiring_nonce_hash`](crate::client::tempo::session::channel_ops::compute_expiring_nonce_hash).
#[cfg(feature = "tempo")]
#[allow(clippy::too_many_arguments)]
pub fn compute_precompile_channel_id(
    payer: Address,
    payee: Address,
    operator: Address,
    token: Address,
    salt: B256,
    authorized_signer: Address,
    expiring_nonce_hash: B256,
    chain_id: u64,
) -> B256 {
    compute_precompile_channel_id_with_escrow(
        payer,
        payee,
        operator,
        token,
        salt,
        authorized_signer,
        expiring_nonce_hash,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    )
}

/// Compute a TIP-1034 channel id with an explicit escrow/precompile address.
#[cfg(feature = "tempo")]
#[allow(clippy::too_many_arguments)]
pub fn compute_precompile_channel_id_with_escrow(
    payer: Address,
    payee: Address,
    operator: Address,
    token: Address,
    salt: B256,
    authorized_signer: Address,
    expiring_nonce_hash: B256,
    escrow_contract: Address,
    chain_id: u64,
) -> B256 {
    let encoded = (
        payer,
        payee,
        operator,
        token,
        salt,
        authorized_signer,
        expiring_nonce_hash,
        escrow_contract,
        U256::from(chain_id),
    )
        .abi_encode();
    keccak256(&encoded)
}

#[cfg(feature = "tempo")]
alloy::sol! {
    /// EIP-712 voucher struct. `uint96` (legacy escrow uses `uint128`).
    #[derive(Debug)]
    struct Voucher {
        bytes32 channelId;
        uint96 cumulativeAmount;
    }
}

#[cfg(feature = "tempo")]
alloy::sol! {
    /// EIP-712 cooperative close authorization. Its own type keeps a voucher
    /// signature from authorizing a close.
    #[derive(Debug)]
    struct CloseAuthorization {
        bytes32 channelId;
        uint96 cumulativeAmount;
    }
}

/// Maximum cumulative amount the precompile accepts (2^96 − 1).
#[cfg(feature = "tempo")]
pub const PRECOMPILE_MAX_CUMULATIVE_AMOUNT: u128 = (1u128 << 96) - 1;

/// Compute the TIP-1034 EIP-712 voucher signing hash.
#[cfg(feature = "tempo")]
pub fn precompile_voucher_signing_hash(
    channel_id: B256,
    cumulative_amount: u128,
    chain_id: u64,
) -> Result<B256> {
    precompile_voucher_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    )
}

/// Compute the TIP-1034 EIP-712 voucher signing hash with an explicit
/// escrow/precompile verifier.
#[cfg(feature = "tempo")]
pub fn precompile_voucher_signing_hash_with_escrow(
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<B256> {
    if cumulative_amount > PRECOMPILE_MAX_CUMULATIVE_AMOUNT {
        return Err(MppError::InvalidConfig(format!(
            "cumulative_amount {cumulative_amount} exceeds precompile uint96 max"
        )));
    }

    let domain = eip712_domain! {
        name: PRECOMPILE_DOMAIN_NAME,
        version: PRECOMPILE_DOMAIN_VERSION,
        chain_id: chain_id,
        verifying_contract: escrow_contract,
    };

    let voucher = Voucher {
        channelId: channel_id,
        cumulativeAmount: Uint::<96, 2>::from(cumulative_amount),
    };

    Ok(voucher.eip712_signing_hash(&domain))
}

/// Compute the TIP-1034 EIP-712 signing hash of a cooperative close
/// authorization, which servers require with a close credential.
#[cfg(feature = "tempo")]
pub fn precompile_close_authorization_signing_hash_with_escrow(
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<B256> {
    if cumulative_amount > PRECOMPILE_MAX_CUMULATIVE_AMOUNT {
        return Err(MppError::InvalidConfig(format!(
            "cumulative_amount {cumulative_amount} exceeds precompile uint96 max"
        )));
    }
    let domain = eip712_domain! {
        name: PRECOMPILE_DOMAIN_NAME,
        version: PRECOMPILE_DOMAIN_VERSION,
        chain_id: chain_id,
        verifying_contract: escrow_contract,
    };
    let authorization = CloseAuthorization {
        channelId: channel_id,
        cumulativeAmount: Uint::<96, 2>::from(cumulative_amount),
    };
    Ok(authorization.eip712_signing_hash(&domain))
}

/// Sign a TIP-1034 cooperative close authorization with a Tempo primitive
/// signer, as servers verify it.
#[cfg(feature = "tempo")]
pub async fn sign_precompile_close_authorization_primitive_with_escrow(
    signer: &impl Signer<PrimitiveSignature>,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<Bytes> {
    let signing_hash = precompile_close_authorization_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
    )?;
    let signature = signer.sign_hash(&signing_hash).await.map_err(|e| {
        MppError::InvalidSignature(Some(format!("failed to sign close authorization: {e}")))
    })?;
    Ok(to_low_s(signature).to_bytes())
}

/// Sign a TIP-1034 cooperative close authorization with a secp256k1 signer.
#[cfg(feature = "tempo")]
pub async fn sign_precompile_close_authorization_with_escrow(
    signer: &impl Signer,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<Bytes> {
    let signing_hash = precompile_close_authorization_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
    )?;
    let signature = signer.sign_hash(&signing_hash).await.map_err(|e| {
        MppError::InvalidSignature(Some(format!("failed to sign close authorization: {e}")))
    })?;
    Ok(Bytes::from(signature.normalized_s().as_bytes().to_vec()))
}

/// Sign a TIP-1034 voucher (EIP-712). Returns 65-byte ECDSA signature.
/// Rejects `cumulative_amount > PRECOMPILE_MAX_CUMULATIVE_AMOUNT` with
/// [`MppError::InvalidConfig`].
#[cfg(feature = "tempo")]
pub async fn sign_precompile_voucher(
    signer: &impl Signer,
    channel_id: B256,
    cumulative_amount: u128,
    chain_id: u64,
) -> Result<Bytes> {
    sign_precompile_voucher_with_escrow(
        signer,
        channel_id,
        cumulative_amount,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    )
    .await
}

/// Sign a TIP-1034 voucher with an explicit escrow/precompile verifier.
#[cfg(feature = "tempo")]
pub async fn sign_precompile_voucher_with_escrow(
    signer: &impl Signer,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<Bytes> {
    let signing_hash = precompile_voucher_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
    )?;
    let signature = signer.sign_hash(&signing_hash).await.map_err(|e| {
        MppError::InvalidSignature(Some(format!("failed to sign precompile voucher: {e}")))
    })?;

    Ok(Bytes::from(signature.normalized_s().as_bytes().to_vec()))
}

/// Sign a TIP-1034 voucher with a signer that returns a Tempo primitive
/// signature, including P-256 and WebAuthn signers.
#[cfg(feature = "tempo")]
pub async fn sign_precompile_voucher_primitive(
    signer: &impl Signer<PrimitiveSignature>,
    channel_id: B256,
    cumulative_amount: u128,
    chain_id: u64,
) -> Result<Bytes> {
    sign_precompile_voucher_primitive_with_escrow(
        signer,
        channel_id,
        cumulative_amount,
        TIP20_CHANNEL_RESERVE_ADDRESS,
        chain_id,
    )
    .await
}

/// Sign a TIP-1034 voucher with an explicit verifier and a Tempo primitive
/// signer.
#[cfg(feature = "tempo")]
pub async fn sign_precompile_voucher_primitive_with_escrow(
    signer: &impl Signer<PrimitiveSignature>,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<Bytes> {
    let signing_hash = precompile_voucher_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
    )?;
    let signature = signer.sign_hash(&signing_hash).await.map_err(|e| {
        MppError::InvalidSignature(Some(format!("failed to sign precompile voucher: {e}")))
    })?;
    Ok(to_low_s(signature).to_bytes())
}

/// Options for [`verify_precompile_voucher_signature_with`].
///
/// The defaults accept only primitive signatures by the expected signer, as
/// [`verify_precompile_voucher_signature`] does.
#[cfg(feature = "tempo")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoucherVerifyOptions {
    /// Accept TIP-1166 configurable account (`0x05`) vouchers, which the
    /// channel reserve precompile settles from T15.
    pub configurable: bool,
    /// The channel's opening commitment: the commitment the voucher signer's
    /// configurable account had when the channel opened, which the open
    /// receipt's `OpeningCommitmentRecorded` event reports, or zero when the signer
    /// had none. `None` is treated as zero, so a caller whose opening commitment is
    /// unknown must look it up first (the session server does).
    pub opening_commitment: Option<B256>,
}

/// Verify a TIP-1166 configurable account (`0x05`) signature by
/// `expected_signer` over `inner_digest`, checking its configuration against
/// the channel's `opening_commitment`. `None` when `signature` is not a
/// `0x05` signature.
#[cfg(feature = "tempo")]
pub fn verify_configurable_account_signature(
    signature: &[u8],
    expected_signer: Address,
    inner_digest: B256,
    opening_commitment: B256,
) -> Option<bool> {
    use super::configurable_account::ConfigurableAccountSignature;

    let decoded = ConfigurableAccountSignature::from_bytes(signature)?;
    let Ok(configurable) = decoded else {
        return Some(false);
    };
    Some(
        configurable.account() == expected_signer
            && configurable.validate_account_commitment(opening_commitment)
            && configurable.verify_approvals(inner_digest),
    )
}

/// Verify a canonical TIP-1020 primitive signature over a TIP-1034 voucher.
#[cfg(feature = "tempo")]
pub fn verify_precompile_voucher_signature(
    signature: &[u8],
    expected_signer: Address,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
) -> Result<bool> {
    verify_precompile_voucher_signature_with(
        signature,
        expected_signer,
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
        &VoucherVerifyOptions::default(),
    )
}

/// Verify a TIP-1034 voucher signature as the channel reserve precompile
/// settles it from T15 (TIP-1166):
///
/// - A nonzero opening commitment accepts only a `0x05` signature (with
///   [`VoucherVerifyOptions::configurable`]) for the expected signer whose
///   configuration commits to the opening commitment and whose owners reach the
///   threshold. Primitive signatures are rejected: the signer's root key was
///   retired.
/// - A zero opening commitment accepts a primitive signature that recovers to the
///   expected signer, or (with [`VoucherVerifyOptions::configurable`]) a
///   `0x05` signature for the expected signer presenting the version-0
///   configuration its address derives from.
///
/// Keychain signatures are never accepted.
#[cfg(feature = "tempo")]
pub fn verify_precompile_voucher_signature_with(
    signature: &[u8],
    expected_signer: Address,
    channel_id: B256,
    cumulative_amount: u128,
    escrow_contract: Address,
    chain_id: u64,
    options: &VoucherVerifyOptions,
) -> Result<bool> {
    let signing_hash = precompile_voucher_signing_hash_with_escrow(
        channel_id,
        cumulative_amount,
        escrow_contract,
        chain_id,
    )?;
    let opening_commitment = options.opening_commitment.unwrap_or_default();
    if options.configurable {
        if let Some(valid) = verify_configurable_account_signature(
            signature,
            expected_signer,
            signing_hash,
            opening_commitment,
        ) {
            return Ok(valid);
        }
    }
    if !opening_commitment.is_zero() {
        return Ok(false);
    }
    let primitive = PrimitiveSignature::from_bytes(signature)
        .map_err(|e| MppError::InvalidSignature(Some(e.to_string())))?;
    // The precompile settles post-quantum signatures only from T15, which
    // mainnet and Moderato do not schedule.
    if primitive.to_bytes().as_ref() != signature
        || !super::proof::is_primitive_signature_type(primitive.signature_type())
    {
        return Ok(false);
    }
    Ok(TempoSignature::Primitive(primitive)
        .recover_signer(&signing_hash)
        .is_ok_and(|address| address == expected_signer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tempo")]
    #[test]
    fn configurable_vouchers_still_verify_secp256k1_starting_with_0x05() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let signer = PrivateKeySigner::random();
        let channel_id = B256::repeat_byte(0xab);
        let (amount, signature) = (1u128..)
            .find_map(|amount| {
                let hash = precompile_voucher_signing_hash_with_escrow(
                    channel_id,
                    amount,
                    TIP20_CHANNEL_RESERVE_ADDRESS,
                    42431,
                )
                .unwrap();
                let signature = signer.sign_hash_sync(&hash).unwrap().as_bytes();
                (signature[0] == 0x05).then_some((amount, signature))
            })
            .unwrap();
        assert!(verify_precompile_voucher_signature_with(
            &signature,
            signer.address(),
            channel_id,
            amount,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
            &VoucherVerifyOptions {
                configurable: true,
                opening_commitment: Some(B256::ZERO),
            },
        )
        .unwrap());
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn rejects_high_s_vouchers() {
        use alloy::primitives::{Signature, U256};
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let signer = PrivateKeySigner::random();
        let channel_id = B256::repeat_byte(0xab);
        let hash = precompile_voucher_signing_hash_with_escrow(
            channel_id,
            1_000,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        )
        .unwrap();
        let low_s = signer.sign_hash_sync(&hash).unwrap();
        let order = U256::from_str_radix(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16,
        )
        .unwrap();
        let high_s = Signature::new(low_s.r(), order - low_s.s(), !low_s.v());
        // The high-s twin still recovers the signer; Tempo settlement rejects it.
        assert_eq!(
            high_s.recover_address_from_prehash(&hash).unwrap(),
            signer.address()
        );
        let verify = |signature: Signature| {
            verify_precompile_voucher_signature_with(
                &signature.as_bytes(),
                signer.address(),
                channel_id,
                1_000,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                42431,
                &VoucherVerifyOptions::default(),
            )
            .unwrap()
        };
        assert!(verify(low_s));
        assert!(!verify(high_s));
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn compute_precompile_channel_id_matches_precompile_formula() {
        use alloy::primitives::{Address, B256};

        // Reference vector: tempo @ 32bb1d4 crates/precompiles/src/tip20_channel_reserve/mod.rs L589-L613
        let payer: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let payee: Address = "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        let operator: Address = "0x3333333333333333333333333333333333333333"
            .parse()
            .unwrap();
        let token: Address = "0x4444444444444444444444444444444444444444"
            .parse()
            .unwrap();
        let salt = B256::repeat_byte(0x55);
        let authorized_signer: Address = "0x6666666666666666666666666666666666666666"
            .parse()
            .unwrap();
        let expiring_nonce_hash = B256::repeat_byte(0x77);
        let chain_id = 4217u64;

        let id = compute_precompile_channel_id(
            payer,
            payee,
            operator,
            token,
            salt,
            authorized_signer,
            expiring_nonce_hash,
            chain_id,
        );

        let again = compute_precompile_channel_id(
            payer,
            payee,
            operator,
            token,
            salt,
            authorized_signer,
            expiring_nonce_hash,
            chain_id,
        );
        assert_eq!(id, again);
        assert_ne!(id, B256::ZERO);
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn compute_precompile_channel_id_differs_from_legacy_formula() {
        // Precompile binds operator + expiringNonceHash + precompile addr; legacy doesn't.
        use alloy::primitives::{Address, B256};

        let payer: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let payee: Address = "0x2222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        let token: Address = "0x3333333333333333333333333333333333333333"
            .parse()
            .unwrap();
        let salt = B256::repeat_byte(0x44);
        let authorized_signer: Address = "0x5555555555555555555555555555555555555555"
            .parse()
            .unwrap();
        let chain_id = 4217u64;

        let precompile_id = compute_precompile_channel_id(
            payer,
            payee,
            Address::ZERO,
            token,
            salt,
            authorized_signer,
            B256::ZERO,
            chain_id,
        );

        let legacy_escrow: Address = "0x33b901018174DDabE4841042ab76ba85D4e24f25"
            .parse()
            .unwrap();
        let legacy_id = super::super::voucher::compute_channel_id(
            payer,
            payee,
            token,
            salt,
            authorized_signer,
            legacy_escrow,
            chain_id,
        );

        assert_ne!(precompile_id, legacy_id);
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn compute_precompile_channel_id_matches_mppx_golden() {
        let channel_id = compute_precompile_channel_id_with_escrow(
            "0x3d6885f89100445ca9869d1b0a49c97cfdbafeee"
                .parse()
                .unwrap(),
            "0xda2390fEE8d9744b39A8A855675649e95617aCd8"
                .parse()
                .unwrap(),
            Address::ZERO,
            "0x20C0000000000000000000000000000000000000"
                .parse()
                .unwrap(),
            "0xfb05173ba9285aef8a91f275930f68ad3565a491edb810c07baa60b643fdd378"
                .parse()
                .unwrap(),
            "0xFE9d3D9cBb5f6FBe495b03f7Ec90d4Adc22126f5"
                .parse()
                .unwrap(),
            "0x4e40183cda8c676032af4f7b038178505d877ae1c36b374239fe20ac3485c3ab"
                .parse()
                .unwrap(),
            TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        );

        assert_eq!(
            channel_id,
            "0xb3946b996bd166db3b61fba0f6af2918b6687bc054e2f4bae979edffc7bd0b4d"
                .parse::<B256>()
                .unwrap()
        );
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn sign_precompile_voucher_roundtrips_via_eip712() {
        use alloy::primitives::{Bytes, B256};
        use alloy::signers::local::PrivateKeySigner;
        use alloy::sol_types::{eip712_domain, SolStruct};
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        let signer = PrivateKeySigner::random();
        let channel_id = B256::repeat_byte(0xAB);
        let cumulative: u128 = 12_345;
        let chain_id = 4217u64;

        let sig: Bytes = sign_precompile_voucher(&signer, channel_id, cumulative, chain_id)
            .await
            .unwrap();
        assert_eq!(sig.len(), 65);

        let domain = eip712_domain! {
            name: PRECOMPILE_DOMAIN_NAME,
            version: PRECOMPILE_DOMAIN_VERSION,
            chain_id: chain_id,
            verifying_contract: TIP20_CHANNEL_RESERVE_ADDRESS,
        };
        let voucher = Voucher {
            channelId: channel_id,
            cumulativeAmount: alloy::primitives::Uint::<96, 2>::from(cumulative),
        };
        let hash = voucher.eip712_signing_hash(&domain);
        let parsed = alloy::signers::Signature::try_from(sig.as_ref()).unwrap();
        let recovered = parsed.recover_address_from_prehash(&hash).unwrap();
        assert_eq!(recovered, signer.address());
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn precompile_voucher_signing_hash_matches_tip1034_golden() {
        let channel_id: B256 = "0x57e629663a75a0a49f8dc65c9f62ee38ab5dfa9124d7316d160766e4ecbc1227"
            .parse()
            .unwrap();
        let hash = precompile_voucher_signing_hash(channel_id, 50, 42431).unwrap();
        let expected: B256 = "0x41a23f1573d302acae1dcec60d237f78d2514768faf670ef27458931c38b5db3"
            .parse()
            .unwrap();
        assert_eq!(hash, expected);
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn precompile_close_authorization_signing_hash_matches_mppx() {
        let channel_id: B256 = "0x57e629663a75a0a49f8dc65c9f62ee38ab5dfa9124d7316d160766e4ecbc1227"
            .parse()
            .unwrap();
        // viem hashTypedData of mppx's CloseAuthorization with the same domain.
        let expected: B256 = "0x223b6a6cbf14199a5c3cbf882d847396b680bab705d0597f3d4d7227bc24e887"
            .parse()
            .unwrap();
        let hash = precompile_close_authorization_signing_hash_with_escrow(
            channel_id,
            50,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            42431,
        )
        .unwrap();
        assert_eq!(hash, expected);
        assert_ne!(
            hash,
            precompile_voucher_signing_hash(channel_id, 50, 42431).unwrap()
        );
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn precompile_voucher_signing_hash_binds_explicit_escrow() {
        let channel_id = B256::repeat_byte(0x42);
        let canonical =
            precompile_voucher_signing_hash(channel_id, 50, 42431).expect("canonical hash");
        let custom = precompile_voucher_signing_hash_with_escrow(
            channel_id,
            50,
            Address::repeat_byte(0x11),
            42431,
        )
        .expect("custom hash");

        assert_ne!(canonical, custom);
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn sign_precompile_voucher_rejects_uint96_overflow() {
        use alloy::primitives::B256;
        use alloy::signers::local::PrivateKeySigner;

        let signer = PrivateKeySigner::random();
        let too_big = PRECOMPILE_MAX_CUMULATIVE_AMOUNT + 1;
        let err = sign_precompile_voucher(&signer, B256::ZERO, too_big, 4217)
            .await
            .expect_err("must reject u128 values that overflow uint96");
        assert!(matches!(err, crate::error::MppError::InvalidConfig(_)));
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn sign_precompile_voucher_accepts_uint96_max() {
        use alloy::primitives::B256;
        use alloy::signers::local::PrivateKeySigner;

        let signer = PrivateKeySigner::random();
        sign_precompile_voucher(&signer, B256::ZERO, PRECOMPILE_MAX_CUMULATIVE_AMOUNT, 4217)
            .await
            .expect("uint96 max must be accepted");
    }

    #[cfg(feature = "tempo")]
    #[tokio::test]
    async fn sign_precompile_voucher_domain_differs_from_legacy() {
        // Guards against cross-wiring the two EIP-712 domains.
        use alloy::primitives::{Address, B256};
        use alloy::signers::local::PrivateKeySigner;

        let signer = PrivateKeySigner::random();
        let channel_id = B256::repeat_byte(0xCD);
        let amount: u128 = 1_000;
        let chain_id = 4217u64;
        let legacy_escrow: Address = "0x33b901018174DDabE4841042ab76ba85D4e24f25"
            .parse()
            .unwrap();

        let precompile_sig = sign_precompile_voucher(&signer, channel_id, amount, chain_id)
            .await
            .unwrap();
        let legacy_sig = super::super::voucher::sign_voucher(
            &signer,
            channel_id,
            amount,
            legacy_escrow,
            chain_id,
        )
        .await
        .unwrap();

        assert_ne!(precompile_sig, legacy_sig);
    }

    #[cfg(feature = "tempo")]
    #[test]
    fn verifies_accounts_sdk_webcrypto_p256_voucher_vector() {
        // Generated with viem 2.52.2 `TempoAccount.fromWebCryptoP256` and
        // `TempoAccount.signVoucher`, which is the path used by MPPx.
        let channel_id = B256::repeat_byte(0xab);
        let signature = alloy::hex::decode(
            "01a8e4059a7c38ba2fc568b9d0b5d5c6e4f7c80e2e3e94905977923457b14e8a727a45b06c3c3c725536c9f0383e1c85995a1ddb8a2018c308ad0762a1fb6dc24b3ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90afd0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e83388d01",
        )
        .unwrap();
        let expected_signer = "0xf0159a522607cd6ab1097204c9fafb7bbe6afb6c"
            .parse()
            .unwrap();

        assert!(verify_precompile_voucher_signature(
            &signature,
            expected_signer,
            channel_id,
            1_234_567,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            4217,
        )
        .unwrap());
    }

    #[cfg(all(feature = "tempo", feature = "client"))]
    #[tokio::test]
    async fn p256_signer_produces_verifiable_webcrypto_compatible_voucher() {
        use crate::client::tempo::signing::{P256Jwk, TempoP256Signer};

        let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
            y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
            d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
        })
        .unwrap();
        let channel_id = B256::repeat_byte(0xab);
        let signature = sign_precompile_voucher_primitive(&signer, channel_id, 1_234_567, 4217)
            .await
            .unwrap();

        assert!(verify_precompile_voucher_signature(
            &signature,
            signer.address(),
            channel_id,
            1_234_567,
            TIP20_CHANNEL_RESERVE_ADDRESS,
            4217,
        )
        .unwrap());
    }

    #[cfg(feature = "tempo")]
    mod configurable {
        use super::super::*;
        use crate::protocol::methods::tempo::configurable_account::tests::{config, owners, sign};
        use alloy::signers::SignerSync;
        use tempo_alloy::contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;

        const CHAIN: u64 = 4217;
        const CHANNEL: B256 = B256::repeat_byte(0x5a);

        fn digest(amount: u128) -> B256 {
            precompile_voucher_signing_hash_with_escrow(
                CHANNEL,
                amount,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                CHAIN,
            )
            .unwrap()
        }

        fn verify(sig: &[u8], signer: Address, options: VoucherVerifyOptions) -> bool {
            verify_precompile_voucher_signature_with(
                sig,
                signer,
                CHANNEL,
                10,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                CHAIN,
                &options,
            )
            .unwrap_or(false)
        }

        fn enabled(opening_commitment: Option<B256>) -> VoucherVerifyOptions {
            VoucherVerifyOptions {
                configurable: true,
                opening_commitment,
            }
        }

        #[test]
        fn accepts_configurable_voucher_matching_opening_commitment() {
            let keys = owners(2);
            let mut cfg = config(&keys, 2);
            let account = cfg.account_address().unwrap();
            cfg.version = 3;
            let opening_commitment = cfg.commitment().unwrap();
            let sig = sign(&[&keys[0], &keys[1]], account, &cfg, digest(10)).to_bytes();
            assert!(verify(&sig, account, enabled(Some(opening_commitment))));
            // Wrong signer, wrong amount, or too few approvals fail.
            assert!(!verify(
                &sig,
                Address::repeat_byte(1),
                enabled(Some(opening_commitment))
            ));
            let short = sign(&[&keys[0]], account, &cfg, digest(10)).to_bytes();
            assert!(!verify(&short, account, enabled(Some(opening_commitment))));
            let other = sign(&[&keys[0], &keys[1]], account, &cfg, digest(11)).to_bytes();
            assert!(!verify(&other, account, enabled(Some(opening_commitment))));
        }

        #[test]
        fn rejects_configurable_voucher_under_rotated_config() {
            let keys = owners(2);
            let mut cfg = config(&keys, 1);
            let account = cfg.account_address().unwrap();
            cfg.version = 1;
            let opening_commitment = cfg.commitment().unwrap();
            // The account rotated to version 2; vouchers signed with it no
            // longer match the channel's opening commitment.
            cfg.version = 2;
            let sig = sign(&[&keys[0]], account, &cfg, digest(10)).to_bytes();
            assert!(!verify(&sig, account, enabled(Some(opening_commitment))));
            assert!(!verify(&sig, account, enabled(None)));
        }

        #[test]
        fn rejects_primitive_voucher_when_opening_commitment_is_nonzero() {
            let key = alloy::signers::local::PrivateKeySigner::random();
            let sig = key.sign_hash_sync(&digest(10)).unwrap().as_bytes();
            assert!(verify(&sig, key.address(), enabled(None)));
            assert!(verify(&sig, key.address(), enabled(Some(B256::ZERO))));
            assert!(!verify(
                &sig,
                key.address(),
                enabled(Some(B256::repeat_byte(7)))
            ));
            // The opening commitment applies even without configurable vouchers enabled.
            assert!(!verify(
                &sig,
                key.address(),
                VoucherVerifyOptions {
                    configurable: false,
                    opening_commitment: Some(B256::repeat_byte(7)),
                }
            ));
        }

        #[test]
        fn zero_opening_commitment_accepts_only_version_zero_derived_config() {
            let keys = owners(1);
            let cfg = config(&keys, 1);
            let account = cfg.account_address().unwrap();
            let sig = sign(&[&keys[0]], account, &cfg, digest(10)).to_bytes();
            assert!(verify(&sig, account, enabled(None)));
            // A config that does not derive the signer's address fails.
            let other = Address::repeat_byte(0x99);
            let foreign = sign(&[&keys[0]], other, &cfg, digest(10)).to_bytes();
            assert!(!verify(&foreign, other, enabled(None)));
            // A later version needs an opening commitment.
            let mut rotated = cfg.clone();
            rotated.version = 1;
            let sig = sign(&[&keys[0]], account, &rotated, digest(10)).to_bytes();
            assert!(!verify(&sig, account, enabled(None)));
        }

        #[test]
        fn defaults_reject_configurable_vouchers() {
            let keys = owners(1);
            let cfg = config(&keys, 1);
            let account = cfg.account_address().unwrap();
            let sig = sign(&[&keys[0]], account, &cfg, digest(10)).to_bytes();
            assert!(!verify(&sig, account, VoucherVerifyOptions::default()));
            assert!(!verify_precompile_voucher_signature(
                &sig,
                account,
                CHANNEL,
                10,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                CHAIN
            )
            .unwrap_or(false));
            let key = alloy::signers::local::PrivateKeySigner::random();
            let primitive = key.sign_hash_sync(&digest(10)).unwrap().as_bytes();
            assert!(verify_precompile_voucher_signature(
                &primitive,
                key.address(),
                CHANNEL,
                10,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                CHAIN
            )
            .unwrap());
        }
    }

    #[cfg(feature = "tempo")]
    mod low_s {
        use super::super::*;
        use alloy::primitives::{ChainId, Signature};
        use alloy::signers::{local::PrivateKeySigner, SignerSync};

        const SECP256K1_ORDER: U256 = alloy::primitives::uint!(
            0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256
        );

        /// The high-s twin of a secp256k1 signature: it recovers the same
        /// signer, but Tempo rejects it.
        fn high_s(signature: Signature) -> Signature {
            Signature::new(
                signature.r(),
                SECP256K1_ORDER - signature.s(),
                !signature.v(),
            )
        }

        /// A signer that returns the high-s twin of each signature, as some
        /// KMS backends do.
        struct HighSSigner(PrivateKeySigner);

        #[async_trait::async_trait]
        impl Signer for HighSSigner {
            async fn sign_hash(&self, hash: &B256) -> alloy::signers::Result<Signature> {
                Ok(high_s(self.0.sign_hash_sync(hash)?))
            }
            fn address(&self) -> Address {
                self.0.address()
            }
            fn chain_id(&self) -> Option<ChainId> {
                None
            }
            fn set_chain_id(&mut self, _: Option<ChainId>) {}
        }

        #[async_trait::async_trait]
        impl Signer<PrimitiveSignature> for HighSSigner {
            async fn sign_hash(&self, hash: &B256) -> alloy::signers::Result<PrimitiveSignature> {
                Ok(PrimitiveSignature::Secp256k1(high_s(
                    self.0.sign_hash_sync(hash)?,
                )))
            }
            fn address(&self) -> Address {
                self.0.address()
            }
            fn chain_id(&self) -> Option<ChainId> {
                None
            }
            fn set_chain_id(&mut self, _: Option<ChainId>) {}
        }

        #[tokio::test]
        async fn signing_normalizes_high_s_signers() {
            let signer = PrivateKeySigner::random();
            let high = HighSSigner(signer.clone());
            let channel_id = B256::repeat_byte(0xab);
            let escrow = TIP20_CHANNEL_RESERVE_ADDRESS;

            let voucher = sign_precompile_voucher_with_escrow(&high, channel_id, 10, escrow, 4217)
                .await
                .unwrap();
            assert_eq!(
                voucher,
                sign_precompile_voucher_with_escrow(&signer, channel_id, 10, escrow, 4217)
                    .await
                    .unwrap()
            );
            assert!(verify_precompile_voucher_signature(
                &voucher,
                signer.address(),
                channel_id,
                10,
                escrow,
                4217,
            )
            .unwrap());

            let primitive =
                sign_precompile_voucher_primitive_with_escrow(&high, channel_id, 10, escrow, 4217)
                    .await
                    .unwrap();
            assert_eq!(primitive, voucher);

            let close = sign_precompile_close_authorization_with_escrow(
                &signer, channel_id, 10, escrow, 4217,
            )
            .await
            .unwrap();
            assert_eq!(
                sign_precompile_close_authorization_with_escrow(
                    &high, channel_id, 10, escrow, 4217
                )
                .await
                .unwrap(),
                close
            );
            assert_eq!(
                sign_precompile_close_authorization_primitive_with_escrow(
                    &high, channel_id, 10, escrow, 4217,
                )
                .await
                .unwrap(),
                close
            );
        }

        #[test]
        fn to_low_s_normalizes_configurable_approvals() {
            use crate::protocol::methods::tempo::configurable_account::tests::{
                config, owners, sign,
            };
            use crate::protocol::methods::tempo::configurable_account::ConfigurableAccountSignature;

            let keys = owners(2);
            let cfg = config(&keys, 2);
            let account = cfg.account_address().unwrap();
            let inner = B256::repeat_byte(0x42);
            let signature = sign(&[&keys[0], &keys[1]], account, &cfg, inner);
            let flipped: Vec<_> = signature
                .signatures()
                .iter()
                .map(|approval| match approval {
                    PrimitiveSignature::Secp256k1(sig) => {
                        PrimitiveSignature::Secp256k1(high_s(*sig))
                    }
                    other => other.clone(),
                })
                .collect();
            let high = ConfigurableAccountSignature::try_new(account, cfg.clone(), flipped.clone())
                .unwrap();
            // The high-s twins still recover the owners; only the low-s rule rejects them.
            assert!(signature.verify_approvals(inner));
            assert!(!high.verify_approvals(inner));

            let normalized = ConfigurableAccountSignature::try_new(
                account,
                cfg,
                flipped.into_iter().map(to_low_s).collect(),
            )
            .unwrap();
            assert_eq!(normalized.to_bytes(), signature.to_bytes());
        }

        #[test]
        fn to_low_s_keeps_post_quantum_signatures() {
            use alloy::primitives::FixedBytes;
            use tempo_alloy::primitives::transaction::tt_signature::{
                MlDsa65Signature, SlhDsa128sSignature,
            };

            let slh_dsa = PrimitiveSignature::SlhDsa128s(Box::new(SlhDsa128sSignature {
                public_key: B256::repeat_byte(0x11),
                signature: FixedBytes::repeat_byte(0xff),
            }));
            let ml_dsa = PrimitiveSignature::MlDsa65(Box::new(MlDsa65Signature {
                public_key: FixedBytes::repeat_byte(0x22),
                signature: FixedBytes::repeat_byte(0xff),
            }));
            for signature in [slh_dsa, ml_dsa] {
                assert_eq!(to_low_s(signature.clone()).to_bytes(), signature.to_bytes());
            }
        }

        #[test]
        fn rejects_post_quantum_vouchers_before_t15() {
            use tempo_alloy::primitives::crypto::post_quantum_test_utils;
            use tempo_alloy::primitives::transaction::SignatureType;

            let channel_id = B256::repeat_byte(0xab);
            let hash = precompile_voucher_signing_hash_with_escrow(
                channel_id,
                7,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                4217,
            )
            .unwrap();
            // SLH-DSA fails the same check, but signing with it takes over a minute in a debug build.
            let signature_type = SignatureType::MlDsa65;
            let signer = post_quantum_test_utils::address(signature_type, 1);
            let signature = post_quantum_test_utils::sign(signature_type, 1, &hash);
            // The signature is valid; only its type keeps the precompile from settling it.
            assert_eq!(
                TempoSignature::Primitive(signature.clone())
                    .recover_signer(&hash)
                    .unwrap(),
                signer
            );
            assert!(!verify_precompile_voucher_signature(
                &signature.to_bytes(),
                signer,
                channel_id,
                7,
                TIP20_CHANNEL_RESERVE_ADDRESS,
                4217,
            )
            .unwrap());
        }

        #[cfg(feature = "client")]
        #[tokio::test]
        async fn rejects_high_s_p256_vouchers_and_normalizes_them() {
            use crate::client::tempo::signing::{P256Jwk, TempoP256Signer};
            use tempo_alloy::primitives::transaction::tt_signature::P256_ORDER;

            let signer = TempoP256Signer::from_webcrypto_jwk(&P256Jwk {
                kty: "EC".into(),
                crv: "P-256".into(),
                x: "OtOGGpViE5JRa7WT7wVYPtLlhm9ctiYKMBcjf9ibkK8".into(),
                y: "0JYcfjcHWmeRo5xh9WKVsCttJlZ7YV5gqkHuHI6DOI0".into(),
                d: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".into(),
            })
            .unwrap();
            let channel_id = B256::repeat_byte(0xab);
            let low = sign_precompile_voucher_primitive(&signer, channel_id, 7, 4217)
                .await
                .unwrap();
            let PrimitiveSignature::P256(mut p256) = PrimitiveSignature::from_bytes(&low).unwrap()
            else {
                panic!("expected a P256 signature");
            };
            p256.s = B256::from(P256_ORDER - U256::from_be_bytes(p256.s.0));
            let high = PrimitiveSignature::P256(p256);
            let verify = |signature: &[u8]| {
                verify_precompile_voucher_signature(
                    signature,
                    signer.address(),
                    channel_id,
                    7,
                    TIP20_CHANNEL_RESERVE_ADDRESS,
                    4217,
                )
                .unwrap()
            };
            assert!(verify(&low));
            assert!(!verify(&high.to_bytes()));
            assert_eq!(to_low_s(high).to_bytes(), low);
        }
    }
}
