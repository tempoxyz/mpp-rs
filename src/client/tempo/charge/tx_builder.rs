//! Tempo transaction building utilities.
//!
//! Provides [`build_tempo_tx`] and [`build_charge_credential`] for constructing
//! Tempo transactions and wrapping them in [`PaymentCredential`]s.

use std::num::NonZeroU64;

use alloy::primitives::{Address, Signature, U256};
use alloy::providers::Provider;
use tempo_alloy::primitives::transaction::{Call, SignedKeyAuthorization, TempoTransaction};
use tempo_alloy::rpc::TempoTransactionRequest;
use tempo_alloy::TempoNetwork;

use crate::error::MppError;
use crate::protocol::core::{PaymentChallenge, PaymentCredential, PaymentPayload};

/// Options for building a Tempo transaction.
#[derive(Debug, Clone)]
pub struct TempoTxOptions {
    /// Calls to include in the transaction.
    pub calls: Vec<Call>,
    /// Chain ID for the transaction.
    pub chain_id: u64,
    /// Fee token address.
    pub fee_token: Address,
    /// Transaction nonce.
    pub nonce: u64,
    /// Nonce key (use `U256::MAX` for expiring nonce / fee payer mode).
    pub nonce_key: U256,
    /// Gas limit for the transaction.
    pub gas_limit: u64,
    /// Max fee per gas (EIP-1559 style).
    pub max_fee_per_gas: u128,
    /// Max priority fee per gas (EIP-1559 style).
    pub max_priority_fee_per_gas: u128,
    /// Whether the server pays fees (fee payer / fee sponsorship mode).
    pub fee_payer: bool,
    /// Optional validity window upper bound (unix timestamp).
    pub valid_before: Option<u64>,
    /// Optional key authorization to include in the transaction.
    pub key_authorization: Option<SignedKeyAuthorization>,
}

/// Build a [`TempoTransaction`] from options.
pub fn build_tempo_tx(options: TempoTxOptions) -> TempoTransaction {
    TempoTransaction {
        chain_id: options.chain_id,
        // Fee payer mode: fee_token is supplied by the server at co-sign time.
        fee_token: if options.fee_payer {
            None
        } else {
            Some(options.fee_token)
        },
        max_priority_fee_per_gas: options.max_priority_fee_per_gas,
        max_fee_per_gas: options.max_fee_per_gas,
        gas_limit: options.gas_limit,
        calls: options.calls,
        nonce_key: options.nonce_key,
        nonce: options.nonce,
        key_authorization: options.key_authorization,
        access_list: Default::default(),
        // Placeholder marks the transaction as fee-payer sponsored for the
        // user's signing hash. The server replaces it during co-signing.
        fee_payer_signature: if options.fee_payer {
            Some(Signature::new(U256::ZERO, U256::ZERO, false))
        } else {
            None
        },
        valid_before: options.valid_before.and_then(NonZeroU64::new),
        valid_after: None,
        tempo_authorization_list: vec![],
    }
}

/// Default gas cap for `eth_estimateGas` requests.
///
/// Without an explicit `gas` field, Tempo nodes use the block gas limit (~500M)
/// as the simulation cap. This causes the fee-token balance reservation
/// (`gasCap × baseFee / conversionRate`) to exceed moderate wallet balances,
/// triggering spurious `InsufficientBalance` errors during estimation.
///
/// 3M covers a transaction that installs no key while keeping the fee-token
/// reservation manageable (~0.06 USDC at 20 gwei). One that installs a key
/// estimates under [`KEY_AUTHORIZATION_GAS_ESTIMATION_CAP`] instead.
const GAS_ESTIMATION_CAP: u64 = 3_000_000;

/// Gas cap for estimating a transaction that also authorizes its signing
/// access key. Installing a key writes about 250,000 gas of storage per slot
/// for the key, each limit and each call scope: a Tempo ID key with two
/// limits, four targets and eight selectors used 9,647,873 gas on Tempo
/// mainnet, and one with four limits and 14 selectors 18,503,016.
const KEY_AUTHORIZATION_GAS_ESTIMATION_CAP: u64 = 20_000_000;

/// Safety buffer added to gas estimates to account for estimation variance.
const GAS_ESTIMATE_BUFFER: u64 = 5_000;

/// Gas a fee payer signature adds from T14: one cold account access for the
/// fee payer, which an estimate without the signature does not see. A node
/// before T14 does not charge it, and the sponsor pays only for gas used.
const FEE_PAYER_ACCESS_GAS: u64 = 2_600;

/// Estimate gas for a Tempo AA transaction with error classification and a safety buffer.
///
/// Sets a gas cap on the request to prevent the node from reserving the full block gas
/// limit worth of fee tokens during simulation, then adds a small buffer (+5000) to the
/// estimate to account for variance.
pub async fn estimate_gas(
    provider: &impl Provider<TempoNetwork>,
    mut req: TempoTransactionRequest,
) -> Result<u64, MppError> {
    req.inner.gas = Some(if req.key_authorization.is_some() {
        KEY_AUTHORIZATION_GAS_ESTIMATION_CAP
    } else {
        GAS_ESTIMATION_CAP
    });

    provider
        .estimate_gas(req)
        .await
        .map(|gas| gas.saturating_add(GAS_ESTIMATE_BUFFER))
        .map_err(
            |e| match crate::client::tempo::TempoClientError::from_transport_error(&e) {
                Some(tempo_err) => MppError::from(tempo_err),
                None => MppError::Http(format!("gas estimation failed: {e}")),
            },
        )
}

/// Estimate gas for a fee-sponsored transaction, as [`estimate_gas`] does,
/// plus the fee payer's account access.
///
/// The estimate is unpriced and has no fee payer signature, as tempo-alloy's
/// gas filler estimates sponsored requests: a priced one would bill the
/// sender, who may hold none of the fee token. It also drops the fee token,
/// which the sponsor chooses and an unpriced estimate does not charge.
pub(crate) async fn estimate_sponsored_gas(
    provider: &impl Provider<TempoNetwork>,
    mut req: TempoTransactionRequest,
) -> Result<u64, MppError> {
    req.fee_payer_signature = None;
    req.fee_token = None;
    req.inner.max_fee_per_gas = None;
    req.inner.max_priority_fee_per_gas = None;
    Ok(estimate_gas(provider, req)
        .await?
        .saturating_add(FEE_PAYER_ACCESS_GAS))
}

/// Default total fee budget of an mppx or mpp-rs fee sponsor: 0.05 of the
/// fee token, as `gas_limit * max_fee_per_gas`.
const DEFAULT_SPONSOR_MAX_TOTAL_FEE: u128 = 50_000_000_000_000_000;

/// Max fee per gas for a fee-sponsored transaction that installs the access
/// key and declares `gas_limit`: twice the node's `gas_price`, so the base fee
/// can rise before it lands, but no more than keeps it within a default
/// sponsor's total fee budget, and never below `gas_price`.
pub(crate) fn sponsored_key_installation_max_fee(gas_price: u128, gas_limit: u64) -> u128 {
    let budget = DEFAULT_SPONSOR_MAX_TOTAL_FEE / u128::from(gas_limit.max(1));
    gas_price.saturating_mul(2).min(budget).max(gas_price)
}

/// Mainnet values for a transaction that installed a Tempo ID access key
/// with two limits, four targets, eight selectors and one recipient
/// (0x1fd9d239…4a4163): what `eth_estimateGas` returned for it at the block
/// before, and the node's gas price then.
#[cfg(test)]
pub(crate) const MEASURED_KEY_INSTALLATION_ESTIMATE: u64 = 9_735_096;
#[cfg(test)]
pub(crate) const MEASURED_GAS_PRICE: u128 = 600_000_000;

/// The gas a sponsored transaction estimated at
/// [`MEASURED_KEY_INSTALLATION_ESTIMATE`] declares: the estimate, a 5,000
/// buffer and the fee payer's 2,600 cold account access.
#[cfg(test)]
pub(crate) const MEASURED_SPONSORED_KEY_INSTALLATION_GAS: u64 = 9_742_696;

/// JSON-RPC requests a [`recording_provider`] sent, as method and params.
#[cfg(test)]
pub(crate) type RecordedRequests =
    std::sync::Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>>;

/// A provider answering from `asserter` that records every request it sends.
#[cfg(test)]
pub(crate) fn recording_provider(
    asserter: alloy::providers::mock::Asserter,
) -> (impl Provider<TempoNetwork> + Clone, RecordedRequests) {
    use tower::ServiceExt;

    let requests = RecordedRequests::default();
    let recorded = requests.clone();
    let transport = alloy::transports::mock::MockTransport::new(asserter).map_request(
        move |packet: alloy_json_rpc::RequestPacket| {
            for request in packet.requests() {
                let params = request.params().map_or("null", |params| params.get());
                recorded.lock().unwrap().push((
                    request.method().to_owned(),
                    serde_json::from_str(params).unwrap(),
                ));
            }
            packet
        },
    );
    let provider = alloy::providers::ProviderBuilder::new_with_network::<TempoNetwork>()
        .connect_client(alloy::rpc::client::RpcClient::new(transport, true));
    (provider, requests)
}

/// Assert that `requests` made one `eth_estimateGas` request, for a sponsored
/// transaction that installs a key, as [`estimate_sponsored_gas`] should:
/// with the key authorization, but unpriced and without a fee payer
/// signature or fee token.
#[cfg(test)]
pub(crate) fn assert_unpriced_key_installation_estimate(requests: &RecordedRequests) {
    let requests = requests.lock().unwrap();
    let estimates: Vec<_> = requests
        .iter()
        .filter(|(method, _)| method == "eth_estimateGas")
        .collect();
    assert_eq!(estimates.len(), 1, "{requests:?}");
    let request = &estimates[0].1[0];
    assert!(request.get("keyAuthorization").is_some(), "{request}");
    for field in [
        "maxFeePerGas",
        "maxPriorityFeePerGas",
        "gasPrice",
        "feePayerSignature",
        "feeToken",
    ] {
        assert!(
            request.get(field).is_none_or(serde_json::Value::is_null),
            "{field} in {request}"
        );
    }
}

/// Build a [`PaymentCredential`] from a signed Tempo transaction.
///
/// This is the final step: wrapping a signed, encoded transaction into
/// an MPP credential with the challenge echo and DID source.
pub fn build_charge_credential(
    challenge: &PaymentChallenge,
    signed_tx_bytes: &[u8],
    chain_id: u64,
    from: Address,
) -> PaymentCredential {
    let signed_tx_hex = alloy::hex::encode_prefixed(signed_tx_bytes);
    let did = PaymentCredential::evm_did(chain_id, &from.to_string());
    PaymentCredential::with_source(
        challenge.to_echo(),
        did,
        PaymentPayload::transaction(signed_tx_hex),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::TxKind;

    // --- build_charge_credential ---

    #[test]
    fn test_build_charge_credential() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "test".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let tx_bytes = vec![0x76, 0xab, 0xcd];
        let from: Address = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let cred = build_charge_credential(&challenge, &tx_bytes, 42431, from);

        assert!(cred.source.as_ref().unwrap().contains("42431"));
        let tx_hex = cred
            .payload
            .get("signature")
            .or_else(|| cred.payload.get("transaction"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(tx_hex.starts_with("0x"));
    }

    #[test]
    fn test_build_charge_credential_did_format() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "test".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let from: Address = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
            .parse()
            .unwrap();
        let cred = build_charge_credential(&challenge, &[0x76, 0xab], 4217, from);

        let did = cred.source.as_ref().unwrap();
        assert!(
            did.starts_with("did:pkh:eip155:4217:"),
            "DID should use eip155 format with chain ID"
        );
    }

    #[test]
    fn test_build_charge_credential_tx_hex_encoding() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "test".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let tx_bytes = vec![0x76, 0xab, 0xcd, 0xef];
        let cred = build_charge_credential(&challenge, &tx_bytes, 42431, Address::ZERO);

        let tx_hex = cred
            .payload
            .get("signature")
            .or_else(|| cred.payload.get("transaction"))
            .and_then(|v| v.as_str())
            .unwrap();

        assert_eq!(
            tx_hex, "0x76abcdef",
            "tx bytes should be hex-encoded with 0x prefix"
        );
    }

    #[test]
    fn test_build_charge_credential_echoes_challenge() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "unique-challenge-id".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let cred = build_charge_credential(&challenge, &[0x76], 42431, Address::ZERO);

        // The echo should contain the challenge ID
        let echo_str = serde_json::to_string(&cred.challenge).unwrap();
        assert!(echo_str.contains("unique-challenge-id"));
    }

    // --- build_tempo_tx ---

    #[test]
    fn test_build_tempo_tx() {
        let calls = vec![Call {
            to: TxKind::Call(Address::repeat_byte(0x22)),
            value: U256::ZERO,
            input: alloy::primitives::Bytes::new(),
        }];

        let tx = build_tempo_tx(TempoTxOptions {
            calls,
            chain_id: 42431,
            fee_token: Address::repeat_byte(0x33),
            nonce: 5,
            nonce_key: U256::ZERO,
            gas_limit: 500_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_payer: false,
            valid_before: None,
            key_authorization: None,
        });

        assert_eq!(tx.chain_id, 42431);
        assert_eq!(tx.nonce, 5);
        assert_eq!(tx.gas_limit, 500_000);
        assert_eq!(tx.max_fee_per_gas, 1_000_000_000);
        assert_eq!(tx.max_priority_fee_per_gas, 100_000_000);
        assert_eq!(tx.fee_token, Some(Address::repeat_byte(0x33)));
        assert_eq!(tx.calls.len(), 1);
        assert_eq!(tx.nonce_key, U256::ZERO);
        assert!(tx.key_authorization.is_none());
        assert!(tx.fee_payer_signature.is_none());
        assert!(tx.valid_before.is_none());
        assert!(tx.valid_after.is_none());
        assert!(tx.tempo_authorization_list.is_empty());
    }

    #[test]
    fn test_build_tempo_tx_with_key_authorization() {
        use alloy::signers::{local::PrivateKeySigner, SignerSync};
        use tempo_alloy::primitives::transaction::{
            KeyAuthorization, PrimitiveSignature, SignatureType,
        };

        let signer: PrivateKeySigner =
            "0x1234567890123456789012345678901234567890123456789012345678901234"
                .parse()
                .unwrap();

        let auth = KeyAuthorization {
            chain_id: 42431,
            key_type: SignatureType::Secp256k1,
            key_id: signer.address(),
            expiry: NonZeroU64::new(9999999999),
            limits: None,
            allowed_calls: None,
            witness: None,
            is_admin: false,
            account: None,
        };
        let sig = signer.sign_hash_sync(&auth.signature_hash()).unwrap();
        let signed_auth = auth.into_signed(PrimitiveSignature::Secp256k1(sig));

        let tx = build_tempo_tx(TempoTxOptions {
            calls: vec![],
            chain_id: 42431,
            fee_token: Address::ZERO,
            nonce: 0,
            nonce_key: U256::ZERO,
            gas_limit: 100_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_payer: false,
            valid_before: None,
            key_authorization: Some(signed_auth),
        });

        assert!(tx.key_authorization.is_some());
    }

    #[test]
    fn test_build_tempo_tx_empty_calls() {
        let tx = build_tempo_tx(TempoTxOptions {
            calls: vec![],
            chain_id: 42431,
            fee_token: Address::ZERO,
            nonce: 0,
            nonce_key: U256::ZERO,
            gas_limit: 100_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_payer: false,
            valid_before: None,
            key_authorization: None,
        });

        assert!(tx.calls.is_empty());
        assert_eq!(tx.chain_id, 42431);
    }

    #[test]
    fn test_build_tempo_tx_fee_payer_sets_placeholder() {
        let tx = build_tempo_tx(TempoTxOptions {
            calls: vec![],
            chain_id: 42431,
            fee_token: Address::repeat_byte(0x33),
            nonce: 0,
            nonce_key: U256::MAX,
            gas_limit: 100_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_payer: true,
            valid_before: Some(9999999999),
            key_authorization: None,
        });

        assert!(tx.fee_token.is_none());
        assert!(tx.fee_payer_signature.is_some());
    }

    #[test]
    fn test_build_tempo_tx_zero_fields() {
        let tx = build_tempo_tx(TempoTxOptions {
            calls: vec![],
            chain_id: 0,
            fee_token: Address::ZERO,
            nonce: 0,
            nonce_key: U256::ZERO,
            gas_limit: 0,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            fee_payer: false,
            valid_before: None,
            key_authorization: None,
        });

        assert_eq!(tx.chain_id, 0);
        assert_eq!(tx.nonce, 0);
        assert_eq!(tx.gas_limit, 0);
        assert_eq!(tx.max_fee_per_gas, 0);
        assert_eq!(tx.max_priority_fee_per_gas, 0);
    }

    // --- build_charge_credential edge cases ---

    #[test]
    fn test_build_charge_credential_empty_tx_bytes() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "test".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let cred = build_charge_credential(&challenge, &[], 42431, Address::ZERO);
        let tx_hex = cred
            .payload
            .get("signature")
            .or_else(|| cred.payload.get("transaction"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(tx_hex, "0x", "empty bytes should produce '0x'");
    }

    #[test]
    fn test_build_charge_credential_did_exact_format() {
        use crate::protocol::core::Base64UrlJson;
        let challenge = PaymentChallenge {
            id: "test".to_string(),
            realm: "api.example.com".to_string(),
            method: "tempo".into(),
            intent: "charge".into(),
            request: Base64UrlJson::from_value(&serde_json::json!({})).unwrap(),
            expires: None,
            description: None,
            digest: None,
            opaque: None,
            header: None,
            legacy_unicode_escape: false,
        };

        let from: Address = "0x742d35Cc6634C0532925a3b844Bc9e7595f1B0F2"
            .parse()
            .unwrap();
        let cred = build_charge_credential(&challenge, &[0x76], 4217, from);
        let did = cred.source.as_ref().unwrap();
        let expected = format!("did:pkh:eip155:4217:{}", from);
        assert_eq!(did, &expected, "DID should match exact format");
    }

    /// Twice the gas price while that fits a default sponsor's 0.05 budget,
    /// the budget's per-gas share above it, and never less than the price.
    #[test]
    fn test_sponsored_key_installation_max_fee() {
        // 9,742,696 gas at 0.6 gwei: 2x (1.2 gwei) fits the budget.
        assert_eq!(
            sponsored_key_installation_max_fee(600_000_000, 9_742_696),
            1_200_000_000
        );
        // At 4 gwei, 2x (8 gwei) would cost 0.078; 5e16 / 9,742,696 does not.
        assert_eq!(
            sponsored_key_installation_max_fee(4_000_000_000, 9_742_696),
            5_132_049_691
        );
        // Above the budget's share the price itself is kept, and the sponsor
        // decides.
        assert_eq!(
            sponsored_key_installation_max_fee(6_000_000_000, 9_742_696),
            6_000_000_000
        );
    }

    #[test]
    fn test_build_tempo_tx_multiple_calls() {
        let calls = vec![
            Call {
                to: TxKind::Call(Address::repeat_byte(0x01)),
                value: U256::ZERO,
                input: alloy::primitives::Bytes::new(),
            },
            Call {
                to: TxKind::Call(Address::repeat_byte(0x02)),
                value: U256::from(100u64),
                input: alloy::primitives::Bytes::from_static(&[0xab]),
            },
        ];

        let tx = build_tempo_tx(TempoTxOptions {
            calls,
            chain_id: 4217,
            fee_token: Address::repeat_byte(0x33),
            nonce: 0,
            nonce_key: U256::ZERO,
            gas_limit: 2_000_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_payer: false,
            valid_before: None,
            key_authorization: None,
        });

        assert_eq!(tx.calls.len(), 2);
        assert_eq!(tx.chain_id, 4217);
        assert_eq!(tx.calls[1].value, U256::from(100u64));
    }
}
