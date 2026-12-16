//! TIP-1165 pre-authorized signatures: a Keychain signature from an access key
//! bundled with the root key's signed key authorization, so the key can sign
//! before the chain registers it. Decoding and the stateless checks live here;
//! the server's proof verification reads chain state.

use alloy::primitives::{Address, Bytes, U256};
use alloy::rlp::{Decodable, Encodable, Header};
use tempo_alloy::primitives::transaction::{
    KeychainSignature, SignedKeyAuthorization, TempoSignature,
};

/// Suffix that marks a TIP-1165 pre-authorized signature.
pub(crate) const MAGIC: [u8; 32] = [
    0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65,
    0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65, 0x11, 0x65,
];

/// Most spending limits the transaction pool accepts in a key authorization.
const MAX_LIMITS: usize = 256;
/// Most call scope targets, selector rules per target and recipients per rule.
const MAX_SCOPES: usize = 64;
/// Transaction gas limit cap.
const MAX_TRANSACTION_GAS: u64 = 30_000_000;
/// Base gas of every transaction plus the gas to create the key's storage slot.
const MIN_CARRYING_GAS: u64 = 21_000 + 20_000;
/// TIP-20 selectors a recipient-constrained rule may name: `transfer`,
/// `approve` and `transferWithMemo`.
const CONSTRAINED_SELECTORS: [[u8; 4]; 3] = [
    [0xa9, 0x05, 0x9c, 0xbb],
    [0x09, 0x5e, 0xa7, 0xb3],
    [0x95, 0x77, 0x7d, 0x59],
];
/// Address prefix of TIP-20 tokens: `0x20c0` followed by ten zero bytes.
const TIP20_PREFIX: [u8; 12] = [0x20, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A decoded pre-authorized signature.
#[derive(Debug)]
pub(crate) struct PreAuthorizedSignature {
    /// The access key's Keychain signature.
    pub(crate) keychain: KeychainSignature,
    /// The root key's signed authorization of the access key.
    pub(crate) key_authorization: SignedKeyAuthorization,
}

/// Whether `signature` ends with the pre-authorized signature suffix.
pub(crate) fn is_pre_authorized(signature: &[u8]) -> bool {
    signature.len() > MAGIC.len() && signature.ends_with(&MAGIC)
}

/// Decodes `rlp([keychainSignature, signedKeyAuthorization]) || MAGIC`. Only
/// an exact encoding decodes, so no other bytes carry the same signature.
pub(crate) fn decode(signature: &[u8]) -> Option<PreAuthorizedSignature> {
    if !is_pre_authorized(signature) {
        return None;
    }
    let body = &signature[..signature.len() - MAGIC.len()];
    let mut buf = body;
    let header = Header::decode(&mut buf).ok()?;
    if !header.list || header.payload_length != buf.len() {
        return None;
    }
    let keychain_bytes = Bytes::decode(&mut buf).ok()?;
    let authorization_start = buf;
    let key_authorization = SignedKeyAuthorization::decode(&mut buf).ok()?;
    if !buf.is_empty() {
        return None;
    }
    let mut encoded = Vec::with_capacity(authorization_start.len());
    key_authorization.encode(&mut encoded);
    if encoded != authorization_start {
        return None;
    }
    let TempoSignature::Keychain(keychain) = TempoSignature::from_bytes(&keychain_bytes).ok()?
    else {
        return None;
    };
    if TempoSignature::Keychain(keychain.clone()).to_bytes() != keychain_bytes {
        return None;
    }
    Some(PreAuthorizedSignature {
        keychain,
        key_authorization,
    })
}

/// Whether a key authorization for `account` passes the checks of
/// `authorizeKey` and the transaction pool that need no chain state.
pub(crate) fn is_registrable(key_authorization: &SignedKeyAuthorization, account: Address) -> bool {
    let authorization = &key_authorization.authorization;
    if authorization.key_id == Address::ZERO
        || authorization.account.is_some_and(|bound| bound != account)
        || authorization.is_admin
    {
        return false;
    }

    if let Some(limits) = &authorization.limits {
        if limits.len() > MAX_LIMITS {
            return false;
        }
        let max_limit = (U256::from(1) << 128) - U256::from(1);
        let mut tokens = std::collections::HashSet::new();
        if limits
            .iter()
            .any(|limit| !tokens.insert(limit.token) || limit.limit > max_limit)
        {
            return false;
        }
    }

    let scopes = authorization.allowed_calls.as_deref().unwrap_or_default();
    if scopes.len() > MAX_SCOPES {
        return false;
    }
    let mut targets = std::collections::HashSet::new();
    let (mut selector_count, mut recipient_count) = (0u64, 0u64);
    for scope in scopes {
        if scope.target == Address::ZERO
            || !targets.insert(scope.target)
            || scope.selector_rules.len() > MAX_SCOPES
        {
            return false;
        }
        let mut selectors = std::collections::HashSet::new();
        for rule in &scope.selector_rules {
            if !selectors.insert(rule.selector) {
                return false;
            }
            if rule.recipients.is_empty() {
                continue;
            }
            let mut recipients = std::collections::HashSet::new();
            if rule.recipients.len() > MAX_SCOPES
                || !scope.target.as_slice().starts_with(&TIP20_PREFIX)
                || !CONSTRAINED_SELECTORS.contains(&rule.selector)
                || rule
                    .recipients
                    .iter()
                    .any(|recipient| *recipient == Address::ZERO || !recipients.insert(*recipient))
            {
                return false;
            }
            recipient_count += rule.recipients.len() as u64;
        }
        selector_count += scope.selector_rules.len() as u64;
    }

    // The call scope surcharge alone can exceed the transaction gas cap, so no
    // transaction could carry the authorization.
    let surcharge =
        5_000 + 7_000 * targets.len() as u64 + 7_000 * selector_count + 5_000 * recipient_count;
    MIN_CARRYING_GAS + surcharge <= MAX_TRANSACTION_GAS
}

/// Encodes a pre-authorized signature, as ox `SignaturePreAuthorized.wrap` does.
#[cfg(test)]
pub(crate) fn encode(
    keychain: &KeychainSignature,
    key_authorization: &SignedKeyAuthorization,
) -> Bytes {
    let keychain_bytes = TempoSignature::Keychain(keychain.clone()).to_bytes();
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: keychain_bytes.length() + key_authorization.length(),
    }
    .encode(&mut out);
    keychain_bytes.encode(&mut out);
    key_authorization.encode(&mut out);
    out.extend_from_slice(&MAGIC);
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, b256, hex, B256};
    use tempo_alloy::primitives::transaction::{
        CallScope, KeyAuthorization, SelectorRule, SignatureType, TokenLimit,
    };

    // Signed with ox `SignaturePreAuthorized.wrap`: root key 0x11..11, access
    // key 0x22..22, chain 42431, Keychain V2 over `FIXTURE_HASH`.
    const OX_SIGNATURE: &str = "0xf8bcb8560419e7e376e7c213b7e7e7e46cc70a5dd086daff2a0110357735db42664e400f53c78e52b3807b69e1cb05a543b8b63273651891e91b66ca99b49cee459aade3619d459091bd09e2c070d068396a4e92c12c11175f1cf862de82a5bf80941563915e194d8cfba1943570603f7606a311550884f4865700b841e9b2ad4da16990f96520f0d6807248bd1760a06003c6d8cfa4c4422c25ddfcb96de9b6df712dd439d69854979fd9810bb67673abca0aea8e62516f79fe4dfc861c1165116511651165116511651165116511651165116511651165116511651165";
    const FIXTURE_HASH: B256 =
        b256!("7fa7953da5c0fe5395f2a23a4275a9abaa8c061ca1842dc4fc2be5e628ced66d");
    const ACCOUNT: Address = address!("19e7e376e7c213b7e7e7e46cc70a5dd086daff2a");
    const ACCESS_KEY: Address = address!("1563915e194d8cfba1943570603f7606a3115508");

    fn authorization() -> KeyAuthorization {
        KeyAuthorization::unrestricted(42431, SignatureType::Secp256k1, ACCESS_KEY)
    }

    fn signed(authorization: KeyAuthorization) -> SignedKeyAuthorization {
        let decoded = decode(&hex::decode(OX_SIGNATURE).unwrap()).unwrap();
        SignedKeyAuthorization::new(authorization, decoded.key_authorization.signature.clone())
    }

    #[test]
    fn test_decodes_ox_signature() {
        let bytes = hex::decode(OX_SIGNATURE).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.keychain.user_address, ACCOUNT);
        assert!(!decoded.keychain.is_legacy());
        assert_eq!(decoded.keychain.key_id(&FIXTURE_HASH).unwrap(), ACCESS_KEY);
        let authorization = &decoded.key_authorization;
        assert_eq!(authorization.key_id, ACCESS_KEY);
        assert_eq!(authorization.chain_id, 42431);
        assert_eq!(authorization.expiry.map(|e| e.get()), Some(4_102_444_800));
        assert_eq!(authorization.recover_signer().unwrap(), ACCOUNT);
        assert!(is_registrable(authorization, ACCOUNT));
        assert_eq!(
            encode(&decoded.keychain, authorization).as_ref(),
            bytes.as_slice()
        );
    }

    #[test]
    fn test_rejects_inexact_encodings() {
        let bytes = hex::decode(OX_SIGNATURE).unwrap();
        let body = &bytes[..bytes.len() - MAGIC.len()];
        // A byte after the RLP list.
        let trailing = [body, &[0x00], &MAGIC].concat();
        assert!(decode(&trailing).is_none());
        // No magic suffix, or only part of the body.
        assert!(decode(body).is_none());
        assert!(decode(&[&body[..body.len() - 1], &MAGIC[..]].concat()).is_none());
        assert!(decode(&MAGIC).is_none());
        // A primitive signature in place of the Keychain signature.
        let decoded = decode(&bytes).unwrap();
        let primitive = TempoSignature::Primitive(decoded.keychain.signature.clone()).to_bytes();
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: primitive.length() + decoded.key_authorization.length(),
        }
        .encode(&mut out);
        primitive.encode(&mut out);
        decoded.key_authorization.encode(&mut out);
        out.extend_from_slice(&MAGIC);
        assert!(decode(&out).is_none());
    }

    #[test]
    fn test_is_registrable() {
        let other = address!("0000000000000000000000000000000000000001");
        let token = address!("20c0000000000000000000000000000000000001");
        let rule = |recipients: Vec<Address>| SelectorRule {
            selector: [0xa9, 0x05, 0x9c, 0xbb],
            recipients,
        };
        let limit = |token, limit| TokenLimit {
            token,
            limit,
            period: 0,
        };
        let max = (U256::from(1) << 128) - U256::from(1);

        assert!(is_registrable(&signed(authorization()), ACCOUNT));
        assert!(is_registrable(
            &signed(authorization().with_account(ACCOUNT)),
            ACCOUNT
        ));
        assert!(is_registrable(
            &signed(authorization().with_limits(vec![limit(token, max)])),
            ACCOUNT
        ));
        assert!(is_registrable(
            &signed(authorization().with_allowed_calls(vec![CallScope {
                target: token,
                selector_rules: vec![rule(vec![other])],
            }])),
            ACCOUNT
        ));

        let rejected = [
            KeyAuthorization::unrestricted(42431, SignatureType::Secp256k1, Address::ZERO),
            authorization().with_account(other),
            authorization().into_admin(ACCOUNT),
            authorization().with_limits(vec![limit(token, max + U256::from(1))]),
            authorization().with_limits(vec![limit(token, U256::from(1)); 2]),
            authorization().with_allowed_calls(vec![CallScope {
                target: Address::ZERO,
                selector_rules: vec![],
            }]),
            authorization().with_allowed_calls(vec![CallScope {
                target: token,
                selector_rules: vec![rule(vec![]), rule(vec![])],
            }]),
            // Recipients only constrain TIP-20 transfer and approval selectors.
            authorization().with_allowed_calls(vec![CallScope {
                target: other,
                selector_rules: vec![rule(vec![other])],
            }]),
            authorization().with_allowed_calls(vec![CallScope {
                target: address!("20c0ff0000000000000000000000000000000001"),
                selector_rules: vec![rule(vec![other])],
            }]),
            authorization().with_allowed_calls(vec![CallScope {
                target: token,
                selector_rules: vec![SelectorRule {
                    selector: [0xde, 0xad, 0xbe, 0xef],
                    recipients: vec![other],
                }],
            }]),
            authorization().with_allowed_calls(vec![CallScope {
                target: token,
                selector_rules: vec![rule(vec![Address::ZERO])],
            }]),
        ];
        for authorization in rejected {
            assert!(
                !is_registrable(&signed(authorization.clone()), ACCOUNT),
                "{authorization:?}"
            );
        }
    }
}
