//! Body digest computation and verification.
//!
//! Provides SHA-256 body digest computation for request body integrity
//! binding in payment challenges. Digests are formatted as an RFC 9530
//! `Content-Digest` member (`sha-256=:{base64}:`), as the core spec's
//! `digest` parameter is; verification also accepts the bare
//! `sha-256={base64}` form that mppx and earlier releases issue.
//!
//! # Examples
//!
//! ```
//! use mpp::body_digest;
//!
//! let digest = body_digest::compute(b"hello");
//! assert!(body_digest::verify(&digest, b"hello"));
//! ```

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

/// A body digest string in the RFC 9530 format `"sha-256=:{base64}:"`.
pub type BodyDigest = String;

/// Computes a SHA-256 digest of the given body bytes.
///
/// Returns a digest string in the RFC 9530 format `"sha-256=:{base64}:"`.
pub fn compute(body: &[u8]) -> BodyDigest {
    format!("sha-256=:{}:", compute_hash(body))
}

fn compute_hash(body: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(body))
}

/// Serializes `body` to JSON, then computes its SHA-256 digest.
///
/// The digest covers the members in the order they serialize: a struct's in
/// declaration order, but a `serde_json::Value` object's sorted by name (unless
/// the build enables serde_json's `preserve_order`). For a body received or
/// sent as bytes, pass those bytes to [`compute`] instead.
pub fn compute_json<T: serde::Serialize>(body: &T) -> BodyDigest {
    let json = serde_json::to_vec(body).expect("failed to serialize body to JSON");
    compute(&json)
}

/// Verifies that a digest matches the given body bytes.
///
/// Accepts both `sha-256={base64}` and the RFC 9530 SHA-256 byte-sequence
/// form `sha-256=:{base64}:`.
pub fn verify(digest: &str, body: &[u8]) -> bool {
    normalize(digest).is_some_and(|digest| {
        crate::protocol::core::challenge::constant_time_eq(&compute(body), &digest)
    })
}

/// Returns `digest` in the form [`compute`] issues (`sha-256=:{base64}:`,
/// padded), so the bare `sha-256={base64}` form and a byte sequence without
/// padding compare equal to the digest of the same body. `None` when
/// `digest` is in neither form.
pub fn normalize(digest: &str) -> Option<BodyDigest> {
    let hash = digest.strip_prefix("sha-256=")?;
    let hash = match hash
        .strip_prefix(':')
        .and_then(|hash| hash.strip_suffix(':'))
    {
        Some(inner) => {
            // A byte sequence may omit its padding (RFC 8941 section 4.2.7).
            let unpadded = inner.trim_end_matches('=');
            format!("{unpadded}{}", "=".repeat((4 - unpadded.len() % 4) % 4))
        }
        None => hash.to_owned(),
    };
    if hash.is_empty() || hash.contains(':') {
        return None;
    }
    Some(format!("sha-256=:{hash}:"))
}

/// Whether `digest` has the shape of a SHA-256 body digest that some body
/// could match: `sha-256=` followed by the base64 of 32 bytes, bare or in
/// the RFC 9530 byte-sequence form, padded or not.
pub(crate) fn is_sha256(digest: &str) -> bool {
    normalize(digest).is_some_and(|digest| {
        let hash = &digest["sha-256=:".len()..digest.len() - 1];
        STANDARD.decode(hash).is_ok_and(|bytes| bytes.len() == 32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_sha256() {
        let hash = compute_hash(b"hello");
        assert!(is_sha256(&compute(b"hello")));
        assert!(is_sha256(&format!("sha-256={hash}")));
        assert!(is_sha256(&format!("sha-256=:{hash}:")));
        assert!(is_sha256(&format!(
            "sha-256=:{}:",
            hash.trim_end_matches('=')
        )));
        assert!(!is_sha256("sha-256=abc123"));
        assert!(!is_sha256("sha-512=abc123"));
        assert!(!is_sha256(&format!(
            "sha-256={}",
            STANDARD.encode([0u8; 31])
        )));
    }

    #[test]
    fn test_compute() {
        assert_eq!(
            compute(b"hello"),
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
        );
    }

    #[test]
    fn test_normalize() {
        let digest = compute(b"hello");
        assert_eq!(normalize(&digest).as_deref(), Some(digest.as_str()));
        assert_eq!(
            normalize("sha-256=LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=").as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            normalize("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ:").as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(normalize("sha-256=:=:"), None);
        assert_eq!(normalize("sha-256=:abc"), None);
        assert_eq!(normalize("sha-512=abc"), None);
    }

    #[test]
    fn test_verify_bare_form() {
        assert!(verify(
            "sha-256=LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
            b"hello"
        ));
        assert!(!verify(
            "sha-256=LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
            b"changed body"
        ));
    }

    #[test]
    fn test_verify() {
        let digest = compute(b"hello");
        assert!(verify(&digest, b"hello"));
        assert!(!verify(&digest, b"world"));
    }

    #[test]
    fn test_verify_rfc9530_byte_sequence() {
        for (digest, body) in [
            (
                "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:",
                b"hello".as_slice(),
            ),
            (
                "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
                b"".as_slice(),
            ),
        ] {
            assert!(verify(digest, body));
            assert!(!verify(digest, b"changed body"));
        }
    }

    #[test]
    fn test_verify_unpadded_byte_sequence() {
        assert!(verify(
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ:",
            b"hello"
        ));
        assert!(!verify(
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ:",
            b"changed body"
        ));
    }

    #[test]
    fn test_verify_rejects_malformed_byte_sequences() {
        let hash = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
        for digest in [
            format!("sha-256=:{hash}"),
            format!("sha-256={hash}:"),
            format!("sha-256=::{hash}::"),
            format!("sha-256=:{hash}::"),
            format!("sha-256=::{hash}:"),
            format!("SHA-256=:{hash}:"),
            format!("sha-512=:{hash}:"),
            format!(" sha-256=:{hash}:"),
            format!("sha-256=:{hash}: "),
            format!("sha-256=:{hash}:;param=1"),
            format!("sha-256=:{hash}:, sha-512=:{hash}:"),
            "sha-256=::".to_string(),
        ] {
            assert!(!verify(&digest, b"hello"), "accepted {digest:?}");
        }
    }

    #[test]
    fn test_round_trip() {
        let body = b"some request body";
        let digest = compute(body);
        assert!(verify(&digest, body));
    }

    #[test]
    fn test_compute_json() {
        use serde::Serialize;

        #[derive(Serialize)]
        struct Body {
            amount: String,
        }

        let body = Body {
            amount: "1000".to_string(),
        };
        let digest = compute_json(&body);
        assert!(digest.starts_with("sha-256="));

        // Should match computing from the raw JSON bytes
        let json = serde_json::to_vec(&body).expect("test body should serialize");
        assert!(verify(&digest, &json));
    }

    #[test]
    fn test_empty_body() {
        let digest = compute(b"");
        assert!(verify(&digest, b""));
        assert!(!verify(&digest, b"x"));
    }
}
