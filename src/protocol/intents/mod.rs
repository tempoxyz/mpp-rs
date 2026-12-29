//! Intent-specific request types for Web Payment Auth.
//!
//! This module provides typed request structures for payment intents:
//!
//! - [`ChargeRequest`]: One-time payment (charge intent)
//! - [`SessionRequest`]: Pay-as-you-go session payment (session intent)
//!
//! **Zero heavy dependencies** - only serde and serde_json. No alloy, no blockchain types.
//!
//! All fields are strings. Typed accessors like `amount_u256()` or `recipient_address()`
//! are provided by the methods layer (e.g., `protocol::methods::evm`).
//!
//! # Decoding from PaymentChallenge
//!
//! Use `PaymentChallenge.request.decode::<T>()` to decode the request to a typed struct:
//!
//! ```
//! use mpp::protocol::core::parse_www_authenticate;
//! use mpp::protocol::intents::ChargeRequest;
//!
//! let header = r#"Payment id="abc", realm="api", method="tempo", intent="charge", request="eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJVU0QifQ""#;
//! let challenge = parse_www_authenticate(header).unwrap();
//! if challenge.intent.is_charge() {
//!     let req: ChargeRequest = challenge.request.decode().unwrap();
//!     println!("Amount: {}, Currency: {:?}", req.amount, req.currency);
//! }
//! ```

pub mod charge;
pub mod payment_request;
pub mod session;

pub use charge::ChargeRequest;

/// Intent identifier for one-time payments.
pub const INTENT_CHARGE: &str = "charge";

/// Intent identifier for pay-as-you-go sessions.
pub const INTENT_SESSION: &str = "session";
pub use payment_request::{
    deserialize as deserialize_request, deserialize_typed as deserialize_request_typed,
    from_challenge as request_from_challenge, from_challenge_typed as request_from_challenge_typed,
    serialize as serialize_request, Request,
};
pub use session::SessionRequest;

/// Convert a human-readable amount to base units by scaling with `10^decimals`.
///
/// Mirrors the TypeScript SDK's `parseUnits(amount, decimals)` from viem.
///
/// # Examples
///
/// - `parse_units("1.5", 6)` → `"1500000"`
/// - `parse_units("100", 6)` → `"100000000"`
/// - `parse_units("0.001", 18)` → `"1000000000000000"`
#[deprecated(note = "use `Amount::parse_units`, which returns a typed `Amount`")]
pub fn parse_units(amount: &str, decimals: u8) -> crate::error::Result<String> {
    Ok(crate::protocol::core::Amount::parse_units(amount, decimals)?.to_string())
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_units_integer() {
        assert_eq!(parse_units("100", 6).unwrap(), "100000000");
    }

    #[test]
    fn test_parse_units_decimal() {
        assert_eq!(parse_units("1.5", 6).unwrap(), "1500000");
    }

    #[test]
    fn test_parse_units_small_decimal() {
        assert_eq!(parse_units("0.001", 18).unwrap(), "1000000000000000");
    }

    #[test]
    fn test_parse_units_zero() {
        assert_eq!(parse_units("0", 6).unwrap(), "0");
    }

    #[test]
    fn test_parse_units_zero_decimals() {
        assert_eq!(parse_units("100", 0).unwrap(), "100");
    }

    #[test]
    fn test_parse_units_too_many_decimal_places() {
        assert!(parse_units("1.1234567", 6).is_err());
    }

    #[test]
    fn test_parse_units_no_integer_part() {
        assert_eq!(parse_units(".5", 6).unwrap(), "500000");
    }

    #[test]
    fn test_parse_units_no_fractional_part() {
        assert_eq!(parse_units("1.", 6).unwrap(), "1000000");
    }

    #[test]
    fn test_parse_units_invalid_format() {
        for amount in [".", "abc", "1e3", "+1", "-1", "1.2.3"] {
            assert!(parse_units(amount, 6).is_err(), "accepted {amount}");
        }
    }

    #[test]
    fn test_parse_units_empty_string() {
        assert!(parse_units("", 6).is_err());
    }

    /// Every amount parser accepts the same grammar: ASCII digits only.
    #[test]
    fn test_amount_parsers_agree_on_grammar() {
        let charge = |amount: &str| ChargeRequest {
            amount: amount.to_string(),
            ..Default::default()
        };
        let session = |amount: &str| SessionRequest {
            amount: amount.to_string(),
            ..Default::default()
        };

        for (amount, expected) in [
            ("0", Some(0u128)),
            ("1000000", Some(1_000_000)),
            ("007", Some(7)),
            ("340282366920938463463374607431768211455", Some(u128::MAX)),
            ("", None),
            ("+100", None),
            ("-1", None),
            ("0x10", None),
            ("0X10", None),
            ("0b11", None),
            ("0o7", None),
            ("1_000", None),
            ("1.5", None),
            ("1e3", None),
            (" 1", None),
            ("1 ", None),
            ("١٢٣", None),
        ] {
            assert_eq!(
                charge(amount).parse_amount().ok(),
                expected,
                "charge {amount:?}"
            );
            assert_eq!(
                session(amount).parse_amount().ok(),
                expected,
                "session {amount:?}"
            );
            #[cfg(feature = "evm")]
            {
                let expected = expected.map(crate::evm::U256::from);
                assert_eq!(
                    crate::evm::parse_amount(amount).ok(),
                    expected,
                    "evm {amount:?}"
                );
                assert_eq!(
                    charge(amount).parse_amount_u256().ok(),
                    expected,
                    "charge u256 {amount:?}"
                );
            }
        }
    }
}
