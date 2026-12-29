//! Dollar amount to base unit conversion.
//!
//! Superseded by [`Amount::parse_units`](crate::Amount::parse_units), which returns a
//! typed amount. [`parse_dollar_amount`] stays as a deprecated wrapper.

use crate::protocol::core::Amount;
pub use crate::protocol::core::AmountError;

/// Parse a dollar amount string to base units.
///
/// Converts human-readable amounts like `"0.10"` or `"1.50"` to base unit
/// strings like `"100000"` or `"1500000"` (with 6 decimals).
///
/// Uses pure integer arithmetic — no floating point. Surrounding whitespace is
/// trimmed. As before, amounts above `u128::MAX` and more than 38 decimals are
/// an [`AmountError::Overflow`].
///
/// # Arguments
///
/// * `amount` - Dollar amount string (e.g., `"0.10"`, `"1"`, `"100.50"`)
/// * `decimals` - Number of decimal places for the token (e.g., 6 for pathUSD)
///
#[deprecated(note = "use `Amount::parse_units`, which returns a typed `Amount`")]
pub fn parse_dollar_amount(
    amount: &str,
    decimals: u32,
) -> std::result::Result<String, AmountError> {
    let decimals = u8::try_from(decimals)
        .ok()
        .filter(|decimals| *decimals <= 38)
        .ok_or(AmountError::Overflow)?;
    let amount = Amount::parse_units(amount.trim(), decimals)?;
    if amount.to_u128().is_none() {
        return Err(AmountError::Overflow);
    }
    Ok(amount.to_string())
}

#[allow(deprecated)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whole_numbers() {
        assert_eq!(parse_dollar_amount("1", 6).unwrap(), "1000000");
        assert_eq!(parse_dollar_amount("10", 6).unwrap(), "10000000");
        assert_eq!(parse_dollar_amount("100", 6).unwrap(), "100000000");
    }

    #[test]
    fn test_decimal_amounts() {
        assert_eq!(parse_dollar_amount("0.10", 6).unwrap(), "100000");
        assert_eq!(parse_dollar_amount("0.01", 6).unwrap(), "10000");
        assert_eq!(parse_dollar_amount("1.50", 6).unwrap(), "1500000");
        assert_eq!(parse_dollar_amount("0.001", 6).unwrap(), "1000");
    }

    #[test]
    fn test_max_precision() {
        assert_eq!(parse_dollar_amount("1.000001", 6).unwrap(), "1000001");
        assert_eq!(parse_dollar_amount("0.000001", 6).unwrap(), "1");
    }

    #[test]
    fn test_too_many_decimals() {
        let err = parse_dollar_amount("0.0000001", 6).unwrap_err();
        assert!(matches!(
            err,
            AmountError::TooManyDecimals { given: 7, max: 6 }
        ));
    }

    #[test]
    fn test_zero_allowed() {
        assert_eq!(parse_dollar_amount("0", 6).unwrap(), "0");
        assert_eq!(parse_dollar_amount("0.000000", 6).unwrap(), "0");
    }

    #[test]
    fn test_negative_rejected() {
        let err = parse_dollar_amount("-1", 6).unwrap_err();
        assert!(matches!(err, AmountError::ZeroOrNegative));
    }

    #[test]
    fn test_empty_rejected() {
        let err = parse_dollar_amount("", 6).unwrap_err();
        assert!(matches!(err, AmountError::Empty));
    }

    #[test]
    fn test_invalid_format() {
        assert!(parse_dollar_amount("abc", 6).is_err());
        assert!(parse_dollar_amount("1.2.3", 6).is_err());
        assert!(parse_dollar_amount("$1.00", 6).is_err());
    }

    #[test]
    fn test_trailing_dot() {
        assert_eq!(parse_dollar_amount("1.", 6).unwrap(), "1000000");
    }

    #[test]
    fn test_18_decimals() {
        assert_eq!(parse_dollar_amount("1", 18).unwrap(), "1000000000000000000");
        assert_eq!(
            parse_dollar_amount("0.5", 18).unwrap(),
            "500000000000000000"
        );
        assert_eq!(
            parse_dollar_amount("0.000000000000000001", 18).unwrap(),
            "1"
        );
    }

    #[test]
    fn test_whitespace_trimmed() {
        assert_eq!(parse_dollar_amount("  1.50  ", 6).unwrap(), "1500000");
    }

    #[test]
    fn test_leading_zeros() {
        assert_eq!(parse_dollar_amount("01.50", 6).unwrap(), "1500000");
    }

    #[test]
    fn test_leading_dot() {
        assert_eq!(parse_dollar_amount(".5", 6).unwrap(), "500000");
        assert_eq!(parse_dollar_amount(".123456", 6).unwrap(), "123456");
        assert_eq!(parse_dollar_amount(".000001", 6).unwrap(), "1");
    }

    #[test]
    fn test_overflow_large_amount() {
        let err = parse_dollar_amount("999999999999999999999999999999999", 6).unwrap_err();
        assert!(matches!(err, AmountError::Overflow));
    }

    #[test]
    fn test_overflow_large_decimals() {
        let err = parse_dollar_amount("1", 39).unwrap_err();
        assert!(matches!(err, AmountError::Overflow));
    }

    #[test]
    fn test_decimals_boundary() {
        assert!(parse_dollar_amount("1", 38).is_ok());
        assert!(parse_dollar_amount("1", 39).is_err());
    }
}
