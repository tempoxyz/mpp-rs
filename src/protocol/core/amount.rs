//! Typed token amounts.
//!
//! [`Amount`] holds a quantity of atomic (base) units as a 256-bit unsigned integer,
//! parsed once from ASCII digits at the boundary, and the token decimals when they
//! are known. The wire format stays a string: an Amount prints as its atomic digits.
//!
//! Conversions between units are explicit. Scaling to fewer decimals floors, so a
//! converted amount never exceeds the original; scaling to more decimals is exact.

use std::fmt;
use std::str::FromStr;

use ruint::aliases::U256;

/// Errors from parsing or converting an [`Amount`].
#[derive(Debug)]
pub enum AmountError {
    /// The amount is empty.
    Empty,
    /// The amount is not ASCII digits (with one optional `.` for display units),
    /// or does not carry the decimals a conversion needs.
    InvalidFormat(String),
    /// The display amount has more fractional digits than the token has decimals.
    TooManyDecimals {
        /// Fractional digits in the amount.
        given: usize,
        /// Decimals of the token.
        max: u32,
    },
    /// The amount is negative.
    ZeroOrNegative,
    /// The amount does not fit in 256 bits.
    Overflow,
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AmountError::Empty => write!(f, "amount cannot be empty"),
            AmountError::InvalidFormat(s) => write!(f, "invalid amount format: {}", s),
            AmountError::TooManyDecimals { given, max } => {
                write!(
                    f,
                    "too many decimal places: {} given, max {} for this token",
                    given, max
                )
            }
            AmountError::ZeroOrNegative => write!(f, "amount must be greater than zero"),
            AmountError::Overflow => write!(f, "amount too large"),
        }
    }
}

impl std::error::Error for AmountError {}

impl From<AmountError> for crate::error::MppError {
    fn from(e: AmountError) -> Self {
        crate::error::MppError::InvalidAmount(e.to_string())
    }
}

/// A quantity of atomic units of a token, with the token's decimals when known.
///
/// # Examples
///
/// ```
/// use mpp::Amount;
///
/// // Parse a display amount once; the wire form is its atomic digits.
/// let price = Amount::parse_units("0.014999", 6).unwrap();
/// assert_eq!(price.to_string(), "14999");
///
/// // Converting to fewer decimals floors, as mppx does for Stripe cents.
/// let cents = price.floor_to_decimals(2).unwrap();
/// assert_eq!(cents.to_string(), "1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Amount {
    atomic: U256,
    decimals: Option<u8>,
}

impl Amount {
    /// Zero atomic units, decimals unknown.
    pub const ZERO: Self = Self {
        atomic: U256::ZERO,
        decimals: None,
    };

    /// An amount of `atomic` units, decimals unknown.
    pub const fn new(atomic: U256) -> Self {
        Self {
            atomic,
            decimals: None,
        }
    }

    /// The same amount with the token's `decimals` recorded. It does not scale.
    pub const fn with_decimals(mut self, decimals: u8) -> Self {
        self.decimals = Some(decimals);
        self
    }

    /// Parse atomic units from ASCII digits.
    ///
    /// Signs, `0x`/`0o`/`0b` prefixes, `_` separators, whitespace and the empty
    /// string are rejected, and leading zeros are accepted, as in mppx. Integer
    /// parsers are more lenient than the protocol (`u128` accepts `+1`, `U256`
    /// accepts `0x10`), so this is the one place the grammar is checked.
    pub fn parse_atomic(atomic: &str) -> Result<Self, AmountError> {
        if atomic.is_empty() {
            return Err(AmountError::Empty);
        }
        if !atomic.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AmountError::InvalidFormat(atomic.to_string()));
        }
        U256::from_str_radix(atomic, 10)
            .map(Self::new)
            .map_err(|_| AmountError::Overflow)
    }

    /// Parse a display amount such as `"1.5"` into atomic units by scaling with
    /// `10^decimals`, as viem's `parseUnits`. The result records `decimals`.
    ///
    /// The conversion is exact: more fractional digits than `decimals` is an error,
    /// never rounded. A leading or trailing `.` is accepted (`.5`, `1.`).
    pub fn parse_units(display: &str, decimals: u8) -> Result<Self, AmountError> {
        if display.is_empty() {
            return Err(AmountError::Empty);
        }
        if display.starts_with('-') {
            return Err(AmountError::ZeroOrNegative);
        }
        let (integer, fraction) = display.split_once('.').unwrap_or((display, ""));
        if (integer.is_empty() && fraction.is_empty())
            || !integer.bytes().all(|b| b.is_ascii_digit())
            || !fraction.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(AmountError::InvalidFormat(display.to_string()));
        }
        if fraction.len() > usize::from(decimals) {
            return Err(AmountError::TooManyDecimals {
                given: fraction.len(),
                max: u32::from(decimals),
            });
        }
        let padded = format!(
            "{integer}{fraction:0<width$}",
            width = usize::from(decimals)
        );
        Ok(Self::parse_atomic(&padded)?.with_decimals(decimals))
    }

    /// The atomic units.
    pub const fn atomic(&self) -> U256 {
        self.atomic
    }

    /// The token decimals, when known.
    pub const fn decimals(&self) -> Option<u8> {
        self.decimals
    }

    /// Whether the amount is zero.
    pub fn is_zero(&self) -> bool {
        self.atomic.is_zero()
    }

    /// The atomic units as a `u128`, or `None` when they do not fit.
    pub fn to_u128(&self) -> Option<u128> {
        self.atomic.try_into().ok()
    }

    /// The atomic units as a `u64`, or `None` when they do not fit.
    pub fn to_u64(&self) -> Option<u64> {
        self.atomic.try_into().ok()
    }

    /// Convert to `decimals` decimals, rounding down.
    ///
    /// Fewer decimals divide by `10^(from - to)` and floor, so the result never
    /// exceeds the original: `14999` units at 6 decimals are 1 unit at 2 decimals
    /// (as mppx floors Stripe PaymentIntent cents), never 2. More decimals multiply and are exact.
    ///
    /// # Errors
    ///
    /// Fails when this amount does not know its decimals, or when scaling up does
    /// not fit in 256 bits.
    pub fn floor_to_decimals(&self, decimals: u8) -> Result<Self, AmountError> {
        let from = self.decimals.ok_or_else(|| {
            AmountError::InvalidFormat(format!("{} has no known decimals", self.atomic))
        })?;
        let scale = |exponent: u8| {
            U256::from(10u8)
                .checked_pow(U256::from(exponent))
                .ok_or(AmountError::Overflow)
        };
        let atomic = if decimals >= from {
            self.atomic
                .checked_mul(scale(decimals - from)?)
                .ok_or(AmountError::Overflow)?
        } else {
            self.atomic / scale(from - decimals)?
        };
        Ok(Self::new(atomic).with_decimals(decimals))
    }

    /// The amount in display units, without trailing fractional zeros (`10000` at 6
    /// decimals is `0.01`), or `None` when the decimals are unknown.
    pub fn display_units(&self) -> Option<String> {
        let decimals = usize::from(self.decimals?);
        if decimals == 0 {
            return Some(self.atomic.to_string());
        }
        let digits = format!("{:0>width$}", self.atomic, width = decimals + 1);
        let (whole, fraction) = digits.split_at(digits.len() - decimals);
        let fraction = fraction.trim_end_matches('0');
        Some(if fraction.is_empty() {
            whole.to_string()
        } else {
            format!("{whole}.{fraction}")
        })
    }
}

/// Prints the atomic digits, the wire form.
impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.atomic, f)
    }
}

/// Parses atomic digits, like [`Amount::parse_atomic`].
impl FromStr for Amount {
    type Err = AmountError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_atomic(s)
    }
}

impl From<U256> for Amount {
    fn from(atomic: U256) -> Self {
        Self::new(atomic)
    }
}

impl From<u64> for Amount {
    fn from(atomic: u64) -> Self {
        Self::new(U256::from(atomic))
    }
}

impl From<u128> for Amount {
    fn from(atomic: u128) -> Self {
        Self::new(U256::from(atomic))
    }
}

impl serde::Serialize for Amount {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Amount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let digits = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse_atomic(&digits).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_atomic_accepts_only_ascii_digits() {
        for (input, expected) in [
            ("0", Some(0u128)),
            ("1000000", Some(1_000_000)),
            ("007", Some(7)),
            ("340282366920938463463374607431768211455", Some(u128::MAX)),
            ("", None),
            ("+100", None),
            ("-1", None),
            ("0x10", None),
            ("0b11", None),
            ("1_000", None),
            ("1.5", None),
            ("1e3", None),
            (" 1", None),
            ("١٢٣", None),
        ] {
            assert_eq!(
                Amount::parse_atomic(input).ok().and_then(|a| a.to_u128()),
                expected,
                "{input:?}"
            );
        }
    }

    #[test]
    fn parse_atomic_is_a_big_integer() {
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let amount = Amount::parse_atomic(max).unwrap();
        assert_eq!(amount.to_string(), max);
        assert_eq!(amount.to_u128(), None);
        assert!(matches!(
            Amount::parse_atomic(
                "115792089237316195423570985008687907853269984665640564039457584007913129639936"
            ),
            Err(AmountError::Overflow)
        ));
    }

    #[test]
    fn parse_units_scales_exactly() {
        let parse = |s: &str, d| Amount::parse_units(s, d).map(|a| a.to_string());
        assert_eq!(parse("1.5", 6).unwrap(), "1500000");
        assert_eq!(parse("100", 0).unwrap(), "100");
        assert_eq!(parse("0.001", 18).unwrap(), "1000000000000000");
        assert_eq!(parse(".5", 6).unwrap(), "500000");
        assert_eq!(parse("1.", 6).unwrap(), "1000000");
        assert_eq!(parse("01.50", 6).unwrap(), "1500000");
        assert_eq!(parse("0.000000", 6).unwrap(), "0");
        assert_eq!(Amount::parse_units("1.5", 6).unwrap().decimals(), Some(6));
        assert!(matches!(
            parse("0.0000001", 6),
            Err(AmountError::TooManyDecimals { given: 7, max: 6 })
        ));
        assert!(matches!(parse("-1", 6), Err(AmountError::ZeroOrNegative)));
        assert!(matches!(parse("", 6), Err(AmountError::Empty)));
        for bad in [".", "abc", "1e3", "+1", "1.2.3", "$1.00", " 1"] {
            assert!(
                matches!(parse(bad, 6), Err(AmountError::InvalidFormat(_))),
                "accepted {bad}"
            );
        }
    }

    /// mppx#899: a conversion to cents floors, so 14999 raw units at 6 decimals
    /// are 1 cent and never 2.
    #[test]
    fn floor_to_decimals_never_rounds_up() {
        for (atomic, cents) in [
            ("0", 0u64),
            ("9999", 0),
            ("10000", 1),
            ("14999", 1),
            ("15000", 1),
            ("19999", 1),
            ("20000", 2),
        ] {
            let amount = Amount::parse_atomic(atomic).unwrap().with_decimals(6);
            let converted = amount.floor_to_decimals(2).unwrap();
            assert_eq!(converted.to_u64(), Some(cents), "{atomic}");
            assert_eq!(converted.decimals(), Some(2));
        }
    }

    #[test]
    fn floor_to_decimals_scales_up_exactly() {
        let one_cent = Amount::from(1u64).with_decimals(2);
        assert_eq!(
            one_cent.floor_to_decimals(6).unwrap().to_u64(),
            Some(10_000)
        );
        assert_eq!(one_cent.floor_to_decimals(2).unwrap(), one_cent);
        let max = Amount::new(U256::MAX).with_decimals(0);
        assert!(matches!(
            max.floor_to_decimals(1),
            Err(AmountError::Overflow)
        ));
    }

    #[test]
    fn floor_to_decimals_needs_known_decimals() {
        assert!(Amount::from(1u64).floor_to_decimals(2).is_err());
    }

    #[test]
    fn display_units_trims_trailing_zeros() {
        let units =
            |atomic: u64, decimals| Amount::from(atomic).with_decimals(decimals).display_units();
        assert_eq!(units(10_000, 6).as_deref(), Some("0.01"));
        assert_eq!(units(1_250_000, 6).as_deref(), Some("1.25"));
        assert_eq!(units(1_000_000, 6).as_deref(), Some("1"));
        assert_eq!(units(0, 6).as_deref(), Some("0"));
        assert_eq!(units(7, 0).as_deref(), Some("7"));
        assert_eq!(Amount::from(7u64).display_units(), None);
    }

    #[test]
    fn serializes_as_the_wire_string() {
        let amount = Amount::parse_units("1.5", 6).unwrap();
        assert_eq!(serde_json::to_string(&amount).unwrap(), "\"1500000\"");
        let parsed: Amount = serde_json::from_str("\"1500000\"").unwrap();
        assert_eq!(parsed.atomic(), amount.atomic());
        assert!(serde_json::from_str::<Amount>("1500000").is_err());
        assert!(serde_json::from_str::<Amount>("\"0x10\"").is_err());
    }
}
