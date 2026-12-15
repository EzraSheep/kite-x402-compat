//! Token amounts in atomic units.
//!
//! x402 amounts are decimal strings of integers (spec 5.1.2). They are kept as
//! strings and compared by digit count then lexicographically, which is exact
//! for any length. No floating point is used anywhere in this module.

use std::cmp::Ordering;

use thiserror::Error;

/// Largest value of an EVM `uint256`, as a decimal string (78 digits).
const UINT256_MAX: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

/// A non-negative integer in atomic token units, held as canonical digits
/// (no sign, no leading zeros except the single digit `0`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AtomicAmount(String);

/// Why a string is not a valid atomic amount or decimal price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AmountError {
    /// Empty string.
    #[error("empty amount")]
    Empty,
    /// A character other than ASCII digits (sign, decimal point, exponent,
    /// whitespace, separators).
    #[error("amount must be ASCII digits only")]
    NotDigits,
    /// Leading zeros, e.g. `007`.
    #[error("amount has leading zeros")]
    LeadingZeros,
    /// A decimal price with more fractional digits than the asset supports.
    #[error("more than {0} fractional digits")]
    TooManyDecimals(u32),
    /// Not of the form `digits` or `digits.digits`.
    #[error("not a plain decimal number")]
    BadDecimal,
}

impl AtomicAmount {
    /// Parses an atomic amount; only canonical digit strings are accepted.
    pub fn parse(s: &str) -> Result<Self, AmountError> {
        if s.is_empty() {
            return Err(AmountError::Empty);
        }
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AmountError::NotDigits);
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(AmountError::LeadingZeros);
        }
        Ok(Self(s.to_owned()))
    }

    /// Converts a plain decimal price (`"0.001"`) to atomic units for an asset
    /// with `decimals` fractional digits, using integer string arithmetic.
    pub fn from_decimal(price: &str, decimals: u32) -> Result<Self, AmountError> {
        let (int, frac) = match price.split_once('.') {
            Some((i, f)) => (i, f),
            None => (price, ""),
        };
        let digits_ok = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if int.is_empty() || !digits_ok(int) || !digits_ok(frac) {
            return Err(AmountError::BadDecimal);
        }
        if price.contains('.') && frac.is_empty() {
            return Err(AmountError::BadDecimal);
        }
        let decimals_us = decimals as usize;
        if frac.len() > decimals_us {
            return Err(AmountError::TooManyDecimals(decimals));
        }
        let mut s = String::with_capacity(int.len() + decimals_us);
        s.push_str(int);
        s.push_str(frac);
        s.extend(std::iter::repeat_n('0', decimals_us - frac.len()));
        let trimmed = s.trim_start_matches('0');
        Ok(Self(if trimmed.is_empty() {
            "0".to_owned()
        } else {
            trimmed.to_owned()
        }))
    }

    /// The canonical digit string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The amount as a plain decimal in whole tokens for an asset with
    /// `decimals` fractional digits (`"1000"` at 6 decimals is `"0.001"`).
    /// Integer string arithmetic; trailing fractional zeros are dropped.
    pub fn to_decimal(&self, decimals: u32) -> String {
        let n = decimals as usize;
        if n == 0 {
            return self.0.clone();
        }
        let padded = if self.0.len() <= n {
            format!("{}{}", "0".repeat(n + 1 - self.0.len()), self.0)
        } else {
            self.0.clone()
        };
        let (int, frac) = padded.split_at(padded.len() - n);
        let frac = frac.trim_end_matches('0');
        if frac.is_empty() {
            int.to_owned()
        } else {
            format!("{int}.{frac}")
        }
    }

    /// Whether the amount is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == "0"
    }

    /// Number of decimal digits.
    pub fn digits(&self) -> usize {
        self.0.len()
    }

    /// Whether the amount is strictly less than `10^exp`.
    pub fn is_below_pow10(&self, exp: u32) -> bool {
        // zero has one digit but is below 10^0; any other value is below
        // 10^exp exactly when it has at most `exp` digits.
        self.is_zero() || self.0.len() <= exp as usize
    }

    /// Whether the value does not fit an EVM `uint256`.
    pub fn exceeds_uint256(&self) -> bool {
        self.cmp_str(UINT256_MAX) == Ordering::Greater
    }

    fn cmp_str(&self, other: &str) -> Ordering {
        self.0
            .len()
            .cmp(&other.len())
            .then_with(|| self.0.as_str().cmp(other))
    }
}

impl PartialOrd for AtomicAmount {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AtomicAmount {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_str(&other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> AtomicAmount {
        AtomicAmount::parse(s).unwrap()
    }

    #[test]
    fn parses_canonical_digit_strings() {
        for s in ["0", "1", "10000", "340282366920938463463374607431768211456"] {
            assert_eq!(a(s).as_str(), s);
        }
    }

    #[test]
    fn rejects_everything_that_is_not_canonical_digits() {
        assert_eq!(AtomicAmount::parse(""), Err(AmountError::Empty));
        for s in [
            "-1", "+1", "1.0", "1e3", " 1", "1 ", "1_000", "0x10", "１２",
        ] {
            assert_eq!(AtomicAmount::parse(s), Err(AmountError::NotDigits), "{s:?}");
        }
        for s in ["00", "007", "01"] {
            assert_eq!(
                AtomicAmount::parse(s),
                Err(AmountError::LeadingZeros),
                "{s:?}"
            );
        }
    }

    #[test]
    fn ordering_is_numeric_not_lexicographic() {
        assert!(a("9") < a("10"));
        assert!(a("99") < a("100"));
        assert!(a("100") > a("99"));
        assert_eq!(a("5").cmp(&a("5")), Ordering::Equal);
        // beyond u128: still exact
        assert!(
            a("340282366920938463463374607431768211456")
                > a("340282366920938463463374607431768211455")
        );
    }

    #[test]
    fn uint256_boundary() {
        assert!(!a(UINT256_MAX).exceeds_uint256());
        let over = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert!(a(over).exceeds_uint256());
        assert!(!a("1").exceeds_uint256());
        assert!(a(&"9".repeat(79)).exceeds_uint256());
    }

    #[test]
    fn decimal_price_to_atomic_units() {
        // 6-decimals asset (USDC.e)
        assert_eq!(
            AtomicAmount::from_decimal("0.001", 6).unwrap().as_str(),
            "1000"
        );
        assert_eq!(
            AtomicAmount::from_decimal("1", 6).unwrap().as_str(),
            "1000000"
        );
        assert_eq!(
            AtomicAmount::from_decimal("0.000001", 6).unwrap().as_str(),
            "1"
        );
        assert_eq!(AtomicAmount::from_decimal("0", 6).unwrap().as_str(), "0");
        assert_eq!(AtomicAmount::from_decimal("0.0", 6).unwrap().as_str(), "0");
        // 18-decimals asset (pieUSD): same price, 12 more zeros
        assert_eq!(
            AtomicAmount::from_decimal("0.001", 18).unwrap().as_str(),
            "1000000000000000"
        );
        // 0 decimals
        assert_eq!(AtomicAmount::from_decimal("42", 0).unwrap().as_str(), "42");
    }

    #[test]
    fn decimal_price_errors() {
        assert_eq!(
            AtomicAmount::from_decimal("0.0000001", 6),
            Err(AmountError::TooManyDecimals(6))
        );
        for s in ["", ".5", "1.", "-1", "1e3", "1,5", "$1", "1.2.3"] {
            assert_eq!(
                AtomicAmount::from_decimal(s, 6),
                Err(AmountError::BadDecimal),
                "{s:?}"
            );
        }
        assert_eq!(
            AtomicAmount::from_decimal("1.5", 0),
            Err(AmountError::TooManyDecimals(0))
        );
    }

    #[test]
    fn to_decimal_is_the_inverse_of_from_decimal() {
        for (atomic, decimals, want) in [
            ("1000", 6, "0.001"),
            ("1000000", 6, "1"),
            ("1500000", 6, "1.5"),
            ("123456789", 6, "123.456789"),
            ("1", 18, "0.000000000000000001"),
            ("1000000000000000", 18, "0.001"),
            ("0", 6, "0"),
            ("42", 0, "42"),
            ("5", 1, "0.5"),
        ] {
            assert_eq!(a(atomic).to_decimal(decimals), want, "{atomic}/{decimals}");
        }
        for (price, decimals) in [("0.001", 6), ("12.5", 18), ("1", 6), ("0.000001", 6)] {
            let atomic = AtomicAmount::from_decimal(price, decimals).unwrap();
            assert_eq!(atomic.to_decimal(decimals), price, "{price}");
        }
    }

    #[test]
    fn dust_threshold_helper() {
        assert!(a("999999999").is_below_pow10(9));
        assert!(!a("1000000000").is_below_pow10(9));
        assert!(a("0").is_below_pow10(0));
    }
}
