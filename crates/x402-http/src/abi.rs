//! Decoding of `eth_call` results (Solidity ABI), for the on-chain token checks.
//!
//! Only what ERC-20 metadata needs: a `uint` and a `string` (or the older `bytes32` form some
//! tokens use for `name()`). The input is untrusted node output, so every length and offset is
//! bounds-checked and nothing here can panic or allocate unboundedly.

use thiserror::Error;

/// Largest result accepted, in bytes. Token metadata is tiny; anything bigger is not a name.
const MAX_BYTES: usize = 16 * 1024;

/// Why an `eth_call` result could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AbiError {
    /// Not `0x` followed by an even number of hex digits.
    #[error("not a hex string")]
    NotHex,
    /// `0x` only: the contract has no such function (or it returned nothing).
    #[error("no data returned (the contract probably has no such function)")]
    NoData,
    /// Longer than any token metadata should be.
    #[error("result is larger than {MAX_BYTES} bytes")]
    TooLarge,
    /// Shorter than the encoding needs, or an unexpected length.
    #[error("result has an unexpected length")]
    BadLength,
    /// An offset or length points outside the data.
    #[error("offset or length points outside the data")]
    OutOfBounds,
    /// A `uint` too large for this use.
    #[error("number does not fit 64 bits")]
    Overflow,
    /// The string bytes are not UTF-8.
    #[error("string is not valid UTF-8")]
    NotUtf8,
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, AbiError> {
    let body = s.strip_prefix("0x").ok_or(AbiError::NotHex)?;
    if body.is_empty() {
        return Err(AbiError::NoData);
    }
    if body.len() % 2 != 0 || !body.is_ascii() {
        return Err(AbiError::NotHex);
    }
    if body.len() / 2 > MAX_BYTES {
        return Err(AbiError::TooLarge);
    }
    (0..body.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&body[i..i + 2], 16).map_err(|_| AbiError::NotHex))
        .collect()
}

/// A 32-byte big-endian word as `usize`; the upper bytes must be zero.
fn word_usize(word: &[u8]) -> Result<usize, AbiError> {
    let (hi, lo) = word.split_at(word.len().saturating_sub(8));
    if hi.iter().any(|b| *b != 0) {
        return Err(AbiError::OutOfBounds);
    }
    let mut buf = [0u8; 8];
    buf[8 - lo.len()..].copy_from_slice(lo);
    usize::try_from(u64::from_be_bytes(buf)).map_err(|_| AbiError::OutOfBounds)
}

/// Decodes a single `uint` (for example `decimals()`) that fits 64 bits.
pub fn decode_uint(result: &str) -> Result<u64, AbiError> {
    let b = hex_bytes(result)?;
    if b.len() != 32 {
        return Err(AbiError::BadLength);
    }
    let (hi, lo) = b.split_at(24);
    if hi.iter().any(|x| *x != 0) {
        return Err(AbiError::Overflow);
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(lo);
    Ok(u64::from_be_bytes(buf))
}

/// Decodes a `string`, or a `bytes32` holding a NUL-padded string (some tokens
/// declare `name()` that way).
pub fn decode_string(result: &str) -> Result<String, AbiError> {
    let b = hex_bytes(result)?;
    if b.len() == 32 {
        let end = b.iter().rposition(|x| *x != 0).map_or(0, |i| i + 1);
        return String::from_utf8(b[..end].to_vec()).map_err(|_| AbiError::NotUtf8);
    }
    if b.len() < 64 {
        return Err(AbiError::BadLength);
    }
    let offset = word_usize(&b[..32])?;
    let len_end = offset
        .checked_add(32)
        .filter(|e| *e <= b.len())
        .ok_or(AbiError::OutOfBounds)?;
    let len = word_usize(&b[offset..len_end])?;
    let data_end = len_end
        .checked_add(len)
        .filter(|e| *e <= b.len())
        .ok_or(AbiError::OutOfBounds)?;
    String::from_utf8(b[len_end..data_end].to_vec()).map_err(|_| AbiError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(n: usize) -> String {
        format!("{n:064x}")
    }

    /// ABI-encodes a `string` exactly as a node returns it.
    fn enc_string(s: &str) -> String {
        let bytes = s.as_bytes();
        let padded = bytes.len().div_ceil(32) * 32;
        let mut data = hex(bytes);
        data.push_str(&"00".repeat(padded - bytes.len()));
        format!("0x{}{}{}", word(32), word(bytes.len()), data)
    }

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut acc, x| {
            let _ = write!(acc, "{x:02x}");
            acc
        })
    }

    #[test]
    fn decodes_strings_of_every_shape() {
        for s in [
            "pieUSD",
            "Bridged USDC (Kite AI)",
            "",
            "1",
            "名称",
            &"x".repeat(31),
            &"x".repeat(32),
            &"x".repeat(33),
            &"long ".repeat(40),
        ] {
            assert_eq!(decode_string(&enc_string(s)).as_deref(), Ok(s), "{s:?}");
        }
    }

    #[test]
    fn decodes_a_bytes32_style_name_and_trims_the_padding() {
        let mut b = b"MakerLike".to_vec();
        b.resize(32, 0);
        assert_eq!(
            decode_string(&format!("0x{}", hex(&b))).as_deref(),
            Ok("MakerLike")
        );
        assert_eq!(
            decode_string(&format!("0x{}", "00".repeat(32))).as_deref(),
            Ok("")
        );
    }

    #[test]
    fn decodes_uints_and_rejects_values_that_do_not_fit() {
        assert_eq!(decode_uint(&format!("0x{}", word(18))), Ok(18));
        assert_eq!(decode_uint(&format!("0x{}", word(0))), Ok(0));
        assert_eq!(
            decode_uint(&format!("0x{}", word(u64::MAX as usize))),
            Ok(u64::MAX)
        );
        let big = format!("0x01{}", "00".repeat(31));
        assert_eq!(decode_uint(&big), Err(AbiError::Overflow));
    }

    #[test]
    fn malformed_input_is_an_error_never_a_panic() {
        assert_eq!(decode_string("0x"), Err(AbiError::NoData));
        assert_eq!(decode_uint("0x"), Err(AbiError::NoData));
        for bad in ["", "6080", "0xzz", "0xabc", "0x6080é"] {
            assert_eq!(decode_string(bad), Err(AbiError::NotHex), "{bad:?}");
        }
        assert_eq!(
            decode_uint(&format!("0x{}", "00".repeat(31))),
            Err(AbiError::BadLength)
        );
        assert_eq!(
            decode_uint(&format!("0x{}", "00".repeat(33))),
            Err(AbiError::BadLength)
        );
        assert_eq!(
            decode_string(&format!("0x{}", "00".repeat(40))),
            Err(AbiError::BadLength)
        );
        assert_eq!(
            decode_string(&format!("0x{}", "ab".repeat(MAX_BYTES + 1))),
            Err(AbiError::TooLarge)
        );
    }

    #[test]
    fn offsets_and_lengths_that_point_outside_the_data_are_caught() {
        // offset beyond the data
        assert_eq!(
            decode_string(&format!("0x{}{}", word(1000), word(0))),
            Err(AbiError::OutOfBounds)
        );
        // length longer than what follows
        assert_eq!(
            decode_string(&format!("0x{}{}{}", word(32), word(100), "00".repeat(32))),
            Err(AbiError::OutOfBounds)
        );
        // absurd 256-bit values do not overflow arithmetic
        let huge = "ff".repeat(32);
        assert_eq!(
            decode_string(&format!("0x{huge}{}", word(0))),
            Err(AbiError::OutOfBounds)
        );
        assert_eq!(
            decode_string(&format!("0x{}{huge}", word(32))),
            Err(AbiError::OutOfBounds)
        );
        let near_max = format!("{:064x}", usize::MAX);
        assert_eq!(
            decode_string(&format!("0x{}{near_max}", word(32))),
            Err(AbiError::OutOfBounds)
        );
    }

    #[test]
    fn non_utf8_strings_are_reported() {
        let tail = format!("fffe{}", "00".repeat(30));
        let s = format!("0x{}{}{tail}", word(32), word(2));
        assert_eq!(decode_string(&s), Err(AbiError::NotUtf8));
    }

    #[test]
    fn the_test_encoder_follows_the_canonical_abi_layout() {
        // Written by hand from the ABI spec (offset 0x20, length, padded data) for a token called
        // "USD Coin". It is NOT a captured node response; no live node was reachable.
        let real = "0x0000000000000000000000000000000000000000000000000000000000000020\
                    0000000000000000000000000000000000000000000000000000000000000008\
                    55534420436f696e000000000000000000000000000000000000000000000000";
        assert_eq!(decode_string(real).as_deref(), Ok("USD Coin"));
        assert_eq!(enc_string("USD Coin"), real);
    }
}
