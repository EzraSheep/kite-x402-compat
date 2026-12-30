//! EIP-712 domain separator for the standard four-field domain.
//!
//! `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)`.
//! A token whose `transferWithAuthorization` signature is bound to this domain exposes the hash as
//! `DOMAIN_SEPARATOR()`; computing it from the profile's values and comparing is how the profile's
//! name, version, chain id and asset address are confirmed together. Tokens with a different domain
//! layout (a salt, no version) will not match, and the check says that is its assumption.

use sha3::{Digest, Keccak256};
use thiserror::Error;

const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// Why a separator could not be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Eip712Error {
    /// The verifying contract is not `0x` plus 40 hex digits.
    #[error("the verifying contract is not an EVM address")]
    BadAddress,
}

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

fn address_bytes(addr: &str) -> Result<[u8; 20], Eip712Error> {
    let body = addr.strip_prefix("0x").ok_or(Eip712Error::BadAddress)?;
    if body.len() != 40 || !body.is_ascii() {
        return Err(Eip712Error::BadAddress);
    }
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&body[2 * i..2 * i + 2], 16).map_err(|_| Eip712Error::BadAddress)?;
    }
    Ok(out)
}

/// `hashStruct(EIP712Domain)` for the given domain values.
pub fn domain_separator(
    name: &str,
    version: &str,
    chain_id: u64,
    verifying_contract: &str,
) -> Result<[u8; 32], Eip712Error> {
    let addr = address_bytes(verifying_contract)?;
    let mut buf = Vec::with_capacity(5 * 32);
    buf.extend_from_slice(&keccak(DOMAIN_TYPE.as_bytes()));
    buf.extend_from_slice(&keccak(name.as_bytes()));
    buf.extend_from_slice(&keccak(version.as_bytes()));
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    buf.extend_from_slice(&chain);
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(&addr);
    buf.extend_from_slice(&padded);
    Ok(keccak(&buf))
}

/// Lower-case `0x`-prefixed hex of 32 bytes.
pub fn to_hex(b: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::from("0x"), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Parses `0x` plus 64 hex digits.
pub fn parse_bytes32(s: &str) -> Option<[u8; 32]> {
    let body = s.strip_prefix("0x")?;
    if body.len() != 64 || !body.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&body[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_is_keccak_not_sha3() {
        assert_eq!(
            to_hex(&keccak(b"")),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // the selector of transfer(address,uint256) is the first four bytes of its keccak
        assert_eq!(
            &to_hex(&keccak(b"transfer(address,uint256)"))[..10],
            "0xa9059cbb"
        );
        assert_eq!(&to_hex(&keccak(b"decimals()"))[..10], "0x313ce567");
    }

    #[test]
    fn matches_the_eip_712_specification_example() {
        // The "Ether Mail" example from the EIP-712 text.
        let sep = domain_separator(
            "Ether Mail",
            "1",
            1,
            "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
        )
        .unwrap();
        assert_eq!(
            to_hex(&sep),
            "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
    }

    #[test]
    fn matches_the_known_usdc_mainnet_domain_separator() {
        // FiatTokenV2 on Ethereum mainnet: name "USD Coin", version "2", chain 1.
        let sep = domain_separator(
            "USD Coin",
            "2",
            1,
            "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        )
        .unwrap();
        assert_eq!(
            to_hex(&sep),
            "0x06c37168a7db5138defc7866392bb87a741f9b3d104deb5094588ce041cae335"
        );
    }

    #[test]
    fn every_input_changes_the_result_and_address_case_does_not() {
        let base = domain_separator(
            "pieUSD",
            "1",
            2368,
            "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
        )
        .unwrap();
        for other in [
            domain_separator(
                "PieUSD",
                "1",
                2368,
                "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            ),
            domain_separator(
                "pieUSD",
                "2",
                2368,
                "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            ),
            domain_separator(
                "pieUSD",
                "1",
                2366,
                "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            ),
            domain_separator(
                "pieUSD",
                "1",
                2368,
                "0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e",
            ),
        ] {
            assert_ne!(other.unwrap(), base);
        }
        let lower = domain_separator(
            "pieUSD",
            "1",
            2368,
            "0x38129cf4ce5e183eff248f42a7d345bb1b47621a",
        )
        .unwrap();
        assert_eq!(lower, base, "checksum casing is not part of the address");
    }

    #[test]
    fn bad_addresses_and_hex_are_rejected_without_panicking() {
        for bad in [
            "",
            "0x",
            "0x123",
            "38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "0xZZ129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621Aé",
        ] {
            assert_eq!(
                domain_separator("n", "1", 1, bad),
                Err(Eip712Error::BadAddress),
                "{bad:?}"
            );
        }
        assert!(parse_bytes32("0x12").is_none());
        assert!(parse_bytes32(&format!("0x{}", "zz".repeat(32))).is_none());
        let h = format!("0x{}", "ab".repeat(32));
        assert_eq!(to_hex(&parse_bytes32(&h).unwrap()), h);
    }
}
