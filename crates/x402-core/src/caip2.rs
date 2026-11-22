//! CAIP-2 chain identifiers (`namespace:reference`), as used for x402 `network`.
//!
//! Syntax only. Whether a chain exists or a facilitator supports it is not
//! decided here, and no chain-specific address rules are applied.

use thiserror::Error;

/// A syntactically valid CAIP-2 identifier, borrowed from its source string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caip2<'a> {
    /// 3-8 chars of `[-a-z0-9]`.
    pub namespace: &'a str,
    /// 1-32 chars of `[-_a-zA-Z0-9]`.
    pub reference: &'a str,
}

/// Why a string is not a CAIP-2 identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Caip2Error {
    /// No `:` separator (for example the V1 name `solana-devnet`).
    #[error("missing ':' separator")]
    MissingSeparator,
    /// Namespace is not 3-8 characters of `[-a-z0-9]`.
    #[error("namespace must be 3-8 characters of [-a-z0-9]")]
    BadNamespace,
    /// Reference is not 1-32 characters of `[-_a-zA-Z0-9]`.
    #[error("reference must be 1-32 characters of [-_a-zA-Z0-9]")]
    BadReference,
}

/// Parses a CAIP-2 identifier.
pub fn parse(s: &str) -> Result<Caip2<'_>, Caip2Error> {
    let (namespace, reference) = s.split_once(':').ok_or(Caip2Error::MissingSeparator)?;
    if !valid_namespace(namespace) {
        return Err(Caip2Error::BadNamespace);
    }
    if !valid_reference(reference) {
        return Err(Caip2Error::BadReference);
    }
    Ok(Caip2 {
        namespace,
        reference,
    })
}

fn valid_namespace(s: &str) -> bool {
    (3..=8).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_reference(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `pattern` (a CAIP-2 identifier or `namespace:*`, as used in the
/// facilitator `signers` map) covers `network`.
pub fn pattern_matches(pattern: &str, network: &str) -> bool {
    match pattern.split_once(':') {
        Some((ns, "*")) if valid_namespace(ns) => {
            network.split_once(':').is_some_and(|(n, _)| n == ns)
        }
        _ => pattern == network,
    }
}

/// Whether `s` is a valid CAIP-2 identifier or a `namespace:*` pattern.
pub fn is_valid_pattern(s: &str) -> bool {
    match s.split_once(':') {
        Some((ns, "*")) => valid_namespace(ns),
        _ => parse(s).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_every_network_in_the_spec_and_kite() {
        for n in [
            "eip155:84532",
            "eip155:8453",
            "eip155:43113",
            "eip155:2366",
            "eip155:2368",
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
            "ach:us",
            "sepa:eu",
        ] {
            assert!(parse(n).is_ok(), "{n}");
        }
    }

    #[test]
    fn rejects_legacy_and_malformed_names() {
        assert_eq!(parse("solana-devnet"), Err(Caip2Error::MissingSeparator));
        assert_eq!(parse("base"), Err(Caip2Error::MissingSeparator));
        assert_eq!(parse("EIP155:1"), Err(Caip2Error::BadNamespace)); // upper case
        assert_eq!(parse("ab:1"), Err(Caip2Error::BadNamespace)); // too short
        assert_eq!(parse("abcdefghi:1"), Err(Caip2Error::BadNamespace)); // too long
        assert_eq!(parse("eip155:"), Err(Caip2Error::BadReference));
        assert_eq!(parse("eip155:a b"), Err(Caip2Error::BadReference));
        assert_eq!(parse("eip155:1:2"), Err(Caip2Error::BadReference)); // second ':'
        assert_eq!(
            parse(&format!("eip155:{}", "1".repeat(33))),
            Err(Caip2Error::BadReference)
        );
        assert!(parse(&format!("eip155:{}", "1".repeat(32))).is_ok());
    }

    #[test]
    fn exposes_parts() {
        let c = parse("eip155:2368").unwrap();
        assert_eq!((c.namespace, c.reference), ("eip155", "2368"));
    }

    #[test]
    fn wildcard_patterns() {
        assert!(pattern_matches("eip155:*", "eip155:2368"));
        assert!(!pattern_matches("eip155:*", "solana:abc"));
        assert!(pattern_matches("eip155:2368", "eip155:2368"));
        assert!(!pattern_matches("eip155:2368", "eip155:2366"));
        assert!(!pattern_matches("*:*", "eip155:1"));
        assert!(is_valid_pattern("eip155:*"));
        assert!(is_valid_pattern("eip155:1"));
        assert!(!is_valid_pattern("*"));
        assert!(!is_valid_pattern("eip155:1*"));
    }
}
