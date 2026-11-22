//! Base64-JSON header codec for the HTTP transport.
//!
//! The V2 HTTP transport carries `PaymentRequired`, `PaymentPayload` and
//! `SettlementResponse` as base64-encoded JSON in `PAYMENT-REQUIRED`,
//! `PAYMENT-SIGNATURE` and `PAYMENT-RESPONSE`. Decoding here is strict and
//! reports *why* it failed, so that "not base64" and "not JSON" are different
//! findings. A successful parse says nothing about protocol validity; use
//! [`crate::validate`] for that.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

/// Default cap on the *encoded* header length that [`decode_header`] accepts.
pub const DEFAULT_MAX_ENCODED_LEN: usize = 64 * 1024;

/// Why a header value could not be turned into a JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HeaderError {
    /// The header is present but has no content.
    #[error("header value is empty")]
    Empty,
    /// The encoded value exceeds the configured limit; it was not decoded.
    #[error("header value is {len} bytes, over the {limit} byte limit")]
    TooLarge {
        /// Encoded length in bytes.
        len: usize,
        /// Configured limit in bytes.
        limit: usize,
    },
    /// The value is not standard padded base64 (RFC 4648 section 4).
    #[error("not valid standard base64{}", hint_suffix(.hint))]
    NotBase64 {
        /// Set when the value would decode under a different base64 variant.
        hint: Option<&'static str>,
    },
    /// The decoded bytes are not UTF-8.
    #[error("decoded bytes are not valid UTF-8")]
    NotUtf8,
    /// The decoded text is not JSON.
    #[error("decoded text is not valid JSON: {0}")]
    NotJson(String),
    /// The decoded JSON is valid but is not an object.
    #[error("decoded JSON is {0}, expected an object")]
    NotObject(&'static str),
}

fn hint_suffix(hint: &Option<&'static str>) -> String {
    match hint {
        Some(h) => format!(" ({h})"),
        None => String::new(),
    }
}

/// Decodes a header value to a JSON object, rejecting anything else.
pub fn decode_header(raw: &str) -> Result<Value, HeaderError> {
    decode_header_limited(raw, DEFAULT_MAX_ENCODED_LEN)
}

/// Like [`decode_header`] with an explicit encoded-length limit. The limit is
/// checked before any allocation for decoding.
pub fn decode_header_limited(raw: &str, max_encoded_len: usize) -> Result<Value, HeaderError> {
    if raw.is_empty() {
        return Err(HeaderError::Empty);
    }
    if raw.len() > max_encoded_len {
        return Err(HeaderError::TooLarge {
            len: raw.len(),
            limit: max_encoded_len,
        });
    }
    let bytes = STANDARD.decode(raw).map_err(|_| HeaderError::NotBase64 {
        hint: variant_hint(raw),
    })?;
    let text = String::from_utf8(bytes).map_err(|_| HeaderError::NotUtf8)?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| HeaderError::NotJson(e.to_string()))?;
    match value {
        Value::Object(_) => Ok(value),
        Value::Null => Err(HeaderError::NotObject("null")),
        Value::Bool(_) => Err(HeaderError::NotObject("a boolean")),
        Value::Number(_) => Err(HeaderError::NotObject("a number")),
        Value::String(_) => Err(HeaderError::NotObject("a string")),
        Value::Array(_) => Err(HeaderError::NotObject("an array")),
    }
}

fn variant_hint(raw: &str) -> Option<&'static str> {
    if STANDARD_NO_PAD.decode(raw).is_ok() {
        Some("padding is missing")
    } else if URL_SAFE.decode(raw).is_ok() || URL_SAFE_NO_PAD.decode(raw).is_ok() {
        Some("URL-safe alphabet used")
    } else if raw.chars().any(char::is_whitespace) {
        Some("contains whitespace")
    } else {
        None
    }
}

/// Serialises `value` to JSON and encodes it as standard padded base64.
pub fn encode_header<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    Ok(STANDARD.encode(serde_json::to_vec(value)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PaymentPayload, PaymentRequired, SettlementResponse};
    use serde_json::json;

    const SPEC_REQUIRED: &str =
        include_str!("../../../fixtures/valid/payment-required.spec-example.b64");
    const SPEC_SIGNATURE: &str =
        include_str!("../../../fixtures/valid/payment-signature.spec-example.b64");
    const SPEC_OK: &str =
        include_str!("../../../fixtures/valid/payment-response-success.spec-example.b64");
    const SPEC_FAIL: &str =
        include_str!("../../../fixtures/valid/payment-response-failure.spec-example.b64");

    #[test]
    fn decodes_every_header_printed_in_the_spec() {
        let pr: PaymentRequired =
            serde_json::from_value(decode_header(SPEC_REQUIRED.trim()).unwrap()).unwrap();
        assert_eq!(pr.x402_version, 2);
        assert_eq!(pr.accepts[0].network, "eip155:84532");
        assert_eq!(pr.accepts[0].amount, "10000");

        let pp: PaymentPayload =
            serde_json::from_value(decode_header(SPEC_SIGNATURE.trim()).unwrap()).unwrap();
        assert_eq!(pp.accepted, pr.accepts[0]);

        let ok: SettlementResponse =
            serde_json::from_value(decode_header(SPEC_OK.trim()).unwrap()).unwrap();
        assert!(ok.success);
        let bad: SettlementResponse =
            serde_json::from_value(decode_header(SPEC_FAIL.trim()).unwrap()).unwrap();
        assert!(!bad.success);
        assert_eq!(bad.error_reason.as_deref(), Some("insufficient_funds"));
        assert_eq!(bad.transaction, "");
    }

    #[test]
    fn encode_then_decode_is_identity() {
        let v = json!({"a": [1, 2, {"b": null}], "c": "é"});
        assert_eq!(decode_header(&encode_header(&v).unwrap()).unwrap(), v);
    }

    #[test]
    fn empty_value_is_its_own_error() {
        assert_eq!(decode_header(""), Err(HeaderError::Empty));
    }

    #[test]
    fn oversized_value_is_rejected_before_decoding() {
        let big = "A".repeat(100);
        assert_eq!(
            decode_header_limited(&big, 99),
            Err(HeaderError::TooLarge {
                len: 100,
                limit: 99
            })
        );
        assert!(decode_header_limited(&big, 100).is_err()); // not an object, but not TooLarge
        assert_ne!(
            decode_header_limited(&big, 100),
            Err(HeaderError::TooLarge {
                len: 100,
                limit: 100
            })
        );
    }

    #[test]
    fn not_base64_and_not_json_are_distinguished() {
        assert_eq!(
            decode_header("!!!!"),
            Err(HeaderError::NotBase64 { hint: None })
        );
        let not_json = STANDARD.encode("{nope");
        assert!(matches!(
            decode_header(&not_json),
            Err(HeaderError::NotJson(_))
        ));
    }

    #[test]
    fn invalid_utf8_is_reported_as_such() {
        let raw = STANDARD.encode([0xff, 0xfe, 0xfd]);
        assert_eq!(decode_header(&raw), Err(HeaderError::NotUtf8));
    }

    #[test]
    fn valid_json_that_is_not_an_object_is_rejected_with_its_kind() {
        for (text, kind) in [
            ("[]", "an array"),
            ("42", "a number"),
            ("\"x\"", "a string"),
            ("true", "a boolean"),
            ("null", "null"),
        ] {
            assert_eq!(
                decode_header(&STANDARD.encode(text)),
                Err(HeaderError::NotObject(kind)),
                "{text}"
            );
        }
    }

    #[test]
    fn near_miss_base64_variants_get_a_hint() {
        let obj = br#"{"k":"??>>x"}"#; // 13 bytes: needs padding
        let std_unpadded = STANDARD_NO_PAD.encode(obj);
        assert!(std_unpadded.len() % 4 != 0);
        assert_eq!(
            decode_header(&std_unpadded),
            Err(HeaderError::NotBase64 {
                hint: Some("padding is missing")
            })
        );
        let url = URL_SAFE.encode(br#"{"k":"~~~???>>>"}"#);
        assert!(url.contains('-') || url.contains('_'));
        assert_eq!(
            decode_header(&url),
            Err(HeaderError::NotBase64 {
                hint: Some("URL-safe alphabet used")
            })
        );
        let ws = format!(
            "{} {}",
            &STANDARD.encode("{}")[..2],
            &STANDARD.encode("{}")[2..]
        );
        assert_eq!(
            decode_header(&ws),
            Err(HeaderError::NotBase64 {
                hint: Some("contains whitespace")
            })
        );
    }

    #[test]
    fn deeply_nested_json_is_refused_not_a_stack_overflow() {
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        let raw = STANDARD.encode(format!("{{\"a\":{deep}}}"));
        assert!(matches!(
            decode_header_limited(&raw, 1 << 20),
            Err(HeaderError::NotJson(_))
        ));
    }
}
